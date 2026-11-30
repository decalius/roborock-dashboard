import asyncio
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from roborock.data import RRiot, Reference, UserData
from roborock.devices.cache import CacheData
from roborock.exceptions import RoborockInvalidCode, RoborockNoResponseFromBaseURL

import app as dashboard
import auth as authentication
from auth import AuthManager, CodeRequest, CodeVerification


class LoginTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.cache_path = Path(self.directory.name) / 'account.json'
        self.path_patch = patch.object(authentication.RoborockContext, 'roborock_file', self.cache_path)
        self.path_patch.start()
        self.user_data = UserData(rriot=RRiot(u='test', s='test', h='test', k='test', r=Reference()), token='test-token')
        context = authentication.RoborockContext()
        context.update(authentication.ConnectionCache(user_data=self.user_data, email='test@example.com', cache_data=CacheData()))
        self.manager = AuthManager()
        self.client = SimpleNamespace(request_code=AsyncMock(), code_login=AsyncMock(return_value=self.user_data))
        self.client_patch = patch.object(authentication, 'RoborockApiClient', return_value=self.client)
        self.client_factory = self.client_patch.start()

    async def asyncTearDown(self):
        self.client_patch.stop()
        self.path_patch.stop()
        self.directory.cleanup()

    async def request_code(self):
        return await self.manager.request_code(CodeRequest())

    async def test_status_masks_email_and_does_not_send_a_code(self):
        status = self.manager.status()
        self.assertEqual(status['state'], 'session_saved')
        self.assertEqual(status['email_hint'], 't•••@example.com')
        self.assertNotIn('test-token', json.dumps(status))
        self.assertNotIn('test@example.com', json.dumps(status))
        self.client.request_code.assert_not_awaited()
        self.manager.mark_required()
        self.assertEqual(self.manager.status()['state'], 'not_logged_in')
        context = authentication.RoborockContext()
        updated = context.connection_cache()
        updated.cache_data.trait_data = {'state': 8}
        context.update(updated)
        self.assertEqual(self.manager.status()['state'], 'not_logged_in')
        updated.user_data.token = 'renewed-token'
        context.update(updated)
        self.assertEqual(self.manager.status()['state'], 'session_saved')
        self.cache_path.unlink()
        self.assertEqual(self.manager.status()['state'], 'not_logged_in')

    async def test_send_uses_cached_account_and_limits_resends(self):
        response = await self.request_code()
        self.client_factory.assert_called_once_with('test@example.com')
        self.client.request_code.assert_awaited_once()
        self.assertTrue(response['code_pending'])
        self.assertGreaterEqual(response['resend_in'], 59)
        self.assertNotIn('challenge_id', self.manager.status())
        with self.assertRaises(HTTPException) as raised:
            await self.request_code()
        self.assertEqual(raised.exception.status_code, 429)
        self.client.request_code.assert_awaited_once()

    async def test_verify_persists_cli_credentials_and_keeps_device_cache(self):
        response = await self.request_code()
        result = await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='012345'))
        self.client.code_login.assert_awaited_once_with('012345')
        self.assertEqual(result['state'], 'signed_in')
        self.assertFalse(result['code_pending'])
        account = authentication.RoborockContext().connection_cache()
        self.assertEqual(account.user_data.token, 'test-token')
        self.assertIsNotNone(account.cache_data)
        self.assertNotIn('test-token', json.dumps(result))
        self.assertEqual(self.cache_path.stat().st_mode & 0o777, 0o600)

    async def test_missing_cache_accepts_an_email(self):
        self.cache_path.unlink()
        with self.assertRaises(HTTPException):
            await self.request_code()
        response = await self.manager.request_code(CodeRequest(email='new@example.com'))
        await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='123456'))
        self.assertEqual(authentication.RoborockContext().connection_cache().email, 'new@example.com')

    async def test_invalid_code_can_be_corrected_without_resending(self):
        response = await self.request_code()
        self.client.code_login.side_effect = RoborockInvalidCode('secret provider detail')
        with self.assertRaises(HTTPException) as raised:
            await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='000000'))
        self.assertEqual(raised.exception.status_code, 400)
        self.assertNotIn('secret', raised.exception.detail)
        self.assertIsNotNone(self.manager.pending)
        self.client.code_login.side_effect = None
        result = await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='123456'))
        self.assertEqual(result['state'], 'signed_in')
        self.client.request_code.assert_awaited_once()

    async def test_expired_and_mismatched_challenges_are_rejected(self):
        response = await self.request_code()
        with self.assertRaises(HTTPException) as raised:
            await self.manager.verify_code(CodeVerification(challenge_id='x' * 32, code='123456'))
        self.assertEqual(raised.exception.status_code, 409)
        self.manager.pending.expires_at = time.time() - 1
        with self.assertRaises(HTTPException) as raised:
            await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='123456'))
        self.assertEqual(raised.exception.status_code, 410)
        self.client.code_login.assert_not_awaited()

    async def test_too_many_wrong_codes_require_a_new_request(self):
        response = await self.request_code()
        self.client.code_login.side_effect = RoborockInvalidCode('invalid')
        for _ in range(authentication.MAX_CODE_ATTEMPTS):
            with self.assertRaises(HTTPException):
                await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='000000'))
        with self.assertRaises(HTTPException) as raised:
            await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='000000'))
        self.assertEqual(raised.exception.status_code, 429)
        self.assertEqual(self.client.code_login.await_count, authentication.MAX_CODE_ATTEMPTS)
        self.assertIsNone(self.manager.pending)

    async def test_request_failures_leave_original_credentials_intact(self):
        before = self.cache_path.read_bytes()
        self.client.request_code.side_effect = RoborockNoResponseFromBaseURL('private provider detail')
        with self.assertRaises(HTTPException) as raised:
            await self.request_code()
        self.assertEqual(raised.exception.status_code, 400)
        self.assertNotIn('private', raised.exception.detail)
        self.assertEqual(self.cache_path.read_bytes(), before)

    async def test_sign_in_can_replace_an_invalid_cache(self):
        self.cache_path.write_text('{invalid json')
        self.assertEqual(self.manager.status()['state'], 'not_logged_in')
        response = await self.manager.request_code(CodeRequest(email='test@example.com'))
        result = await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='123456'))
        self.assertEqual(result['state'], 'signed_in')
        self.assertEqual(authentication.RoborockContext().connection_cache().email, 'test@example.com')

    async def test_failed_credential_save_keeps_original_cache(self):
        before = self.cache_path.read_bytes()
        response = await self.request_code()
        with patch.object(authentication.os, 'replace', side_effect=PermissionError('cannot write')):
            with self.assertRaises(HTTPException) as raised:
                await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='123456'))
        self.assertEqual(raised.exception.status_code, 500)
        self.assertEqual(self.cache_path.read_bytes(), before)
        self.assertEqual(list(self.cache_path.parent.glob('.roborock-login-*')), [])

    async def asgi_request(self, path, body, headers=True, origin='http://dashboard.test'):
        request_headers = [(b'host', b'dashboard.test'), (b'content-type', b'application/json')]
        if headers:
            request_headers.extend([(b'x-dashboard-request', b'1'), (b'origin', origin.encode())])
        scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1', 'method': 'POST', 'scheme': 'http', 'path': path, 'raw_path': path.encode(), 'query_string': b'', 'root_path': '', 'headers': request_headers, 'server': ('dashboard.test', 80), 'client': ('127.0.0.1', 1)}
        events = []

        async def receive():
            return {'type': 'http.request', 'body': json.dumps(body).encode(), 'more_body': False}

        async def send(event):
            events.append(event)

        await asyncio.wait_for(dashboard.app(scope, receive, send), timeout=5)
        status = next(event['status'] for event in events if event['type'] == 'http.response.start')
        response = b''.join(event.get('body', b'') for event in events if event['type'] == 'http.response.body')
        return status, json.loads(response)

    async def test_http_sign_in_resets_map_cooldown_and_blocks_cross_origin_requests(self):
        with patch.object(dashboard, 'auth', self.manager), patch.object(dashboard, 'cli_lock', asyncio.Lock()), patch.object(dashboard, 'map_next_refresh', time.time() + 300), patch.object(dashboard, 'map_last_error', 'Not authorized'), patch.object(dashboard, 'map_failures', 3):
            status, _ = await self.asgi_request('/api/auth/request-code', {}, headers=False)
            self.assertEqual(status, 403)
            status, _ = await self.asgi_request('/api/auth/request-code', {}, origin='http://other.test')
            self.assertEqual(status, 403)
            self.client.request_code.assert_not_awaited()
            status, data = await self.asgi_request('/api/auth/request-code', {})
            self.assertEqual(status, 200)
            status, result = await self.asgi_request('/api/auth/verify-code', {'challenge_id': data['challenge_id'], 'code': '123456'})
            self.assertEqual(status, 200)
            self.assertEqual(result['state'], 'signed_in')

    async def test_vacuum_controls_block_cross_origin_requests(self):
        for action, command in dashboard.COMMANDS.items():
            cli = AsyncMock(return_value='["ok"]')
            with self.subTest(action=action), patch.object(dashboard, 'DEVICE_ID', 'test-device'), patch.object(dashboard, 'run_cli', cli), patch.object(dashboard, 'cli_lock', asyncio.Lock()):
                status, _ = await self.asgi_request(f'/api/{action}', {}, headers=False)
                self.assertEqual(status, 403)
                status, _ = await self.asgi_request(f'/api/{action}', {}, origin='http://other.test')
                self.assertEqual(status, 403)
                cli.assert_not_awaited()
                status, result = await self.asgi_request(f'/api/{action}', {})
                self.assertEqual((status, result), (200, {'success': True, 'response': ['ok']}))
                cli.assert_awaited_once_with('command', '--device_id', 'test-device', '--cmd', command)

    async def quick_connect(self, device_id, devices):
        cli = AsyncMock(return_value=json.dumps(devices))
        with patch.object(dashboard, 'DEVICE_ID', device_id), patch.object(dashboard, 'run_cli', cli), patch.object(dashboard, 'cli_lock', asyncio.Lock()), patch.object(dashboard, 'map_next_refresh', time.time() + 300), patch.object(dashboard, 'map_last_error', 'Not authorized'), patch.object(dashboard, 'map_failures', 3):
            status, result = await self.asgi_request('/api/connect', {})
            state = (dashboard.DEVICE_ID, dashboard.map_next_refresh, dashboard.map_last_error, dashboard.map_failures)
        return status, result, state, cli

    async def test_quick_connect_finds_device_and_clears_map_retry(self):
        status, result, state, cli = await self.quick_connect('', {'Vacuum': 'only-device'})
        self.assertEqual((status, result), (200, {'success': True}))
        self.assertEqual(state, ('only-device', 0.0, None, 0))
        cli.assert_awaited_once_with('list-devices')

    async def test_quick_connect_keeps_configured_device(self):
        status, _, state, cli = await self.quick_connect('configured', {'Vacuum': 'other'})
        self.assertEqual(status, 200)
        self.assertEqual(state, ('configured', 0.0, None, 0))
        cli.assert_not_awaited()

    async def test_quick_connect_does_not_guess_between_devices(self):
        for devices, expected in (({}, 404), ({'A': 'a', 'B': 'b'}, 409)):
            status, _, state, _ = await self.quick_connect('', devices)
            self.assertEqual(status, expected)
            self.assertEqual(state[0], '')


if __name__ == '__main__':
    unittest.main()
