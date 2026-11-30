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
        self.assertEqual(raised.exception.status_code, 410)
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
        """devices is a list of (name, device_id) pairs as the account reports them."""
        listed = SimpleNamespace(get_all_devices=lambda: [SimpleNamespace(name=n, duid=d) for n, d in devices])
        account = SimpleNamespace(email='test@example.com', cache_data=SimpleNamespace(home_data=listed))
        stub = SimpleNamespace(cached_account=lambda: (None, account))
        cli = AsyncMock(return_value='{}')
        with patch.object(dashboard, 'DEVICE_ID', device_id), patch.object(dashboard, 'auth', stub), patch.object(dashboard, 'run_cli', cli), patch.object(dashboard, 'cli_lock', asyncio.Lock()), patch.object(dashboard, 'map_next_refresh', time.time() + 300), patch.object(dashboard, 'map_last_error', 'Not authorized'), patch.object(dashboard, 'map_failures', 3):
            status, result = await self.asgi_request('/api/connect', {})
            state = (dashboard.DEVICE_ID, dashboard.map_next_refresh, dashboard.map_last_error, dashboard.map_failures)
        return status, result, state, cli

    async def test_quick_connect_finds_device_and_clears_map_retry(self):
        status, result, state, cli = await self.quick_connect('', [('Vacuum', 'only-device')])
        self.assertEqual((status, result), (200, {'success': True}))
        self.assertEqual(state, ('only-device', 0.0, None, 0))
        cli.assert_awaited_once_with('list-devices')

    async def test_quick_connect_keeps_configured_device(self):
        status, _, state, cli = await self.quick_connect('configured', [('Vacuum', 'other')])
        self.assertEqual(status, 200)
        self.assertEqual(state, ('configured', 0.0, None, 0))
        cli.assert_not_awaited()

    async def test_quick_connect_does_not_guess_between_devices(self):
        cases = ([], 404), ([('A', 'a'), ('B', 'b')], 409), ([('Roborock QV 35A', 'first'), ('Roborock QV 35A', 'second')], 409)
        for devices, expected in cases:
            with self.subTest(devices=devices):
                status, _, state, _ = await self.quick_connect('', devices)
                self.assertEqual(status, expected)
                self.assertEqual(state[0], '')

    async def device_info(self, device_id, devices, home='Flat', account=True):
        listed = SimpleNamespace(name=home, get_all_devices=lambda: [SimpleNamespace(name=n, duid=d) for n, d in devices])
        found = SimpleNamespace(email='test@example.com', cache_data=SimpleNamespace(home_data=listed)) if account else None
        stub = SimpleNamespace(cached_account=lambda: (None, found))
        with patch.object(dashboard, 'DEVICE_ID', device_id), patch.object(dashboard, 'auth', stub):
            return await dashboard.device_info()

    async def test_device_names_come_from_the_selected_device(self):
        devices = [('Kitchen Bot', 'a'), ('Hall Bot', 'b')]
        self.assertEqual(await self.device_info('b', devices), {'name': 'Hall Bot', 'home': 'Flat'})
        self.assertEqual(await self.device_info('a', devices), {'name': 'Kitchen Bot', 'home': 'Flat'})

    async def test_device_names_are_empty_without_a_matching_device(self):
        nothing = {'name': None, 'home': None}
        self.assertEqual(await self.device_info('', [('Bot', 'a')]), nothing)
        self.assertEqual(await self.device_info('missing', [('Bot', 'a')]), nothing)
        self.assertEqual(await self.device_info('a', [], account=False), nothing)
        self.assertEqual(await self.device_info('a', [('', 'a')], home=''), nothing)

    async def sign_in_as(self, email, device_id='old-device', from_env=False):
        response = await self.manager.request_code(CodeRequest(email=email))
        map_path = Path(self.directory.name) / 'floorplan.png'
        map_path.write_bytes(b'old map')
        with patch.object(dashboard, 'auth', self.manager), patch.object(dashboard, 'DEVICE_ID', device_id), patch.object(dashboard, 'DEVICE_FROM_ENV', from_env), patch.object(dashboard, 'MAP_PATH', map_path), patch.object(dashboard, 'cli_lock', asyncio.Lock()):
            await dashboard.verify_auth_code(CodeVerification(challenge_id=response['challenge_id'], code='123456'))
            return dashboard.DEVICE_ID, map_path.exists()

    async def test_signing_in_as_another_account_forgets_the_selected_device(self):
        self.assertEqual(await self.sign_in_as('new@example.com'), ('', False))

    async def test_signing_in_again_to_the_same_account_keeps_the_device(self):
        self.assertEqual(await self.sign_in_as('TEST@example.com'), ('old-device', True))

    async def test_environment_device_survives_an_account_change(self):
        self.assertEqual(await self.sign_in_as('new@example.com', from_env=True), ('old-device', True))

    def test_map_is_stored_in_a_private_directory(self):
        self.assertEqual(dashboard.MAP_PATH.parent, dashboard.MAP_DIR)
        self.assertEqual(dashboard.MAP_DIR.stat().st_mode & 0o777, 0o700)

    async def run_hanging_cli(self, rewrite):
        """A CLI call that times out after `rewrite` changed the login file."""
        path = self.cache_path

        class Hanging:
            returncode = None
            calls = 0

            async def communicate(self):
                self.calls += 1
                if self.calls == 1:
                    rewrite(path)
                    await asyncio.sleep(10)
                return b'', b''

            def kill(self):
                pass

        with patch.object(dashboard, 'DEVICE_ID', 'test-device'), patch.object(dashboard, 'CLI_TIMEOUT', .05), patch.object(dashboard.asyncio, 'create_subprocess_exec', AsyncMock(return_value=Hanging())):
            with self.assertRaises(HTTPException) as raised:
                await dashboard.run_cli('status')
        self.assertEqual(raised.exception.status_code, 504)

    async def test_login_is_restored_when_the_cli_is_killed_mid_write(self):
        before = self.cache_path.read_bytes()
        await self.run_hanging_cli(lambda path: path.write_text(''))
        self.assertEqual(self.cache_path.read_bytes(), before)
        self.assertEqual(authentication.RoborockContext().connection_cache().email, 'test@example.com')
        self.assertEqual(list(self.cache_path.parent.glob('.roborock-restore-*')), [])
        await self.run_hanging_cli(lambda path: path.write_text('{"userData": '))
        self.assertEqual(self.cache_path.read_bytes(), before)

    async def test_a_valid_login_written_by_the_cli_is_not_overwritten(self):
        updated = json.dumps({**json.loads(self.cache_path.read_text()), 'email': 'changed@example.com'})
        await self.run_hanging_cli(lambda path: path.write_text(updated))
        self.assertEqual(self.cache_path.read_text(), updated)

    async def test_resend_uses_the_pending_sign_in_address(self):
        first = await self.manager.request_code(CodeRequest(email='other@example.com'))
        self.manager.resend_at = 0
        second = await self.manager.request_code(CodeRequest(challenge_id=first['challenge_id']))
        self.assertEqual([call.args for call in self.client_factory.call_args_list], [('other@example.com',), ('other@example.com',)])
        self.assertNotEqual(first['challenge_id'], second['challenge_id'])
        self.manager.resend_at = 0
        with self.assertRaises(HTTPException) as raised:
            await self.manager.request_code(CodeRequest(challenge_id='x' * 32))
        self.assertEqual(raised.exception.status_code, 409)
        self.manager.pending.expires_at = time.time() - 1
        with self.assertRaises(HTTPException) as raised:
            await self.manager.request_code(CodeRequest(challenge_id=second['challenge_id']))
        self.assertEqual(raised.exception.status_code, 410)
        self.assertEqual(self.client_factory.call_count, 2)

    async def test_unsent_code_does_not_start_the_resend_cooldown(self):
        self.client.request_code.side_effect = RoborockNoResponseFromBaseURL('no such account')
        with self.assertRaises(HTTPException) as raised:
            await self.manager.request_code(CodeRequest(email='typo@example.com'))
        self.assertEqual(raised.exception.status_code, 400)
        self.assertEqual(self.manager.status()['resend_in'], 0)
        self.client.request_code.side_effect = None
        response = await self.manager.request_code(CodeRequest(email='fixed@example.com'))
        self.assertGreaterEqual(response['resend_in'], 59)

    async def test_ambiguous_request_failures_keep_the_cooldown(self):
        self.client.request_code.side_effect = RuntimeError('connection reset')
        with self.assertRaises(HTTPException) as raised:
            await self.request_code()
        self.assertEqual(raised.exception.status_code, 502)
        self.assertGreaterEqual(self.manager.status()['resend_in'], 59)

    async def test_only_wrong_codes_use_up_attempts(self):
        response = await self.request_code()
        challenge = response['challenge_id']
        self.client.code_login.side_effect = RuntimeError('network down')
        for _ in range(authentication.MAX_CODE_ATTEMPTS + 2):
            with self.assertRaises(HTTPException) as raised:
                await self.manager.verify_code(CodeVerification(challenge_id=challenge, code='123456'))
            self.assertEqual(raised.exception.status_code, 502)
        self.assertEqual(self.manager.pending.attempts, 0)
        self.client.code_login.side_effect = None
        result = await self.manager.verify_code(CodeVerification(challenge_id=challenge, code='123456'))
        self.assertEqual(result['state'], 'signed_in')

    async def test_provider_rate_limit_keeps_the_pending_sign_in(self):
        response = await self.request_code()
        self.client.code_login.side_effect = type('RoborockRateLimit', (Exception,), {})('slow down')
        with self.assertRaises(HTTPException) as raised:
            await self.manager.verify_code(CodeVerification(challenge_id=response['challenge_id'], code='123456'))
        self.assertEqual(raised.exception.status_code, 429)
        self.assertIsNotNone(self.manager.pending)
        self.assertEqual(self.manager.pending.attempts, 0)

    async def test_login_state_survives_a_read_that_lands_mid_rewrite(self):
        self.manager.mark_verified()
        self.assertEqual(self.manager.status()['state'], 'signed_in')
        reload, reads = authentication.RoborockContext.reload, []

        def flaky(context):
            reads.append(1)
            if len(reads) == 1:
                raise json.JSONDecodeError('truncated', '', 0)
            reload(context)

        with patch.object(authentication.RoborockContext, 'reload', flaky), patch.object(authentication.time, 'sleep'):
            status = self.manager.status()
        self.assertEqual((status['state'], status['has_email'], len(reads)), ('signed_in', True, 2))


if __name__ == '__main__':
    unittest.main()
