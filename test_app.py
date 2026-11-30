import asyncio
import base64
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

import app as dashboard


PNG = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGN89+4dAwMDEwMDAwMDAwAhogLOinJPCQAAAABJRU5ErkJggg==')


class MapRefreshTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path_patch = patch.object(dashboard, 'MAP_PATH', Path(self.directory.name) / 'map.png')
        self.path_patch.start()
        self.device_patch = patch.object(dashboard, 'DEVICE_ID', 'test-device')
        self.device_patch.start()
        dashboard.cli_lock = asyncio.Lock()
        dashboard.map_lock = asyncio.Lock()
        dashboard.map_refresh_task = None
        dashboard.map_last_success = 0
        dashboard.map_last_attempt = 0
        dashboard.map_last_error = None
        dashboard.map_next_refresh = 0
        dashboard.map_failures = 0
        dashboard.map_error_status = 502

    async def asyncTearDown(self):
        task = dashboard.map_refresh_task
        if task is not None:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.device_patch.stop()
        self.path_patch.stop()
        self.directory.cleanup()

    async def write_map(self, *args, **kwargs):
        Path(args[args.index('--output-file') + 1]).write_bytes(PNG)
        return 'Map image saved'

    async def test_zero_exit_authorization_error_is_not_success(self):
        process = SimpleNamespace(
            returncode=0,
            communicate=AsyncMock(return_value=(b'', b'Error: Authorization error starting MQTT session: [code:135] Not authorized\n')),
        )
        with patch.object(dashboard.asyncio, 'create_subprocess_exec', AsyncMock(return_value=process)):
            with self.assertRaises(HTTPException) as raised:
                await dashboard.run_cli('map-image')
        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn('MQTT 135', raised.exception.detail)
        self.assertEqual(raised.exception.headers['Retry-After'], '300')

    async def failed_command(self, stderr):
        process = SimpleNamespace(returncode=0, communicate=AsyncMock(return_value=(b'', stderr)))
        with patch.object(dashboard.asyncio, 'create_subprocess_exec', AsyncMock(return_value=process)), patch.object(dashboard, 'auth') as manager:
            with self.assertRaises(HTTPException) as raised:
                await dashboard.run_cli('status')
        return raised.exception, manager

    async def test_cloud_rejection_does_not_mark_the_account_logged_out(self):
        error, manager = await self.failed_command(b'Error: Authorization error starting MQTT session: [code:135] Not authorized\n')
        self.assertEqual(error.status_code, 503)
        manager.mark_required.assert_not_called()

    async def test_missing_login_marks_the_account_logged_out(self):
        error, manager = await self.failed_command(b'Error: You must login first\n')
        self.assertEqual(error.status_code, 401)
        manager.mark_required.assert_called_once()

    async def test_zero_exit_generic_errors_and_no_content_are_detected(self):
        for stdout, stderr in [(b'Error: map download failed', b''), (b'', b'ERROR: Uncaught exception in command'), (b'No map image content available.', b'')]:
            with self.subTest(stdout=stdout, stderr=stderr):
                process = SimpleNamespace(returncode=0, communicate=AsyncMock(return_value=(stdout, stderr)))
                with patch.object(dashboard.asyncio, 'create_subprocess_exec', AsyncMock(return_value=process)):
                    with self.assertRaises(HTTPException):
                        await dashboard.run_cli('map-image')

    async def test_cached_image_returns_without_waiting_for_cloud(self):
        dashboard.MAP_PATH.write_bytes(PNG)
        entered, release = asyncio.Event(), asyncio.Event()

        async def slow_download(*args, **kwargs):
            entered.set()
            await release.wait()
            return await self.write_map(*args, **kwargs)

        with patch.object(dashboard, 'run_cli', AsyncMock(side_effect=slow_download)) as cli:
            response = await asyncio.wait_for(dashboard.map_image(), timeout=.5)
            self.assertEqual(response.path, dashboard.MAP_PATH)
            await entered.wait()
            self.assertTrue((await dashboard.map_info())['refreshing'])
            await asyncio.wait_for(dashboard.map_image(), timeout=.5)
            self.assertEqual(cli.await_count, 1)
            release.set()
            await dashboard.map_refresh_task
        self.assertEqual(dashboard.MAP_PATH.read_bytes(), PNG)
        self.assertIsNone(dashboard.map_last_error)

    async def test_concurrent_first_requests_share_one_download(self):
        with patch.object(dashboard, 'run_cli', AsyncMock(side_effect=self.write_map)) as cli:
            responses = await asyncio.gather(*(dashboard.map_image() for _ in range(6)))
        self.assertEqual(cli.await_count, 1)
        self.assertTrue(all(response.path == dashboard.MAP_PATH for response in responses))

    async def test_authorization_failure_preserves_cache_and_backs_off(self):
        dashboard.MAP_PATH.write_bytes(PNG)
        error = HTTPException(503, 'Roborock cloud authorization rejected (MQTT 135)', headers={'Retry-After': '300'})
        with patch.object(dashboard, 'run_cli', AsyncMock(side_effect=error)) as cli:
            await dashboard.map_image()
            await dashboard.map_refresh_task
            for _ in range(6):
                await dashboard.map_image()
            self.assertEqual(cli.await_count, 1)
        self.assertEqual(dashboard.MAP_PATH.read_bytes(), PNG)
        info = await dashboard.map_info()
        self.assertIn('MQTT 135', info['last_error'])
        self.assertGreater(info['retry_after_seconds'], 295)
        self.assertFalse(info['refreshing'])
        self.assertTrue(info['updated_at'])

    async def test_first_failure_returns_actionable_error_and_recovers(self):
        error = HTTPException(503, 'Roborock cloud authorization rejected (MQTT 135)', headers={'Retry-After': '300'})
        with patch.object(dashboard, 'run_cli', AsyncMock(side_effect=error)) as cli:
            for _ in range(2):
                with self.assertRaises(HTTPException) as raised:
                    await dashboard.map_image()
                self.assertEqual(raised.exception.status_code, 503)
                self.assertIn('MQTT 135', raised.exception.detail)
                self.assertGreater(int(raised.exception.headers['Retry-After']), 295)
            self.assertEqual(cli.await_count, 1)
        dashboard.map_next_refresh = time.time() - 1
        with patch.object(dashboard, 'run_cli', AsyncMock(side_effect=self.write_map)):
            await dashboard.map_image()
        self.assertIsNone(dashboard.map_last_error)
        self.assertEqual(dashboard.map_failures, 0)
        self.assertGreater(dashboard.map_last_success, 0)

    async def test_missing_empty_or_invalid_download_does_not_replace_cache(self):
        for content in [None, b'', b'not a png file']:
            with self.subTest(content=content):
                dashboard.MAP_PATH.write_bytes(PNG)
                dashboard.map_next_refresh = 0

                async def bad_download(*args, **kwargs):
                    if content is not None:
                        Path(args[args.index('--output-file') + 1]).write_bytes(content)

                with patch.object(dashboard, 'run_cli', AsyncMock(side_effect=bad_download)):
                    await dashboard.map_image()
                    await dashboard.map_refresh_task
                self.assertEqual(dashboard.MAP_PATH.read_bytes(), PNG)
                self.assertTrue(dashboard.map_last_error)
                self.assertFalse(dashboard.MAP_PATH.with_suffix('.pending.png').exists())


if __name__ == '__main__':
    unittest.main()
