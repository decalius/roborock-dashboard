import asyncio
import atexit
import json
import logging
import math
import os
import shutil
import sys
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from auth import (
    AuthManager, CodeRequest, CodeVerification, read_credentials, require_dashboard_request, restore_credentials,
)

BASE_DIR = Path(__file__).resolve().parent
DEVICE_ID = os.getenv('ROBOROCK_DEVICE_ID', '').strip()
# A device picked with ROBOROCK_DEVICE_ID is kept; one found by Connect device is not.
DEVICE_FROM_ENV = bool(DEVICE_ID)
# Uvicorn can use this environment without its bin directory being on PATH.
ENV_CLI = Path(sys.executable).parent / 'roborock'
CLI = os.getenv('ROBOROCK_CLI', str(ENV_CLI) if ENV_CLI.is_file() else 'roborock')
CLI_TIMEOUT = int(os.getenv('ROBOROCK_TIMEOUT', '45'))
MAP_CACHE_SECONDS = int(os.getenv('MAP_CACHE_SECONDS', '30'))
MAP_RETRY_SECONDS = 60
MAP_AUTH_RETRY_SECONDS = 300
# mkdtemp creates a directory only this user can open, so other local users can't read
# the floor plan or pre-create its file name.
MAP_DIR = Path(tempfile.mkdtemp(prefix='roborock-dashboard-'))
MAP_PATH = MAP_DIR / 'floorplan.png'
atexit.register(shutil.rmtree, MAP_DIR, ignore_errors=True)


@asynccontextmanager
async def lifespan(_app):
    yield
    # Uvicorn re-raises SIGTERM after shutdown, which skips atexit handlers.
    shutil.rmtree(MAP_DIR, ignore_errors=True)


app = FastAPI(title='Roborock Dashboard', lifespan=lifespan)
logger = logging.getLogger('uvicorn.error')
cli_lock = asyncio.Lock()
map_lock = asyncio.Lock()
map_last_success = 0.0
map_last_attempt = 0.0
map_last_error = None
map_next_refresh = 0.0
map_failures = 0
map_error_status = 502
map_refresh_task = None
auth = AuthManager()


async def run_cli(*args, timeout=None):
    # Device discovery is the one command that runs before a device is selected.
    if not DEVICE_ID and args[:1] != ('list-devices',):
        raise HTTPException(503, 'No device selected. Use Connect device, or set ROBOROCK_DEVICE_ID.')
    # The CLI rewrites its login file in place; keep a copy in case it is killed mid-write.
    credentials = read_credentials()
    try:
        proc = await asyncio.create_subprocess_exec(
            CLI, *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        raise HTTPException(503, 'Roborock CLI executable not found')
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout or CLI_TIMEOUT)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        restore_credentials(credentials)
        raise HTTPException(504, 'Roborock CLI timed out')
    except asyncio.CancelledError:
        if proc.returncode is None:
            proc.kill()
        await proc.communicate()
        restore_credentials(credentials)
        raise
    stdout = out.decode(errors='replace')
    stderr = err.decode(errors='replace')
    # python-roborock catches command exceptions and can still exit with code 0.
    reported_error = any(line.strip().startswith('Error:') for line in (stdout + '\n' + stderr).splitlines())
    if proc.returncode != 0 or reported_error or 'Uncaught exception in command' in stderr:
        restore_credentials(credentials)
        diagnostic = (stdout + '\n' + stderr).lower()
        if 'you must login first' in diagnostic or 'you must log in' in diagnostic:
            auth.mark_required()
            raise HTTPException(401, 'Not logged in to Roborock. Use the sign-in button in the top right.')
        if 'not authorized' in diagnostic or 'mqttsessionunauthorized' in diagnostic:
            # Not marked as logged out: this error is also what throttling looks like.
            raise HTTPException(
                503,
                'Roborock cloud authorization rejected (MQTT 135). '
                'Cloud access may be throttled or credentials may need renewal. '
                'Wait for the retry, or sign in again using the button in the top right.',
                headers={'Retry-After': str(MAP_AUTH_RETRY_SECONDS)},
            )
        if 'command timed out' in diagnostic:
            raise HTTPException(504, 'The vacuum is not responding. It may be powered off or off Wi-Fi.')
        message = (stderr or stdout)[-1500:]
        if DEVICE_ID:
            message = message.replace(DEVICE_ID, '[device]')
        logger.error('Roborock CLI failed: %s', message)
        raise HTTPException(502, 'Roborock CLI request failed; check server logs')
    if args and args[0] == 'map-image' and 'No map image content available' in stdout:
        raise HTTPException(503, 'The vacuum has not supplied a map image yet')
    return stdout


def parse_json_output(output):
    decoder = json.JSONDecoder()
    for i, ch in enumerate(output):
        if ch not in '{[':
            continue
        try:
            obj, _ = decoder.raw_decode(output[i:])
            if isinstance(obj, (dict, list)):
                return obj
        except json.JSONDecodeError:
            pass
    raise HTTPException(502, 'Could not parse Roborock response')


@app.get('/')
async def index():
    return FileResponse(BASE_DIR / 'static' / 'index.html')


@app.get('/api/auth/status')
async def auth_status():
    return auth.status()


def account_email():
    _, account = auth.cached_account()
    return account.email.casefold() if account else None


def account_devices():
    """Distinct device IDs. The CLI's own list is keyed by name, so same-named devices merge."""
    _, account = auth.cached_account()
    home = account.cache_data.home_data if account and account.cache_data else None
    return {device.duid for device in home.get_all_devices()} if home else set()


async def discover_device():
    # list-devices makes the CLI fetch and cache the account's devices.
    await run_cli('list-devices')
    device_ids = account_devices()
    if not device_ids:
        raise HTTPException(404, 'No devices were found on this Roborock account')
    if len(device_ids) > 1:
        raise HTTPException(409, 'Several devices were found. Set ROBOROCK_DEVICE_ID to choose one.')
    return next(iter(device_ids))


@app.get('/api/device')
async def device_info():
    """Names for the selected device, from the cached account data (no CLI call)."""
    _, account = auth.cached_account()
    home = account.cache_data.home_data if account and account.cache_data else None
    device = None
    if home and DEVICE_ID:
        device = next((d for d in home.get_all_devices() if d.duid == DEVICE_ID), None)
    return {'name': (device.name if device else None) or None, 'home': (home.name if device else None) or None}


@app.post('/api/connect', dependencies=[Depends(require_dashboard_request)])
async def connect_device():
    global DEVICE_ID, map_next_refresh, map_last_error, map_failures
    async with cli_lock:
        if not DEVICE_ID:
            DEVICE_ID = await discover_device()
        map_next_refresh = 0.0
        map_last_error = None
        map_failures = 0
    return {'success': True}


@app.post('/api/auth/request-code', dependencies=[Depends(require_dashboard_request)])
async def request_auth_code(payload: CodeRequest):
    return await auth.request_code(payload)


@app.post('/api/auth/verify-code', dependencies=[Depends(require_dashboard_request)])
async def verify_auth_code(payload: CodeVerification):
    global DEVICE_ID, map_next_refresh, map_last_error, map_failures
    # Prevent a subprocess using the old credentials from overwriting a new login.
    async with cli_lock:
        previous_email = account_email()
        result = await auth.verify_code(payload)
        if account_email() != previous_email and not DEVICE_FROM_ENV:
            # The old account's device and map don't belong to the new account.
            DEVICE_ID = ''
            MAP_PATH.unlink(missing_ok=True)
        map_next_refresh = 0.0
        map_last_error = None
        map_failures = 0
    return result


@app.get('/api/status')
async def status():
    async with cli_lock:
        output = await run_cli('status', '--device_id', DEVICE_ID)
    data = parse_json_output(output)
    if not isinstance(data, dict):
        raise HTTPException(502, 'Unexpected Roborock status format')
    fields = ('state', 'battery', 'cleanTime', 'cleanArea', 'errorCode', 'inCleaning', 'inReturning', 'mapPresent', 'fanPower', 'waterBoxMode')
    return {k: data.get(k) for k in fields}


class ActionResult(BaseModel):
    success: bool
    response: object


COMMANDS = {'start': 'app_start', 'pause': 'app_pause', 'dock': 'app_charge'}


@app.post('/api/{action}', response_model=ActionResult, dependencies=[Depends(require_dashboard_request)])
async def action(action: str):
    if action not in COMMANDS:
        raise HTTPException(404, 'Unknown action')
    async with cli_lock:
        output = await run_cli('command', '--device_id', DEVICE_ID, '--cmd', COMMANDS[action])
    response = parse_json_output(output)
    if response != ['ok'] and response != 'ok':
        raise HTTPException(502, 'Device did not confirm the command')
    return ActionResult(success=True, response=response)


@app.get('/api/map/info')
async def map_info():
    cached = MAP_PATH.is_file()
    return {
        'cached': cached,
        'updated_at': map_last_success or (MAP_PATH.stat().st_mtime if cached else None),
        'last_error': map_last_error,
        'cache_seconds': MAP_CACHE_SECONDS,
        'refreshing': map_refresh_task is not None and not map_refresh_task.done(),
        'retry_after_seconds': max(0, math.ceil(map_next_refresh - time.time())),
    }


async def refresh_map_cache():
    global map_last_success, map_last_attempt, map_last_error
    global map_next_refresh, map_failures, map_error_status
    async with map_lock:
        map_last_attempt = time.time()
        candidate = MAP_PATH.with_suffix('.pending.png')
        try:
            candidate.unlink(missing_ok=True)
            async with cli_lock:
                await run_cli('map-image', '--device_id', DEVICE_ID, '--output-file', str(candidate), timeout=60)
            if not candidate.exists() or candidate.stat().st_size < 8:
                raise RuntimeError('Roborock CLI did not produce a map image; check server logs')
            with candidate.open('rb') as f:
                if f.read(8) != b'\x89PNG\r\n\x1a\n':
                    raise RuntimeError('Roborock CLI produced an invalid map image')
            os.replace(candidate, MAP_PATH)
            map_last_success = time.time()
            auth.mark_verified()
            map_last_error = None
            map_failures = 0
            map_next_refresh = map_last_success + MAP_CACHE_SECONDS
        except Exception as exc:
            map_failures += 1
            map_error_status = exc.status_code if isinstance(exc, HTTPException) else 502
            map_last_error = str(exc.detail) if isinstance(exc, HTTPException) else str(exc)
            delay = min(MAP_AUTH_RETRY_SECONDS, MAP_RETRY_SECONDS * 2 ** min(map_failures - 1, 3))
            if isinstance(exc, HTTPException) and exc.headers and exc.headers.get('Retry-After'):
                delay = max(delay, int(exc.headers['Retry-After']))
            # Count cooldown from completion, including slow/failed downloads.
            map_next_refresh = time.time() + delay
            logger.warning('Map refresh failed; retrying in %ss: %s', delay, map_last_error)
        finally:
            candidate.unlink(missing_ok=True)


@app.get('/api/map/image')
async def map_image():
    global map_refresh_task
    # Serve the previous image immediately while one shared task refreshes it.
    # A slow cloud request must not block every browser polling this endpoint.
    if (map_refresh_task is None or map_refresh_task.done()) and time.time() >= map_next_refresh:
        map_refresh_task = asyncio.create_task(refresh_map_cache())
    if not MAP_PATH.is_file():
        if map_refresh_task is not None and not map_refresh_task.done():
            await asyncio.shield(map_refresh_task)
        if not MAP_PATH.is_file():
            raise HTTPException(
                map_error_status,
                map_last_error or 'No map available yet',
                headers={'Retry-After': str(max(1, math.ceil(map_next_refresh - time.time())))},
            )
    return FileResponse(MAP_PATH, media_type='image/png', headers={'Cache-Control': 'no-store'})
