"""Email-code login using the same credential cache as the Roborock CLI."""

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from roborock.cli import ConnectionCache, RoborockContext
from roborock.web_api import RoborockApiClient

logger = logging.getLogger('uvicorn.error')
CODE_TTL = 600
RESEND_SECONDS = 60
MAX_CODE_ATTEMPTS = 5
# Failures where Roborock definitely did not send an email, so the resend cooldown is refunded.
CODE_NOT_SENT = {
    'RoborockInvalidEmail', 'RoborockAccountDoesNotExist', 'RoborockNoResponseFromBaseURL',
    'RoborockNoUserAgreement', 'RoborockInvalidUserAgreement',
}


def save_account(account):
    """Replace the CLI cache atomically; temporary credential files are private."""
    target = RoborockContext.roborock_file
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=target.parent, prefix='.roborock-login-', delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(account.as_dict(), stream, default=vars, indent=4)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def read_credentials():
    try:
        return RoborockContext.roborock_file.read_bytes()
    except OSError:
        return None


def credentials_usable(raw):
    try:
        return bool(json.loads(raw))
    except ValueError:
        return False


def restore_credentials(snapshot):
    """Put the login back if the CLI was stopped while rewriting it (it truncates first)."""
    if not snapshot or not credentials_usable(snapshot):
        return False
    current = read_credentials()
    if current is not None and credentials_usable(current):
        return False
    target = RoborockContext.roborock_file
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', dir=target.parent, prefix='.roborock-restore-', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(snapshot)
        os.replace(temporary, target)
        logger.warning('Restored the Roborock login after an interrupted CLI command')
        return True
    except OSError as exc:
        logger.error('Could not restore the Roborock login (%s)', type(exc).__name__)
        return False
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


class CodeRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    email: str | None = Field(default=None, max_length=254)
    # Set to resend to the address of a pending sign-in instead of naming one.
    challenge_id: str | None = Field(default=None, max_length=100)


class CodeVerification(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    challenge_id: str = Field(min_length=20, max_length=100)
    code: str = Field(pattern=r'^[0-9]{4,12}$')


async def require_dashboard_request(request: Request):
    """Custom headers require a same-origin browser request (no CORS enabled)."""
    if request.headers.get('x-dashboard-request') != '1' or request.headers.get('sec-fetch-site') == 'cross-site':
        raise HTTPException(403, 'Open this page from the dashboard and try again')
    origin = request.headers.get('origin')
    if origin and origin != str(request.base_url).rstrip('/'):
        raise HTTPException(403, 'Requests must come from this dashboard')


def login_error(exc):
    """Do not return provider responses, verification codes, or credentials."""
    name = type(exc).__name__
    if name == 'RoborockInvalidCode':
        return HTTPException(400, 'That code is incorrect. Check your email and try again.')
    if name in {'RoborockTooFrequentCodeRequests', 'RoborockRateLimit'}:
        return HTTPException(429, 'Roborock is limiting sign-in attempts. Please wait a few minutes.', headers={'Retry-After': '60'})
    if name in {'RoborockInvalidEmail', 'RoborockAccountDoesNotExist', 'RoborockNoResponseFromBaseURL'}:
        return HTTPException(400, 'No Roborock account was found. Use the email from your Roborock app.')
    if name in {'RoborockNoUserAgreement', 'RoborockInvalidUserAgreement'}:
        return HTTPException(400, 'Open the Roborock app and accept its account agreement before signing in.')
    logger.warning('Roborock sign-in request failed (%s)', name)
    return HTTPException(502, 'Could not complete Roborock sign-in. Please try again shortly.')


@dataclass
class PendingLogin:
    client: RoborockApiClient
    email: str
    challenge_id: str
    expires_at: float
    attempts: int = 0


class AuthManager:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.state = 'session_saved'
        self.cache_version = None
        self.pending = None
        self.resend_at = 0.0

    def cached_account(self):
        for attempt in range(3):
            try:
                context = RoborockContext()
                return context, context.connection_cache()
            except ValueError:
                # Unparseable JSON. The CLI truncates the file before rewriting it, so
                # a read that lands mid-write fails; try again before calling it invalid.
                if attempt < 2:
                    time.sleep(.03)
            except Exception as exc:
                # Missing or expired login caches should leave sign-in usable.
                logger.debug('Roborock account cache unavailable (%s)', type(exc).__name__)
                break
        return None, None

    def cache_stamp(self, account=None):
        if account is None:
            _, account = self.cached_account()
        if account is None:
            return None
        # The CLI also rewrites telemetry in this file. Only new credentials
        # should clear a rejected-session indicator, not routine cache writes.
        identity = {'email': account.email, 'user_data': account.user_data.as_dict()}
        return hashlib.sha256(json.dumps(identity, sort_keys=True, default=vars).encode()).digest()

    def mark_required(self):
        self.state = 'not_logged_in'
        self.cache_version = self.cache_stamp()

    def mark_verified(self):
        self.state = 'signed_in'
        self.cache_version = self.cache_stamp()

    def status(self):
        _, account = self.cached_account()
        stamp = self.cache_stamp(account)
        if not account:
            self.state = 'not_logged_in'
        elif stamp != self.cache_version:
            # Notice a successful login performed in another terminal too.
            self.state = 'session_saved'
        self.cache_version = stamp
        if self.pending and self.pending.expires_at <= time.time():
            self.pending = None
        email = account.email if account else None
        if email and '@' in email:
            local, domain = email.rsplit('@', 1)
            email_hint = local[:1] + '•••@' + domain
        else:
            email_hint = None
        return {
            'state': self.state,
            'has_email': bool(email),
            'email_hint': email_hint,
            'code_pending': self.pending is not None,
            'expires_at': self.pending.expires_at if self.pending else None,
            'resend_in': max(0, int(self.resend_at - time.time() + .999)),
        }

    async def request_code(self, payload: CodeRequest):
        async with self.lock:
            now = time.time()
            if now < self.resend_at:
                seconds = max(1, int(self.resend_at - now + .999))
                raise HTTPException(429, f'Please wait {seconds}s before sending another code.', headers={'Retry-After': str(seconds)})
            _, account = self.cached_account()
            if payload.challenge_id:
                pending = self.pending
                if not pending or pending.expires_at <= now:
                    self.pending = None
                    raise HTTPException(410, 'This code request has expired. Send a new code.')
                if not secrets.compare_digest(pending.challenge_id, payload.challenge_id):
                    raise HTTPException(409, 'This code belongs to a different sign-in request. Send a new code.')
                email = pending.email
            else:
                email = payload.email or (account.email if account else '')
            if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
                raise HTTPException(400, 'Enter the email address used in your Roborock app.')
            previous_resend_at = self.resend_at
            self.resend_at = now + RESEND_SECONDS
            client = RoborockApiClient(email)
            try:
                await asyncio.wait_for(client.request_code(), timeout=30)
            except Exception as exc:
                if type(exc).__name__ in CODE_NOT_SENT:
                    self.resend_at = previous_resend_at
                raise login_error(exc) from None
            self.pending = PendingLogin(client, email, secrets.token_urlsafe(32), time.time() + CODE_TTL)
            return {
                **self.status(),
                'challenge_id': self.pending.challenge_id,
                'email_hint': email[:1] + '•••@' + email.rsplit('@', 1)[1],
            }

    async def verify_code(self, payload: CodeVerification):
        async with self.lock:
            pending = self.pending
            if not pending or pending.expires_at <= time.time():
                self.pending = None
                raise HTTPException(410, 'This code request has expired. Send a new code.')
            if not secrets.compare_digest(pending.challenge_id, payload.challenge_id):
                raise HTTPException(409, 'This code belongs to a different sign-in request. Send a new code.')
            if pending.attempts >= MAX_CODE_ATTEMPTS:
                self.pending = None
                # 410, not 429: the pending sign-in is gone. 429 means Roborock is rate limiting.
                raise HTTPException(410, 'Too many incorrect codes. Send a new code to try again.')
            try:
                user_data = await asyncio.wait_for(pending.client.code_login(payload.code), timeout=30)
            except Exception as exc:
                # Only wrong codes count, not network failures or provider rate limits.
                if type(exc).__name__ == 'RoborockInvalidCode':
                    pending.attempts += 1
                raise login_error(exc) from None
            _, previous = self.cached_account()
            try:
                cache_data = previous.cache_data if previous and previous.email.casefold() == pending.email.casefold() else None
                save_account(ConnectionCache(user_data=user_data, email=pending.email, cache_data=cache_data))
            except Exception:
                self.pending = None
                raise HTTPException(500, 'Could not save the session. Check the dashboard server’s cache-file permissions.') from None
            self.pending = None
            self.mark_verified()
            return self.status()
