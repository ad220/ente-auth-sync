"""Self-hosted pairing service: mailbox API + QR matrix.

The static pairing page is served separately by the user's HTTP server (see
../README.md); this app only exposes the ``/api/*`` endpoints and is meant to
run behind that server's reverse proxy on loopback.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from collections import deque
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from .config import Settings
from .qr import UrlTooLong, matrix_for_url
from .store import Duplicate, Gone, NotFound, PairSession, PairStore, Payload

ID_RE = re.compile(r"^[A-Za-z0-9_-]{8}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64url_decode(value: str) -> bytes:
    if not B64URL_RE.fullmatch(value):
        raise ValueError("not base64url")
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except ValueError as exc:
        raise ValueError("not base64url") from exc
    if b64url_encode(raw) != value:
        raise ValueError("non-canonical base64url")
    return raw


def b64_decode(value: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ValueError("not base64") from exc
    if base64.b64encode(raw).decode() != value:
        raise ValueError("non-canonical base64")
    return raw


def decode_watch_pub(value: str) -> bytes:
    """Decode the watch public key, accepting standard or URL-safe base64."""
    compact = "".join(value.split()).replace("-", "+").replace("_", "/")
    compact += "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(compact, validate=True)
    except ValueError as exc:
        raise ValueError("not base64") from exc


def decode_watch_body(raw: bytes) -> bytes:
    """Read {"pub": "<base64>"} from a watch registration request."""
    if len(raw) > 512:
        raise HTTPException(status_code=400, detail="invalid_watch_pub")
    try:
        body = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="invalid_json")
    if not isinstance(body, dict) or not isinstance(body.get("pub"), str):
        raise HTTPException(status_code=400, detail="invalid_watch_pub")
    try:
        return decode_watch_pub(body["pub"])
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid_watch_pub")


def decode_payload(raw: bytes, max_bytes: int) -> Payload:
    """Validate an encrypted payload posted by the pairing page."""
    if len(raw) > max_bytes:
        raise HTTPException(status_code=413, detail="payload_too_large")
    try:
        body = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="invalid_json")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="invalid_payload")

    page_pub = body.get("pagePub")
    envelope = body.get("envelope")
    if not isinstance(page_pub, str) or not isinstance(envelope, dict):
        raise HTTPException(status_code=400, detail="invalid_payload")
    try:
        if len(b64url_decode(page_pub)) != 64:
            raise ValueError("bad key length")
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid_page_pub")

    if envelope.get("v") != 1:
        raise HTTPException(status_code=400, detail="invalid_envelope")
    try:
        iv = b64_decode(envelope["iv"])
        ciphertext = b64_decode(envelope["ct"])
        mac = b64_decode(envelope["mac"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=400, detail="invalid_envelope")
    if len(iv) != 16 or len(mac) != 32 or not ciphertext or len(ciphertext) % 16:
        raise HTTPException(status_code=400, detail="invalid_envelope")

    return Payload(
        page_pub=page_pub,
        envelope={
            "v": 1,
            "iv": envelope["iv"],
            "ct": envelope["ct"],
            "mac": envelope["mac"],
        },
    )


def pair_id_for(watch_pub: bytes) -> str:
    # Matches CryptoHelper.genIdB32: 8 x 5 low bits, alphabet A-Z2-7.
    digest = hashlib.sha256(watch_pub).digest()
    return "".join(
        chr(ord("A") + value) if value < 26 else chr(ord("2") + value - 26)
        for value in (byte & 0x1F for byte in digest[:8])
    )


def _check_id(pair_id: str) -> None:
    if not ID_RE.fullmatch(pair_id):
        raise HTTPException(status_code=400, detail="invalid_id")


def _expires_at(session: PairSession) -> str:
    return (
        datetime.fromtimestamp(session.expires_at, timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


class RateLimiter:
    """Small fixed-window limiter; per process, not a distributed guarantee."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window = window_seconds
        self.hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        queue = self.hits.setdefault(key, deque())
        while queue and queue[0] <= now - self.window:
            queue.popleft()
        if len(queue) >= self.limit:
            return False
        queue.append(now)
        return True


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = PairStore(settings.pair_ttl_seconds)
    limiter = RateLimiter(settings.rate_limit_per_minute)

    app = FastAPI(
        title="ente-auth-ciq pairing service",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.store = store

    @app.middleware("http")
    async def headers_and_limit(request: Request, call_next):
        api_request = request.url.path.startswith("/api/")
        if api_request:
            client = request.client.host if request.client else "unknown"
            if not limiter.allow(client):
                return JSONResponse(
                    {"detail": "rate_limited"},
                    status_code=429,
                    headers={
                        "Retry-After": "60",
                        "Cache-Control": "no-store",
                        "Referrer-Policy": "no-referrer",
                    },
                )

        response = await call_next(request)
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        if api_request:
            response.headers["Cache-Control"] = "no-store"
        return response

    def register_pair(watch_pub: bytes) -> dict:
        if len(watch_pub) != 64:
            raise HTTPException(status_code=400, detail="invalid_watch_pub")
        pair_id = pair_id_for(watch_pub)

        url = f"{settings.page_base_url}/#{pair_id}"
        try:
            matrix = matrix_for_url(url)
        except UrlTooLong:
            raise HTTPException(status_code=400, detail="url_too_long")

        try:
            store.create(pair_id, b64url_encode(watch_pub))
        except Duplicate:
            raise HTTPException(status_code=409, detail="already_exists")

        return {
            "matrix": [
                "".join("1" if value else "0" for value in row)
                for row in matrix
            ]
        }

    @app.post("/api/pair", include_in_schema=False)
    async def register(request: Request) -> dict:
        return register_pair(decode_watch_body(await request.body()))

    @app.get("/api/pair/{pair_id}")
    def get_pair(pair_id: str) -> dict:
        _check_id(pair_id)
        try:
            session = store.get(pair_id)
        except NotFound:
            raise HTTPException(status_code=404, detail="not_found")
        except Gone:
            raise HTTPException(status_code=410, detail="expired")
        return {
            "watchPub": session.watch_pub,
            "expiresAt": _expires_at(session),
        }

    @app.post("/api/sync/{pair_id}", status_code=204)
    async def post_payload(pair_id: str, request: Request) -> Response:
        _check_id(pair_id)
        declared_length = request.headers.get("content-length")
        if declared_length is not None:
            try:
                too_large = int(declared_length) > settings.max_payload_bytes
            except ValueError:
                raise HTTPException(status_code=400, detail="invalid_content_length")
            if too_large:
                raise HTTPException(status_code=413, detail="payload_too_large")

        payload = decode_payload(await request.body(), settings.max_payload_bytes)
        try:
            store.put_payload(pair_id, payload)
        except NotFound:
            raise HTTPException(status_code=404, detail="not_found")
        except Gone:
            raise HTTPException(status_code=410, detail="expired")
        except Duplicate:
            raise HTTPException(status_code=409, detail="already_posted")
        return Response(status_code=204)

    @app.get("/api/sync/{pair_id}")
    def get_sync_payload(pair_id: str) -> dict:
        _check_id(pair_id)
        try:
            payload = store.take_payload(pair_id)
        except NotFound:
            raise HTTPException(status_code=404, detail="not_ready")
        except Gone:
            raise HTTPException(status_code=410, detail="consumed_or_expired")
        envelope = payload.envelope
        return {
            "ct": envelope["ct"],
            "iv": envelope["iv"],
            "mac": envelope["mac"],
            "pubKey": base64.b64encode(b64url_decode(payload.page_pub)).decode(),
        }

    return app


app = create_app()
