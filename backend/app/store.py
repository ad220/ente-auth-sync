"""In-memory pairing mailbox.

Pairings are short-lived by design, so a restart losing them is acceptable.
Expired entries are removed lazily on access; no background task is needed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass


class NotFound(Exception):
    """No such pairing."""


class Gone(Exception):
    """Pairing expired, or its payload was already consumed."""


class Duplicate(Exception):
    """Pairing already registered, or payload already posted."""


@dataclass
class Payload:
    page_pub: str
    envelope: dict


@dataclass
class PairSession:
    watch_pub: str
    expires_at: float
    payload: Payload | None = None
    consumed: bool = False


class PairStore:
    def __init__(self, ttl_seconds: int) -> None:
        self._ttl = ttl_seconds
        self._sessions: dict[str, PairSession] = {}

    def _purge(self, now: float) -> None:
        for key in [k for k, s in self._sessions.items() if s.expires_at <= now]:
            del self._sessions[key]

    def create(self, pair_id: str, watch_pub: str) -> PairSession:
        now = time.time()
        self._purge(now)
        if pair_id in self._sessions:
            raise Duplicate
        session = PairSession(
            watch_pub=watch_pub,
            expires_at=now + self._ttl,
        )
        self._sessions[pair_id] = session
        return session

    def get(self, pair_id: str) -> PairSession:
        now = time.time()
        session = self._sessions.get(pair_id)
        if session is None:
            raise NotFound
        if session.expires_at <= now:
            del self._sessions[pair_id]
            raise Gone
        return session

    def put_payload(self, pair_id: str, payload: Payload) -> None:
        session = self.get(pair_id)
        if session.payload is not None or session.consumed:
            raise Duplicate
        session.payload = payload

    def take_payload(self, pair_id: str) -> Payload:
        session = self.get(pair_id)
        if session.consumed:
            raise Gone
        if session.payload is None:
            raise NotFound
        payload = session.payload
        session.payload = None
        session.consumed = True
        return payload
