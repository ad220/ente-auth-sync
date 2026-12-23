import base64
import hashlib
import os

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

PAGE_BASE = "https://auth.example.com"


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64std(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def pair_for(pub: bytes) -> str:
    # Matches CryptoHelper.genIdB32: 8 x 5 low bits, alphabet A-Z2-7.
    digest = hashlib.sha256(pub).digest()
    return "".join(
        chr(ord("A") + value) if value < 26 else chr(ord("2") + value - 26)
        for value in (byte & 0x1F for byte in digest[:8])
    )


def register(client: TestClient, pub: bytes):
    return client.post("/api/pair", json={"pub": b64std(pub)})


def make_pair(client: TestClient):
    pub = os.urandom(64)
    response = register(client, pub)
    return response, pair_for(pub), b64url(pub)


def make_payload():
    return {
        "pagePub": b64url(os.urandom(64)),
        "envelope": {
            "v": 1,
            "iv": base64.b64encode(os.urandom(16)).decode(),
            "ct": base64.b64encode(os.urandom(32)).decode(),
            "mac": base64.b64encode(os.urandom(32)).decode(),
        },
    }


@pytest.fixture
def client():
    return TestClient(create_app(Settings(page_base_url=PAGE_BASE)))


def test_register_returns_qr_matrix(client):
    response, _, _ = make_pair(client)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"matrix"}
    matrix = body["matrix"]
    assert len(matrix) == 29
    assert all(isinstance(row, str) and len(row) == 29 for row in matrix)
    assert set("".join(matrix)) <= {"0", "1"}
    assert matrix[0][:7] == "1111111"  # top-left finder pattern
    assert matrix[0][7] == "0"


def test_register_accepts_json_and_standard_base64(client):
    pub = bytes(range(64))
    response = register(client, pub)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"matrix"}
    assert len(body["matrix"]) == 29
    pair_id = pair_for(pub)
    assert client.get(f"/api/pair/{pair_id}").json()["watchPub"] == b64url(pub)


def test_matrix_has_no_quiet_zone():
    from app.qr import matrix_for_url

    matrix = matrix_for_url(f"{PAGE_BASE}/#AbCdEf12")
    assert isinstance(matrix, list)
    assert all(isinstance(row, bytearray) for row in matrix)
    assert len(matrix) == 29
    assert list(matrix[0][:7]) == [1] * 7
    assert matrix[0][7] == 0


def test_register_rejects_invalid_watch_pub(client):
    response = register(client, os.urandom(63))
    assert response.status_code == 400
    assert response.json()["detail"] == "invalid_watch_pub"

    response = client.post("/api/pair", content=b"not-json")
    assert response.status_code == 400
    assert response.json()["detail"] == "invalid_json"


def test_register_rejects_duplicate(client):
    pub = os.urandom(64)
    assert register(client, pub).status_code == 200
    duplicate = register(client, pub)
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == "already_exists"


def test_get_pair_and_post_payload(client):
    _, pair_id, pub_b64 = make_pair(client)

    got = client.get(f"/api/pair/{pair_id}")
    assert got.status_code == 200
    assert got.json()["watchPub"] == pub_b64
    assert got.json()["expiresAt"].endswith("Z")

    payload = make_payload()
    assert client.post(f"/api/sync/{pair_id}", json=payload).status_code == 204
    assert client.post(f"/api/sync/{pair_id}", json=payload).status_code == 409


def test_sync_endpoint_returns_flat_watch_payload(client):
    _, pair_id, _ = make_pair(client)
    assert client.get(f"/api/sync/{pair_id}").status_code == 404

    payload = make_payload()
    assert client.post(f"/api/sync/{pair_id}", json=payload).status_code == 204

    fetched = client.get(f"/api/sync/{pair_id}")
    assert fetched.status_code == 200
    body = fetched.json()
    assert set(body) == {"ct", "iv", "mac", "pubKey"}
    assert body["ct"] == payload["envelope"]["ct"]
    assert body["iv"] == payload["envelope"]["iv"]
    assert body["mac"] == payload["envelope"]["mac"]
    padded = payload["pagePub"] + "=" * (-len(payload["pagePub"]) % 4)
    assert base64.b64decode(body["pubKey"]) == base64.urlsafe_b64decode(padded)
    assert client.get(f"/api/sync/{pair_id}").status_code == 410


def test_expired_pairing_is_gone(client):
    _, pair_id, _ = make_pair(client)
    client.app.state.store._sessions[pair_id].expires_at = 0
    assert client.get(f"/api/pair/{pair_id}").status_code == 410

    _, pair_id, _ = make_pair(client)
    client.app.state.store._sessions[pair_id].expires_at = 0
    payload = make_payload()
    assert client.post(f"/api/sync/{pair_id}", json=payload).status_code == 410


def test_payload_size_limit():
    client = TestClient(
        create_app(Settings(page_base_url=PAGE_BASE, max_payload_bytes=64))
    )
    _, pair_id, _ = make_pair(client)
    response = client.post(f"/api/sync/{pair_id}", json=make_payload())
    assert response.status_code == 413


def test_url_too_long():
    client = TestClient(
        create_app(Settings(page_base_url="https://" + "a" * 60))
    )
    response = register(client, os.urandom(64))
    assert response.status_code == 400
    assert response.json()["detail"] == "url_too_long"


def test_legacy_and_unknown_routes_are_gone(client):
    _, pair_id, _ = make_pair(client)

    assert client.put(f"/api/pair/{pair_id}", content="x").status_code == 405
    assert client.delete(f"/api/pair/{pair_id}").status_code == 405
    assert client.post(f"/pair/{pair_id}", json={"pub": "x"}).status_code == 404
    assert client.get(f"/api/pair/{pair_id}/payload").status_code == 404
    assert client.get("/pair").status_code == 404
    assert client.post("/api/qr", json={"url": "https://x"}).status_code == 404


def test_api_headers_and_no_page(client):
    # The backend is API-only; the HTTP server serves the frontend page.
    assert client.get("/").status_code == 404
    assert client.post("/", json={"pub": "x"}).status_code == 404
    assert client.get("/static/app.js").status_code == 404

    response, _, _ = make_pair(client)
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
