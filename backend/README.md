# Ente Auth sync bridge — backend (API)

## Configuration

Set in `.env` (loaded by systemd via `EnvironmentFile`) or the environment:

| Variable | Default | Meaning |
|---|---|---|
| `PAGE_BASE_URL` | `http://localhost:8000` | Public origin of the pairing page, no trailing slash. QR URL is this plus `/#<id>`. |
| `PAIR_TTL_SECONDS` | `300` | Pairing lifetime. |
| `MAX_PAYLOAD_BYTES` | `65536` | Maximum request body for the payload endpoint. |
| `RATE_LIMIT_PER_MINUTE` | `120` | Per-IP API requests; `0` disables. Per process, not distributed. |

The QR URL must stay at most 62 bytes (V4 at ECC M). A longer page base makes
registration fail with `400 url_too_long`; shorten the public URL instead.

## API

Pairing id: `CryptoHelper.genIdB32(watchPub)`, 8 characters from the low 5 bits
of the first 8 SHA-256 bytes, alphabet `A-Z2-7`.

### `POST /api/pair` (watch app)

Body: `{"pub": "<base64>"}`, where `pub` is the raw 64-byte P-256 point
(`x || y`, little-endian per coordinate, no `0x04`). Standard base64 with
padding is what the watch sends; base64url is accepted too.

Registration derives the id from `pub` and returns only the matrix:

```json
{
  "matrix": ["1111111...", "1000001...", "..."]
}
```

`matrix` is a square array of strings; each string has one character per module,
`0` (light) or `1` (dark), with no quiet zone; the watch view centers it on a
white background. Duplicate id: `409`; invalid key: `400`.

### `GET /api/pair/<id>`

Returns `{"watchPub": "...", "expiresAt": "2026-..."}` for the page, with
`watchPub` canonical base64url. Unknown `404`, expired `410`.

### `POST /api/sync/<id>`

Body: `{"pagePub": "...", "envelope": {"v": 1, "iv": "...", "ct": "...", "mac": "..."}}`
(`pagePub` base64url raw 64 bytes; envelope fields standard base64). One payload
per pairing. `204` on success, `409` if already posted, `413` if too large.

### `GET /api/sync/<id>` (watch app)

Returns the queued payload once as flat standard-base64 fields for the watch:

```json
{"ct": "...", "iv": "...", "mac": "...", "pubKey": "..."}
```
