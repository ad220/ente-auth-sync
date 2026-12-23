# Ente Auth sync bridge service

Web app that allows [my authenticator app](https://github.com/ad220/ente-auth-connectiq)
for Garmin watches to sync with Ente.

## Install

### Backend

1. Copy [.env.template](backend/.env.template) to .env, edit the values if needed
2. Run [install](backend/install) from the backend/ dir.


### Frontend

1. Serve `frontend/page/` with your prefered HTTP server and proxy `/api/` to port 3099 (or whatever you configured) with these header values:
   ``` 
   Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
   Cache-Control: no-store
   Referrer-Policy: no-referrer
   X-Content-Type-Options: nosniff
   ```

   Example for a Caddy config:

   ```caddyfile
   auth.example.com {
      root * /srv/www/ente-auth-sync/
      encode zstd gzip
      header {
         Content-Security-Policy "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
         Cache-Control "no-store"
         Referrer-Policy "no-referrer"
         X-Content-Type-Options "nosniff"
      }
      handle /api/* {
         reverse_proxy 127.0.0.1:3099
      }
      file_server
   }
   ```

## Authentication flow

1. The page reads `#<id>` (from the QR link) or asks for the 8-character code shown on the watch, fetches the watch public key, and verifies the id with the same `genIdB32` derivation.
2. Calls Ente's `/users/srp/attributes` and logs in with SRP-6a (RFC 5054 4096-bit group, SHA-256) using the Ente password. Accounts with email MFA use an emailed login code instead; TOTP 2FA is asked next when enabled.
3. Derives the key-encryption key with Argon2id, unwraps the master/secret keys and the auth token, and fetches the Auth key plus entity diff.
3. Decrypts each Auth record, drops trashed or unsupported entries, normalizes the rest to the inner-vault format, and encrypts with P-256 ECDH + HKDF-SHA256 + AES-256-CBC + HMAC-SHA256 before posting the envelope.

Passkeys are not supported on this page; accounts that require one must use the
Ente app. The password and derived keys stay in the browser and are cleared after
the payload is sent.

The page uses the vendored `libsodium-wrappers-sumo` build (the same version
`0.7.15` that Ente pins) for Argon2id, X25519 sealed boxes and legacy Auth blobs.
The self-only CSP allows WASM (`'wasm-unsafe-eval'`) and direct HTTPS connections
to the Ente API.

## Tests

```sh
# backend (from backend/)
.venv/bin/pip install -r tests/requirements-dev.txt
.venv/bin/pytest -q tests

# frontend (from repo root)
node --test frontend/tests/test_protocol.mjs frontend/tests/test_ente_login.mjs
```

## Notes

- State is in memory; restarting the backend loses active pairings (retry pairing).
- No payload, key or code is logged. The service never sees plaintext codes.
- The watch private key and the PIN never reach this service.
