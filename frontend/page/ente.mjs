// Ente account login and authenticator snapshot decryption, done in the page.
// Mirrors the client side of Ente's SRP login and the legacy Auth record format.

import {
  b64ToBytes,
  bytesToB64,
  concatBytes,
  parseOtpauthExport,
} from "./protocol.mjs";

const SRP_N_HEX =
  "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d788719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa993b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff";

const N = BigInt("0x" + SRP_N_HEX);
const G = 5n;
const N_BYTES = 512;
export const SRP_MODULUS = N;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const DEFAULT_API_ORIGIN = "https://api.ente.com";
const CLIENT_PACKAGE = "io.ente.auth.web";

// Standard base64, which is what Ente's API uses for keys and envelopes.
export function b64Encode(bytes) {
  return bytesToB64(bytes);
}

export function b64Decode(value) {
  return b64ToBytes(value);
}

function b64uEncodeWithPadding(bytes) {
  return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_");
}

function b64uDecodeWithPadding(value) {
  const padded = value + "=".repeat((4 - (value.length % 4)) % 4);
  return b64ToBytes(padded.replace(/-/g, "+").replace(/_/g, "/"));
}

export async function sha256(...parts) {
  const data = parts.length === 1 ? parts[0] : concatBytes(...parts);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export function bytesToBigInt(bytes) {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

export function bigIntToBytes(value) {
  let hex = value.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function padToN(bytes) {
  if (bytes.length >= N_BYTES) return bytes.slice(0, N_BYTES);
  const out = new Uint8Array(N_BYTES);
  out.set(bytes, N_BYTES - bytes.length);
  return out;
}

export function modPow(base, exponent, modulus) {
  let result = 1n;
  let value = base % modulus;
  let power = exponent;
  while (power > 0n) {
    if (power & 1n) result = (result * value) % modulus;
    value = (value * value) % modulus;
    power >>= 1n;
  }
  return result;
}

export async function srpVerifier(identity, salt, loginKey) {
  const inner = await sha256(encoder.encode(identity), encoder.encode(":"), loginKey);
  const x = bytesToBigInt(await sha256(salt, inner));
  return modPow(G, x, N);
}

// Client half of SRP-6a with the RFC 5054 4096-bit group and SHA-256.
export class SrpClient {
  constructor(identity, salt, loginKey, aPrivate) {
    this.identity = identity;
    this.salt = salt;
    this.loginKey = loginKey;
    this.aPrivate = aPrivate ?? crypto.getRandomValues(new Uint8Array(64));
    this.aPublic = bigIntToBytes(modPow(G, bytesToBigInt(this.aPrivate), N));
    this.m1 = null;
    this.k = null;
  }

  get publicA() {
    return padToN(this.aPublic);
  }

  async computeM1(serverB) {
    if (serverB.length > N_BYTES) throw new Error("Server SRP value is too large.");
    const b = bytesToBigInt(serverB);
    if (b === 0n || b % N === 0n) throw new Error("Server SRP value is invalid.");

    const inner = await sha256(
      encoder.encode(this.identity),
      encoder.encode(":"),
      this.loginKey,
    );
    const x = bytesToBigInt(await sha256(this.salt, inner));
    const k = bytesToBigInt(await sha256(padToN(bigIntToBytes(N)), padToN(bigIntToBytes(G))));
    const u = bytesToBigInt(await sha256(padToN(this.aPublic), padToN(serverB)));

    const gx = modPow(G, x, N);
    const base = (((b - ((k * gx) % N)) % N) + N) % N;
    const s = modPow(base, bytesToBigInt(this.aPrivate) + u * x, N);
    const sPadded = padToN(bigIntToBytes(s));

    this.m1 = await sha256(padToN(this.aPublic), padToN(serverB), sPadded);
    this.k = await sha256(sPadded);
    return this.m1;
  }

  async verifyM2(serverM2) {
    if (!this.m1 || !this.k) throw new Error("Client proof not computed.");
    const expected = await sha256(padToN(this.aPublic), this.m1, this.k);
    if (expected.length !== serverM2.length) return false;
    let diff = 0;
    for (let i = 0; i < expected.length; i++) diff |= expected[i] ^ serverM2[i];
    return diff === 0;
  }
}

export async function deriveKek(sodium, password, kekSalt, memLimit, opsLimit) {
  const salt = b64Decode(kekSalt);
  if (salt.length !== 16) throw new Error("Invalid key derivation salt.");
  return sodium.crypto_pwhash(
    32,
    password,
    salt,
    opsLimit,
    memLimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
}

export function deriveLoginKey(sodium, kek) {
  const subkey = sodium.crypto_kdf_derive_from_key(32, 1, "loginctx", kek);
  const loginKey = subkey.slice(0, 16);
  subkey.fill(0);
  return loginKey;
}

function secretboxOpen(sodium, ciphertext, nonce, key) {
  return sodium.crypto_secretbox_open_easy(ciphertext, nonce, key);
}

function decryptMasterKey(sodium, kek, keyAttributes) {
  try {
    const masterKey = secretboxOpen(
      sodium,
      b64Decode(keyAttributes.encryptedKey),
      b64Decode(keyAttributes.keyDecryptionNonce),
      kek,
    );
    if (masterKey.length !== 32) throw new Error("bad key length");
    return masterKey;
  } catch {
    throw new Error("Incorrect password.");
  }
}

function decryptSecretKey(sodium, masterKey, keyAttributes) {
  const secretKey = secretboxOpen(
    sodium,
    b64Decode(keyAttributes.encryptedSecretKey),
    b64Decode(keyAttributes.secretKeyDecryptionNonce),
    masterKey,
  );
  if (secretKey.length !== 32) throw new Error("Invalid account key.");
  const publicKey = b64Decode(keyAttributes.publicKey);
  if (!sodium.memcmp(sodium.crypto_scalarmult_base(secretKey), publicKey)) {
    throw new Error("Invalid account key pair.");
  }
  return { secretKey, publicKey };
}

function decryptToken(sodium, response, publicKey, secretKey) {
  let token;
  if (response.encryptedToken) {
    token = sodium.crypto_box_seal_open(
      b64Decode(response.encryptedToken),
      publicKey,
      secretKey,
    );
  } else if (response.token) {
    try {
      token = b64uDecodeWithPadding(response.token);
    } catch {
      token = b64Decode(response.token);
    }
  } else {
    throw new Error("The login response did not include a token.");
  }
  const prefix = encoder.encode("auth-token");
  if (token.length !== prefix.length + 32) throw new Error("Invalid login token.");
  for (let i = 0; i < prefix.length; i++) {
    if (token[i] !== prefix[i]) throw new Error("Invalid login token.");
  }
  return b64uEncodeWithPadding(token);
}

function decryptBlobLegacy(sodium, encryptedData, header, key) {
  const state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(
    b64Decode(header),
    key,
  );
  const result = sodium.crypto_secretstream_xchacha20poly1305_pull(
    state,
    b64Decode(encryptedData),
    null,
  );
  return result.message;
}

function parseCodeDisplay(uri) {
  try {
    const raw = new URL(uri.replaceAll("#", "%23")).searchParams.get("codeDisplay");
    const display = raw ? JSON.parse(raw) : null;
    return display && typeof display === "object" ? display : null;
  } catch {
    return null;
  }
}

function displayPosition(value) {
  return Number.isInteger(value) && value >= 0 ? value : 0;
}

// Current Auth records decrypt to a JSON string holding the otpauth URI.
// Older records decrypt to {"rawData": "<uri>", "display": {...}}.
export function recordFromPlaintext(plaintext) {
  const value = JSON.parse(decoder.decode(plaintext));
  if (typeof value === "string") {
    const display = parseCodeDisplay(value);
    return {
      uri: value,
      trashed: display?.trashed === true,
      position: displayPosition(display?.position),
    };
  }
  if (value && typeof value.rawData === "string") {
    return {
      uri: value.rawData,
      trashed: value.display?.trashed === true,
      position: displayPosition(value.display?.position),
    };
  }
  throw new Error("Unsupported Auth record.");
}

export async function srpLogin(sodium, client, attributes, password) {
  const kek = await deriveKek(
    sodium,
    password,
    attributes.kekSalt,
    attributes.memLimit,
    attributes.opsLimit,
  );
  const srp = new SrpClient(
    attributes.srpUserID,
    b64Decode(attributes.srpSalt),
    deriveLoginKey(sodium, kek),
  );

  try {
    const created = await client.call("/users/srp/create-session", {
      method: "POST",
      body: { srpUserID: attributes.srpUserID, srpA: b64Encode(srp.publicA) },
    });
    const m1 = await srp.computeM1(b64Decode(created.srpB));

    let response;
    try {
      response = await client.call("/users/srp/verify-session", {
        method: "POST",
        body: {
          srpUserID: attributes.srpUserID,
          sessionID: created.sessionID,
          srpM1: b64Encode(m1),
        },
      });
    } catch (error) {
      if (error.status === 401) throw new Error("Incorrect password.");
      throw error;
    }
    if (!response.srpM2 || !(await srp.verifyM2(b64Decode(response.srpM2)))) {
      throw new Error("The server could not prove the shared secret.");
    }
    return { response, kek };
  } finally {
    srp.loginKey.fill(0);
    srp.aPrivate.fill(0);
  }
}

function makeClient(baseURL) {
  const base = new URL(baseURL);
  const origin = base.origin;
  // Self-hosted Ente often proxies the API under a path such as /api.
  const prefix = base.pathname.replace(/\/+$/, "");

  async function call(path, { method = "GET", body, token, query } = {}) {
    const url = new URL(origin + prefix + path);
    for (const [key, value] of Object.entries(query ?? {})) {
      url.searchParams.set(key, String(value));
    }
    const headers = { "X-Client-Package": CLIENT_PACKAGE };
    if (token) headers["X-Auth-Token"] = token;
    if (body !== undefined) headers["Content-Type"] = "application/json";

    let response;
    try {
      response = await fetch(url, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: "no-store",
      });
    } catch (error) {
      throw new Error(`Could not reach ${origin}${prefix}.`, { cause: error });
    }
    if (!response.ok) {
      let detail = "";
      try {
        const data = await response.json();
        detail = data.message || data.code || data.error || "";
      } catch {
        // non-JSON error body
      }
      const error = new Error(detail || `Request failed (${response.status}).`);
      error.status = response.status;
      throw error;
    }
    if (response.status === 204) return null;
    return response.json();
  }

  return { origin, call };
}

function twoFactorSessionID(response) {
  return response.twoFactorSessionID || response.twoFactorSessionIDV2 || "";
}

async function fetchCodes(sodium, client, token, masterKey) {
  let keyResponse;
  try {
    keyResponse = await client.call("/authenticator/key", { token });
  } catch (error) {
    if (error.status === 404) return { codes: [], skipped: 0 };
    throw error;
  }

  let authenticatorKey;
  try {
    authenticatorKey = secretboxOpen(
      sodium,
      b64Decode(keyResponse.encryptedKey),
      b64Decode(keyResponse.header),
      masterKey,
    );
  } catch {
    throw new Error("Could not decrypt the Auth key.");
  }
  if (authenticatorKey.length !== 32) throw new Error("Invalid Auth key.");

  const limit = 2500;
  const entities = new Map();
  let sinceTime = 0;
  for (;;) {
    const page = await client.call("/authenticator/entity/diff", {
      token,
      query: { sinceTime, limit },
    });
    for (const change of page.diff) {
      if (change.isDeleted) {
        entities.delete(change.id);
      } else if (change.encryptedData && change.header) {
        entities.set(change.id, change);
      }
    }
    // The server filters with `updated_at > sinceTime`. Overlap by one
    // microsecond so entries sharing the page's newest timestamp are not lost.
    const newest = page.diff.reduce(
      (value, change) => Math.max(value, change.updatedAt),
      sinceTime,
    );
    if (page.diff.length < limit) break;
    const nextSinceTime = newest - 1;
    if (nextSinceTime <= sinceTime) {
      throw new Error("The server returned a full page with a single timestamp.");
    }
    sinceTime = nextSinceTime;
  }

  const codes = [];
  let skipped = 0;
  for (const entity of entities.values()) {
    let record;
    let plaintext;
    try {
      plaintext = decryptBlobLegacy(
        sodium,
        entity.encryptedData,
        entity.header,
        authenticatorKey,
      );
      record = recordFromPlaintext(plaintext);
    } catch {
      skipped++;
      continue;
    } finally {
      plaintext?.fill(0);
    }
    if (record.trashed) continue;

    const parsed = parseOtpauthExport(record.uri.replaceAll("#", "%23"));
    if (parsed.codes.length === 1) {
      codes.push({ ...parsed.codes[0], position: record.position });
    } else skipped++;
  }
  codes.sort((a, b) => a.position - b.position);
  return { codes, skipped };
}

export async function loginAndFetchCodes({
  sodium,
  baseURL,
  email,
  password,
  onNeedCode,
  onStatus = () => {},
}) {
  const client = makeClient(baseURL);
  let kek = null;
  let masterKey = null;
  let secretKey = null;

  try {
    const attributesResponse = await client
      .call("/users/srp/attributes", { query: { email } })
      .catch((error) => {
        if (error.status === 404) return null;
        throw error;
      });
    const attributes = attributesResponse?.attributes ?? null;

    let response;
    let passwordRequired = !attributes || attributes.isEmailMFAEnabled;

    if (passwordRequired) {
      onStatus("Sending an email code\u2026");
      await client.call("/users/ott", {
        method: "POST",
        body: { email, purpose: "login" },
      });
      const code = await onNeedCode("email");
      try {
        response = await client.call("/users/verify-email", {
          method: "POST",
          body: { email, ott: code },
        });
      } catch (error) {
        if (error.status === 401) throw new Error("Incorrect email code.");
        if (error.status === 410) throw new Error("That email code expired.");
        throw error;
      }
    } else {
      onStatus("Deriving keys and verifying password\u2026");
      ({ response, kek } = await srpLogin(sodium, client, attributes, password));
      passwordRequired = false;
    }

    if (response.passkeySessionID) {
      throw new Error("This account requires a passkey. Use the Ente app to sign in.");
    }
    while (twoFactorSessionID(response)) {
      const code = await onNeedCode("totp");
      try {
        response = await client.call("/users/two-factor/verify", {
          method: "POST",
          body: { sessionID: twoFactorSessionID(response), code },
        });
      } catch (error) {
        if (error.status === 401) throw new Error("Incorrect authenticator code.");
        if (error.status === 404 || error.status === 410) {
          throw new Error("That login attempt expired. Start again.");
        }
        throw error;
      }
    }

    const keyAttributes = response.keyAttributes;
    if (!keyAttributes) throw new Error("This account has no Auth key yet.");
    if (passwordRequired || !kek) {
      onStatus("Deriving keys\u2026");
      kek = await deriveKek(
        sodium,
        password,
        keyAttributes.kekSalt,
        keyAttributes.memLimit,
        keyAttributes.opsLimit,
      );
    }

    masterKey = decryptMasterKey(sodium, kek, keyAttributes);
    const pair = decryptSecretKey(sodium, masterKey, keyAttributes);
    secretKey = pair.secretKey;
    const token = decryptToken(sodium, response, pair.publicKey, secretKey);

    onStatus("Fetching codes from Ente\u2026");
    return await fetchCodes(sodium, client, token, masterKey);
  } finally {
    kek?.fill(0);
    masterKey?.fill(0);
    secretKey?.fill(0);
  }
}
