import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { b64ToBytes, bytesToB64 } from "../page/protocol.mjs";
import {
  SRP_MODULUS,
  bigIntToBytes,
  bytesToBigInt,
  loginAndFetchCodes,
  modPow,
  padToN,
  sha256,
  srpVerifier,
} from "../page/ente.mjs";

const encoder = new TextEncoder();
const vendor = fileURLToPath(new URL("../page/vendor", import.meta.url));

async function loadSodium() {
  const sandbox = {
    console,
    Uint8Array,
    ArrayBuffer,
    WebAssembly,
    Promise,
    TextEncoder,
    TextDecoder,
    crypto: globalThis.crypto,
    atob: (value) => Buffer.from(value, "base64").toString("binary"),
    btoa: (value) => Buffer.from(value, "binary").toString("base64"),
    setTimeout,
    clearTimeout,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  for (const file of ["libsodium-sumo.js", "libsodium-wrappers.js"]) {
    vm.runInContext(fs.readFileSync(path.join(vendor, file), "utf8"), sandbox, {
      filename: file,
    });
  }
  await sandbox.sodium.ready;
  return sandbox.sodium;
}

function blob(sodium, key, value) {
  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
  const ciphertext = sodium.crypto_secretstream_xchacha20poly1305_push(
    state,
    encoder.encode(JSON.stringify(value)),
    null,
    sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
  );
  return { encryptedData: bytesToB64(ciphertext), header: bytesToB64(header) };
}

// Mirrors the server: SRP, then a TOTP challenge, then Auth's key/entity API.
async function makeServer(sodium, { emailMfa = false, prefix = "" } = {}) {
  const password = "correct horse battery staple";
  const kekSalt = new Uint8Array(16).fill(7);
  const srpSalt = new Uint8Array(16).fill(9);
  const memLimit = 64 * 1024 * 1024;
  const opsLimit = 2;
  const kek = sodium.crypto_pwhash(
    32,
    password,
    kekSalt,
    opsLimit,
    memLimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
  const loginKey = sodium.crypto_kdf_derive_from_key(32, 1, "loginctx", kek).slice(0, 16);
  const srpUserID = "5f0f2d9e-4d6e-4b0e-9f0d-6b5f4f2b1c3a";
  const verifier = await srpVerifier(srpUserID, srpSalt, loginKey);
  const k = bytesToBigInt(
    await sha256(padToN(bigIntToBytes(SRP_MODULUS)), padToN(bigIntToBytes(5n))),
  );
  const bPrivate = bytesToBigInt(new Uint8Array(64).fill(0x42));
  const serverB = bigIntToBytes(
    (k * verifier + modPow(5n, bPrivate, SRP_MODULUS)) % SRP_MODULUS,
  );

  const masterKey = sodium.randombytes_buf(32);
  const { publicKey, privateKey: secretKey } = sodium.crypto_box_keypair();
  const keyAttributes = {
    kekSalt: bytesToB64(kekSalt),
    memLimit,
    opsLimit,
    publicKey: bytesToB64(publicKey),
  };
  const masterNonce = sodium.randombytes_buf(24);
  keyAttributes.keyDecryptionNonce = bytesToB64(masterNonce);
  keyAttributes.encryptedKey = bytesToB64(
    sodium.crypto_secretbox_easy(masterKey, masterNonce, kek),
  );
  const secretNonce = sodium.randombytes_buf(24);
  keyAttributes.encryptedSecretKey = bytesToB64(
    sodium.crypto_secretbox_easy(secretKey, secretNonce, masterKey),
  );
  keyAttributes.secretKeyDecryptionNonce = bytesToB64(secretNonce);

  const token = new Uint8Array([...encoder.encode("auth-token"), ...sodium.randombytes_buf(32)]);
  const expectedToken = bytesToB64(token).replace(/\+/g, "-").replace(/\//g, "_");
  const encryptedToken = bytesToB64(sodium.crypto_box_seal(token, publicKey));

  const authKey = sodium.randombytes_buf(32);
  const authKeyNonce = sodium.randombytes_buf(24);
  const trashedUri =
    "otpauth://totp/Trashed:user?secret=JBSWY3DPEHPK3PXP&codeDisplay=" +
    encodeURIComponent(JSON.stringify({ trashed: true }));
  const entities = [
    {
      id: "1",
      ...blob(
        sodium,
        authKey,
        "otpauth://totp/GitHub:you%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub" +
          "&codeDisplay=" +
          encodeURIComponent(JSON.stringify({ trashed: false, position: 2 })),
      ),
      isDeleted: false,
      updatedAt: 1,
    },
    { id: "2", ...blob(sodium, authKey, trashedUri), isDeleted: false, updatedAt: 2 },
    {
      id: "3",
      ...blob(sodium, authKey, {
        rawData:
          "otpauth://totp/ACME:alice?secret=KRSXG5CTMVRXEZLU&issuer=ACME&algorithm=SHA256&digits=8",
        display: { trashed: false, position: 1 },
      }),
      isDeleted: false,
      updatedAt: 3,
    },
  ];

  let clientA;
  let sawTotp = false;
  const calls = [];
  const authResponse = () => ({ id: 1, keyAttributes, encryptedToken });

  async function fetch(url, options = {}) {
    const target = new URL(url);
    const method = options.method || "GET";
    const body = options.body ? JSON.parse(options.body) : null;
    const route = target.pathname.startsWith(prefix)
      ? target.pathname.slice(prefix.length)
      : target.pathname;
    assert.equal(prefix + route, target.pathname);
    calls.push(`${method} ${route}`);
    assert.equal(options.headers["X-Client-Package"], "io.ente.auth.web");

    if (route === "/users/srp/attributes") {
      assert.equal(target.searchParams.get("email"), "user@example.com");
      return Response.json({
        attributes: {
          srpUserID,
          srpSalt: bytesToB64(srpSalt),
          kekSalt: bytesToB64(kekSalt),
          memLimit,
          opsLimit,
          isEmailMFAEnabled: emailMfa,
        },
      });
    }

    if (route === "/users/ott") {
      assert.deepEqual(body, { email: "user@example.com", purpose: "login" });
      return Response.json({});
    }

    if (route === "/users/verify-email") {
      assert.deepEqual(body, { email: "user@example.com", ott: "654321" });
      return Response.json(authResponse());
    }

    if (route === "/users/srp/create-session") {
      clientA = b64ToBytes(body.srpA);
      return Response.json({ sessionID: "session-1", srpB: bytesToB64(serverB) });
    }

    if (route === "/users/srp/verify-session") {
      const a = clientA;
      const aInt = bytesToBigInt(a);
      const u = bytesToBigInt(await sha256(padToN(a), padToN(serverB)));
      const shared = modPow(
        (aInt * modPow(verifier, u, SRP_MODULUS)) % SRP_MODULUS,
        bPrivate,
        SRP_MODULUS,
      );
      const clientProof = await sha256(padToN(a), padToN(serverB), padToN(bigIntToBytes(shared)));
      assert.deepEqual(b64ToBytes(body.srpM1), clientProof);
      const sessionKey = await sha256(padToN(bigIntToBytes(shared)));
      const serverProof = await sha256(padToN(a), clientProof, sessionKey);
      return Response.json({
        id: 1,
        twoFactorSessionID: "totp-session",
        srpM2: bytesToB64(serverProof),
      });
    }

    if (route === "/users/two-factor/verify") {
      sawTotp = true;
      assert.equal(body.sessionID, "totp-session");
      assert.equal(body.code, "123456");
      return Response.json(authResponse());
    }

    if (route === "/authenticator/key") {
      assert.equal(options.headers["X-Auth-Token"], expectedToken);
      return Response.json({
        encryptedKey: bytesToB64(
          sodium.crypto_secretbox_easy(authKey, authKeyNonce, masterKey),
        ),
        header: bytesToB64(authKeyNonce),
      });
    }

    if (route === "/authenticator/entity/diff") {
      assert.equal(target.searchParams.get("limit"), "2500");
      return Response.json({ diff: entities, timestamp: Date.now() * 1000 });
    }

    throw new Error(`unexpected request ${method} ${target.pathname}`);
  }

  return {
    fetch,
    password,
    calls,
    sawTotp: () => sawTotp,
  };
}

test("logs in with SRP and TOTP, then decrypts Auth records", async () => {
  const sodium = await loadSodium();
  const server = await makeServer(sodium);
  const previousFetch = globalThis.fetch;
  globalThis.fetch = server.fetch;
  try {
    const result = await loginAndFetchCodes({
      sodium,
      baseURL: "https://api.ente.test",
      email: "user@example.com",
      password: server.password,
      onNeedCode: async (kind) => {
        assert.equal(kind, "totp");
        return "123456";
      },
    });

    assert.equal(server.sawTotp(), true);
    assert.equal(result.skipped, 0);
    assert.equal(result.codes.length, 2);
    assert.equal(result.codes[0].issuer, "ACME");
    assert.equal(result.codes[0].account, "alice");
    assert.equal(result.codes[0].alg, "2");
    assert.equal(result.codes[0].digits, 8);
    assert.equal(result.codes[1].issuer, "GitHub");
    assert.equal(result.codes[1].account, "you@example.com");
    assert.deepEqual(
      Buffer.from(result.codes[1].secret),
      Buffer.from("Hello!\xde\xad\xbe\xef", "latin1"),
    );
    assert.deepEqual(
      server.calls.filter((call) => call.startsWith("POST")),
      [
        "POST /users/srp/create-session",
        "POST /users/srp/verify-session",
        "POST /users/two-factor/verify",
      ],
    );
  } finally {
    globalThis.fetch = previousFetch;
  }
});

test("logs in with an email code when email MFA is enabled", async () => {
  const sodium = await loadSodium();
  const server = await makeServer(sodium, { emailMfa: true, prefix: "/api" });
  const previousFetch = globalThis.fetch;
  globalThis.fetch = server.fetch;
  try {
    const result = await loginAndFetchCodes({
      sodium,
      baseURL: "https://api.ente.test/api",
      email: "user@example.com",
      password: server.password,
      onNeedCode: async (kind) => {
        assert.equal(kind, "email");
        return "654321";
      },
    });

    assert.equal(server.sawTotp(), false);
    assert.equal(result.codes.length, 2);
    assert.deepEqual(
      server.calls.filter((call) => call.startsWith("POST")),
      ["POST /users/ott", "POST /users/verify-email"],
    );
  } finally {
    globalThis.fetch = previousFetch;
  }
});
