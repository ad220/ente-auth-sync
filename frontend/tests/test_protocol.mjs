import test from "node:test";
import assert from "node:assert/strict";

import {
  b64uDecode,
  b64uEncode,
  base32Decode,
  buildInnerVault,
  parseOtpauthExport,
  watchId,
} from "../page/protocol.mjs";
import {
  SRP_MODULUS,
  SrpClient,
  bigIntToBytes,
  bytesToBigInt,
  modPow,
  padToN,
  recordFromPlaintext,
  sha256,
  srpVerifier,
} from "../page/ente.mjs";

test("base32 decodes a known secret", () => {
  assert.equal(
    Buffer.from(base32Decode("JBSWY3DPEHPK3PXP")).toString("hex"),
    "48656c6c6f21deadbeef",
  );
});

test("parses supported TOTP URIs and counts skipped entries", () => {
  const text = `
otpauth://totp/GitHub:you%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30
otpauth://totp/ACME%20Corp:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Corp&algorithm=SHA256&digits=8&period=60
otpauth://hotp/HOTP:user?secret=JBSWY3DPEHPK3PXP&counter=1
otpauth://totp/SHA512:user?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512
otpauth://totp/Steam:user?secret=JBSWY3DPEHPK3PXP&digits=5
not-a-uri
otpauth://totp/Bad:user?secret=1
`;
  const { codes, skipped } = parseOtpauthExport(text);

  assert.equal(codes.length, 2);
  assert.equal(skipped, 5);
  assert.deepEqual(codes[0], {
    issuer: "GitHub",
    account: "you@example.com",
    secret: new Uint8Array(Buffer.from("Hello!\xde\xad\xbe\xef", "latin1")),
    alg: "S",
    digits: 6,
    period: 30,
  });
  assert.equal(codes[1].issuer, "ACME Corp");
  assert.equal(codes[1].alg, "2");
  assert.equal(codes[1].digits, 8);
  assert.equal(codes[1].period, 60);
});

test("builds the binary inner vault format", () => {
  const { codes } = parseOtpauthExport(
    "otpauth://totp/GitHub:you%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
  );
  const labels = Buffer.from("you@GitHub");
  const secret = Buffer.from("Hello!\xde\xad\xbe\xef", "latin1");
  const entry = [4 + labels.length + secret.length, 1, 6, 30, labels.length];
  assert.deepEqual(
    Buffer.from(buildInnerVault(codes)),
    Buffer.from([1, 1, ...entry, ...labels, ...secret]),
  );
});

test("counts label length in UTF-8 bytes", () => {
  const { codes } = parseOtpauthExport(
    "otpauth://totp/%C3%89metteur:user?secret=JBSWY3DPEHPK3PXP&issuer=%C3%89metteur&algorithm=SHA256&digits=8&period=60",
  );
  const labels = Buffer.from("user@Émetteur");
  assert.deepEqual(
    Buffer.from(buildInnerVault(codes)),
    Buffer.from([
      1, 1,
      4 + labels.length + 10, 2, 8, 60, labels.length,
      ...labels,
      ...Buffer.from("Hello!\xde\xad\xbe\xef", "latin1"),
    ]),
  );
});

test("tab and newline characters are removed from display fields", () => {
  const { codes } = parseOtpauthExport(
    "otpauth://totp/Bad%09Issuer:user%0Aname?secret=JBSWY3DPEHPK3PXP&issuer=Bad%09Issuer",
  );
  assert.equal(codes[0].issuer, "Bad Issuer");
  assert.equal(codes[0].account, "user name");
});

test("base64url round-trips", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 255]);
  assert.deepEqual(b64uDecode(b64uEncode(bytes)), bytes);
});

test("watch id matches CryptoHelper.genIdB32", async () => {
  const pub = new Uint8Array(64).map((_, index) => index);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", pub));
  assert.equal(watchId(digest), "5KZMTRDC");
});

test("SRP matches the Go server vector, including a padded leading-zero A", async () => {
  const identity = "repro-user-id";
  const salt = new TextEncoder().encode("0123456789abcdef");
  const loginKey = new TextEncoder().encode("1234567890abcdef");
  const aPrivate = Uint8Array.from(
    Buffer.from(
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006de",
      "hex",
    ),
  );

  const verifier = await srpVerifier(identity, salt, loginKey);
  const k = bytesToBigInt(
    await sha256(padToN(bigIntToBytes(SRP_MODULUS)), padToN(bigIntToBytes(5n))),
  );
  const bPrivate = bytesToBigInt(new Uint8Array(64).fill(0x42));
  const serverB = bigIntToBytes(
    (k * verifier + modPow(5n, bPrivate, SRP_MODULUS)) % SRP_MODULUS,
  );

  const client = new SrpClient(identity, salt, loginKey, aPrivate);
  assert.equal(client.publicA.length, 512);
  assert.equal(client.aPublic.length, 511);

  const m1 = await client.computeM1(serverB);
  assert.equal(
    Buffer.from(m1).toString("hex"),
    "c0953b8c74d400fbf664a515deb700d73b65231e7e207a2e2326ff8cf70567ac",
  );

  const m2 = await sha256(padToN(client.aPublic), m1, client.k);
  assert.equal(await client.verifyM2(m2), true);
  m2[0] ^= 1;
  assert.equal(await client.verifyM2(m2), false);
});

test("reads current and legacy Auth records", () => {
  const current = recordFromPlaintext(
    new TextEncoder().encode(
      JSON.stringify(
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&codeDisplay=%7B%22trashed%22%3Atrue%2C%22position%22%3A3%7D",
      ),
    ),
  );
  assert.equal(current.trashed, true);
  assert.equal(current.position, 3);

  const legacy = recordFromPlaintext(
    new TextEncoder().encode(
      JSON.stringify({
        rawData: "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP",
        display: { trashed: false, position: 7 },
      }),
    ),
  );
  assert.equal(legacy.trashed, false);
  assert.equal(legacy.position, 7);
  assert.equal(legacy.uri, "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP");

  const missing = recordFromPlaintext(
    new TextEncoder().encode(JSON.stringify("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP")),
  );
  assert.equal(missing.position, 0);

  const invalid = recordFromPlaintext(
    new TextEncoder().encode(
      JSON.stringify(
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&codeDisplay=not-json",
      ),
    ),
  );
  assert.equal(invalid.position, 0);
  assert.equal(invalid.trashed, false);
});
