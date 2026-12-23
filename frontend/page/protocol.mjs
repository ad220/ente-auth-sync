// Pure helpers shared by the browser page and the Node tests.

const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const textEncoder = new TextEncoder();

export function bytesToB64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function b64ToBytes(value) {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function b64uEncode(bytes) {
  return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(value) {
  if (!B64URL_RE.test(value)) throw new Error("not base64url");
  const padded = value + "=".repeat((4 - (value.length % 4)) % 4);
  return b64ToBytes(padded.replace(/-/g, "+").replace(/_/g, "/"));
}

// Matches CryptoHelper.genIdB32: 8 x 5 low bits, alphabet A-Z2-7.
export function watchId(digest) {
  let id = "";
  for (let i = 0; i < 8; i++) {
    const value = digest[i] & 0x1f;
    id += value < 26 ? String.fromCharCode(65 + value) : String(value - 24);
  }
  return id;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, array) => sum + array.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const array of arrays) {
    out.set(array, offset);
    offset += array.length;
  }
  return out;
}

export function base32Decode(value) {
  const text = value.replace(/[\s=]/g, "").toUpperCase();
  if (!text) throw new Error("empty base32");
  let bits = 0;
  let buffer = 0;
  const out = [];
  for (const character of text) {
    const index = BASE32_ALPHABET.indexOf(character);
    if (index < 0) throw new Error("invalid base32");
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >>> bits) & 0xff);
      buffer &= (1 << bits) - 1;
    }
  }
  if (bits > 0 && buffer !== 0) throw new Error("invalid base32 padding");
  return new Uint8Array(out);
}

function cleanField(value) {
  return value.replace(/[\t\r\n]+/g, " ").trim();
}

export function parseOtpauthExport(text) {
  const codes = [];
  let skipped = 0;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (!line.toLowerCase().startsWith("otpauth://")) {
      skipped++;
      continue;
    }

    let url;
    try {
      url = new URL(line);
    } catch {
      skipped++;
      continue;
    }
    if (url.host.toLowerCase() !== "totp") {
      skipped++;
      continue;
    }

    const params = url.searchParams;
    let secret;
    try {
      secret = base32Decode(params.get("secret") || "");
    } catch {
      skipped++;
      continue;
    }
    if (secret.length < 1 || secret.length > 64) {
      skipped++;
      continue;
    }

    const algorithm = (params.get("algorithm") || "SHA1").toUpperCase();
    const alg = algorithm === "SHA1" || algorithm === "SHA-1"
      ? "S"
      : algorithm === "SHA256" || algorithm === "SHA-256"
        ? "2"
        : null;
    if (!alg) {
      skipped++;
      continue;
    }

    const digits = Number(params.get("digits") || "6");
    if (digits !== 6 && digits !== 8) {
      skipped++;
      continue;
    }

    const period = Number(params.get("period") || "30");
    if (period !== 30 && period !== 60) {
      skipped++;
      continue;
    }

    let label;
    try {
      label = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
    } catch {
      skipped++;
      continue;
    }
    let issuer = params.get("issuer") || "";
    let account = label;
    const colon = label.indexOf(":");
    if (colon >= 0) {
      if (!issuer) issuer = label.slice(0, colon);
      account = label.slice(colon + 1);
    }
    issuer = cleanField(issuer);
    account = cleanField(account);
    if (!account) {
      skipped++;
      continue;
    }

    codes.push({ issuer, account, secret, alg, digits, period });
  }

  return { codes, skipped };
}

// Provider splits labels on the first '@', so the account must not contain one.
function accountName(account) {
  const at = account.indexOf("@");
  return at < 0 ? account : account.slice(0, at);
}

function vaultAlgorithm(alg) {
  if (alg === "S") return 1;
  if (alg === "2") return 2;
  throw new Error("unsupported algorithm");
}

// [version, count, [len, algo, digits, period, len_account, "account@issuer", secret]b]b
// Length prefixes count the bytes that follow them.
export function buildInnerVault(codes) {
  if (codes.length > 255) throw new Error("too many codes");
  const out = [1, codes.length];
  for (const code of codes) {
    const labels = textEncoder.encode(`${accountName(code.account)}@${code.issuer}`);
    if (labels.length > 255) throw new Error("account/issuer label too long");
    const length = 4 + labels.length + code.secret.length;
    if (length > 255) throw new Error("code entry too long");
    out.push(
      length,
      vaultAlgorithm(code.alg),
      code.digits,
      code.period,
      labels.length,
      ...labels,
      ...code.secret,
    );
  }
  return Uint8Array.from(out);
}
