import {
  b64uEncode,
  b64uDecode,
  buildInnerVault,
  concatBytes,
  bytesToB64,
  watchId,
} from "./protocol.mjs";
import { DEFAULT_API_ORIGIN, loginAndFetchCodes } from "./ente.mjs";

const statusLine = document.getElementById("status");
const pairIdLine = document.getElementById("pair-id");
const pairCodeForm = document.getElementById("pair-code-form");
const pairCodeInput = document.getElementById("pair-code");
const form = document.getElementById("form");
const serverInput = document.getElementById("server");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const codeGroup = document.getElementById("code-group");
const codeLabel = document.getElementById("code-label");
const codeInput = document.getElementById("code");
const loginButton = document.getElementById("login");

const state = { id: null, watchPub: null };
let pendingCode = null;
let loginInFlight = false;

function formatId(id) {
  return `${id.slice(0, 4)} ${id.slice(4, 8)}`;
}

function setStatus(message, isError = false) {
  statusLine.textContent = message;
  statusLine.className = isError ? "error" : "";
}

function setBusy(busy) {
  loginButton.disabled = busy;
}

function askCode(kind) {
  return new Promise((resolve) => {
    pendingCode = resolve;
    codeLabel.textContent =
      kind === "email" ? "Email verification code" : "Authenticator code";
    codeInput.value = "";
    codeGroup.hidden = false;
    codeInput.focus();
    setStatus(
      kind === "email"
        ? "Enter the code sent to your email."
        : "Enter the code from your Ente Auth app.",
    );
    setBusy(false);
  });
}

async function loadPair() {
  const match = /^#([A-Za-z0-9_-]{8})$/.exec(location.hash);
  if (!match) {
    setStatus("Enter the 8-character code shown on the watch.");
    pairCodeForm.hidden = false;
    pairCodeInput.focus();
    return;
  }
  pairCodeForm.hidden = true;
  const id = match[1];
  if (!globalThis.crypto?.subtle) {
    setStatus("WebCrypto is unavailable. Use HTTPS or localhost.", true);
    return;
  }
  state.id = id;
  pairIdLine.textContent = `Sync id: ${formatId(id)}`;

  try {
    const response = await fetch(`/api/pair/${id}`, { cache: "no-store" });
    if (response.status === 410) throw new Error("This sync expired. Start again on the watch.");
    if (response.status === 404) throw new Error("Sync not found. Start again on the watch.");
    if (!response.ok) throw new Error(`Sync lookup failed (${response.status}).`);
    const data = await response.json();
    const watchPub = b64uDecode(data.watchPub);
    if (watchPub.length !== 64) throw new Error("The watch sent an invalid public key.");

    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", watchPub));
    if (watchId(digest) !== id) {
      throw new Error("The sync id does not match the watch public key.");
    }

    state.watchPub = data.watchPub;
    form.hidden = false;
    setStatus("Log in to Ente. The watch will ask for a PIN.");
  } catch (error) {
    setStatus(error.message, true);
  }
}

async function deriveKeys(watchPub, pageKeyPair, iv) {
  const watchRaw = b64uDecode(watchPub);
  if (watchRaw.length !== 64) throw new Error("Invalid watch public key.");

  const uncompressed = new Uint8Array(65);
  uncompressed[0] = 0x04;
  for (let i = 0; i < 32; i++) {
    uncompressed[1 + i] = watchRaw[31 - i];
    uncompressed[33 + i] = watchRaw[63 - i];
  }
  const watchKey = await crypto.subtle.importKey(
    "raw",
    uncompressed,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const sharedBE = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: watchKey },
    pageKeyPair.privateKey,
    256,
  ));
  const shared = sharedBE.slice().reverse();
  const hkdfKey = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const keys = new Uint8Array(await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: iv,
      info: new Uint8Array(0),
    },
    hkdfKey,
    512,
  ));
  return { aesKey: keys.slice(0, 32), macKey: keys.slice(32, 64) };
}

function pagePublicKey(raw) {
  if (raw.length !== 65 || raw[0] !== 0x04) throw new Error("Unexpected public key format.");
  const watchLayout = new Uint8Array(64);
  for (let i = 0; i < 32; i++) {
    watchLayout[i] = raw[32 - i];
    watchLayout[32 + i] = raw[64 - i];
  }
  return watchLayout;
}

async function sendCodes(codes, skipped) {
  if (!state.watchPub || !state.id) return;

  const plaintext = buildInnerVault(codes);
  const pageKeyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const pagePubBytes = pagePublicKey(
    new Uint8Array(await crypto.subtle.exportKey("raw", pageKeyPair.publicKey)),
  );
  const pagePub = b64uEncode(pagePubBytes);
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const keys = await deriveKeys(state.watchPub, pageKeyPair, iv);

  let ciphertext;
  try {
    const aes = await crypto.subtle.importKey(
      "raw",
      keys.aesKey,
      { name: "AES-CBC" },
      false,
      ["encrypt"],
    );
    ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-CBC", iv },
      aes,
      plaintext,
    ));
  } finally {
    plaintext.fill(0);
  }

  const hmac = await crypto.subtle.importKey(
    "raw",
    keys.macKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const transcript = concatBytes(
    b64uDecode(state.watchPub),
    pagePubBytes,
    iv,
    ciphertext,
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, transcript));

  const response = await fetch(`/api/sync/${state.id}`, {
    method: "POST",
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      pagePub,
      envelope: {
        v: 1,
        iv: bytesToB64(iv),
        ct: bytesToB64(ciphertext),
        mac: bytesToB64(mac),
      },
    }),
  });
  if (!response.ok) {
    let detail = "";
    try {
      detail = (await response.json()).detail || "";
    } catch {
      // non-JSON error body
    }
    throw new Error(`Sending failed (${response.status}${detail ? `: ${detail}` : ""}).`);
  }

  form.hidden = true;
  setStatus(
    `Sent ${codes.length} code${codes.length === 1 ? "" : "s"}` +
      `${skipped ? `, skipped ${skipped}` : ""}. Enter the PIN on the watch.`,
  );
}

function submitPendingCode() {
  const resolve = pendingCode;
  pendingCode = null;
  const value = codeInput.value.trim();
  codeInput.value = "";
  codeGroup.hidden = true;
  setBusy(true);
  resolve(value);
}

async function handleSubmit() {
  if (pendingCode) {
    submitPendingCode();
    return;
  }

  if (loginInFlight || !state.watchPub || !state.id) return;
  const baseURL = serverInput.value.trim() || DEFAULT_API_ORIGIN;
  const email = emailInput.value.trim();
  const password = passwordInput.value;
  if (!email || !password) {
    setStatus("Enter your Ente email and password.", true);
    return;
  }

  loginInFlight = true;
  setBusy(true);
  try {
    try {
      localStorage.setItem("ente-api-origin", baseURL);
    } catch {
      // ignore storage failures, the login below still validates the URL
    }
    if (!globalThis.sodium) throw new Error("The crypto library failed to load.");
    await globalThis.sodium.ready;
    const { codes, skipped } = await loginAndFetchCodes({
      sodium: globalThis.sodium,
      baseURL,
      email,
      password,
      onNeedCode: askCode,
      onStatus: (message) => setStatus(message),
    });
    passwordInput.value = "";
    try {
      if (!codes.length) {
        setStatus("This Ente account has no supported TOTP codes.");
        return;
      }
      await sendCodes(codes, skipped);
    } finally {
      for (const code of codes) code.secret.fill(0);
    }
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    loginInFlight = false;
    passwordInput.value = "";
    setBusy(false);
  }
}

pairCodeInput.addEventListener("input", () => {
  const raw = pairCodeInput.value.toUpperCase().replace(/[^A-Z2-7]/g, "").slice(0, 8);
  pairCodeInput.value = raw.length > 4 ? formatId(raw) : raw;
});

pairCodeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const id = pairCodeInput.value.toUpperCase().replace(/\s+/g, "");
  if (!/^[A-Z2-7]{8}$/.test(id)) {
    setStatus("Enter the 8-character code shown on the watch.", true);
    return;
  }
  location.hash = `#${id}`;
  loadPair();
});

loginButton.addEventListener("click", handleSubmit);
form.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    handleSubmit();
  }
});

serverInput.value =
  (() => {
    try {
      return localStorage.getItem("ente-api-origin") || DEFAULT_API_ORIGIN;
    } catch {
      return DEFAULT_API_ORIGIN;
    }
  })();

loadPair();
