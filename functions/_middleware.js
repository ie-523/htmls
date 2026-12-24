
const COOKIE_NAME = "site_session";
const SESSION_SECONDS = 30 * 24 * 60 * 60;

const encoder = new TextEncoder();

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid token");
  }

  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);

  return Uint8Array.from(
    atob(padded),
    char => char.charCodeAt(0)
  );
}

async function getKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSession(secret) {
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const nonce = new Uint8Array(16);

  crypto.getRandomValues(nonce);

  const payload = `${expires}.${base64url(nonce)}`;
  const key = await getKey(secret);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(payload)
  );

  return `${payload}.${base64url(signature)}`;
}

async function verifySession(token, secret) {
  try {
    const parts = token.split(".");

    if (parts.length !== 3) return false;

    const [expiresText, nonce, signature] = parts;

    if (!/^\d+$/.test(expiresText)) return false;

    const expires = Number(expiresText);

    if (
      !Number.isSafeInteger(expires) ||
      expires <= Math.floor(Date.now() / 1000)
    ) {
      return false;
    }

    const nonceBytes = fromBase64url(nonce);
    const signatureBytes = fromBase64url(signature);

    if (nonceBytes.length !== 16 || signatureBytes.length !== 32) {
      return false;
    }

    const key = await getKey(secret);

    return await crypto.subtle.verify(
      "HMAC",
      key,
      signatureBytes,
      encoder.encode(`${expiresText}.${nonce}`)
    );
  } catch {
    return false;
  }
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  for (const item of cookies.split(";")) {
    const separator = item.indexOf("=");

    if (separator < 0) continue;

    const key = item.slice(0, separator).trim();

    if (key === name) {
      return item.slice(separator + 1).trim();
    }
  }

  return null;
}

async function verifyPassword(input, expected) {
  const inputHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(input))
  );

  const expectedHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(expected))
  );

  let difference = 0;

  for (let i = 0; i < inputHash.length; i++) {
    difference |= inputHash[i] ^ expectedHash[i];
  }

  return difference === 0;
}

function loginPage(action, error = false) {
  return new Response(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>ログイン</title>

  <style>
    * { box-sizing: border-box; }

    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      background: #f3f4f6;
      font-family: sans-serif;
    }

    form {
      width: min(90%, 360px);
      padding: 32px;
      background: white;
      border-radius: 12px;
      box-shadow: 0 4px 20px #0001;
    }

    h2 { margin-top: 0; }

    input, button {
      width: 100%;
      padding: 12px;
      margin-top: 16px;
      border-radius: 6px;
      font-size: 16px;
    }

    input { border: 1px solid #ccc; }

    button {
      border: 0;
      background: #2563eb;
      color: white;
      cursor: pointer;
    }

    .error { color: #dc2626; }
  </style>
</head>

<body>
  <form method="POST" action="${escapeHtml(action)}">
    <h2>ログイン</h2>

    ${error ? '<p class="error">パスワードが違います。</p>' : ""}

    <input
      type="password"
      name="password"
      placeholder="共通パスワード"
      autocomplete="current-password"
      required
      autofocus
    >

    <button type="submit">ログイン</button>
  </form>
</body>
</html>`, {
    status: 401,
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/" || path === "/index.html") {
    return context.next();
  }

  if (!env.SITE_PASSWORD || !env.SESSION_SECRET) {
    return new Response("Authentication configuration error", {
      status: 503,
      headers: { "Cache-Control": "no-store" }
    });
  }

  const token = getCookie(request, COOKIE_NAME);

  if (token && await verifySession(token, env.SESSION_SECRET)) {
    const response = await context.next();

    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "private, no-store");

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }

  if (request.method !== "POST") {
    return loginPage(path + url.search);
  }

  const origin = request.headers.get("Origin");

  if (origin && origin !== url.origin) {
    return new Response("Forbidden", { status: 403 });
  }

  let form;

  try {
    const contentType = request.headers.get("Content-Type") || "";

    if (!contentType.includes("application/x-www-form-urlencoded") &&
        !contentType.includes("multipart/form-data")) {
      return loginPage(path + url.search, true);
    }

    form = await request.formData();
  } catch {
    return loginPage(path + url.search, true);
  }

  const password = form.get("password");

  if (
    typeof password !== "string" ||
    password.length === 0 ||
    !await verifyPassword(password, env.SITE_PASSWORD)
  ) {
    return loginPage(path + url.search, true);
  }

  const session = await createSession(env.SESSION_SECRET);

  return new Response(null, {
    status: 303,
    headers: {
      "Location": path + url.search,
      "Set-Cookie":
        `${COOKIE_NAME}=${session}; Max-Age=${SESSION_SECONDS}; Path=/; HttpOnly; Secure; SameSite=Lax`,
      "Cache-Control": "no-store"
    }
  });
}
