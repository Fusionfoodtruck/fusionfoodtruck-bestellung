const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";

const ALLOWED_STATE_KEYS = new Set([
  "paused",
  "pausedByTruck",
  "appDisabled",
  "appDisabledMessage",
  "slotLimit",
  "logoDataUrl",
  "features",
  "schedule",
  "cmtMode",
  "menu",
  "specialUpdatedAt"
]);

function getAllowedOrigin(event) {
  const reqOrigin = String((event.headers && (event.headers.origin || event.headers.Origin)) || "").replace(/\/$/, "");
  const defaults = [
    "https://fusionfoodtruck-bestellung.netlify.app",
    process.env.URL,
    process.env.DEPLOY_PRIME_URL
  ]
    .concat(String(process.env.ALLOWED_ORIGIN || "").split(","))
    .map((s) => String(s || "").trim().replace(/\/$/, ""))
    .filter(Boolean);

  if (reqOrigin && defaults.includes(reqOrigin)) return reqOrigin;
  return "https://fusionfoodtruck-bestellung.netlify.app";
}

function makeHeaders(event) {
  return {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": getAllowedOrigin(event),
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "POST, OPTIONS"
  };
}

function verifyPin(inputPin, adminPin) {
  const a = crypto.createHash("sha256").update(String(inputPin || "").trim(), "utf8").digest();
  const b = crypto.createHash("sha256").update(String(adminPin || "").trim(), "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

async function getFirebaseAccessToken() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error("FIREBASE_SERVICE_ACCOUNT fehlt in Netlify.");
  const sa = JSON.parse(raw);
  const privateKey = String(sa.private_key || "").replace(/\\n/g, "\n");
  const now = Math.floor(Date.now() / 1000);

  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const claim = Buffer.from(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
    aud: "https://oauth2.googleapis.com/token",
    exp: now + 3600,
    iat: now
  })).toString("base64url");

  const signInput = `${header}.${claim}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signInput);
  const signature = signer.sign(privateKey, "base64url");

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${signInput}.${signature}`
    }).toString()
  });

  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || !tokenData.access_token) {
    throw new Error("Firebase-Token konnte nicht erzeugt werden.");
  }
  return tokenData.access_token;
}

exports.handler = async function (event) {
  const headers = makeHeaders(event);

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers, body: "" };
  }
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, headers, body: JSON.stringify({ error: "Method not allowed" }) };
  }

  const adminPin = (process.env.ADMIN_PIN || "").trim();
  if (!adminPin) {
    return { statusCode: 500, headers, body: JSON.stringify({ error: "ADMIN_PIN fehlt in Netlify." }) };
  }

  let payload;
  try {
    payload = JSON.parse(event.body || "{}");
  } catch (e) {
    return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültige Daten." }) };
  }

  if (!verifyPin(payload.pin, adminPin)) {
    return { statusCode: 401, headers, body: JSON.stringify({ error: "Nicht autorisiert (falsche PIN)." }) };
  }

  if (!isPlainObject(payload.state)) {
    return { statusCode: 400, headers, body: JSON.stringify({ error: "Kein gültiger State übergeben." }) };
  }

  const cleanState = {};
  for (const key of Object.keys(payload.state)) {
    if (!ALLOWED_STATE_KEYS.has(key)) continue;
    const val = payload.state[key];
    if (key === "paused" || key === "appDisabled") {
      cleanState[key] = Boolean(val);
    } else if (key === "appDisabledMessage" || key === "logoDataUrl") {
      if (typeof val === "string") cleanState[key] = val;
    } else if (key === "slotLimit") {
      const n = parseInt(val, 10);
      if (Number.isFinite(n) && n >= 1 && n <= 50) cleanState[key] = n;
    } else if (key === "specialUpdatedAt") {
      const ts = Number(val);
      if (Number.isFinite(ts) && ts > 0) cleanState[key] = ts;
    } else if (key === "menu") {
      if (Array.isArray(val)) cleanState[key] = val;
    } else if (isPlainObject(val)) {
      if (key === "cmtMode") {
        cleanState[key] = { ...val, truck: "Truck 2" };
      } else {
        cleanState[key] = val;
      }
    }
  }

  if (!Object.keys(cleanState).length) {
    return { statusCode: 400, headers, body: JSON.stringify({ error: "Keine gültigen Einstellungsfelder übergeben." }) };
  }

  try {
    const token = await getFirebaseAccessToken();
    const res = await fetch(`${DB_URL}/appState.json?access_token=${encodeURIComponent(token)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(cleanState)
    });

    if (!res.ok) {
      return {
        statusCode: res.status || 500,
        headers,
        body: JSON.stringify({ error: "Firebase-Speichern fehlgeschlagen." })
      };
    }

    return {
      statusCode: 200,
      headers,
      body: JSON.stringify({ ok: true })
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers,
      body: JSON.stringify({ error: "Serverfehler beim Speichern." })
    };
  }
};
