
const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";
const ORDER_ID_RE = /^[A-Za-z0-9_-]{3,48}$/;
const ALLOWED_STATUSES = new Set(["new", "confirmed", "prep", "ready", "done"]);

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
    return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültige Anfrage." }) };
  }

  if (!verifyPin(payload.pin, adminPin)) {
    return { statusCode: 401, headers, body: JSON.stringify({ error: "Nicht autorisiert (falsche PIN)." }) };
  }

  const action = String(payload.action || "list").toLowerCase();

  try {
    const token = await getFirebaseAccessToken();

    if (action === "list") {
      const res = await fetch(`${DB_URL}/orders.json?access_token=${encodeURIComponent(token)}`, { cache: "no-store" });
      if (!res.ok) {
        return { statusCode: res.status || 500, headers, body: JSON.stringify({ error: "Bestellungen konnten nicht geladen werden." }) };
      }
      const rawData = await res.json();
      const rawArr = Array.isArray(rawData)
        ? rawData
        : (rawData && typeof rawData === "object" ? Object.values(rawData) : []);

      const orders = rawArr
        .filter((o) => o && typeof o === "object" && o.id)
        .map((o) => {
          const clean = { ...o };
          delete clean.statusToken;
          return clean;
        })
        .sort((a, b) => {
          const ta = Date.parse(a.createdAt || a.confirmedAt || "") || 0;
          const tb = Date.parse(b.createdAt || b.confirmedAt || "") || 0;
          return tb - ta;
        });

      return { statusCode: 200, headers, body: JSON.stringify({ ok: true, orders }) };
    }

    if (action === "update") {
      const orderId = String(payload.orderId || "").trim();
      const status = String(payload.status || "").trim();
      if (!ORDER_ID_RE.test(orderId)) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültige Bestellnummer." }) };
      }
      if (!ALLOWED_STATUSES.has(status)) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültiger Status." }) };
      }

      const targetUrl = `${DB_URL}/orders/${encodeURIComponent(orderId)}.json?access_token=${encodeURIComponent(token)}`;
      const checkRes = await fetch(targetUrl, { cache: "no-store" });
      if (!checkRes.ok) {
        return { statusCode: checkRes.status || 500, headers, body: JSON.stringify({ error: "Bestellung konnte nicht geprüft werden." }) };
      }
      const existing = await checkRes.json();
      if (!existing || typeof existing !== "object") {
        return { statusCode: 404, headers, body: JSON.stringify({ error: "Bestellung nicht gefunden." }) };
      }

      const patchRes = await fetch(targetUrl, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status,
          hasUnreadGuestReply: false,
          updatedAt: new Date().toISOString()
        })
      });
      if (!patchRes.ok) {
        return { statusCode: patchRes.status || 500, headers, body: JSON.stringify({ error: "Status konnte nicht gespeichert werden." }) };
      }
      return { statusCode: 200, headers, body: JSON.stringify({ ok: true, orderId, status }) };
    }

    if (action === "delete") {
      const orderId = String(payload.orderId || "").trim();
      if (!ORDER_ID_RE.test(orderId)) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültige Bestellnummer." }) };
      }
      const targetUrl = `${DB_URL}/orders/${encodeURIComponent(orderId)}.json?access_token=${encodeURIComponent(token)}`;
      const delRes = await fetch(targetUrl, { method: "DELETE" });
      if (!delRes.ok) {
        return { statusCode: delRes.status || 500, headers, body: JSON.stringify({ error: "Bestellung konnte nicht gelöscht werden." }) };
      }
      return { statusCode: 200, headers, body: JSON.stringify({ ok: true, deleted: orderId }) };
    }

    return { statusCode: 400, headers, body: JSON.stringify({ error: "Unbekannte Aktion." }) };
  } catch (err) {
    return { statusCode: 500, headers, body: JSON.stringify({ error: err.message || "Serverfehler." }) };
  }
};
