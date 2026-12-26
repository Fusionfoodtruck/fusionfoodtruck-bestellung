
const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";
const ORDER_ID_RE = /^[A-Za-z0-9_-]{3,48}$/;
const TOKEN_RE = /^[0-9a-f]{16,64}$/i;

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
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  };
}

function verifyToken(inputToken, storedToken) {
  if (!inputToken || !storedToken) return false;
  const a = crypto.createHash("sha256").update(String(inputToken).toLowerCase(), "utf8").digest();
  const b = crypto.createHash("sha256").update(String(storedToken).toLowerCase(), "utf8").digest();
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

  // GET ?truck=Truck%201 -> nur aggregierte Slot-Zahlen (keine Kundendaten)
  if (event.httpMethod === "GET") {
    const qs = event.queryStringParameters || {};
    const truck = String(qs.truck || "").trim();
    if (truck !== "Truck 1" && truck !== "Truck 2") {
      return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültiger Truck." }) };
    }

    try {
      const fbToken = await getFirebaseAccessToken();
      const res = await fetch(`${DB_URL}/orders.json?access_token=${encodeURIComponent(fbToken)}`, { cache: "no-store" });
      if (!res.ok) {
        return { statusCode: 500, headers, body: JSON.stringify({ error: "Auslastung konnte nicht geladen werden." }) };
      }
      const rawData = await res.json();
      const rawArr = Array.isArray(rawData)
        ? rawData
        : (rawData && typeof rawData === "object" ? Object.values(rawData) : []);

      const counts = {};
      for (const o of rawArr) {
        if (!o || typeof o !== "object") continue;
        if (o.truck === truck && o.status !== "done" && o.slot) {
          const s = String(o.slot);
          counts[s] = (counts[s] || 0) + 1;
        }
      }

      return { statusCode: 200, headers, body: JSON.stringify({ ok: true, truck, counts }) };
    } catch (err) {
      return { statusCode: 500, headers, body: JSON.stringify({ error: err.message || "Serverfehler." }) };
    }
  }

  // POST { id, token } -> Live-Status für den eigenen Gast (ohne Name/Handy/Warenkorb)
  if (event.httpMethod === "POST") {
    let payload;
    try {
      payload = JSON.parse(event.body || "{}");
    } catch (e) {
      return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültige Anfrage." }) };
    }

    const orderId = String(payload.id || "").trim();
    const guestToken = String(payload.token || "").trim();
    if (!ORDER_ID_RE.test(orderId) || !TOKEN_RE.test(guestToken)) {
      return { statusCode: 400, headers, body: JSON.stringify({ error: "Ungültige Bestelldaten." }) };
    }

    try {
      const fbToken = await getFirebaseAccessToken();
      const res = await fetch(
        `${DB_URL}/orders/${encodeURIComponent(orderId)}.json?access_token=${encodeURIComponent(fbToken)}`,
        { cache: "no-store" }
      );
      if (!res.ok) {
        return { statusCode: 500, headers, body: JSON.stringify({ error: "Status konnte nicht geladen werden." }) };
      }
      const order = await res.json();
      if (!order || typeof order !== "object" || !verifyToken(guestToken, order.statusToken)) {
        return { statusCode: 404, headers, body: JSON.stringify({ error: "Bestellung nicht gefunden." }) };
      }

      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({
          ok: true,
          order: {
            id: order.id,
            status: order.status || "new",
            slot: order.slot || "",
            location: order.location || "",
            truck: order.truck || "",
            isCmt: Boolean(order.isCmt),
            fulfillmentType: order.fulfillmentType || "pickup",
            deliveryHall: order.fulfillmentType === "delivery" ? (order.deliveryHall || "") : "",
            deliveryGate: order.fulfillmentType === "delivery" ? (order.deliveryGate || "") : ""
          }
        })
      };
    } catch (err) {
      return { statusCode: 500, headers, body: JSON.stringify({ error: err.message || "Serverfehler." }) };
    }
  }

  return { statusCode: 405, headers, body: JSON.stringify({ error: "Method not allowed" }) };
};
