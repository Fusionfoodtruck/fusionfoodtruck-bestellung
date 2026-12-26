const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";
const ORDER_ID_RE = /^[A-Za-z0-9_-]{3,48}$/;
const TOKEN_RE = /^[0-9a-f]{16,64}$/i;
const VALID_STATUSES = new Set(["new", "confirmed", "prep", "ready", "done"]);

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

function jsonResp(statusCode, headers, obj) {
  return { statusCode, headers, body: JSON.stringify(obj) };
}

function timingSafeEqualStr(aStr, bStr, caseInsensitive = false) {
  if (!aStr || !bStr) return false;
  const s1 = caseInsensitive ? String(aStr).toLowerCase() : String(aStr);
  const s2 = caseInsensitive ? String(bStr).toLowerCase() : String(bStr);
  const a = crypto.createHash("sha256").update(s1, "utf8").digest();
  const b = crypto.createHash("sha256").update(s2, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

function verifyPin(inputPin) {
  const expected = String(process.env.ADMIN_PIN || "").trim();
  if (!expected) return { ok: false, status: 500, error: "ADMIN_PIN fehlt in Netlify." };
  const valid = timingSafeEqualStr(String(inputPin || "").trim(), expected, false);
  if (!valid) return { ok: false, status: 401, error: "Ungültige Team-PIN." };
  return { ok: true };
}

function verifyToken(inputToken, storedToken) {
  return timingSafeEqualStr(inputToken, storedToken, true);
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

async function computeSlotsByTruck(fbToken) {
  const res = await fetch(`${DB_URL}/orders.json?access_token=${encodeURIComponent(fbToken)}`, { cache: "no-store" });
  if (!res.ok) throw new Error("Auslastung konnte nicht geladen werden.");
  const rawData = await res.json();
  const rawArr = Array.isArray(rawData)
    ? rawData
    : (rawData && typeof rawData === "object" ? Object.values(rawData) : []);

  const slotsByTruck = { "Truck 1": {}, "Truck 2": {} };
  for (const o of rawArr) {
    if (!o || typeof o !== "object") continue;
    if ((o.truck === "Truck 1" || o.truck === "Truck 2") && o.status !== "done" && o.slot) {
      const s = String(o.slot);
      slotsByTruck[o.truck][s] = (slotsByTruck[o.truck][s] || 0) + 1;
    }
  }
  return slotsByTruck;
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
      return jsonResp(400, headers, { error: "Ungültiger Truck." });
    }
    try {
      const fbToken = await getFirebaseAccessToken();
      const slotsByTruck = await computeSlotsByTruck(fbToken);
      return jsonResp(200, headers, { ok: true, truck, counts: slotsByTruck[truck] || {} });
    } catch (err) {
      return jsonResp(500, headers, { error: err.message || "Serverfehler." });
    }
  }

  if (event.httpMethod === "POST") {
    let payload;
    try {
      payload = JSON.parse(event.body || "{}");
    } catch (e) {
      return jsonResp(400, headers, { error: "Ungültige Anfrage." });
    }

    // 1) Öffentliche Slot-Auslastung für beide Trucks (ohne Kundendaten)
    if (payload.action === "slots") {
      try {
        const fbToken = await getFirebaseAccessToken();
        const slotsByTruck = await computeSlotsByTruck(fbToken);
        return jsonResp(200, headers, { ok: true, slotsByTruck });
      } catch (err) {
        return jsonResp(500, headers, { error: err.message || "Auslastung konnte nicht geladen werden." });
      }
    }

    // 2) Team-Aktionen im Leitstand (Status ändern oder Bestellung löschen) -> erfordert ADMIN_PIN
    if (payload.pin !== undefined) {
      const pinCheck = verifyPin(payload.pin);
      if (!pinCheck.ok) {
        return jsonResp(pinCheck.status, headers, { error: pinCheck.error });
      }

      const orderId = String(payload.orderId || payload.id || "").trim();
      if (!ORDER_ID_RE.test(orderId)) {
        return jsonResp(400, headers, { error: "Ungültige Bestellnummer." });
      }

      try {
        const fbToken = await getFirebaseAccessToken();
        const orderUrl = `${DB_URL}/orders/${encodeURIComponent(orderId)}.json?access_token=${encodeURIComponent(fbToken)}`;

        if (payload.action === "delete") {
          const delRes = await fetch(orderUrl, { method: "DELETE" });
          if (!delRes.ok) {
            return jsonResp(500, headers, { error: "Bestellung konnte nicht gelöscht werden." });
          }
          return jsonResp(200, headers, { ok: true, deleted: true, orderId });
        }

        const nextStatus = String(payload.status || "").trim();
        if (!VALID_STATUSES.has(nextStatus)) {
          return jsonResp(400, headers, { error: "Ungültiger Bestellstatus." });
        }

        const patchRes = await fetch(orderUrl, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            status: nextStatus,
            hasUnreadGuestReply: false,
            updatedAt: new Date().toISOString()
          })
        });
        if (!patchRes.ok) {
          return jsonResp(500, headers, { error: "Status konnte nicht in Firebase gespeichert werden." });
        }

        return jsonResp(200, headers, { ok: true, orderId, status: nextStatus });
      } catch (err) {
        return jsonResp(500, headers, { error: err.message || "Serverfehler." });
      }
    }

    // 3) Gast-Live-Status: POST { orderId, trackingToken } oder { id, token }
    const orderId = String(payload.orderId || payload.id || "").trim();
    const guestToken = String(payload.trackingToken || payload.token || "").trim();
    if (!ORDER_ID_RE.test(orderId) || !TOKEN_RE.test(guestToken)) {
      return jsonResp(400, headers, { error: "Ungültige Bestelldaten." });
    }

    try {
      const fbToken = await getFirebaseAccessToken();
      const res = await fetch(
        `${DB_URL}/orders/${encodeURIComponent(orderId)}.json?access_token=${encodeURIComponent(fbToken)}`,
        { cache: "no-store" }
      );
      if (!res.ok) {
        return jsonResp(500, headers, { error: "Status konnte nicht geladen werden." });
      }
      const order = await res.json();
      const tokenMatches = order && typeof order === "object" && (
        verifyToken(guestToken, order.statusToken) ||
        verifyToken(guestToken, order.trackingToken)
      );
      if (!tokenMatches) {
        return jsonResp(404, headers, { found: false, error: "Bestellung nicht gefunden." });
      }

      return jsonResp(200, headers, {
        ok: true,
        found: true,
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
      });
    } catch (err) {
      return jsonResp(500, headers, { error: err.message || "Serverfehler." });
    }
  }

  return jsonResp(405, headers, { error: "Method not allowed" });
};
