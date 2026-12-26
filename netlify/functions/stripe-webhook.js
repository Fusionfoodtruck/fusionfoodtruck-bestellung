
const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";
const ORDER_ID_RE = /^[A-Za-z0-9_-]{3,48}$/;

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

function verifyStripeSignature(rawBody, sigHeader, secret) {
  if (!sigHeader || !secret) return false;
  let timestamp = "";
  const signatures = [];

  for (const part of String(sigHeader).split(",")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key === "t" && !timestamp) timestamp = val;
    if (key === "v1" && /^[0-9a-f]{64}$/i.test(val)) signatures.push(val);
  }

  if (!timestamp || !signatures.length) return false;
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > 300) {
    return false;
  }

  const expectedHex = crypto
    .createHmac("sha256", secret)
    .update(`${timestamp}.${rawBody}`, "utf8")
    .digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");

  return signatures.some((sig) => {
    const sigBuf = Buffer.from(sig, "hex");
    return sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(expectedBuf, sigBuf);
  });
}

function jsonResp(statusCode, obj) {
  return {
    statusCode,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    body: JSON.stringify(obj)
  };
}

exports.handler = async function (event) {
  if (event.httpMethod !== "POST") {
    return jsonResp(405, { error: "Method not allowed" });
  }

  const webhookSecret = (process.env.STRIPE_WEBHOOK_SECRET || "").trim();
  if (!webhookSecret) {
    return jsonResp(500, { error: "STRIPE_WEBHOOK_SECRET fehlt in Netlify." });
  }

  const rawBody = event.isBase64Encoded
    ? Buffer.from(event.body || "", "base64").toString("utf8")
    : String(event.body || "");

  const headers = event.headers || {};
  const sigHeader = headers["stripe-signature"] || headers["Stripe-Signature"] || "";

  if (!verifyStripeSignature(rawBody, sigHeader, webhookSecret)) {
    return jsonResp(400, { error: "Ungültige Webhook-Signatur." });
  }

  let stripeEvent;
  try {
    stripeEvent = JSON.parse(rawBody);
  } catch (e) {
    return jsonResp(400, { error: "Ungültiges JSON." });
  }

  const eventType = stripeEvent && stripeEvent.type;
  if (eventType !== "checkout.session.completed" && eventType !== "checkout.session.async_payment_succeeded") {
    return jsonResp(200, { received: true, ignored: eventType || "unknown" });
  }

  const session = stripeEvent.data && stripeEvent.data.object;
  if (!session || session.payment_status !== "paid") {
    return jsonResp(200, { received: true, waitingForPayment: true });
  }

  const meta = session.metadata || {};
  const rawOrderId = String(meta.orderId || session.client_reference_id || "").trim();
  if (!ORDER_ID_RE.test(rawOrderId)) {
    return jsonResp(200, { received: true, skipped: "no-valid-orderId" });
  }

  try {
    const token = await getFirebaseAccessToken();
    const orderUrl = `${DB_URL}/orders/${encodeURIComponent(rawOrderId)}.json?access_token=${encodeURIComponent(token)}`;
    const pendingUrl = `${DB_URL}/pendingOrders/${encodeURIComponent(rawOrderId)}.json?access_token=${encodeURIComponent(token)}`;

    const existingRes = await fetch(orderUrl, {
      cache: "no-store",
      headers: { "X-Firebase-ETag": "true" }
    });
    if (!existingRes.ok) {
      return jsonResp(500, { error: "Firebase-Prüfung fehlgeschlagen." });
    }
    const existingData = await existingRes.json();
    if (existingData && typeof existingData === "object") {
      return jsonResp(200, { received: true, duplicate: true, orderId: rawOrderId });
    }
    const orderEtag = existingRes.headers.get("etag");

    let pending = null;
    try {
      const pendingRes = await fetch(pendingUrl, { cache: "no-store" });
      if (pendingRes.ok) {
        const parsedPending = await pendingRes.json();
        if (parsedPending && typeof parsedPending === "object") pending = parsedPending;
      }
    } catch (e) {}

    const amountEur = typeof session.amount_total === "number"
      ? Math.round(session.amount_total) / 100
      : 0;

    let confirmedOrder;
    if (pending) {
      confirmedOrder = {
        ...pending,
        id: rawOrderId,
        paidOnline: true,
        stripeSessionId: session.id,
        total: amountEur > 0 ? amountEur : Number(pending.total || 0),
        status: "new",
        statusToken: pending.statusToken || crypto.randomBytes(16).toString("hex"),
        createdAt: pending.createdAt || new Date().toISOString(),
        confirmedAt: new Date().toISOString(),
        confirmedVia: "webhook"
      };
    } else {
      confirmedOrder = {
        id: rawOrderId,
        truck: String(meta.truck || "Truck 1"),
        location: String(meta.location || ""),
        slot: String(meta.slot || ""),
        isCmt: meta.isCmt === "true",
        fulfillmentType: meta.fulfillmentType === "delivery" ? "delivery" : "pickup",
        deliveryHall: String(meta.deliveryHall || ""),
        deliveryGate: String(meta.deliveryGate || ""),
        deliveryFee: 0,
        customerName: String(meta.customerName || "Online-Kunde"),
        customerPhone: String(meta.customerPhone || ""),
        paymentMethod: "Stripe Checkout",
        paidOnline: true,
        stripeSessionId: session.id,
        status: "new",
        statusToken: crypto.randomBytes(16).toString("hex"),
        items: [{
          name: "Online-Bestellung (Entwurf fehlte – Details in Stripe prüfen)",
          quantity: 1,
          unitPrice: amountEur,
          removed: [],
          extras: []
        }],
        total: amountEur,
        needsManualCheck: true,
        createdAt: new Date().toISOString(),
        confirmedAt: new Date().toISOString(),
        confirmedVia: "webhook-fallback"
      };
    }

    const putHeaders = { "Content-Type": "application/json" };
    if (orderEtag) putHeaders["If-Match"] = orderEtag;

    const saveRes = await fetch(orderUrl, {
      method: "PUT",
      headers: putHeaders,
      body: JSON.stringify(confirmedOrder)
    });

    if (saveRes.status === 412) {
      return jsonResp(200, { received: true, duplicate: true, orderId: rawOrderId });
    }
    if (!saveRes.ok) {
      return jsonResp(500, { error: "Bestellung konnte nicht gespeichert werden." });
    }

    // Pending-Entwurf aufräumen (Fehler hier blockiert nicht)
    try {
      await fetch(pendingUrl, { method: "DELETE" });
    } catch (e) {}

    return jsonResp(200, { received: true, saved: rawOrderId });
  } catch (err) {
    return jsonResp(500, { error: err.message || "Webhook-Serverfehler." });
  }
};
