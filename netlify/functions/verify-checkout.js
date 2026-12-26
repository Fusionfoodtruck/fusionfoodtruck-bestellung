
const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";
const ORDER_ID_RE = /^[A-Za-z0-9_-]{3,48}$/;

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

function jsonResp(statusCode, headers, obj) {
  return { statusCode, headers, body: JSON.stringify(obj) };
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

function buildPublicSummary(order) {
  return {
    id: order.id,
    truck: order.truck || "",
    location: order.location || "",
    slot: order.slot || "",
    status: order.status || "new",
    isCmt: Boolean(order.isCmt),
    fulfillmentType: order.fulfillmentType || "pickup",
    deliveryHall: order.fulfillmentType === "delivery" ? (order.deliveryHall || "") : "",
    deliveryGate: order.fulfillmentType === "delivery" ? (order.deliveryGate || "") : "",
    deliveryFee: Number(order.deliveryFee || 0),
    total: Number(order.total || 0),
    createdAt: order.createdAt || order.confirmedAt || new Date().toISOString(),
    items: Array.isArray(order.items) ? order.items : []
  };
}

exports.handler = async function (event) {
  const headers = makeHeaders(event);

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers, body: "" };
  }
  if (event.httpMethod !== "POST") {
    return jsonResp(405, headers, { paid: false, error: "Method not allowed" });
  }

  let bodyData = {};
  try {
    bodyData = JSON.parse(event.body || "{}");
  } catch (e) {
    return jsonResp(400, headers, { paid: false, error: "Ungültige Anfrage." });
  }

  const sessionId = String(bodyData.sessionId || "").trim();
  if (!sessionId || !/^cs_(test|live)_[A-Za-z0-9_]+$/.test(sessionId)) {
    return jsonResp(400, headers, { paid: false, error: "Ungültige Session-ID." });
  }

  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    return jsonResp(500, headers, { paid: false, error: "STRIPE_SECRET_KEY fehlt." });
  }

  try {
    const stripeRes = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${secretKey}` }
    });
    const session = await stripeRes.json();
    if (!stripeRes.ok) {
      return jsonResp(stripeRes.status || 500, headers, {
        paid: false,
        error: (session && session.error && session.error.message) || "Prüfung fehlgeschlagen."
      });
    }

    if (session.payment_status !== "paid") {
      const pendingPayment = session.status === "complete" && session.payment_status === "unpaid";
      return jsonResp(200, headers, {
        paid: false,
        pendingPayment,
        paymentStatus: session.payment_status || "unpaid",
        message: pendingPayment
          ? "Zahlung wird von Stripe noch bestätigt. Sobald sie eingegangen ist, wird deine Bestellung automatisch an den Leitstand übermittelt."
          : "Die Zahlung wurde noch nicht abgeschlossen."
      });
    }

    const meta = session.metadata || {};
    const rawOrderId = String(meta.orderId || session.client_reference_id || "").trim();
    if (!ORDER_ID_RE.test(rawOrderId)) {
      return jsonResp(400, headers, { paid: true, saved: false, error: "Ungültige Bestellnummer in Stripe-Session." });
    }

    const fbToken = await getFirebaseAccessToken();
    const orderUrl = `${DB_URL}/orders/${encodeURIComponent(rawOrderId)}.json?access_token=${encodeURIComponent(fbToken)}`;
    const pendingUrl = `${DB_URL}/pendingOrders/${encodeURIComponent(rawOrderId)}.json?access_token=${encodeURIComponent(fbToken)}`;

    const existingRes = await fetch(orderUrl, {
      cache: "no-store",
      headers: { "X-Firebase-ETag": "true" }
    });
    if (!existingRes.ok) {
      return jsonResp(500, headers, { paid: true, saved: false, error: "Firebase-Prüfung fehlgeschlagen." });
    }
    const existingData = await existingRes.json();
    if (existingData && typeof existingData === "object") {
      if (existingData.stripeSessionId && existingData.stripeSessionId !== sessionId) {
        return jsonResp(409, headers, { paid: false, error: "Bestellnummer stimmt nicht mit der Zahlung überein." });
      }
      return jsonResp(200, headers, {
        paid: true,
        saved: true,
        duplicate: true,
        orderId: existingData.id,
        statusToken: existingData.statusToken || "",
        summary: buildPublicSummary(existingData)
      });
    }

    const orderEtag = existingRes.headers.get("etag");

    let pending = null;
    try {
      const pendingRes = await fetch(pendingUrl, { cache: "no-store" });
      if (pendingRes.ok) {
        const parsedPending = await pendingRes.json();
        if (parsedPending && typeof parsedPending === "object") {
          if (!parsedPending.stripeSessionId || parsedPending.stripeSessionId === sessionId) {
            pending = parsedPending;
          }
        }
      }
    } catch (e) {}

    const amountEur = typeof session.amount_total === "number" ? Math.round(session.amount_total) / 100 : 0;

    let confirmedOrder;
    if (pending) {
      confirmedOrder = {
        ...pending,
        id: rawOrderId,
        paidOnline: true,
        stripeSessionId: sessionId,
        total: amountEur > 0 ? amountEur : Number(pending.total || 0),
        status: "new",
        statusToken: pending.statusToken || crypto.randomBytes(16).toString("hex"),
        createdAt: pending.createdAt || new Date().toISOString(),
        confirmedAt: new Date().toISOString(),
        confirmedVia: "verify"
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
        stripeSessionId: sessionId,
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
        confirmedVia: "verify-fallback"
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
      const rereadRes = await fetch(orderUrl, { cache: "no-store" });
      if (rereadRes.ok) {
        const reread = await rereadRes.json();
        if (reread && typeof reread === "object" && (!reread.stripeSessionId || reread.stripeSessionId === sessionId)) {
          return jsonResp(200, headers, {
            paid: true,
            saved: true,
            duplicate: true,
            orderId: reread.id,
            statusToken: reread.statusToken || "",
            summary: buildPublicSummary(reread)
          });
        }
      }
      return jsonResp(200, headers, { paid: true, saved: true, duplicate: true, orderId: rawOrderId });
    }

    if (!saveRes.ok) {
      return jsonResp(500, headers, { paid: true, saved: false, error: "Bestellung bezahlt, aber Speichern in Firebase fehlgeschlagen." });
    }

    try {
      await fetch(pendingUrl, { method: "DELETE" });
    } catch (e) {}

    return jsonResp(200, headers, {
      paid: true,
      saved: true,
      duplicate: false,
      orderId: confirmedOrder.id,
      statusToken: confirmedOrder.statusToken,
      summary: buildPublicSummary(confirmedOrder)
    });
  } catch (err) {
    return jsonResp(500, headers, { paid: false, error: "Stripe-Abfrage fehlgeschlagen." });
  }
};
