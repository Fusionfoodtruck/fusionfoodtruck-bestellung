const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";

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
  if (event.httpMethod === "OPTIONS") {
    return {
      statusCode: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
      },
      body: ""
    };
  }

  let bodyData = {};
  if (event.httpMethod === "POST" && event.body) {
    try { bodyData = JSON.parse(event.body); } catch (e) {}
  }

  const sessionId =
    bodyData.sessionId ||
    (event.queryStringParameters && event.queryStringParameters.session_id) ||
    "";

  if (!sessionId || !/^cs_(test|live)_[A-Za-z0-9_]+$/.test(sessionId)) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paid: false, error: "Ungültige Session-ID." })
    };
  }

  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    return {
      statusCode: 500,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paid: false, error: "STRIPE_SECRET_KEY fehlt." })
    };
  }

  try {
    const res = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${secretKey}` }
    });
    const session = await res.json();
    if (!res.ok) {
      return {
        statusCode: res.status || 500,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ paid: false, error: (session && session.error && session.error.message) || "Prüfung fehlgeschlagen." })
      };
    }

    const paid = session.payment_status === "paid" || session.status === "complete";
    let savedOrder = null;

    if (paid && bodyData.order && bodyData.order.id) {
      const token = await getFirebaseAccessToken();
      const ordersUrl = `${DB_URL}/appState/orders.json?access_token=${encodeURIComponent(token)}`;
      const existingRes = await fetch(ordersUrl, { cache: "no-store" });
      const existingData = existingRes.ok ? await existingRes.json() : [];
      const orders = Array.isArray(existingData) ? existingData : [];

      const alreadyExists = orders.some(
        (o) => o && (o.id === bodyData.order.id || o.stripeSessionId === sessionId)
      );

      if (!alreadyExists) {
        savedOrder = {
          ...bodyData.order,
          paidOnline: true,
          stripeSessionId: sessionId,
          total: typeof session.amount_total === "number" ? session.amount_total / 100 : Number(bodyData.order.total || 0),
          status: "new",
          createdAt: new Date().toISOString()
        };
        orders.unshift(savedOrder);

        const putRes = await fetch(ordersUrl, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(orders)
        });

        if (!putRes.ok) {
          return {
            statusCode: 500,
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ paid: true, saved: false, error: "Bestellung bezahlt, aber Speichern in Firebase fehlgeschlagen." })
          };
        }
      }
    }

    return {
      statusCode: 200,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        paid,
        saved: Boolean(savedOrder),
        order: savedOrder,
        paymentStatus: session.payment_status,
        amountTotal: session.amount_total,
        currency: session.currency,
        metadata: session.metadata || {}
      })
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paid: false, error: "Stripe-Abfrage fehlgeschlagen." })
    };
  }
};
