exports.handler = async function (event) {
  const sessionId = (event.queryStringParameters && event.queryStringParameters.session_id) || "";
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
    return {
      statusCode: 200,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        paid,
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
