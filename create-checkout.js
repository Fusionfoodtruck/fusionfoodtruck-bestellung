const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";

const EXTRA_PRICES = {
  "Rucola": 0.00,
  "Tomate": 0.00,
  "Salatgurke": 0.00,
  "Essiggurke": 0.00,
  "Jalapenos": 0.50,
  "Cheddar": 0.80,
  "Bacon": 1.00,
  "Ketchup": 0.00,
  "Mayo": 0.00,
  "Tasty Soße (Cocktail)": 1.50,
  "Secret Soße (Rauchig)": 1.50,
  "Schmanddip": 1.50
};

exports.handler = async function (event) {
  if (event.httpMethod === "OPTIONS") {
    return {
      statusCode: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "POST, OPTIONS"
      },
      body: ""
    };
  }

  if (event.httpMethod !== "POST") {
    return {
      statusCode: 405,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Method not allowed" })
    };
  }

  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    return {
      statusCode: 500,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "STRIPE_SECRET_KEY fehlt in Netlify." })
    };
  }

  let payload;
  try {
    payload = JSON.parse(event.body || "{}");
  } catch (e) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Ungültige Bestelldaten." })
    };
  }

  const items = Array.isArray(payload.items) ? payload.items : [];
  if (!items.length) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Der Warenkorb ist leer." })
    };
  }

  let appState;
  try {
    const dbRes = await fetch(`${DB_URL}/appState.json`, { cache: "no-store" });
    appState = await dbRes.json();
  } catch (e) {
    return {
      statusCode: 500,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Preise konnten nicht aus der Datenbank geprüft werden." })
    };
  }

  if (!appState || !Array.isArray(appState.menu)) {
    return {
      statusCode: 500,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Speisekarte in der Datenbank nicht gefunden." })
    };
  }

  if (appState.appDisabled) {
    return {
      statusCode: 403,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Online-Vorbestellungen sind aktuell pausiert." })
    };
  }

  const truck = String(payload.truck || "");
  if (appState.pausedByTruck && appState.pausedByTruck[truck]) {
    return {
      statusCode: 403,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: `Für ${truck} ist aktuell der Not-Aus aktiv.` })
    };
  }

  const origin =
    payload.origin ||
    event.headers.origin ||
    (event.headers.host ? `https://${event.headers.host}` : "https://fusionfoodtruck-bestellung.netlify.app");

  const params = new URLSearchParams();
  params.append("mode", "payment");
  params.append("locale", "de");
  params.append("success_url", `${origin}/?stripe_session_id={CHECKOUT_SESSION_ID}`);
  params.append("cancel_url", `${origin}/?stripe_cancel=1`);

  if (payload.orderId) {
    params.append("client_reference_id", String(payload.orderId).slice(0, 100));
  }
  params.append("metadata[orderId]", String(payload.orderId || "").slice(0, 120));
  params.append("metadata[truck]", truck.slice(0, 80));
  params.append("metadata[location]", String(payload.location || "").slice(0, 140));
  params.append("metadata[slot]", String(payload.slot || "").slice(0, 40));
  params.append("metadata[customerName]", String(payload.customerName || "").slice(0, 120));
  params.append("metadata[customerPhone]", String(payload.customerPhone || "").slice(0, 60));

  let addedLines = 0;
  let itemsTotalEur = 0;

  for (const it of items) {
    const qty = Math.max(1, Math.min(50, parseInt(it.quantity, 10) || 1));

    const menuItem = appState.menu.find(
      (m) => (it.menuId && m.id === it.menuId) || (m.name && it.name && m.name.toLowerCase() === String(it.name).toLowerCase())
    );
    if (!menuItem) continue;

    let verifiedPrice = Number(menuItem.price || 0);

    const allowedExtras = new Set(Array.isArray(menuItem.allowedExtras) ? menuItem.allowedExtras : []);
    if (Array.isArray(it.extras)) {
      for (const exName of it.extras) {
        if (allowedExtras.has(exName) && Object.prototype.hasOwnProperty.call(EXTRA_PRICES, exName)) {
          verifiedPrice += EXTRA_PRICES[exName];
        }
      }
    }

    if (it.sauceSwapNote && menuItem.sauceSwap) {
      verifiedPrice += Number(menuItem.sauceSwap.price || 0);
    }

    if (it.isMeal && menuItem.canBeMeal) {
      verifiedPrice += 5.0;
      if (it.isChilliCheeseUpgrade) {
        verifiedPrice += 2.0;
      }
    }

    const unitAmount = Math.round(verifiedPrice * 100);
    if (!Number.isFinite(unitAmount) || unitAmount <= 0) continue;

    itemsTotalEur += verifiedPrice * qty;

    const details = [];
    if (Array.isArray(it.removed) && it.removed.length) details.push(`Ohne: ${it.removed.join(", ")}`);
    if (Array.isArray(it.extras) && it.extras.length) details.push(`Extras: ${it.extras.join(", ")}`);
    if (it.freeSauce) details.push(`Soße: ${it.freeSauce}`);
    if (it.sauceSwapNote) details.push(it.sauceSwapNote);
    if (it.isMeal && menuItem.canBeMeal) {
      details.push(`Menü (${it.isChilliCheeseUpgrade ? "Chilli Cheese Fries" : "Pommes"} + ${it.drink || ""})`);
    }
    if (it.customNote) details.push(`Wunsch: ${it.customNote}`);

    params.append(`line_items[${addedLines}][price_data][currency]`, "eur");
    params.append(`line_items[${addedLines}][price_data][unit_amount]`, String(unitAmount));
    params.append(`line_items[${addedLines}][price_data][product_data][name]`, String(menuItem.name).slice(0, 120));
    if (details.length) {
      params.append(`line_items[${addedLines}][price_data][product_data][description]`, details.join(" · ").slice(0, 450));
    }
    params.append(`line_items[${addedLines}][quantity]`, String(qty));
    addedLines += 1;
  }

  if (payload.isCmt && payload.fulfillmentType === "delivery" && appState.cmtMode && appState.cmtMode.enabled) {
    const baseFee = Number(appState.cmtMode.deliveryFee || 0);
    const freeFrom = Number(appState.cmtMode.freeDeliveryFrom || 0);
    const finalFee = (baseFee > 0 && !(freeFrom > 0 && itemsTotalEur >= freeFrom)) ? baseFee : 0;
    const feeCents = Math.round(finalFee * 100);

    if (feeCents > 0) {
      const hall = String(payload.deliveryHall || "").slice(0, 40);
      const gate = String(payload.deliveryGate || "").slice(0, 40);
      params.append(`line_items[${addedLines}][price_data][currency]`, "eur");
      params.append(`line_items[${addedLines}][price_data][unit_amount]`, String(feeCents));
      params.append(`line_items[${addedLines}][price_data][product_data][name]`, `Liefergebühr CMT (Halle ${hall} / Tor ${gate})`.slice(0, 120));
      params.append(`line_items[${addedLines}][quantity]`, "1");
      addedLines += 1;
    }
  }

  if (addedLines === 0) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Kein gültiger Artikel im Warenkorb." })
    };
  }

  try {
    const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${secretKey}`,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: params.toString()
    });

    const data = await stripeRes.json();
    if (!stripeRes.ok || !data.url) {
      return {
        statusCode: stripeRes.status || 500,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ error: (data && data.error && data.error.message) || "Stripe Session fehlgeschlagen." })
      };
    }

    return {
      statusCode: 200,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: data.id, url: data.url })
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Verbindung zu Stripe fehlgeschlagen." })
    };
  }
};
