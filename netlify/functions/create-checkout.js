const crypto = require("crypto");

const DB_URL = "https://fusionfoodtruck-aef1a-default-rtdb.europe-west1.firebasedatabase.app";
const ORDER_ID_RE = /^[A-Za-z0-9_-]{3,48}$/;
const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const DAY_NAMES = {
  0: "Sonntag",
  1: "Montag",
  2: "Dienstag",
  3: "Mittwoch",
  4: "Donnerstag",
  5: "Freitag",
  6: "Samstag"
};

const DEFAULT_SCHEDULE = {
  2: [
    { id: "di-koenigsbronn", label: "Königsbronn — REWE", truck: "Truck 1", startTime: "11:00", endTime: "19:00" },
    { id: "di-aalen", label: "Aalen — Gentner-Areal / Westside", truck: "Truck 2", startTime: "11:00", endTime: "19:00" }
  ],
  3: [
    { id: "mi-oberkochen", label: "Oberkochen — Edeka", truck: "Truck 2", startTime: "11:00", endTime: "19:00" }
  ],
  4: [
    { id: "do-heidenheim", label: "Heidenheim — HZ-Pressehaus", truck: "Truck 1", startTime: "11:00", endTime: "13:00" },
    { id: "do-neresheim", label: "Neresheim — Härtsfeldcenter", truck: "Truck 2", startTime: "11:00", endTime: "19:00" }
  ],
  5: [
    { id: "fr-aalen", label: "Aalen — Gentner-Areal / Westside", truck: "Truck 1", startTime: "11:00", endTime: "19:00" },
    { id: "fr-nattheim", label: "Nattheim — Kirchplatz", truck: "Truck 2", startTime: "11:00", endTime: "19:00" }
  ]
};

const DEFAULT_CMT_TRUCK1_BY_DAY = {
  1: "NONE",
  2: "di-koenigsbronn",
  3: "mi-oberkochen",
  4: "do-heidenheim",
  5: "di-aalen",
  6: "NONE",
  0: "NONE"
};

const EXTRA_PRICES_CENTS = {
  "Rucola": 0,
  "Tomate": 0,
  "Salatgurke": 0,
  "Essiggurke": 0,
  "Jalapenos": 50,
  "Cheddar": 80,
  "Bacon": 100,
  "Ketchup": 0,
  "Mayo": 0,
  "Tasty Soße (Cocktail)": 150,
  "Secret Soße (Rauchig)": 150,
  "Schmanddip": 150
};

const FREE_SAUCE_CHOICES = [
  "Tasty Soße (Cocktail)",
  "Secret Soße (Rauchig)",
  "Schmand Dip"
];

const DRINK_OPTIONS = [
  "Afri Cola 0,5l",
  "Afri Cola Zero 0,5l",
  "Paulaner Spezi 0,5l",
  "Bluna 0,5l",
  "Apfelschorle 0,5l",
  "Wasser medium 0,5l",
  "Wasser still 0,5l"
];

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

function getAllBaseRouteLocations(appState) {
  const out = [];
  const seenLabels = new Set();
  const sched = (appState && appState.schedule && typeof appState.schedule === "object") ? appState.schedule : DEFAULT_SCHEDULE;
  [2, 3, 4, 5].forEach((dayNum) => {
    const dayArr = Array.isArray(sched[dayNum]) ? sched[dayNum] : (Array.isArray(sched[String(dayNum)]) ? sched[String(dayNum)] : DEFAULT_SCHEDULE[dayNum] || []);
    dayArr.forEach((loc) => {
      if (!loc || !loc.id || !loc.label) return;
      const normLabel = String(loc.label).trim().toLowerCase();
      if (seenLabels.has(normLabel)) return;
      seenLabels.add(normLabel);
      out.push({
        id: String(loc.id).trim(),
        label: String(loc.label).trim()
      });
    });
  });
  return out;
}

function normalizeCmtMode(raw, appState) {
  const src = (raw && typeof raw === "object") ? raw : {};
  const allBaseLocs = getAllBaseRouteLocations(appState);
  const validIds = new Set(allBaseLocs.map((l) => l.id));
  const nextByDay = { ...DEFAULT_CMT_TRUCK1_BY_DAY };
  if (src.truck1LocationByDay && typeof src.truck1LocationByDay === "object") {
    [0, 1, 2, 3, 4, 5, 6].forEach((d) => {
      const val = src.truck1LocationByDay[String(d)] ?? src.truck1LocationByDay[d];
      if (typeof val === "string") {
        const trimmed = val.trim();
        nextByDay[d] = (trimmed === "NONE" || validIds.has(trimmed)) ? trimmed : "NONE";
      }
    });
  }
  return {
    enabled: Boolean(src.enabled),
    label: (typeof src.label === "string" && src.label.trim()) ? src.label.trim() : "Stuttgart — CMT Messe",
    truck: "Truck 2",
    truck1LocationByDay: nextByDay,
    startTime: TIME_RE.test(String(src.startTime || "").trim()) ? String(src.startTime).trim() : "11:00",
    endTime: TIME_RE.test(String(src.endTime || "").trim()) ? String(src.endTime).trim() : "20:00",
    deliveryFee: Number.isFinite(Number(src.deliveryFee)) && Number(src.deliveryFee) >= 0 ? Math.round(Number(src.deliveryFee) * 100) / 100 : 0,
    freeDeliveryFrom: Number.isFinite(Number(src.freeDeliveryFrom)) && Number(src.freeDeliveryFrom) >= 0 ? Math.round(Number(src.freeDeliveryFrom) * 100) / 100 : 0,
    deliveryPaused: Boolean(src.deliveryPaused),
    deliveryBlockedDays: Array.isArray(src.deliveryBlockedDays)
      ? Array.from(new Set(src.deliveryBlockedDays.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 6)))
      : [],
    deliveryPauseFrom: DATE_RE.test(String(src.deliveryPauseFrom || "").trim()) ? String(src.deliveryPauseFrom).trim() : "",
    deliveryPauseTo: DATE_RE.test(String(src.deliveryPauseTo || "").trim()) ? String(src.deliveryPauseTo).trim() : "",
    deliveryPauseTimeFrom: TIME_RE.test(String(src.deliveryPauseTimeFrom || "").trim()) ? String(src.deliveryPauseTimeFrom).trim() : "",
    deliveryPauseTimeTo: TIME_RE.test(String(src.deliveryPauseTimeTo || "").trim()) ? String(src.deliveryPauseTimeTo).trim() : ""
  };
}

function getBerlinDateForWeekday(dayNum) {
  const fmt = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Europe/Berlin",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  });
  const todayBerlin = fmt.format(new Date());
  const [y, m, d] = todayBerlin.split("-").map(Number);
  const utcBase = new Date(Date.UTC(y, m - 1, d));
  const diff = (Number(dayNum) - utcBase.getUTCDay() + 7) % 7;
  utcBase.setUTCDate(utcBase.getUTCDate() + diff);
  return utcBase.toISOString().slice(0, 10);
}

function checkCmtDeliveryAllowed(cmt, dayNum, slot) {
  if (cmt.deliveryPaused) return "Lieferung ist aktuell vorübergehend ausgesetzt.";
  if (cmt.deliveryBlockedDays.includes(Number(dayNum))) return "Lieferung ist an diesem Wochentag ausgesetzt.";
  const hasDateRange = Boolean(cmt.deliveryPauseFrom || cmt.deliveryPauseTo);
  const hasTimeRange = Boolean(cmt.deliveryPauseTimeFrom && cmt.deliveryPauseTimeTo);
  let dateMatches = !hasDateRange;
  if (hasDateRange) {
    const targetIso = getBerlinDateForWeekday(dayNum);
    const fromIso = cmt.deliveryPauseFrom || "0000-01-01";
    const toIso = cmt.deliveryPauseTo || "9999-12-31";
    dateMatches = targetIso >= fromIso && targetIso <= toIso;
  }
  if (hasDateRange && dateMatches && !hasTimeRange) {
    return "Lieferung ist in diesem Zeitraum ausgesetzt.";
  }
  if (hasTimeRange && dateMatches && TIME_RE.test(slot) && slot >= cmt.deliveryPauseTimeFrom && slot <= cmt.deliveryPauseTimeTo) {
    return `Lieferung ist von ${cmt.deliveryPauseTimeFrom} bis ${cmt.deliveryPauseTimeTo} Uhr ausgesetzt.`;
  }
  return "";
}

function isItemActiveForTruck(menuItem, truck) {
  if (menuItem.activeByTruck && typeof menuItem.activeByTruck === "object") {
    return menuItem.activeByTruck[truck] !== false;
  }
  return menuItem.active !== false;
}

function resolveLocationAndTruck(appState, cmt, dayNum, locationId) {
  if (!Number.isInteger(dayNum) || dayNum < 0 || dayNum > 6 || !locationId) {
    return { error: "Bitte lade die Seite einmal neu und wähle Standort & Wochentag erneut." };
  }

  if (locationId === "cmt-stuttgart") {
    if (!cmt.enabled) {
      return { error: "Der CMT Messe-Modus ist aktuell nicht aktiv." };
    }
    return {
      isCmt: true,
      truck: "Truck 2",
      locationLabel: `${DAY_NAMES[dayNum]} · ${cmt.label}`
    };
  }

  // v3.61 Stuttgart-Regel: Ist Stuttgart aktiv, fährt Truck 2 fest in Stuttgart
  // und Truck 1 hat pro Tag genau den einen im Admin-Bereich gewählten Standort.
  if (cmt.enabled) {
    const chosenId = (cmt.truck1LocationByDay && cmt.truck1LocationByDay[dayNum]) || "NONE";
    if (!chosenId || chosenId === "NONE" || chosenId !== locationId) {
      return { error: "Dieser Standort ist an dem gewählten Tag aktuell nicht aktiv." };
    }
    const allBaseLocs = getAllBaseRouteLocations(appState);
    const matchedLoc = allBaseLocs.find((l) => l.id === chosenId);
    if (!matchedLoc) {
      return { error: "Dieser Standort ist an dem gewählten Tag aktuell nicht aktiv." };
    }
    return {
      isCmt: false,
      truck: "Truck 1",
      locationLabel: `${DAY_NAMES[dayNum]} · ${matchedLoc.label}`
    };
  }

  const sched = (appState.schedule && typeof appState.schedule === "object") ? appState.schedule : DEFAULT_SCHEDULE;
  const dayList = Array.isArray(sched[dayNum]) ? sched[dayNum] : (Array.isArray(sched[String(dayNum)]) ? sched[String(dayNum)] : []);
  const defList = DEFAULT_SCHEDULE[dayNum] || [];
  const loc = dayList.find((l) => l && l.id === locationId) || defList.find((l) => l && l.id === locationId);

  if (!loc || loc.truck === "OFF") {
    return { error: "Dieser Standort ist an dem gewählten Tag aktuell nicht aktiv." };
  }
  if (loc.truck !== "Truck 1" && loc.truck !== "Truck 2") {
    return { error: "Für diesen Standort ist kein gültiger Foodtruck zugewiesen." };
  }

  return {
    isCmt: false,
    truck: loc.truck,
    locationLabel: `${DAY_NAMES[dayNum]} · ${String(loc.label || locationId).trim()}`
  };
}

exports.handler = async function (event) {
  const headers = makeHeaders(event);

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers, body: "" };
  }
  if (event.httpMethod !== "POST") {
    return jsonResp(405, headers, { error: "Method not allowed" });
  }

  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    return jsonResp(500, headers, { error: "STRIPE_SECRET_KEY fehlt in Netlify." });
  }

  let payload;
  try {
    payload = JSON.parse(event.body || "{}");
  } catch (e) {
    return jsonResp(400, headers, { error: "Ungültige Bestelldaten." });
  }

  const orderId = String(payload.orderId || "").trim();
  if (!ORDER_ID_RE.test(orderId)) {
    return jsonResp(400, headers, { error: "Ungültige Bestellnummer." });
  }

  const slot = String(payload.slot || "").trim();
  if (!TIME_RE.test(slot)) {
    return jsonResp(400, headers, { error: "Bitte wähle eine gültige Abholzeit." });
  }

  const customerName = String(payload.customerName || "").trim().slice(0, 120);
  const customerPhone = String(payload.customerPhone || "").trim().slice(0, 60);
  if (!customerName) {
    return jsonResp(400, headers, { error: "Bitte gib deinen Namen an." });
  }
  if (customerPhone.replace(/\D/g, "").length < 6) {
    return jsonResp(400, headers, { error: "Bitte gib eine gültige Handynummer an." });
  }

  const items = Array.isArray(payload.items) ? payload.items : [];
  if (!items.length) {
    return jsonResp(400, headers, { error: "Der Warenkorb ist leer." });
  }

  let appState;
  try {
    const dbRes = await fetch(`${DB_URL}/appState.json`, { cache: "no-store" });
    if (!dbRes.ok) throw new Error("DB-Status " + dbRes.status);
    appState = await dbRes.json();
  } catch (e) {
    return jsonResp(500, headers, { error: "Preise konnten nicht aus der Datenbank geprüft werden." });
  }

  if (!appState || !Array.isArray(appState.menu)) {
    return jsonResp(500, headers, { error: "Speisekarte in der Datenbank nicht gefunden." });
  }

  if (appState.appDisabled) {
    return jsonResp(403, headers, { error: "Online-Vorbestellungen sind aktuell pausiert." });
  }

  const cmt = normalizeCmtMode(appState.cmtMode, appState);
  const dayNum = Number.isInteger(Number(payload.dayNum)) && payload.dayNum !== "" && payload.dayNum !== null
    ? Number(payload.dayNum)
    : -1;
  const locationId = String(payload.locationId || "").trim();

  const resolvedLoc = resolveLocationAndTruck(appState, cmt, dayNum, locationId);
  if (resolvedLoc.error) {
    return jsonResp(400, headers, { error: resolvedLoc.error });
  }

  const { truck, isCmt, locationLabel } = resolvedLoc;

  if (appState.pausedByTruck && appState.pausedByTruck[truck]) {
    return jsonResp(403, headers, { error: `Für ${truck} ist aktuell der Not-Aus aktiv.` });
  }

  const fulfillmentType = (isCmt && payload.fulfillmentType === "delivery") ? "delivery" : "pickup";
  let deliveryHall = "";
  let deliveryGate = "";
  if (fulfillmentType === "delivery") {
    const delErr = checkCmtDeliveryAllowed(cmt, dayNum, slot);
    if (delErr) {
      return jsonResp(400, headers, { error: delErr });
    }
    deliveryHall = String(payload.deliveryHall || "").trim().slice(0, 40);
    deliveryGate = String(payload.deliveryGate || "").trim().slice(0, 40);
    if (!deliveryHall || !deliveryGate) {
      return jsonResp(400, headers, { error: "Bitte gib bei Lieferung Halle und Tor an." });
    }
  }

  const allowedOrigin = getAllowedOrigin(event);
  const params = new URLSearchParams();
  params.append("mode", "payment");
  params.append("locale", "de");
  params.append("success_url", `${allowedOrigin}/?stripe_session_id={CHECKOUT_SESSION_ID}`);
  params.append("cancel_url", `${allowedOrigin}/?stripe_cancel=1`);
  params.append("client_reference_id", orderId);
  params.append("metadata[orderId]", orderId);
  params.append("metadata[truck]", truck);
  params.append("metadata[location]", locationLabel.slice(0, 140));
  params.append("metadata[slot]", slot);
  params.append("metadata[isCmt]", isCmt ? "true" : "false");
  params.append("metadata[fulfillmentType]", fulfillmentType);
  params.append("metadata[deliveryHall]", deliveryHall);
  params.append("metadata[deliveryGate]", deliveryGate);
  params.append("metadata[customerName]", customerName);
  params.append("metadata[customerPhone]", customerPhone);

  let addedLines = 0;
  let itemsTotalCents = 0;
  const verifiedItems = [];

  for (const it of items) {
    if (!it || typeof it !== "object") continue;
    const qty = Math.max(1, Math.min(50, parseInt(it.quantity, 10) || 1));

    const menuItem = appState.menu.find(
      (m) => m && ((it.menuId && m.id === it.menuId) || (m.name && it.name && m.name.toLowerCase() === String(it.name).toLowerCase()))
    );
    if (!menuItem) continue;

    if (!isItemActiveForTruck(menuItem, truck)) {
      return jsonResp(400, headers, {
        error: `„${menuItem.name}“ ist bei ${truck} aktuell ausverkauft. Bitte entferne den Artikel aus dem Warenkorb.`
      });
    }

    let unitCents = Math.round(Number(menuItem.price || 0) * 100);

    const validIngredients = new Set(Array.isArray(menuItem.ingredients) ? menuItem.ingredients : []);
    const verifiedRemoved = Array.isArray(it.removed)
      ? Array.from(new Set(it.removed.filter((r) => validIngredients.has(r))))
      : [];

    const allowedExtras = new Set(Array.isArray(menuItem.allowedExtras) ? menuItem.allowedExtras : []);
    const verifiedExtras = [];
    if (Array.isArray(it.extras)) {
      const seenExtras = new Set();
      for (const exName of it.extras) {
        if (allowedExtras.has(exName) && !seenExtras.has(exName) && Object.prototype.hasOwnProperty.call(EXTRA_PRICES_CENTS, exName)) {
          seenExtras.add(exName);
          verifiedExtras.push(exName);
          unitCents += EXTRA_PRICES_CENTS[exName];
        }
      }
    }

    let verifiedFreeSauce = "";
    if (menuItem.hasFreeSauce) {
      verifiedFreeSauce = FREE_SAUCE_CHOICES.includes(it.freeSauce) ? it.freeSauce : FREE_SAUCE_CHOICES[0];
    }

    let verifiedSwapNote = "";
    if (it.sauceSwapNote && menuItem.sauceSwap && Array.isArray(menuItem.sauceSwap.options)) {
      const rawSwap = String(it.sauceSwapNote);
      const matchedOpt = menuItem.sauceSwap.options.find((opt) => rawSwap.includes(opt));
      if (matchedOpt) {
        const swapCents = Math.round(Number(menuItem.sauceSwap.price || 0) * 100);
        unitCents += swapCents;
        verifiedSwapNote = swapCents > 0 ? `Statt Mayo: ${matchedOpt}` : `Soße gewechselt: ${matchedOpt}`;
      }
    }

    const isMeal = Boolean(it.isMeal && menuItem.canBeMeal);
    const isChilliCheeseUpgrade = Boolean(isMeal && it.isChilliCheeseUpgrade);
    let verifiedDrink = "";
    if (isMeal) {
      unitCents += 500;
      if (isChilliCheeseUpgrade) unitCents += 200;
      verifiedDrink = DRINK_OPTIONS.includes(it.drink) ? it.drink : DRINK_OPTIONS[0];
    }

    const allowNote = menuItem.category !== "Saucen & Dips" && menuItem.category !== "Getränke";
    const verifiedCustomNote = allowNote ? String(it.customNote || "").trim().slice(0, 200) : "";

    if (!Number.isFinite(unitCents) || unitCents <= 0) continue;

    itemsTotalCents += unitCents * qty;

    verifiedItems.push({
      menuId: menuItem.id,
      name: String(menuItem.name),
      quantity: qty,
      unitPrice: unitCents / 100,
      removed: verifiedRemoved,
      extras: verifiedExtras,
      freeSauce: verifiedFreeSauce,
      sauceSwapNote: verifiedSwapNote,
      customNote: verifiedCustomNote,
      isMeal,
      isChilliCheeseUpgrade,
      drink: verifiedDrink
    });

    const details = [];
    if (verifiedRemoved.length) details.push(`Ohne: ${verifiedRemoved.join(", ")}`);
    if (verifiedExtras.length) details.push(`Extras: ${verifiedExtras.join(", ")}`);
    if (verifiedFreeSauce) details.push(`Soße: ${verifiedFreeSauce}`);
    if (verifiedSwapNote) details.push(verifiedSwapNote);
    if (isMeal) {
      details.push(`Menü (${isChilliCheeseUpgrade ? "Chilli Cheese Fries" : "Pommes"} + ${verifiedDrink})`);
    }
    if (verifiedCustomNote) details.push(`Wunsch: ${verifiedCustomNote}`);

    params.append(`line_items[${addedLines}][price_data][currency]`, "eur");
    params.append(`line_items[${addedLines}][price_data][unit_amount]`, String(unitCents));
    params.append(`line_items[${addedLines}][price_data][product_data][name]`, String(menuItem.name).slice(0, 120));
    if (details.length) {
      params.append(`line_items[${addedLines}][price_data][product_data][description]`, details.join(" · ").slice(0, 450));
    }
    params.append(`line_items[${addedLines}][quantity]`, String(qty));
    addedLines += 1;
  }

  if (addedLines === 0) {
    return jsonResp(400, headers, { error: "Kein gültiger Artikel im Warenkorb." });
  }

  let deliveryFeeCents = 0;
  if (fulfillmentType === "delivery") {
    const baseFeeCents = Math.round(cmt.deliveryFee * 100);
    const freeFromCents = Math.round(cmt.freeDeliveryFrom * 100);
    deliveryFeeCents = (baseFeeCents > 0 && !(freeFromCents > 0 && itemsTotalCents >= freeFromCents)) ? baseFeeCents : 0;

    if (deliveryFeeCents > 0) {
      params.append(`line_items[${addedLines}][price_data][currency]`, "eur");
      params.append(`line_items[${addedLines}][price_data][unit_amount]`, String(deliveryFeeCents));
      params.append(`line_items[${addedLines}][price_data][product_data][name]`, `Liefergebühr CMT (Halle ${deliveryHall} / Tor ${deliveryGate})`.slice(0, 120));
      params.append(`line_items[${addedLines}][quantity]`, "1");
      addedLines += 1;
    }
  }

  const totalCents = itemsTotalCents + deliveryFeeCents;

  let fbToken;
  try {
    fbToken = await getFirebaseAccessToken();
    const ordersRes = await fetch(
      `${DB_URL}/orders.json?access_token=${encodeURIComponent(fbToken)}`,
      { cache: "no-store" }
    );
    if (!ordersRes.ok) throw new Error("Firebase-Check fehlgeschlagen.");
    const ordersData = await ordersRes.json();
    if (ordersData && typeof ordersData === "object" && !Array.isArray(ordersData) && ordersData[orderId]) {
      return jsonResp(409, headers, { error: "Bestellnummer ist bereits vergeben. Bitte versuche es erneut." });
    }

    const ordersArr = Array.isArray(ordersData)
      ? ordersData
      : (ordersData && typeof ordersData === "object" ? Object.values(ordersData) : []);

    const slotLimit = Math.max(1, parseInt(appState.slotLimit, 10) || 2);
    let slotCount = 0;
    for (const o of ordersArr) {
      if (!o || typeof o !== "object") continue;
      if (o.truck === truck && o.slot === slot && o.status !== "done") {
        slotCount += 1;
      }
    }
    if (slotCount >= slotLimit) {
      return jsonResp(409, headers, {
        error: `Der Zeitslot ${slot} Uhr bei ${truck} ist leider gerade voll geworden. Bitte wähle eine andere Uhrzeit.`
      });
    }
  } catch (e) {
    return jsonResp(500, headers, { error: "Datenbank-Vorprüfung fehlgeschlagen." });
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
    if (!stripeRes.ok || !data.url || !data.id) {
      return jsonResp(stripeRes.status || 500, headers, {
        error: (data && data.error && data.error.message) || "Stripe Session fehlgeschlagen."
      });
    }

    const rawClientToken = String(payload.trackingToken || "").trim();
    const sharedTrackingToken = /^[0-9a-f]{16,64}$/i.test(rawClientToken)
      ? rawClientToken
      : crypto.randomBytes(16).toString("hex");

    const pendingOrder = {
      id: orderId,
      truck,
      location: locationLabel,
      slot,
      dayNum,
      locationId,
      isCmt,
      fulfillmentType,
      deliveryHall,
      deliveryGate,
      deliveryFee: deliveryFeeCents / 100,
      customerName,
      customerPhone,
      paymentMethod: "Stripe Checkout",
      paidOnline: false,
      stripeSessionId: data.id,
      status: "new",
      statusToken: sharedTrackingToken,
      trackingToken: sharedTrackingToken,
      items: verifiedItems,
      total: totalCents / 100,
      createdAt: new Date().toISOString()
    };

    const pendingRes = await fetch(
      `${DB_URL}/pendingOrders/${encodeURIComponent(orderId)}.json?access_token=${encodeURIComponent(fbToken)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(pendingOrder)
      }
    );

    if (!pendingRes.ok) {
      return jsonResp(500, headers, { error: "Bestellentwurf konnte nicht gespeichert werden." });
    }

    return jsonResp(200, headers, { id: data.id, url: data.url, orderId });
  } catch (err) {
    return jsonResp(500, headers, { error: "Verbindung zu Stripe fehlgeschlagen." });
  }
};
