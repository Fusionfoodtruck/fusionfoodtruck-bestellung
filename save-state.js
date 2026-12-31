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
```[cite: 5]

### 2. `fusion_control.html` (wichtige Änderungen im Sync-Block)
In deinem `fusion_control.html` sind im Wesentlichen zwei Dinge korrigiert:
1. `publishMenuToFirebase()` schickt beim Veröffentlichen **nur** `menu` und `specialUpdatedAt` (kein Voll-Overwrite veralteter `remoteAppState`-Felder).
2. `buildProtectedMenuForPublish()` berücksichtigt `remoteSpecial.updatedAt` / `localSpecial.updatedAt` sauber.

Da `fusion_control.html` rund 117 KB groß ist, hier der komplette Patch-Austausch für den Firebase-Sync-Abschnitt (du kannst ihn direkt im `<script>` ersetzen – oder sag Bescheid, falls du die ganze Datei nochmal als Block brauchst):

```javascript
      function buildProtectedMenuForPublish(localMenu, remoteObj) {
        const remoteList = Array.isArray(remoteObj?.menu) ? remoteObj.menu : [];
        const remoteMap = new Map(remoteList.filter(m => m && m.id).map(m => [m.id, m]));
        const remoteSpecial = remoteMap.get("special");
        const localSpecial = (localMenu || []).find(m => m.id === "special");

        const remoteTs = Math.max(
          Number(remoteObj?.specialUpdatedAt || 0),
          Number(remoteSpecial?.updatedAt || 0)
        );
        const localTs = Math.max(
          Number(appState?.specialUpdatedAt || 0),
          Number(localSpecial?.updatedAt || 0)
        );
        const useRemoteSpecial = Boolean(remoteSpecial && remoteTs > localTs);

        return (localMenu || []).map(item => {
          const rem = remoteMap.get(item.id) || {};
          const activeByTruck = {
            "Truck 1": item.activeByTruck?.["Truck 1"] !== false,
            "Truck 2": item.activeByTruck?.["Truck 2"] !== false
          };

          if (item.id === "special" && useRemoteSpecial) {
            return {
              ...rem,
              id: "special",
              category: "Wochenspecial",
              sortOrder: 0,
              name: remoteSpecial.name || item.name,
              price: typeof remoteSpecial.price === "number" ? remoteSpecial.price : item.price,
              desc: remoteSpecial.desc ?? item.desc,
              updatedAt: remoteTs,
              activeByTruck,
              active: Boolean(activeByTruck["Truck 1"] || activeByTruck["Truck 2"])
            };
          }

          return {
            ...item,
            ...rem,
            activeByTruck,
            active: Boolean(activeByTruck["Truck 1"] || activeByTruck["Truck 2"])
          };
        });
      }

      async function publishMenuToFirebase() {
        const pin = (document.getElementById("adminCloudPinInput")?.value || "").trim() || sessionStorage.getItem(PIN_SESSION_KEY) || "";
        if (!pin) { showToast("Bitte Team-PIN eintragen"); return; }
        try { sessionStorage.setItem(PIN_SESSION_KEY, pin); } catch {}

        const dbUrl = (appState.links?.firebaseUrl || DEFAULT_LINKS.firebaseUrl).replace(/\/+$/, "");
        try {
          const freshRes = await fetch(`${dbUrl}/appState.json`, { cache: "no-store" });
          if (freshRes.ok) {
            const freshRemote = await freshRes.json();
            if (freshRemote && typeof freshRemote === "object") remoteAppState = freshRemote;
          }
        } catch {}

        const mergedMenu = buildProtectedMenuForPublish(appState.menu, remoteAppState);
        const remoteSpecial = Array.isArray(remoteAppState?.menu) ? remoteAppState.menu.find(m => m && m.id === "special") : null;
        const localSpecial = (mergedMenu || []).find(m => m.id === "special");
        const effectiveSpecialTs = Math.max(
          Number(remoteAppState?.specialUpdatedAt || 0),
          Number(remoteSpecial?.updatedAt || 0),
          Number(appState?.specialUpdatedAt || 0),
          Number(localSpecial?.updatedAt || 0)
        );

        const payloadState = {
          menu: mergedMenu,
          ...(effectiveSpecialTs ? { specialUpdatedAt: effectiveSpecialTs } : {})
        };

        try {
          const res = await fetch("/.netlify/functions/save-state", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ pin, state: payloadState })
          });
          if (!res.ok) throw new Error();
          remoteAppState = { ...(remoteAppState || {}), ...payloadState };
          appState.menu = normalizeMasterMenu(mergedMenu);
          if (effectiveSpecialTs) appState.specialUpdatedAt = effectiveSpecialTs;
          syncSpecialFromMenu();
          saveState(false);
          setCloudBadge(true, "Veröffentlicht");
          showToast("Ausverkauft-Status veröffentlicht (Special geschützt)");
          renderCurrentTab();
        } catch {
          setCloudBadge(false, "Sync fehlgeschlagen");
          showToast("Fehler beim Veröffentlichen");
        }
      }
```[cite: 5, 9]

### 3. `index.html` (Wochenspecial-Speichern & Gegensync-Schutz)
1. Im `btnSaveSpecial`-Handler:
```javascript
  document.getElementById("btnSaveSpecial").onclick = async () => {
    const sp = state.menu.find(m => m.id === "special");
    if (!sp) return;
    const nowTs = Date.now();
    sp.name = document.getElementById("specialTitleInput").value.trim() || sp.name;
    const p = parseFloat(String(document.getElementById("specialPriceInput").value).replace(",", "."));
    if (!Number.isNaN(p) && p > 0) sp.price = p;
    sp.desc = document.getElementById("specialDescInput").value.trim() || sp.desc;
    sp.updatedAt = nowTs;
    state.specialUpdatedAt = nowTs;
    renderMenu();
    await syncToFirebase();
    alert("Wochenspecial gespeichert.");
  };
```[cite: 10]
2. In `applyRemotePublicState(remote)` dafür sorgen, dass ein frischer lokaler `specialUpdatedAt` nicht sofort durch ein älteres `remote` überschrieben wird (falls `remote.menu` ein älteres `special` hat):
```javascript
  function applyRemotePublicState(remote) {
    const { orders: _ignoredOrders, ...cleanRemote } = remote;
    const mergedMenu = migrateMenu(cleanRemote.menu || state.menu);
    const localSpecial = (state.menu || []).find(m => m.id === "special");
    const remoteSpecial = Array.isArray(cleanRemote.menu) ? cleanRemote.menu.find(m => m && m.id === "special") : null;
    const localSpecialTs = Math.max(Number(state.specialUpdatedAt || 0), Number(localSpecial && localSpecial.updatedAt || 0));
    const remoteSpecialTs = Math.max(Number(cleanRemote.specialUpdatedAt || 0), Number(remoteSpecial && remoteSpecial.updatedAt || 0));

    if (localSpecial && localSpecialTs > remoteSpecialTs) {
      const targetSp = mergedMenu.find(m => m.id === "special");
      if (targetSp) {
        targetSp.name = localSpecial.name;
        targetSp.price = localSpecial.price;
        targetSp.desc = localSpecial.desc;
        targetSp.updatedAt = localSpecialTs;
      }
    }

    state = {
      ...state,
      ...cleanRemote,
      specialUpdatedAt: Math.max(localSpecialTs, remoteSpecialTs),
      pausedByTruck: migratePausedByTruck(cleanRemote.pausedByTruck, cleanRemote.paused),
      appDisabled: Boolean(cleanRemote.appDisabled),
      appDisabledMessage: (typeof cleanRemote.appDisabledMessage === "string" && cleanRemote.appDisabledMessage.trim())
        ? cleanRemote.appDisabledMessage.trim()
        : (state.appDisabledMessage || DEFAULT_APP_OFFLINE_MSG),
      features: { ...state.features, ...(cleanRemote.features || {}) },
      logoDataUrl: normalizeLogoUrl(cleanRemote.logoDataUrl || state.logoDataUrl),
      schedule: migrateSchedule(cleanRemote.schedule || state.schedule),
      cmtMode: migrateCmtMode(cleanRemote.cmtMode || state.cmtMode),
      menu: mergedMenu,
      orders: state.orders
    };
  }
```[cite: 10]

### 4. `monitor.html` (`writeCachedState` erweitert)
In `monitor.html` `writeCachedState` kurz anpassen, damit `specialUpdatedAt` mitgecached wird:
```javascript
      function writeCachedState(data) {
        try {
          if (window.localStorage && data) {
            var compact = { menu: data.menu, specialUpdatedAt: data.specialUpdatedAt || 0 };
            window.localStorage.setItem(CACHE_KEY, JSON.stringify(compact));
          }
        } catch (_) {}
      }
```[cite: 12]

Nach dem Hochladen auf GitHub/Netlify einmal kurz im Admin-Bereich das Wochenspecial speichern und danach im `monitor.html`-Tab **Jetzt sync** klicken – dann sollte der Stand auf allen drei Ansichten konsistent bleiben.