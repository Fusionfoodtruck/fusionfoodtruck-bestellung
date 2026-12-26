
const crypto = require("crypto");

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

exports.handler = async function (event) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  };

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers, body: "" };
  }

  if (event.httpMethod !== "POST") {
    return {
      statusCode: 405,
      headers,
      body: JSON.stringify({ valid: false, error: "Method Not Allowed" })
    };
  }

  const expectedPin = String(process.env.ADMIN_PIN || "").trim();
  if (!expectedPin) {
    return {
      statusCode: 500,
      headers,
      body: JSON.stringify({
        valid: false,
        error: "ADMIN_PIN ist in den Netlify-Umgebungsvariablen noch nicht hinterlegt."
      })
    };
  }

  let enteredPin = "";
  try {
    const parsed = JSON.parse(event.body || "{}");
    enteredPin = String(parsed.pin || "").trim();
  } catch (e) {
    return {
      statusCode: 400,
      headers,
      body: JSON.stringify({ valid: false, error: "Ungültige Anfrage." })
    };
  }

  if (!enteredPin || !safeEqual(enteredPin, expectedPin)) {
    return {
      statusCode: 401,
      headers,
      body: JSON.stringify({ valid: false, error: "Falsche PIN." })
    };
  }

  return {
    statusCode: 200,
    headers,
    body: JSON.stringify({ valid: true })
  };
};
