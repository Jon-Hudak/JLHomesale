import { isIP } from "node:net";

const MAX_BODY_BYTES = 16_384; // 16 KB
const IPQS_TIMEOUT_MS = 1_000; // Strict 1-second timeout per spec
const SHEET_TIMEOUT_MS = 4_000;

function isSameOriginRequest(req) {
  const host = req.headers.get("host");
  if (!host) return false;

  const sourceHeader = req.headers.get("origin") || req.headers.get("referer");
  if (!sourceHeader) {
    // Fallback for browsers sending Fetch Metadata without Origin
    const fetchSite = req.headers.get("sec-fetch-site");
    return fetchSite === "same-origin" || fetchSite === "same-site";
  }

  try {
    return new URL(sourceHeader).host === host;
  } catch {
    return false;
  }
}

function sanitizeText(value, maxLen = 250) {
  return String(value ?? "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .trim()
    .slice(0, maxLen);
}

// Prevents Google Sheets from evaluating user input starting with =, +, -, @ as formulas
function sanitizeForSheet(value, maxLen = 250) {
  const clean = sanitizeText(value, maxLen);
  if (/^[=+\-@\t\r]/.test(clean)) {
    return `'${clean}`;
  }
  return clean;
}

async function fetchIpqsScore(url) {
  try {
    const res = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(IPQS_TIMEOUT_MS),
    });

    if (!res.ok) return null;

    const data = await res.json();
    if (
      data &&
      data.success === true &&
      typeof data.fraud_score === "number" &&
      Number.isFinite(data.fraud_score)
    ) {
      return data.fraud_score;
    }
    return null;
  } catch {
    // Timeout or network error -> return null so we fail open
    return null;
  }
}

export default async (req, context) => {
  const jsonHeaders = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
  };

  if (req.method !== "POST") {
    return new Response(JSON.stringify({ ok: false, error: "Method Not Allowed" }), {
      status: 405,
      headers: jsonHeaders,
    });
  }

  if (!isSameOriginRequest(req)) {
    return new Response(JSON.stringify({ ok: false, error: "Forbidden" }), {
      status: 403,
      headers: jsonHeaders,
    });
  }

  const contentType = req.headers.get("content-type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return new Response(JSON.stringify({ ok: false, error: "Unsupported Media Type" }), {
      status: 415,
      headers: jsonHeaders,
    });
  }

  let rawBody;
  try {
    rawBody = await req.text();
  } catch {
    return new Response(JSON.stringify({ ok: false, error: "Bad Request" }), {
      status: 400,
      headers: jsonHeaders,
    });
  }

  if (!rawBody || rawBody.length > MAX_BODY_BYTES) {
    return new Response(JSON.stringify({ ok: false, error: "Payload Too Large" }), {
      status: 413,
      headers: jsonHeaders,
    });
  }

  let rawPayload;
  try {
    rawPayload = JSON.parse(rawBody);
  } catch {
    return new Response(JSON.stringify({ ok: false, error: "Invalid JSON" }), {
      status: 400,
      headers: jsonHeaders,
    });
  }

  if (!rawPayload || typeof rawPayload !== "object" || Array.isArray(rawPayload)) {
    return new Response(JSON.stringify({ ok: false, error: "Invalid Payload" }), {
      status: 400,
      headers: jsonHeaders,
    });
  }

  // Strip any client-supplied fraud_score so it cannot be spoofed
  const { fraud_score: _ignoredScore, ...formData } = rawPayload;

  // Extract and validate visitor IP from Netlify's edge context (cannot be spoofed by client headers)
  const candidateIp = sanitizeText(
    context.ip || req.headers.get("x-nf-client-connection-ip") || "",
    45
  );
  const visitorIp = isIP(candidateIp) !== 0 ? candidateIp : "";

  // Extract common field name variants safely
  const rawPhone =
    formData.phone || formData.phone_number || formData.phoneNumber || "";
  const rawEmail =
    formData.email || formData.email_address || formData.emailAddress || "";
  const rawName =
    formData.name ||
    formData.full_name ||
    formData.fullName ||
    [formData.first_name || formData.firstName, formData.last_name || formData.lastName]
      .filter(Boolean)
      .join(" ") ||
    "";

  const cleanPhone = String(rawPhone).replace(/\D/g, "").slice(0, 15);
  const cleanEmail = sanitizeText(rawEmail, 254).toLowerCase();
  const hasValidEmailShape = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail);

  const apiKey = process.env.IPQS_KEY;

  // Run all 3 IPQS checks in parallel with a 1-second timeout
  const [phoneScore, emailScore, ipScore] = apiKey
    ? await Promise.all([
        cleanPhone.length >= 10
          ? fetchIpqsScore(
              `https://www.ipqualityscore.com/api/json/phone/${encodeURIComponent(
                apiKey
              )}/${encodeURIComponent(cleanPhone)}?country[]=US`
            )
          : Promise.resolve(null),
        hasValidEmailShape
          ? fetchIpqsScore(
              `https://www.ipqualityscore.com/api/json/email/${encodeURIComponent(
                apiKey
              )}/${encodeURIComponent(cleanEmail)}`
            )
          : Promise.resolve(null),
        visitorIp
          ? fetchIpqsScore(
              `https://www.ipqualityscore.com/api/json/ip/${encodeURIComponent(
                apiKey
              )}/${encodeURIComponent(
                visitorIp
              )}?strictness=1&allow_public_access_points=true`
            )
          : Promise.resolve(null),
      ])
    : [null, null, null];

  const validScores = [phoneScore, emailScore, ipScore].filter(
    (s) => typeof s === "number" && Number.isFinite(s)
  );

  // Highest of the 3 scores, or blank string if all timed out / errored
  const fraudScore = validScores.length > 0 ? Math.max(...validScores) : "";
  const isBlocked = typeof fraudScore === "number" && fraudScore >= 90;

  // Blocked path (>= 90): log to Google Sheet, skip Zapier, return identical response structure
  if (isBlocked) {
    const sheetUrl = process.env.BLOCKED_SHEET_WEBHOOK_URL;
    if (sheetUrl) {
      await fetch(sheetUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(SHEET_TIMEOUT_MS),
        body: JSON.stringify({
          secret: process.env.SHEET_WEBHOOK_SECRET || "",
          timestamp: new Date().toISOString(),
          name: sanitizeForSheet(rawName, 150),
          phone: sanitizeForSheet(rawPhone, 40),
          email: sanitizeForSheet(rawEmail, 254),
          ip: sanitizeForSheet(visitorIp, 45),
          phone_score: phoneScore ?? "",
          email_score: emailScore ?? "",
          ip_score: ipScore ?? "",
        }),
      }).catch(() => {
        // Swallow logging errors so blocked users still see the normal thank-you flow
      });
    }

    return new Response(JSON.stringify({ ok: true, qualified: false }), {
      status: 200,
      headers: jsonHeaders,
    });
  }

  // Qualified (< 90) or fail-open timeout (blank): forward to existing Zapier webhook
  const zapierUrl = process.env.ZAPIER_WEBHOOK_URL;
  if (!zapierUrl) {
    return new Response(JSON.stringify({ ok: false, error: "Server Misconfigured" }), {
      status: 500,
      headers: jsonHeaders,
    });
  }

  try {
    const zapRes = await fetch(zapierUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...formData,
        fraud_score: fraudScore,
      }),
    });

    if (!zapRes.ok) {
      return new Response(JSON.stringify({ ok: false, error: "Upstream Webhook Error" }), {
        status: 502,
        headers: jsonHeaders,
      });
    }
  } catch {
    return new Response(JSON.stringify({ ok: false, error: "Upstream Network Error" }), {
      status: 502,
      headers: jsonHeaders,
    });
  }

  return new Response(JSON.stringify({ ok: true, qualified: true }), {
    status: 200,
    headers: jsonHeaders,
  });
};