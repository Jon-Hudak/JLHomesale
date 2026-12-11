import { isIP } from "node:net";

const MAX_BODY_BYTES = 16_384; // 16 KB
const IPQS_TIMEOUT_MS = 2_000; // 2-second timeout
const SHEET_TIMEOUT_MS = 5_000;

function isSameOriginRequest(req) {
  const rawHost =
    req.headers.get("x-forwarded-host") || req.headers.get("host") || "";
  const host = rawHost.split(",")[0].trim();
  if (!host) return false;

  const sourceHeader = req.headers.get("origin") || req.headers.get("referer");
  if (!sourceHeader) {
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

// Prefixes leading formula characters (=, +, -, @, tab, CR) so Sheets stores literal text
function sanitizeForSheet(value, maxLen = 250) {
  const clean = sanitizeText(value, maxLen);
  if (/^[=+\-@\t\r]/.test(clean)) {
    return `'${clean}`;
  }
  return clean;
}

async function fetchIpqsScore(label, url) {
  const start = Date.now();
  try {
    const res = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(IPQS_TIMEOUT_MS),
    });

    if (!res.ok) {
      console.warn(`[IPQS:${label}] HTTP ${res.status} (${Date.now() - start}ms)`);
      return null;
    }

    const data = await res.json();
    if (
      data &&
      data.success === true &&
      typeof data.fraud_score === "number" &&
      Number.isFinite(data.fraud_score)
    ) {
      return data.fraud_score;
    }

    console.warn(`[IPQS:${label}] Unsuccessful lookup (${Date.now() - start}ms)`);
    return null;
  } catch (err) {
    console.warn(
      `[IPQS:${label}] Timeout/error (${Date.now() - start}ms): ${err?.name || "Error"}`
    );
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

  // Strip any client-supplied score or debug fields so they cannot be spoofed or forwarded
  const {
    fraud_score: _ignoredFraud,
    phone_score: _ignoredPhone,
    email_score: _ignoredEmail,
    ip_score: _ignoredIp,
    qualified: _ignoredQualified,
    _debugForceHighScore,
    ...formData
  } = rawPayload;

  // Only honor debug high-score override when explicitly enabled via Netlify env var
  const debugOverrideEnabled = process.env.ALLOW_DEBUG_FRAUD_OVERRIDE === "true";
  const forceHighScore = debugOverrideEnabled && _debugForceHighScore === true;

  // Use Netlify's edge-verified IP rather than spoofable forwarded headers
  const candidateIp = sanitizeText(
    context.ip || req.headers.get("x-nf-client-connection-ip") || "",
    45
  );
  const visitorIp = isIP(candidateIp) !== 0 ? candidateIp : "";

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
  if (!apiKey) {
    console.warn("[IPQS] Missing IPQS_KEY env var; failing open.");
  }

  // Run all 3 IPQS checks in parallel with a 2-second timeout
  const [phoneScore, emailScore, ipScore] = apiKey
    ? await Promise.all([
        cleanPhone.length >= 10
          ? fetchIpqsScore(
              "phone",
              `https://www.ipqualityscore.com/api/json/phone/${encodeURIComponent(
                apiKey
              )}/${encodeURIComponent(cleanPhone)}?country[]=US`
            )
          : Promise.resolve(null),
        hasValidEmailShape
          ? fetchIpqsScore(
              "email",
              `https://www.ipqualityscore.com/api/json/email/${encodeURIComponent(
                apiKey
              )}/${encodeURIComponent(cleanEmail)}`
            )
          : Promise.resolve(null),
        visitorIp
          ? fetchIpqsScore(
              "ip",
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

  // Highest of the 3 scores, blank string if all timed out / errored, or 95 when debug-forced
  const computedFraudScore = validScores.length > 0 ? Math.max(...validScores) : "";
  const fraudScore = forceHighScore ? 95 : computedFraudScore;
  const isBlocked = typeof fraudScore === "number" && fraudScore >= 90;

  // Non-PII diagnostic log visible in Netlify -> Logs -> Functions
  console.log(
    JSON.stringify({
      event: "lead_scored",
      decision: isBlocked ? "BLOCKED" : "QUALIFIED",
      debug_forced: forceHighScore,
      fraud_score: fraudScore === "" ? "BLANK_FAIL_OPEN" : fraudScore,
      phone_score: phoneScore,
      email_score: emailScore,
      ip_score: ipScore,
    })
  );

  // Blocked path (>= 90): log to Google Sheet (if configured), skip Zapier, return normal response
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
      }).catch((err) => {
        console.error("[SheetLog] Failed to log blocked lead:", err?.message || err);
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