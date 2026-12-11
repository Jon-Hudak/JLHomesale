import { isIP } from "node:net";

const MAX_BODY_BYTES = 16_384; // 16 KB
const IPQS_TIMEOUT_MS = 2_000; // 2-second timeout
const SHEET_TIMEOUT_MS = 5_000;

function isSameOriginRequest(req) {
  const sourceHeader = req.headers.get("origin") || req.headers.get("referer");
  if (!sourceHeader) {
    const fetchSite = req.headers.get("sec-fetch-site");
    return fetchSite === "same-origin" || fetchSite === "same-site";
  }

  let sourceHost;
  try {
    sourceHost = new URL(sourceHeader).host;
  } catch {
    return false;
  }

  const candidateHosts = new Set();
  for (const headerName of ["x-forwarded-host", "host"]) {
    const val = req.headers.get(headerName);
    if (val) {
      candidateHosts.add(val.split(",")[0].trim());
    }
  }
  try {
    candidateHosts.add(new URL(req.url).host);
  } catch {
    // Ignore malformed req.url
  }

  return candidateHosts.has(sourceHost);
}

function sanitizeText(value, maxLen = 250) {
  return String(value ?? "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .trim()
    .slice(0, maxLen);
}

function sanitizeForSheet(value, maxLen = 250) {
  const clean = sanitizeText(value, maxLen);
  if (/^[=+\-@\t\r]/.test(clean)) {
    return `'${clean}`;
  }
  return clean;
}

function buildBlockReason({ forceHighScore, phoneScore, emailScore, ipScore }) {
  const triggers = [];
  if (typeof phoneScore === "number" && phoneScore >= 90) {
    triggers.push(`Phone (${phoneScore})`);
  }
  if (typeof emailScore === "number" && emailScore >= 90) {
    triggers.push(`Email (${emailScore})`);
  }
  if (typeof ipScore === "number" && ipScore >= 90) {
    triggers.push(`IP (${ipScore})`);
  }

  if (forceHighScore) {
    return triggers.length > 0
      ? `Debug Override (95) + ${triggers.join(", ")}`
      : "Debug Force High Score (95)";
  }

  return triggers.length > 0 ? triggers.join(", ") : "High Fraud Score (>= 90)";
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

  // Only honor debug high-score override when explicitly enabled via Netlify env var
  const debugOverrideEnabled = process.env.ALLOW_DEBUG_FRAUD_OVERRIDE === "true";
  const forceHighScore =
    debugOverrideEnabled && rawPayload._debugForceHighScore === true;

  // Use Netlify's edge-verified IP rather than spoofable forwarded headers
  const candidateIp = sanitizeText(
    context.ip || req.headers.get("x-nf-client-connection-ip") || "",
    45
  );
  const visitorIp = isIP(candidateIp) !== 0 ? candidateIp : "";

  const firstName = sanitizeText(rawPayload.firstName, 100);
  const lastName = sanitizeText(rawPayload.lastName, 100);
  const fullName =
    sanitizeText(rawPayload.fullName, 200) ||
    [firstName, lastName].filter(Boolean).join(" ");

  const cleanPhone = String(rawPayload.phoneNumber ?? "")
    .replace(/\D/g, "")
    .slice(0, 15);
  const cleanEmail = sanitizeText(rawPayload.emailAddress, 254).toLowerCase();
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
  const blockReason = isBlocked
    ? buildBlockReason({ forceHighScore, phoneScore, emailScore, ipScore })
    : "";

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
      reason: blockReason || undefined,
    })
  );

  // Blocked path (>= 90): log all 10 columns to Google Sheet, skip Zapier, return normal response
  if (isBlocked) {
    const sheetUrl = process.env.BLOCKED_SHEET_WEBHOOK_URL;
    if (!sheetUrl) {
      console.warn("[SheetLog] BLOCKED_SHEET_WEBHOOK_URL is not set; skipping Sheet log.");
    } else {
      try {
        const sheetRes = await fetch(sheetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          signal: AbortSignal.timeout(SHEET_TIMEOUT_MS),
          body: JSON.stringify({
            secret: process.env.SHEET_WEBHOOK_SECRET || "",
            timestamp: new Date().toISOString(),
            name: sanitizeForSheet(fullName, 150),
            phone: sanitizeForSheet(rawPayload.formattedPhone || cleanPhone, 40),
            email: sanitizeForSheet(cleanEmail, 254),
            ip: sanitizeForSheet(visitorIp, 45),
            phone_score: phoneScore ?? "",
            email_score: emailScore ?? "",
            ip_score: ipScore ?? "",
            max_fraud_score: fraudScore,
            reason: sanitizeForSheet(blockReason, 200),
          }),
        });
        const sheetText = await sheetRes.text();
        console.log(`[SheetLog] HTTP ${sheetRes.status}: ${sheetText.slice(0, 120)}`);
      } catch (err) {
        console.error("[SheetLog] Failed to log blocked lead:", err?.message || err);
      }
    }

    return new Response(JSON.stringify({ ok: true, qualified: false }), {
      status: 200,
      headers: jsonHeaders,
    });
  }

  // Qualified (< 90) or fail-open timeout (blank): build exact Step-2 payload + fraud_score
  const zapierUrl = process.env.ZAPIER_WEBHOOK_URL;
  if (!zapierUrl) {
    console.error("[Config] Missing ZAPIER_WEBHOOK_URL env var.");
    return new Response(JSON.stringify({ ok: false, error: "Server Misconfigured" }), {
      status: 500,
      headers: jsonHeaders,
    });
  }

  const zapierPayload = {
    propertyAddress: sanitizeText(rawPayload.propertyAddress, 300),
    propertyStreet: sanitizeText(rawPayload.propertyStreet, 200),
    propertyCity: sanitizeText(rawPayload.propertyCity, 100),
    propertyState: sanitizeText(rawPayload.propertyState, 50),
    propertyZip: sanitizeText(rawPayload.propertyZip, 20),
    firstName,
    lastName,
    fullName,
    phoneNumber: cleanPhone,
    formattedPhone: sanitizeText(rawPayload.formattedPhone, 30),
    emailAddress: cleanEmail,
    consent: Boolean(rawPayload.consent),
    utm_source: sanitizeText(rawPayload.utm_source, 150),
    utm_medium: sanitizeText(rawPayload.utm_medium, 150),
    utm_campaign: sanitizeText(rawPayload.utm_campaign, 150),
    utm_term: sanitizeText(rawPayload.utm_term, 150),
    utm_content: sanitizeText(rawPayload.utm_content, 150),
    gclid: sanitizeText(rawPayload.gclid, 200),
    gbraid: sanitizeText(rawPayload.gbraid, 200),
    wbraid: sanitizeText(rawPayload.wbraid, 200),
    submittedAt: sanitizeText(rawPayload.submittedAt, 50) || new Date().toISOString(),
    sourceUrl: sanitizeText(rawPayload.sourceUrl, 500),
    fraud_score: fraudScore,
  };

  try {
    const zapRes = await fetch(zapierUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(zapierPayload),
    });

    console.log(
      JSON.stringify({
        event: "zapier_forwarded",
        status: zapRes.status,
        field_count: Object.keys(zapierPayload).length,
        has_address: Boolean(zapierPayload.propertyAddress),
        has_phone: Boolean(zapierPayload.phoneNumber),
        has_email: Boolean(zapierPayload.emailAddress),
        fraud_score: zapierPayload.fraud_score === "" ? "BLANK" : zapierPayload.fraud_score,
      })
    );

    if (!zapRes.ok) {
      return new Response(JSON.stringify({ ok: false, error: "Upstream Webhook Error" }), {
        status: 502,
        headers: jsonHeaders,
      });
    }
  } catch (err) {
    console.error("[Zapier] Upstream network error:", err?.message || err);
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