import { isIP } from "node:net";

const MAX_BODY_BYTES = 16_384; // 16 KB
const IPQS_TIMEOUT_MS = 5_000; // 5-second timeout for parallel IPQS lookups
const WEBHOOK_TIMEOUT_MS = 4_000; // 4-second timeout for Sheet / Zapier webhooks (keeps total < 10s Netlify limit)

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

    const elapsed = Date.now() - start;
    const rawText = await res.text();

    if (!res.ok) {
      console.warn(
        `[IPQS:${label}] HTTP ${res.status} (${elapsed}ms): ${rawText.slice(0, 200)}`
      );
      return null;
    }

    let data;
    try {
      data = JSON.parse(rawText);
    } catch {
      console.warn(
        `[IPQS:${label}] Non-JSON response (${elapsed}ms): ${rawText.slice(0, 200)}`
      );
      return null;
    }

    if (
      data &&
      data.success === true &&
      typeof data.fraud_score === "number" &&
      Number.isFinite(data.fraud_score)
    ) {
      console.log(
        `[IPQS:${label}] Success (${elapsed}ms) -> fraud_score=${data.fraud_score}`
      );
      return data.fraud_score;
    }

    console.warn(
      `[IPQS:${label}] Unsuccessful lookup (${elapsed}ms): success=${data?.success}, message=${data?.message || "none"}`
    );
    return null;
  } catch (err) {
    console.warn(
      `[IPQS:${label}] Timeout/error (${Date.now() - start}ms): ${err?.name || "Error"} - ${err?.message || err}`
    );
    return null;
  }
}

export default async (req, context) => {
  const requestId = Math.random().toString(36).slice(2, 8);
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
    console.warn(
      `[submit-lead:${requestId}] Rejected: Same-origin check failed (origin=${req.headers.get("origin")}, host=${req.headers.get("host")})`
    );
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

  const debugOverrideEnabled = process.env.ALLOW_DEBUG_FRAUD_OVERRIDE === "true";
  const forceHighScore =
    debugOverrideEnabled && rawPayload._debugForceHighScore === true;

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
    console.warn(`[submit-lead:${requestId}] Missing IPQS_KEY env var; failing open.`);
  }

  // Run all 3 IPQS checks in parallel with a 5-second timeout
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

  // Qualify lead if either phone OR email scores under 90
  const phonePassed = typeof phoneScore === "number" && phoneScore < 90;
  const emailPassed = typeof emailScore === "number" && emailScore < 90;
  const hasHighContactScore =
    (typeof phoneScore === "number" && phoneScore >= 90) ||
    (typeof emailScore === "number" && emailScore >= 90);
  const hasHighIpOnly =
    phoneScore === null &&
    emailScore === null &&
    typeof ipScore === "number" &&
    ipScore >= 90;

  const isBlocked =
    forceHighScore ||
    (!(phonePassed || emailPassed) && (hasHighContactScore || hasHighIpOnly));

  // If the lead qualifies, discard any score >= 90 so fraudScore reflects the accepted check(s)
  const effectiveScores = isBlocked
    ? validScores
    : validScores.filter((s) => s < 90);

  const computedFraudScore =
    effectiveScores.length > 0 ? Math.max(...effectiveScores) : "";
  const fraudScore = forceHighScore ? 95 : computedFraudScore;

  const blockReason = isBlocked
    ? buildBlockReason({ forceHighScore, phoneScore, emailScore, ipScore })
    : "";

  console.log(
    `[submit-lead:${requestId}] Decision=${isBlocked ? "BLOCKED" : "QUALIFIED"} | fraudScore=${fraudScore === "" ? "BLANK_FAIL_OPEN" : fraudScore} | phone=${phoneScore} (pass=${phonePassed}) | email=${emailScore} (pass=${emailPassed}) | ip=${ipScore}${blockReason ? ` | reason=${blockReason}` : ""}`
  );

  // Blocked path: log all 10 columns to Google Sheet and skip Zapier
  if (isBlocked) {
    const sheetUrl = process.env.BLOCKED_SHEET_WEBHOOK_URL;
    if (!sheetUrl) {
      console.warn(
        `[submit-lead:${requestId}] BLOCKED_SHEET_WEBHOOK_URL is not set; skipping Sheet log.`
      );
    } else {
      const sheetPayload = {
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
      };

      try {
        const sheetRes = await fetch(sheetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
          body: JSON.stringify(sheetPayload),
        });
        const sheetText = await sheetRes.text();
        console.log(
          `[submit-lead:${requestId}] Google Sheet response HTTP ${sheetRes.status}: ${sheetText.slice(0, 200)}`
        );
      } catch (err) {
        console.error(
          `[submit-lead:${requestId}] Google Sheet fetch error:`,
          err?.message || err
        );
      }
    }

    return new Response(
      JSON.stringify({ ok: true, qualified: false, fraud_score: fraudScore }),
      {
        status: 200,
        headers: jsonHeaders,
      }
    );
  }

  // Qualified or fail-open: forward exact Step-2 payload + fraud_score to Zapier
  const zapierUrl = process.env.ZAPIER_WEBHOOK_URL;
  if (!zapierUrl) {
    console.error(`[submit-lead:${requestId}] Missing ZAPIER_WEBHOOK_URL env var!`);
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

  console.log(
    `[submit-lead:${requestId}] Outgoing Zapier payload: ${JSON.stringify(zapierPayload)}`
  );

  try {
    const zapRes = await fetch(zapierUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
      body: JSON.stringify(zapierPayload),
    });

    const zapBody = await zapRes.text();
    console.log(
      `[submit-lead:${requestId}] Zapier response HTTP ${zapRes.status}: ${zapBody.slice(0, 200)}`
    );

    if (!zapRes.ok) {
      return new Response(JSON.stringify({ ok: false, error: "Upstream Webhook Error" }), {
        status: 502,
        headers: jsonHeaders,
      });
    }
  } catch (err) {
    console.error(
      `[submit-lead:${requestId}] Zapier network/timeout error:`,
      err?.message || err
    );
    return new Response(JSON.stringify({ ok: false, error: "Upstream Network Error" }), {
      status: 502,
      headers: jsonHeaders,
    });
  }

  return new Response(
    JSON.stringify({ ok: true, qualified: true, fraud_score: fraudScore }),
    {
      status: 200,
      headers: jsonHeaders,
    }
  );
};