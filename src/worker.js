const TTL_OPTIONS = [
  ["Auto", 1],
  ["1 min", 60],
  ["2 min", 120],
  ["5 min", 300],
  ["10 min", 600],
  ["15 min", 900],
  ["30 min", 1800],
  ["1 hr", 3600],
  ["2 hr", 7200],
  ["5 hr", 18000],
  ["12 hr", 43200],
  ["1 day", 86400],
];
const TTL_ALLOWED = new Set(TTL_OPTIONS.map(([, s]) => s));

const KV_AUTH_KEY = "gui:auth:v1";
const KV_STATE_KEY = "gui:state:v1";
const SESSION_TTL_SECONDS = 60 * 60 * 24;

const PBKDF2_ITERATIONS = 210000;
const PBKDF2_HASH_BYTES = 32;

const RATE_LIMIT_WINDOW_SECONDS = 60;
const RATE_LIMIT_MAX_FAILURES = 10;

function isWebGuiEnabled(env) {
  const val = env?.WEB_GUI;
  if (val === true) return true;
  if (typeof val === "string") {
    return val.trim().toLowerCase() === "true";
  }
  return false;
}

function getKv(env) {
  return env?.DDNS_KV || null;
}

function getKvEncKey(env) {
  const key = typeof env?.KV_ENC_KEY === "string" ? env.KV_ENC_KEY.trim() : "";
  if (key && key.length < 32) {
    throw new Error("KV_ENC_KEY must be at least 32 characters long.");
  }
  return key;
}

function normalizeHostname(raw) {
  return String(raw || "").trim().toLowerCase().replace(/\.$/, "");
}

function assertRequiredSecrets(env, requireDdnsSecret = true) {
  const ddnsSecret = (env?.DDNS_SECRET || "").trim();
  const apiToken = (env?.CF_API_TOKEN || "").trim();
  const zoneId = (env?.CF_ZONE_ID || "").trim();

  if (requireDdnsSecret && !ddnsSecret) {
    return { ok: false, code: "MISSING_DDNS_SECRET", error: "DDNS_SECRET is not set in Worker secrets." };
  }
  if (!apiToken) {
    return { ok: false, code: "MISSING_API_TOKEN", error: "CF_API_TOKEN is not set in Worker secrets." };
  }
  if (!zoneId) {
    return { ok: false, code: "MISSING_ZONE_ID", error: "CF_ZONE_ID is not configured." };
  }
  return { ok: true, ddnsSecret, apiToken, zoneId };
}

// Reject leading zeros so "01.2.3.4" doesn't slip past and fail later in CF.
function isValidIpv4(ip) {
  if (typeof ip !== "string") return false;
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function validateStrongPassword(pw) {
  if (typeof pw !== "string" || pw.length < 8) {
    return "Password must be at least 8 characters long.";
  }
  if (!/[A-Z]/.test(pw)) {
    return "Password must contain at least one capital (uppercase) letter.";
  }
  if (!/[a-z]/.test(pw)) {
    return "Password must contain at least one small (lowercase) letter.";
  }
  if (!/[0-9]/.test(pw)) {
    return "Password must contain at least one number.";
  }
  if (!/[^A-Za-z0-9]/.test(pw)) {
    return "Password must contain at least one symbol.";
  }
  return null;
}

function validateUsername(u) {
  if (typeof u !== "string") return "Username is required.";
  const cleaned = u.trim();
  if (cleaned.length < 3 || cleaned.length > 64) {
    return "Username must be between 3 and 64 characters.";
  }
  return null;
}

function toHex(buf) {
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return toHex(digest);
}

function randomHex(bytes = 24) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Constant-time compare for equal-length byte arrays (returns false on length mismatch).
// WebCrypto's crypto.subtle.timingSafeEqual is not available in all Workers runtimes,
// so we do a length-checked XOR accumulator.
function timingSafeEqualBytes(a, b) {
  const ab = a instanceof Uint8Array ? a : new Uint8Array(a);
  const bb = b instanceof Uint8Array ? b : new Uint8Array(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i += 1) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function timingSafeEqualHex(aHex, bHex) {
  try {
    return timingSafeEqualBytes(base64ToBytes(hexToBase64(aHex)), base64ToBytes(hexToBase64(bHex)));
  } catch (_) {
    return false;
  }
}

function hexToBase64(hex) {
  const clean = String(hex || "");
  if (clean.length % 2 !== 0) throw new Error("bad hex");
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return bytesToBase64(bytes);
}

// PBKDF2-SHA256 via WebCrypto. Returns hex.
async function pbkdf2Hex(password, saltHex, iterations = PBKDF2_ITERATIONS) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode(saltHex),
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    PBKDF2_HASH_BYTES * 8
  );
  return toHex(bits);
}

// ---------- KV encryption (unchanged design, same AAD) ----------

function aadForKey(kvKey) {
  return new TextEncoder().encode(`ddns-worker:kv:v1:${kvKey}`);
}

async function deriveAesKey(secretKeyString, kvKey) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(secretKeyString),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: enc.encode(`ddns-worker-kv-v1:${kvKey}`),
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encodeKvRecord(kvKey, plainObj, kvEncKey) {
  const serialized = JSON.stringify(plainObj);
  if (!kvEncKey) {
    return serialized;
  }
  const aesKey = await deriveAesKey(kvEncKey, kvKey);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const encoded = new TextEncoder().encode(serialized);
  const cipherBuf = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aadForKey(kvKey),
    },
    aesKey,
    encoded
  );
  return `enc:v1:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(cipherBuf))}`;
}

async function decodeKvRecord(kvKey, storedVal, kvEncKey) {
  if (!storedVal) return null;
  if (typeof storedVal === "string" && storedVal.startsWith("enc:v1:")) {
    if (!kvEncKey) {
      throw new Error("KV_ENC_KEY secret is required to decrypt KV data.");
    }
    const parts = storedVal.split(":");
    if (parts.length !== 4) {
      throw new Error("Malformed encrypted KV payload.");
    }
    const iv = base64ToBytes(parts[2]);
    const cipherBytes = base64ToBytes(parts[3]);
    const aesKey = await deriveAesKey(kvEncKey, kvKey);
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aadForKey(kvKey),
      },
      aesKey,
      cipherBytes
    );
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }
  return typeof storedVal === "string" ? JSON.parse(storedVal) : storedVal;
}

async function kvGetJson(kv, kvKey, kvEncKey) {
  const raw = await kv.get(kvKey, { type: "text" });
  return decodeKvRecord(kvKey, raw, kvEncKey);
}

async function kvPutJson(kv, kvKey, valueObj, kvEncKey, options = undefined) {
  const encoded = await encodeKvRecord(kvKey, valueObj, kvEncKey);
  if (options) {
    await kv.put(kvKey, encoded, options);
  } else {
    await kv.put(kvKey, encoded);
  }
}

// ---------- Auth record ----------

async function getOrInitAuthRecord(kv, kvEncKey) {
  const existing = await kvGetJson(kv, KV_AUTH_KEY, kvEncKey);
  if (existing && existing.username && existing.salt && existing.passwordHash) {
    // Migrate legacy records lazily: they'll be upgraded on next successful login
    // via upgradeAuthRecordIfLegacy() below. Ensure sessionEpoch exists so token
    // verification is consistent even before the upgrade happens.
    if (!existing.sessionEpoch) {
      existing.sessionEpoch = randomHex(16);
      try {
        await kvPutJson(kv, KV_AUTH_KEY, existing, kvEncKey);
      } catch (_) {
        // If KV write fails here, we still return the in-memory epoch.
        // Sessions signed against the old (missing) epoch will simply be rejected,
        // which is the safe direction.
      }
    }
    if (!existing.kdf) existing.kdf = "sha256-legacy";
    if (!existing.iterations) existing.iterations = 0;
    return existing;
  }
  const salt = randomHex(16);
  const iterations = PBKDF2_ITERATIONS;
  const passwordHash = await pbkdf2Hex("Admin", salt, iterations);
  const record = {
    username: "Admin",
    salt,
    passwordHash,
    kdf: "pbkdf2-sha256",
    iterations,
    sessionEpoch: randomHex(16),
    mustChangePassword: true,
    updatedAt: new Date().toISOString(),
  };
  await kvPutJson(kv, KV_AUTH_KEY, record, kvEncKey);
  return record;
}

// Verifies a password against the auth record and returns:
//   { ok: true, record: maybeUpgradedRecord }
//   { ok: false }
// If the record is legacy sha256, a successful verify triggers an in-place
// upgrade to PBKDF2 (with a fresh salt) and a sessionEpoch bump.
async function verifyPassword(kv, kvEncKey, authRec, password) {
  const candidate = String(password || "");
  if (authRec.kdf === "sha256-legacy" || !authRec.iterations) {
    const legacyHash = await sha256Hex(`${authRec.salt}:${candidate}`);
    if (!timingSafeEqualHex(legacyHash, authRec.passwordHash)) {
      return { ok: false };
    }
    // Upgrade to PBKDF2
    const newSalt = randomHex(16);
    const iterations = PBKDF2_ITERATIONS;
    const newHash = await pbkdf2Hex(candidate, newSalt, iterations);
    const upgraded = {
      ...authRec,
      salt: newSalt,
      passwordHash: newHash,
      kdf: "pbkdf2-sha256",
      iterations,
      sessionEpoch: randomHex(16),
      updatedAt: new Date().toISOString(),
    };
    await kvPutJson(kv, KV_AUTH_KEY, upgraded, kvEncKey);
    return { ok: true, record: upgraded };
  }

  const candidateHash = await pbkdf2Hex(candidate, authRec.salt, authRec.iterations);
  if (!timingSafeEqualHex(candidateHash, authRec.passwordHash)) {
    return { ok: false };
  }
  return { ok: true, record: authRec };
}

// ---------- Sessions ----------

async function getSessionSigningKey(kvEncKey, authRec) {
  // Always include KV_ENC_KEY AND salt AND sessionEpoch so that:
  //  - rotating the password (new salt) invalidates tokens
  //  - calling /api/logout (new sessionEpoch) invalidates tokens
  //  - a KV blob leak alone is not enough to forge tokens when KV_ENC_KEY is set
  const material = `${kvEncKey || ""}|${authRec.salt}|${authRec.sessionEpoch}`;
  const keyBytes = new TextEncoder().encode(material);
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSession(kv, username, kvEncKey, authRec) {
  const expiresAt = Date.now() + SESSION_TTL_SECONDS * 1000;
  const payload = { u: username, exp: expiresAt, e: authRec.sessionEpoch };
  const payloadB64 = bytesToBase64(new TextEncoder().encode(JSON.stringify(payload)));
  const signingKey = await getSessionSigningKey(kvEncKey, authRec);
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    signingKey,
    new TextEncoder().encode(payloadB64)
  );
  const token = `${payloadB64}.${bytesToBase64(new Uint8Array(sigBuf))}`;
  return { token, expiresAt };
}

async function getSession(kv, request, kvEncKey, authRec) {
  const authHeader = (request.headers.get("Authorization") || "").trim();
  if (!authHeader.toLowerCase().startsWith("bearer ")) return null;
  const token = authHeader.slice(7).trim();
  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0) return null;

  const payloadB64 = token.slice(0, dotIdx);
  const sigB64 = token.slice(dotIdx + 1);
  if (!payloadB64 || !sigB64) return null;

  try {
    const signingKey = await getSessionSigningKey(kvEncKey, authRec);
    const sigBytes = base64ToBytes(sigB64);
    const valid = await crypto.subtle.verify(
      "HMAC",
      signingKey,
      sigBytes,
      new TextEncoder().encode(payloadB64)
    );
    if (!valid) return null;

    const decoded = JSON.parse(new TextDecoder().decode(base64ToBytes(payloadB64)));
    if (!decoded?.u || !decoded?.exp || Date.now() > Number(decoded.exp)) return null;
    if (authRec && decoded.u !== authRec.username) return null;
    if (authRec && decoded.e !== authRec.sessionEpoch) return null;
    return { username: decoded.u, expiresAt: Number(decoded.exp) };
  } catch (_) {
    return null;
  }
}

// ---------- CORS ----------

// Same-origin only. The GUI is served by this Worker, so cross-origin CORS is
// never needed. If an Origin header is present and matches the Worker origin,
// we reflect it; otherwise we omit ACAO entirely.
function corsHeadersFor(request) {
  const origin = request.headers.get("Origin");
  const self = new URL(request.url).origin;
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    Vary: "Origin",
  };
  if (origin && origin === self) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function jsonResponse(payload, status = 200, request = null) {
  const baseHeaders = {
    "Content-Type": "application/json; charset=utf-8",
  };
  const cors = request ? corsHeadersFor(request) : {};
  return new Response(JSON.stringify(payload), {
    status,
    headers: { ...baseHeaders, ...cors },
  });
}

// ---------- Rate limiting ----------

// Uses the Cloudflare rate-limiter binding if present; otherwise falls back to a
// KV-backed fixed-window counter so brute-force protection works out of the box.
async function enforceRateLimit(request, env, kv, bucket) {
  const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = `${bucket}:${clientIp}`;

  if (env?.DDNS_RATE_LIMITER && typeof env.DDNS_RATE_LIMITER.limit === "function") {
    const rateResult = await env.DDNS_RATE_LIMITER.limit({ key: clientIp });
    if (rateResult && rateResult.success === false) {
      return { limited: true };
    }
    return { limited: false };
  }

  if (!kv) {
    // No limiter binding and no KV — fail open rather than lock out the GUI,
    // but log so the operator notices.
    console.warn("Rate limiting unavailable: no DDNS_RATE_LIMITER binding and no KV.");
    return { limited: false };
  }

  const windowStart = Math.floor(Date.now() / 1000 / RATE_LIMIT_WINDOW_SECONDS);
  const counterKey = `ratelimit:v1:${key}:${windowStart}`;
  try {
    const raw = await kv.get(counterKey, { type: "text" });
    const count = raw ? Number(raw) : 0;
    if (count >= RATE_LIMIT_MAX_FAILURES) {
      return { limited: true };
    }
    await kv.put(counterKey, String(count + 1), {
      expirationTtl: RATE_LIMIT_WINDOW_SECONDS + 5,
    });
    return { limited: false };
  } catch (err) {
    console.error("KV rate-limit fallback error:", err);
    // Fail open on KV errors so a KV blip doesn't lock everyone out.
    return { limited: false };
  }
}

function logAuthEvent(request, eventName, extra = {}) {
  const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
  console.log(
    JSON.stringify({
      event: eventName,
      ip: clientIp,
      timestamp: new Date().toISOString(),
      ...extra,
    })
  );
}

// ---------- Assets / public index ----------

async function loadPublicIndexHtml(request, env) {
  if (!env?.ASSETS || typeof env.ASSETS.fetch !== "function") {
    return new Response("ASSETS binding not configured", { status: 500 });
  }
  const assetUrl = new URL("/index.html", request.url);
  const assetResp = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: "GET" }));
  if (!assetResp.ok) {
    return new Response("Web GUI asset not found", { status: 404 });
  }
  const htmlText = await assetResp.text();
  return new Response(htmlText, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

// ---------- DDNS helpers ----------

async function detectExternalIpv4(request) {
  const cfIp = (request.headers.get("CF-Connecting-IP") || "").trim();
  if (isValidIpv4(cfIp)) return cfIp;

  const resp = await fetch("https://api.ipify.org?format=json", {
    headers: { "User-Agent": "ddns-worker/1.0" },
  });
  if (!resp.ok) {
    throw new Error("Unable to detect external IPv4 address.");
  }
  const data = await resp.json();
  if (!isValidIpv4(data?.ip)) {
    throw new Error("Detected IP is not a valid IPv4 address.");
  }
  return data.ip.trim();
}

async function queryDnsAnswers(hostname, rrType) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${encodeURIComponent(rrType)}`;
  const resp = await fetch(url, {
    headers: { Accept: "application/dns-json" },
  });
  if (!resp.ok) {
    throw new Error(`DNS query failed (${resp.status})`);
  }
  const data = await resp.json();
  return Array.isArray(data?.Answer) ? data.Answer : [];
}

async function getDnsInfo(hostname) {
  const [aAnswers, aaaaAnswers] = await Promise.all([
    queryDnsAnswers(hostname, "A"),
    queryDnsAnswers(hostname, "AAAA"),
  ]);

  let ipv4 = null;
  for (const ans of aAnswers) {
    if (ans?.type === 1 && isValidIpv4(ans?.data)) {
      ipv4 = ans.data.trim();
      break;
    }
  }

  const hasAaaa = aaaaAnswers.some((ans) => ans?.type === 28);
  let recordType = "None";
  if (ipv4 && hasAaaa) recordType = "A + AAAA";
  else if (ipv4) recordType = "A";
  else if (hasAaaa) recordType = "AAAA";

  return { ipv4, hasAaaa, recordType };
}

async function listExactARecords(apiToken, zoneId, hostname) {
  const cleanHost = normalizeHostname(hostname);
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
  };
  const listUrl = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records?type=A&name=${encodeURIComponent(cleanHost)}`;
  const resp = await fetch(listUrl, { headers });
  const data = await resp.json();
  if (!resp.ok || !data?.success) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        {
          ok: false,
          error_code: "INVALID_API_TOKEN",
          error: data?.errors?.[0]?.message || "Failed to list DNS records.",
        },
        400
      ),
    };
  }
  const results = Array.isArray(data.result) ? data.result : [];
  if (results.length > 1) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        {
          ok: false,
          error_code: "AMBIGUOUS_RECORD",
          error: `Multiple A records found for hostname "${cleanHost}"`,
        },
        400
      ),
    };
  }
  return { ok: true, record: results.length === 1 ? results[0] : null };
}

// Returns the authoritative A record's metadata (ttl, proxied, content) from
// the Cloudflare API. Unlike the old version, this does NOT swallow API errors
// — it returns { ok: false, errorResponse } so callers can surface a real error
// instead of pretending the hostname doesn't exist.
async function getAuthoritativeRecordMeta(apiToken, zoneId, hostname) {
  const lookup = await listExactARecords(apiToken, zoneId, hostname);
  if (!lookup.ok) {
    return { ok: false, errorResponse: lookup.errorResponse };
  }
  const rec = lookup.record;
  if (!rec) {
    return { ok: true, found: false, ttl: null, proxied: false, content: null };
  }
  const proxied = Boolean(rec.proxied);
  const actualTtl = proxied ? 1 : Number(rec.ttl);
  return {
    ok: true,
    found: true,
    ttl: Number.isFinite(actualTtl) && actualTtl > 0 ? actualTtl : null,
    proxied,
    content: rec.content || null,
  };
}

function normalizeStaticRecordTtl(recordTtl, requestedTtl, proxied) {
  if (proxied) return 1;
  if (typeof recordTtl === "number" && Number.isFinite(recordTtl) && recordTtl > 0) {
    return recordTtl === 1 || TTL_ALLOWED.has(recordTtl) ? recordTtl : requestedTtl;
  }
  return requestedTtl;
}

async function updateCloudflareRecord(apiToken, zoneId, hostname, targetIp, ttl) {
  const cleanHost = normalizeHostname(hostname);
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
  };

  const lookup = await listExactARecords(apiToken, zoneId, cleanHost);
  if (!lookup.ok) {
    return lookup.errorResponse;
  }

  const existing = lookup.record;
  if (!existing) {
    return jsonResponse(
      {
        ok: false,
        error_code: "INVALID_HOSTNAME",
        error: `Hostname "${cleanHost}" is not available or it is not managed by this DDNS worker`,
      },
      404
    );
  }

  const previousIp = existing?.content || null;
  const proxied = typeof existing?.proxied === "boolean" ? existing.proxied : false;
  const effectiveTtl = proxied ? 1 : ttl;

  const body = JSON.stringify({
    type: "A",
    name: cleanHost,
    content: targetIp,
    ttl: effectiveTtl,
    proxied,
  });

  const targetUrl = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(existing.id)}`;
  const saveResp = await fetch(targetUrl, { method: "PUT", headers, body });
  const saveData = await saveResp.json();
  if (!saveResp.ok || !saveData?.success) {
    return jsonResponse(
      {
        ok: false,
        error_code: "CF_UPDATE_FAILED",
        error: saveData?.errors?.[0]?.message || "Failed to update DNS record.",
      },
      400
    );
  }

  const savedProxied = Boolean(saveData.result?.proxied);
  const reportedTtl = normalizeStaticRecordTtl(saveData.result?.ttl, effectiveTtl, savedProxied);

  return jsonResponse({
    ok: true,
    updated: true,
    hostname: cleanHost,
    record_type: "A",
    previous_ip: previousIp,
    ip: saveData.result?.content || targetIp,
    ttl: reportedTtl,
    proxied: savedProxied,
    proxy_status: savedProxied ? "Proxied" : "DNS Only",
  });
}

async function createCloudflareRecord(apiToken, zoneId, hostname, targetIp, ttl) {
  const cleanHost = normalizeHostname(hostname);
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
  };

  const lookup = await listExactARecords(apiToken, zoneId, cleanHost);
  if (!lookup.ok) {
    return lookup.errorResponse;
  }

  if (lookup.record) {
    return jsonResponse(
      {
        ok: false,
        error_code: "HOSTNAME_EXISTS",
        error: `Hostname "${cleanHost}" already exists`,
      },
      409
    );
  }

  const effectiveTtl = ttl;
  const body = JSON.stringify({
    type: "A",
    name: cleanHost,
    content: targetIp,
    ttl: effectiveTtl,
    proxied: false,
  });

  const createUrl = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records`;
  const createResp = await fetch(createUrl, { method: "POST", headers, body });
  const createData = await createResp.json();
  if (!createResp.ok || !createData?.success) {
    return jsonResponse(
      {
        ok: false,
        error_code: "CF_CREATE_FAILED",
        error: createData?.errors?.[0]?.message || "Failed to create DNS record.",
      },
      400
    );
  }

  const savedProxied = Boolean(createData.result?.proxied);
  const reportedTtl = normalizeStaticRecordTtl(createData.result?.ttl, effectiveTtl, savedProxied);
  const createdIp = createData.result?.content || targetIp;

  return jsonResponse({
    ok: true,
    created: true,
    hostname: cleanHost,
    ip: createdIp,
    ttl: reportedTtl,
    proxied: savedProxied,
    proxy_status: savedProxied ? "Proxied" : "DNS Only",
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeadersFor(request),
      });
    }

    const kv = getKv(env);
    const guiEnabled = isWebGuiEnabled(env);

    if (request.method === "GET") {
      if (!guiEnabled) {
        return new Response("Not Found", { status: 404 });
      }
      if (url.pathname === "/" || url.pathname === "/index.html") {
        return await loadPublicIndexHtml(request, env);
      }
      return new Response("Not Found", { status: 404 });
    }

    if (request.method !== "POST") {
      return jsonResponse(
        { ok: false, error_code: "METHOD_NOT_ALLOWED", error: "Method not allowed" },
        405,
        request
      );
    }

    let payload = {};
    try {
      payload = await request.json();
    } catch (_) {
      return jsonResponse(
        { ok: false, error_code: "INVALID_JSON", error: "Invalid JSON body" },
        400,
        request
      );
    }

    // ---------------- Web GUI API ----------------
    if (url.pathname.startsWith("/api/")) {
      if (!guiEnabled) {
        return jsonResponse({ ok: false, error: "Web GUI is disabled (WEB_GUI=false)" }, 403, request);
      }
      if (!kv) {
        return jsonResponse({ ok: false, error: "KV namespace DDNS_KV is not bound" }, 500, request);
      }

      let kvEncKey = "";
      try {
        kvEncKey = getKvEncKey(env);
      } catch (err) {
        console.error("KV_ENC_KEY config error:", err);
        // Do not leak the specific config error to the client.
        return jsonResponse({ ok: false, error: "Server configuration error." }, 500, request);
      }

      // ---- /api/login ----
      if (url.pathname === "/api/login") {
        try {
          const username = String(payload?.username || "").trim();
          const password = String(payload?.password || "");

          const authRec = await getOrInitAuthRecord(kv, kvEncKey);
          const verify = await verifyPassword(kv, kvEncKey, authRec, password);
          const usernameOk = timingSafeEqualBytes(
            new TextEncoder().encode(username),
            new TextEncoder().encode(authRec.username)
          );

          if (!usernameOk || !verify.ok) {
            logAuthEvent(request, "WRONG_GUI_CREDENTIALS", { pathname: url.pathname });
            const rl = await enforceRateLimit(request, env, kv, "gui-login");
            if (rl.limited) {
              return jsonResponse(
                { ok: false, error_code: "RATE_LIMITED", error: "Too many failed attempts. Try again later." },
                429,
                request
              );
            }
            return jsonResponse({ ok: false, error: "Invalid username or password." }, 401, request);
          }

          const effectiveAuth = verify.record;
          const sess = await createSession(kv, effectiveAuth.username, kvEncKey, effectiveAuth);
          return jsonResponse(
            {
              ok: true,
              token: sess.token,
              username: effectiveAuth.username,
              mustChangePassword: Boolean(effectiveAuth.mustChangePassword),
            },
            200,
            request
          );
        } catch (err) {
          console.error("Login error:", err);
          return jsonResponse({ ok: false, error: "Login failed." }, 500, request);
        }
      }

      // ---- All other /api/* require a session ----
      let authRec = null;
      try {
        authRec = await getOrInitAuthRecord(kv, kvEncKey);
      } catch (err) {
        console.error("Auth lookup error:", err);
        return jsonResponse({ ok: false, error: "Auth lookup failed." }, 500, request);
      }

      let sess = null;
      try {
        sess = await getSession(kv, request, kvEncKey, authRec);
      } catch (err) {
        console.error("Session check error:", err);
        return jsonResponse({ ok: false, error: "Session check failed." }, 500, request);
      }
      if (!sess) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401, request);
      }

      // ---- /api/logout ----
      if (url.pathname === "/api/logout") {
        try {
          const rotated = {
            ...authRec,
            sessionEpoch: randomHex(16),
            updatedAt: new Date().toISOString(),
          };
          await kvPutJson(kv, KV_AUTH_KEY, rotated, kvEncKey);
          return jsonResponse({ ok: true }, 200, request);
        } catch (err) {
          console.error("Logout error:", err);
          return jsonResponse({ ok: false, error: "Logout failed." }, 500, request);
        }
      }

      // ---- /api/change-password and /api/settings/credentials ----
      if (url.pathname === "/api/change-password" || url.pathname === "/api/settings/credentials") {
        try {
          const nextUsername =
            payload?.username !== undefined && String(payload.username).trim() !== ""
              ? String(payload.username).trim()
              : authRec.username;
          const userErr = validateUsername(nextUsername);
          if (userErr) {
            return jsonResponse({ ok: false, error: userErr }, 400, request);
          }

          const newPassword = String(payload?.newPassword || "");
          let nextSalt = authRec.salt;
          let nextHash = authRec.passwordHash;
          let nextKdf = authRec.kdf || "pbkdf2-sha256";
          let nextIterations = authRec.iterations || PBKDF2_ITERATIONS;

          if (newPassword) {
            const errMsg = validateStrongPassword(newPassword);
            if (errMsg) {
              return jsonResponse({ ok: false, error: errMsg }, 400, request);
            }
            nextSalt = randomHex(16);
            nextIterations = PBKDF2_ITERATIONS;
            nextHash = await pbkdf2Hex(newPassword, nextSalt, nextIterations);
            nextKdf = "pbkdf2-sha256";
          } else if (authRec.mustChangePassword) {
            return jsonResponse(
              { ok: false, error: "Password must be set on first login." },
              400,
              request
            );
          }

          // Bumping sessionEpoch invalidates ALL outstanding tokens, including
          // the caller's — we return a fresh token so the caller stays logged in.
          const updatedAuth = {
            ...authRec,
            username: nextUsername,
            salt: nextSalt,
            passwordHash: nextHash,
            kdf: nextKdf,
            iterations: nextIterations,
            sessionEpoch: randomHex(16),
            mustChangePassword: false,
            updatedAt: new Date().toISOString(),
          };
          await kvPutJson(kv, KV_AUTH_KEY, updatedAuth, kvEncKey);
          const freshSess = await createSession(kv, updatedAuth.username, kvEncKey, updatedAuth);
          return jsonResponse(
            {
              ok: true,
              username: updatedAuth.username,
              mustChangePassword: false,
              token: freshSess.token,
            },
            200,
            request
          );
        } catch (err) {
          console.error("Credential update error:", err);
          return jsonResponse({ ok: false, error: "Failed to update credentials." }, 500, request);
        }
      }

      if (authRec.mustChangePassword) {
        return jsonResponse(
          { ok: false, error: "Password change required before accessing state." },
          403,
          request
        );
      }

      // ---- /api/state/get ----
      if (url.pathname === "/api/state/get") {
        try {
          const decoded = await kvGetJson(kv, KV_STATE_KEY, kvEncKey);
          if (!decoded) {
            return jsonResponse(
              {
                ok: true,
                username: authRec.username,
                mustChangePassword: false,
                encrypted: Boolean(kvEncKey),
                slots: [],
              },
              200,
              request
            );
          }
          return jsonResponse(
            {
              ok: true,
              username: authRec.username,
              mustChangePassword: false,
              encrypted: Boolean(kvEncKey),
              slots: Array.isArray(decoded?.slots) ? decoded.slots : [],
            },
            200,
            request
          );
        } catch (err) {
          console.error("State read error:", err);
          return jsonResponse({ ok: false, error: "Failed to read KV state." }, 500, request);
        }
      }

      // ---- /api/state/save ----
      if (url.pathname === "/api/state/save") {
        try {
          const incomingSlots = Array.isArray(payload?.slots) ? payload.slots : [];
          const sanitized = incomingSlots.map((item) => ({
            enabled: Boolean(item?.enabled),
            hostname: String(item?.hostname || "").trim(),
            worker: String(item?.worker || "").trim(),
            secret: String(item?.secret || "").trim(),
            ip: String(item?.ip || "").trim(),
            ttl: TTL_ALLOWED.has(Number(item?.ttl)) ? Number(item.ttl) : 1,
          }));
          await kvPutJson(
            kv,
            KV_STATE_KEY,
            { slots: sanitized, updatedAt: new Date().toISOString() },
            kvEncKey
          );
          return jsonResponse(
            { ok: true, encrypted: Boolean(kvEncKey), count: sanitized.length },
            200,
            request
          );
        } catch (err) {
          console.error("State save error:", err);
          return jsonResponse({ ok: false, error: "Failed to save KV state." }, 500, request);
        }
      }

      return jsonResponse({ ok: false, error: "Unknown endpoint" }, 404, request);
    }

    // ---------------- DDNS update endpoint ----------------
    // NOTE: the DDNS secret is a zone-wide write credential: anyone with it can
    // point any A record in the configured zone at any IPv4. If you need
    // per-host scoping, add a DDNS_ALLOWED_HOSTS env var (comma-separated
    // suffixes) and reject hostnames that don't match.
    const reqCheck = assertRequiredSecrets(env, true);
    if (!reqCheck.ok) {
      console.error("DDNS config error:", reqCheck.code);
      return jsonResponse(
        { ok: false, error_code: reqCheck.code, error: reqCheck.error },
        500,
        request
      );
    }

    const authHeader = (request.headers.get("Authorization") || "").trim();
    const providedSecret = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";

    if (!providedSecret || providedSecret !== reqCheck.ddnsSecret) {
      logAuthEvent(request, "WRONG_DDNS_SECRET", { pathname: url.pathname });
      const rl = await enforceRateLimit(request, env, kv, "ddns-secret");
      if (rl.limited) {
        return jsonResponse(
          { ok: false, error_code: "RATE_LIMITED", error: "Too many failed attempts. Try again later." },
          429,
          request
        );
      }
      return jsonResponse(
        { ok: false, error_code: "WRONG_DDNS_SECRET", error: "Invalid DDNS secret" },
        401,
        request
      );
    }

    const action = String(payload?.action || "update").trim();
    const hostname = normalizeHostname(payload?.hostname);
    const customIp = String(payload?.ip || "").trim();
    const ttl = Number(payload?.ttl ?? 1);

    if (!hostname) {
      return jsonResponse(
        { ok: false, error_code: "MISSING_HOSTNAME", error: "Hostname is required" },
        400,
        request
      );
    }
    if (!TTL_ALLOWED.has(ttl)) {
      return jsonResponse(
        { ok: false, error_code: "INVALID_TTL", error: "Invalid TTL value" },
        400,
        request
      );
    }

    try {
      const externalIp = await detectExternalIpv4(request);

      if (action === "create") {
        let targetIp = externalIp;
        if (customIp) {
          if (!isValidIpv4(customIp)) {
            return jsonResponse(
              { ok: false, error_code: "INVALID_IP", error: "Invalid custom IPv4 address" },
              400,
              request
            );
          }
          targetIp = customIp;
        }
        return await createCloudflareRecord(reqCheck.apiToken, reqCheck.zoneId, hostname, targetIp, ttl);
      }

      const dnsInfo = await getDnsInfo(hostname);
      const recordMeta = await getAuthoritativeRecordMeta(reqCheck.apiToken, reqCheck.zoneId, hostname);
      if (!recordMeta.ok) {
        return recordMeta.errorResponse;
      }

      if (action === "check") {
        if (!recordMeta.found && !dnsInfo.ipv4) {
          return jsonResponse(
            {
              ok: false,
              error_code: "HOSTNAME_NOT_FOUND",
              error: `Hostname "${hostname}" not found`,
            },
            404,
            request
          );
        }
      }

      const proxiedFlag = typeof recordMeta.proxied === "boolean" ? recordMeta.proxied : null;
      const proxyStatus =
        proxiedFlag === true
          ? "Proxied"
          : proxiedFlag === false
            ? "DNS Only"
            : "Unknown";
      const actualRecordTtl = recordMeta.ttl;

      if (action === "check") {
        return jsonResponse(
          {
            ok: true,
            hostname,
            record_type: dnsInfo.recordType,
            proxied: proxiedFlag,
            proxy_status: proxyStatus,
            found_in_zone: recordMeta.found,
            configured_ip: dnsInfo.ipv4,
            external_ip: externalIp,
            ttl: actualRecordTtl,
            match: dnsInfo.ipv4 === externalIp,
          },
          200,
          request
        );
      }

      let targetIp = externalIp;
      if (customIp) {
        if (!isValidIpv4(customIp)) {
          return jsonResponse(
            { ok: false, error_code: "INVALID_IP", error: "Invalid custom IPv4 address" },
            400,
            request
          );
        }
        targetIp = customIp;
      }

      // Compare against the AUTHORITATIVE record, not public DNS, to avoid
      // skipping an update due to stale resolver cache.
      if (
        action !== "force_update" &&
        recordMeta.found &&
        recordMeta.content === targetIp
      ) {
        return jsonResponse(
          {
            ok: true,
            updated: false,
            hostname,
            record_type: dnsInfo.recordType,
            proxied: proxiedFlag,
            proxy_status: proxyStatus,
            previous_ip: recordMeta.content,
            ip: targetIp,
            ttl: actualRecordTtl,
          },
          200,
          request
        );
      }

      return await updateCloudflareRecord(
        reqCheck.apiToken,
        reqCheck.zoneId,
        hostname,
        targetIp,
        ttl
      );
    } catch (err) {
      console.error("DDNS handler error:", err);
      return jsonResponse(
        { ok: false, error_code: "INTERNAL_ERROR", error: "Unexpected error" },
        500,
        request
      );
    }
  },
};