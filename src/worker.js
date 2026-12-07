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

function isValidIpv4(ip) {
  if (typeof ip !== "string") return false;
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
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

async function getOrInitAuthRecord(kv, kvEncKey) {
  const existing = await kvGetJson(kv, KV_AUTH_KEY, kvEncKey);
  if (existing && existing.username && existing.salt && existing.passwordHash) {
    return existing;
  }
  const salt = randomHex(16);
  const passwordHash = await sha256Hex(`${salt}:Admin`);
  const record = {
    username: "Admin",
    salt,
    passwordHash,
    mustChangePassword: true,
    updatedAt: new Date().toISOString(),
  };
  await kvPutJson(kv, KV_AUTH_KEY, record, kvEncKey);
  return record;
}

async function getSessionSigningKey(kvEncKey, authRec) {
  const material = kvEncKey || `${authRec.salt}:${authRec.passwordHash}`;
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
  const payloadB64 = bytesToBase64(
    new TextEncoder().encode(JSON.stringify({ u: username, exp: expiresAt }))
  );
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
    return { username: decoded.u, expiresAt: Number(decoded.exp) };
  } catch (_) {
    return null;
  }
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    },
  });
}

async function applyFailedAuthRateLimit(request, env, pathname, eventName) {
  const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
  console.log(
    JSON.stringify({
      event: eventName,
      ip: clientIp,
      timestamp: new Date().toISOString(),
      pathname,
    })
  );
  if (env?.DDNS_RATE_LIMITER && typeof env.DDNS_RATE_LIMITER.limit === "function") {
    const rateResult = await env.DDNS_RATE_LIMITER.limit({ key: clientIp });
    if (rateResult && rateResult.success === false) {
      return {
        limited: true,
        error: "Too many failed attempts. Try again later.",
      };
    }
  }
  return { limited: false };
}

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
        { ok: false, error_code: "INVALID_API_TOKEN", error: data?.errors?.[0]?.message || "Failed to list DNS records." },
        400
      ),
    };
  }
  const results = Array.isArray(data.result) ? data.result : [];
  if (results.length > 1) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        { ok: false, error_code: "AMBIGUOUS_RECORD", error: `Multiple A records found for hostname "${cleanHost}"` },
        400
      ),
    };
  }
  return { ok: true, record: results.length === 1 ? results[0] : null };
}

async function getAuthoritativeRecordMeta(apiToken, zoneId, hostname) {
  const cleanHost = normalizeHostname(hostname);
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
  };
  const listUrl = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records?type=A&name=${encodeURIComponent(cleanHost)}`;
  const resp = await fetch(listUrl, { headers });
  const data = await resp.json();
  if (!resp.ok || !data?.success) {
    return { ok: true, found: false, ttl: null, proxied: null };
  }
  const results = Array.isArray(data.result) ? data.result : [];
  if (results.length > 1) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        { ok: false, error_code: "AMBIGUOUS_RECORD", error: `Multiple A records found for hostname "${cleanHost}"` },
        400
      ),
    };
  }
  const rec = results.length === 1 ? results[0] : null;
  if (!rec) {
    return { ok: true, found: false, ttl: null, proxied: false };
  }
  const proxied = Boolean(rec.proxied);
  const actualTtl = proxied ? 1 : Number(rec.ttl);
  return {
    ok: true,
    found: true,
    ttl: Number.isFinite(actualTtl) && actualTtl > 0 ? actualTtl : null,
    proxied,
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
      { ok: false, error_code: "CF_UPDATE_FAILED", error: saveData?.errors?.[0]?.message || "Failed to update DNS record." },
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
      { ok: false, error_code: "CF_CREATE_FAILED", error: createData?.errors?.[0]?.message || "Failed to create DNS record." },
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
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
        },
      });
    }

    const url = new URL(request.url);
    const kv = getKv(env);
    const guiEnabled = isWebGuiEnabled(env);

    // Do NOT load public/index.html when WEB_GUI is false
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
      return jsonResponse({ ok: false, error_code: "METHOD_NOT_ALLOWED", error: "Method not allowed" }, 405);
    }

    let payload = {};
    try {
      payload = await request.json();
    } catch (_) {
      return jsonResponse({ ok: false, error_code: "INVALID_JSON", error: "Invalid JSON body" }, 400);
    }

    // Web GUI auth & encrypted KV persistence endpoints
    if (url.pathname.startsWith("/api/")) {
      if (!guiEnabled) {
        return jsonResponse({ ok: false, error: "Web GUI is disabled (WEB_GUI=false)" }, 403);
      }
      if (!kv) {
        return jsonResponse({ ok: false, error: "KV namespace DDNS_KV is not bound" }, 500);
      }

      let kvEncKey = "";
      try {
        kvEncKey = getKvEncKey(env);
      } catch (err) {
        return jsonResponse({ ok: false, error: err?.message || "Invalid KV_ENC_KEY." }, 500);
      }

      if (url.pathname === "/api/login") {
        try {
          const username = String(payload?.username || "").trim();
          const password = String(payload?.password || "");
          const authRec = await getOrInitAuthRecord(kv, kvEncKey);
          const candidateHash = await sha256Hex(`${authRec.salt}:${password}`);

          if (username !== authRec.username || candidateHash !== authRec.passwordHash) {
            const rl = await applyFailedAuthRateLimit(request, env, url.pathname, "WRONG_GUI_CREDENTIALS");
            if (rl.limited) {
              return jsonResponse({ ok: false, error_code: "RATE_LIMITED", error: rl.error }, 429);
            }
            return jsonResponse({ ok: false, error: "Invalid username or password." }, 401);
          }

          const sess = await createSession(kv, authRec.username, kvEncKey, authRec);
          return jsonResponse({
            ok: true,
            token: sess.token,
            username: authRec.username,
            mustChangePassword: Boolean(authRec.mustChangePassword),
          });
        } catch (err) {
          return jsonResponse({ ok: false, error: err?.message || "Login failed." }, 500);
        }
      }

      let authRec = null;
      try {
        authRec = await getOrInitAuthRecord(kv, kvEncKey);
      } catch (err) {
        return jsonResponse({ ok: false, error: err?.message || "Auth lookup failed." }, 500);
      }

      let sess = null;
      try {
        sess = await getSession(kv, request, kvEncKey, authRec);
      } catch (err) {
        return jsonResponse({ ok: false, error: err?.message || "Session check failed." }, 500);
      }
      if (!sess) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
      }

      if (url.pathname === "/api/change-password" || url.pathname === "/api/settings/credentials") {
        try {
          const nextUsername =
            payload?.username !== undefined && String(payload.username).trim() !== ""
              ? String(payload.username).trim()
              : authRec.username;
          const userErr = validateUsername(nextUsername);
          if (userErr) {
            return jsonResponse({ ok: false, error: userErr }, 400);
          }

          const newPassword = String(payload?.newPassword || "");
          let nextSalt = authRec.salt;
          let nextHash = authRec.passwordHash;

          if (newPassword) {
            const errMsg = validateStrongPassword(newPassword);
            if (errMsg) {
              return jsonResponse({ ok: false, error: errMsg }, 400);
            }
            nextSalt = randomHex(16);
            nextHash = await sha256Hex(`${nextSalt}:${newPassword}`);
          } else if (authRec.mustChangePassword) {
            return jsonResponse({ ok: false, error: "Password must be set on first login." }, 400);
          }

          const updatedAuth = {
            ...authRec,
            username: nextUsername,
            salt: nextSalt,
            passwordHash: nextHash,
            mustChangePassword: false,
            updatedAt: new Date().toISOString(),
          };
          await kvPutJson(kv, KV_AUTH_KEY, updatedAuth, kvEncKey);
          const freshSess = await createSession(kv, updatedAuth.username, kvEncKey, updatedAuth);
          return jsonResponse({
            ok: true,
            username: updatedAuth.username,
            mustChangePassword: false,
            token: freshSess.token,
          });
        } catch (err) {
          return jsonResponse({ ok: false, error: err?.message || "Failed to update credentials." }, 500);
        }
      }

      if (authRec.mustChangePassword) {
        return jsonResponse({ ok: false, error: "Password change required before accessing state." }, 403);
      }

      if (url.pathname === "/api/state/get") {
        try {
          const decoded = await kvGetJson(kv, KV_STATE_KEY, kvEncKey);
          if (!decoded) {
            return jsonResponse({
              ok: true,
              username: authRec.username,
              mustChangePassword: false,
              encrypted: Boolean(kvEncKey),
              slots: [],
            });
          }
          return jsonResponse({
            ok: true,
            username: authRec.username,
            mustChangePassword: false,
            encrypted: Boolean(kvEncKey),
            slots: Array.isArray(decoded?.slots) ? decoded.slots : [],
          });
        } catch (err) {
          return jsonResponse({ ok: false, error: err?.message || "Failed to read KV state." }, 500);
        }
      }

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
          return jsonResponse({ ok: true, encrypted: Boolean(kvEncKey), count: sanitized.length });
        } catch (err) {
          return jsonResponse({ ok: false, error: err?.message || "Failed to save KV state." }, 500);
        }
      }

      return jsonResponse({ ok: false, error: "Unknown endpoint" }, 404);
    }

    // Standard DDNS update endpoint: breaks cleanly if secrets/zone are missing
    const reqCheck = assertRequiredSecrets(env, true);
    if (!reqCheck.ok) {
      return jsonResponse({ ok: false, error_code: reqCheck.code, error: reqCheck.error }, 500);
    }

    const authHeader = (request.headers.get("Authorization") || "").trim();
    const providedSecret = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";

    if (!providedSecret || providedSecret !== reqCheck.ddnsSecret) {
      const rl = await applyFailedAuthRateLimit(request, env, url.pathname, "WRONG_DDNS_SECRET");
      if (rl.limited) {
        return jsonResponse(
          {
            ok: false,
            error_code: "RATE_LIMITED",
            error: rl.error,
          },
          429
        );
      }
      return jsonResponse(
        { ok: false, error_code: "WRONG_DDNS_SECRET", error: "Invalid DDNS secret" },
        401
      );
    }

    const action = String(payload?.action || "update").trim();
    const hostname = normalizeHostname(payload?.hostname);
    const customIp = String(payload?.ip || "").trim();
    const ttl = Number(payload?.ttl ?? 1);

    if (!hostname) {
      return jsonResponse({ ok: false, error_code: "MISSING_HOSTNAME", error: "Hostname is required" }, 400);
    }
    if (!TTL_ALLOWED.has(ttl)) {
      return jsonResponse({ ok: false, error_code: "INVALID_TTL", error: "Invalid TTL value" }, 400);
    }

    try {
      const externalIp = await detectExternalIpv4(request);

      if (action === "create") {
        let targetIp = externalIp;
        if (customIp) {
          if (!isValidIpv4(customIp)) {
            return jsonResponse({ ok: false, error_code: "INVALID_IP", error: "Invalid custom IPv4 address" }, 400);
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
            404
          );
        }
      }

      const proxiedFlag = typeof recordMeta.proxied === "boolean" ? recordMeta.proxied : null;
      const proxyStatus =
        proxiedFlag === true
          ? "Proxied"
          : proxiedFlag === false
            ? "DNS Only"
            : dnsInfo.ipv4 && dnsInfo.ipv4 === externalIp
              ? "DNS Only"
              : dnsInfo.ipv4
                ? "Proxied / Unknown"
                : "Unknown";
      const actualRecordTtl = recordMeta.ttl;

      if (action === "check") {
        return jsonResponse({
          ok: true,
          hostname,
          record_type: dnsInfo.recordType,
          proxied: proxiedFlag,
          proxy_status: proxyStatus,
          configured_ip: dnsInfo.ipv4,
          external_ip: externalIp,
          ttl: actualRecordTtl,
          match: dnsInfo.ipv4 === externalIp,
        });
      }

      let targetIp = externalIp;
      if (customIp) {
        if (!isValidIpv4(customIp)) {
          return jsonResponse({ ok: false, error_code: "INVALID_IP", error: "Invalid custom IPv4 address" }, 400);
        }
        targetIp = customIp;
      }

      if (action !== "force_update" && dnsInfo.ipv4 === targetIp) {
        return jsonResponse({
          ok: true,
          updated: false,
          hostname,
          record_type: dnsInfo.recordType,
          proxied: proxiedFlag,
          proxy_status: proxyStatus,
          previous_ip: dnsInfo.ipv4,
          ip: targetIp,
          ttl: actualRecordTtl,
        });
      }

      return await updateCloudflareRecord(reqCheck.apiToken, reqCheck.zoneId, hostname, targetIp, ttl);
    } catch (err) {
      return jsonResponse({ ok: false, error_code: "INTERNAL_ERROR", error: err?.message || "Unexpected error" }, 500);
    }
  },
};