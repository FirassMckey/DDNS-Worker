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

function isValidIpv6(ip) {
  if (typeof ip !== "string") return false;
  const trimmed = ip.trim().replace(/^\[|\]$/g, "");
  if (!trimmed || !trimmed.includes(":")) return false;
  if (trimmed.includes(":::")) return false;

  const doubleColonParts = trimmed.split("::");
  if (doubleColonParts.length > 2) return false;

  const expandGroup = (group) => {
    if (group.includes(".")) {
      return isValidIpv4(group) ? [group] : null;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    return [group.toLowerCase()];
  };

  if (doubleColonParts.length === 1) {
    const groups = trimmed.split(":");
    if (groups.length !== 8) return false;
    return groups.every((g) => expandGroup(g) !== null);
  }

  const leftGroups = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
  const rightGroups = doubleColonParts[1] ? doubleColonParts[1].split(":") : [];
  const hasMappedIpv4 = rightGroups.some((g) => g.includes(".")) || leftGroups.some((g) => g.includes("."));
  const maxGroups = hasMappedIpv4 ? 7 : 8;
  if (leftGroups.length + rightGroups.length >= maxGroups) return false;

  return [...leftGroups, ...rightGroups].every((g) => expandGroup(g) !== null);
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

  const resp = await fetch("https://api4.ipify.org?format=json", {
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

async function detectExternalIpv6(request) {
  const cfIp = (request.headers.get("CF-Connecting-IP") || "").trim();
  if (isValidIpv6(cfIp)) return cfIp;

  try {
    const resp = await fetch("https://api6.ipify.org?format=json", {
      headers: { "User-Agent": "ddns-worker/1.0" },
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    return isValidIpv6(data?.ip) ? data.ip.trim() : null;
  } catch (_) {
    return null;
  }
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

  let ipv6 = null;
  for (const ans of aaaaAnswers) {
    if (ans?.type === 28 && isValidIpv6(ans?.data)) {
      ipv6 = ans.data.trim();
      break;
    }
  }

  const hasA = Boolean(ipv4);
  const hasAaaa = Boolean(ipv6) || aaaaAnswers.some((ans) => ans?.type === 28);
  let recordType = "None";
  if (hasA && hasAaaa) recordType = "A + AAAA";
  else if (hasA) recordType = "A";
  else if (hasAaaa) recordType = "AAAA";

  return { ipv4, ipv6, hasA, hasAaaa, recordType };
}

async function listExactRecordsByType(apiToken, zoneId, hostname, recordType) {
  const cleanHost = normalizeHostname(hostname);
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
  };
  const listUrl = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records?type=${encodeURIComponent(recordType)}&name=${encodeURIComponent(cleanHost)}`;
  const resp = await fetch(listUrl, { headers });
  const data = await resp.json();
  if (!resp.ok || !data?.success) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        { ok: false, error_code: "INVALID_API_TOKEN", error: data?.errors?.[0]?.message || `Failed to list ${recordType} DNS records.` },
        400
      ),
    };
  }
  const results = Array.isArray(data.result) ? data.result : [];
  if (results.length > 1) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        { ok: false, error_code: "AMBIGUOUS_RECORD", error: `Multiple ${recordType} records found for hostname "${cleanHost}"` },
        400
      ),
    };
  }
  return { ok: true, record: results.length === 1 ? results[0] : null };
}

async function getAuthoritativeRecordsState(apiToken, zoneId, hostname) {
  const [aRes, aaaaRes] = await Promise.all([
    listExactRecordsByType(apiToken, zoneId, hostname, "A"),
    listExactRecordsByType(apiToken, zoneId, hostname, "AAAA"),
  ]);
  if (!aRes.ok) return aRes;
  if (!aaaaRes.ok) return aaaaRes;

  const aRec = aRes.record;
  const aaaaRec = aaaaRes.record;
  const found = Boolean(aRec || aaaaRec);
  const primaryRec = aRec || aaaaRec || null;
  const proxied = primaryRec ? Boolean(primaryRec.proxied) : false;
  const actualTtl = primaryRec ? (proxied ? 1 : Number(primaryRec.ttl)) : null;

  let recordType = "None";
  if (aRec && aaaaRec) recordType = "A + AAAA";
  else if (aRec) recordType = "A";
  else if (aaaaRec) recordType = "AAAA";

  return {
    ok: true,
    found,
    aRecord: aRec,
    aaaaRecord: aaaaRec,
    recordType,
    configuredIpv4: aRec?.content || null,
    configuredIpv6: aaaaRec?.content || null,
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

async function upsertSingleRecord(apiToken, zoneId, hostname, recordType, content, ttl, proxied, existingRecord) {
  const cleanHost = normalizeHostname(hostname);
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
  };
  const effectiveProxied = Boolean(proxied);
  const effectiveTtl = effectiveProxied ? 1 : ttl;
  const body = JSON.stringify({
    type: recordType,
    name: cleanHost,
    content,
    ttl: effectiveTtl,
    proxied: effectiveProxied,
  });

  if (existingRecord) {
    const targetUrl = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(existingRecord.id)}`;
    const resp = await fetch(targetUrl, { method: "PUT", headers, body });
    const data = await resp.json();
    if (!resp.ok || !data?.success) {
      return {
        ok: false,
        error: data?.errors?.[0]?.message || `Failed to update ${recordType} DNS record.`,
        code: "CF_UPDATE_FAILED",
      };
    }
    return { ok: true, record: data.result, changed: true };
  }

  const createUrl = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records`;
  const resp = await fetch(createUrl, { method: "POST", headers, body });
  const data = await resp.json();
  if (!resp.ok || !data?.success) {
    return {
      ok: false,
      error: data?.errors?.[0]?.message || `Failed to create ${recordType} DNS record.`,
      code: "CF_CREATE_FAILED",
    };
  }
  return { ok: true, record: data.result, changed: true };
}

async function createCloudflareRecords(apiToken, zoneId, hostname, targetIpv4, targetIpv6, enableIpv6, ttl, proxied) {
  const cleanHost = normalizeHostname(hostname);
  const state = await getAuthoritativeRecordsState(apiToken, zoneId, cleanHost);
  if (!state.ok) return state.errorResponse;

  if ((targetIpv4 && state.aRecord) || (enableIpv6 && targetIpv6 && state.aaaaRecord)) {
    return jsonResponse(
      {
        ok: false,
        error_code: "HOSTNAME_EXISTS",
        error: `Hostname "${cleanHost}" already has a matching record`,
      },
      409
    );
  }

  if (!targetIpv4 && !(enableIpv6 && targetIpv6)) {
    return jsonResponse(
      {
        ok: false,
        error_code: "NO_IP_AVAILABLE",
        error: "No valid IPv4 or IPv6 address available to create DNS record",
      },
      400
    );
  }

  const effectiveProxied = typeof proxied === "boolean" ? proxied : false;
  const effectiveTtl = effectiveProxied ? 1 : ttl;

  let createdA = null;
  let createdAaaa = null;

  if (targetIpv4) {
    const resA = await upsertSingleRecord(apiToken, zoneId, cleanHost, "A", targetIpv4, effectiveTtl, effectiveProxied, null);
    if (!resA.ok) {
      return jsonResponse({ ok: false, error_code: resA.code, error: resA.error }, 400);
    }
    createdA = resA.record;
  }

  if (enableIpv6 && targetIpv6) {
    const resAaaa = await upsertSingleRecord(apiToken, zoneId, cleanHost, "AAAA", targetIpv6, effectiveTtl, effectiveProxied, null);
    if (!resAaaa.ok) {
      return jsonResponse({ ok: false, error_code: resAaaa.code, error: resAaaa.error }, 400);
    }
    createdAaaa = resAaaa.record;
  }

  let recordType = "None";
  if (createdA && createdAaaa) recordType = "A + AAAA";
  else if (createdA) recordType = "A";
  else if (createdAaaa) recordType = "AAAA";

  const savedProxied = Boolean((createdA || createdAaaa)?.proxied ?? effectiveProxied);
  const reportedTtl = normalizeStaticRecordTtl((createdA || createdAaaa)?.ttl, effectiveTtl, savedProxied);

  return jsonResponse({
    ok: true,
    created: true,
    hostname: cleanHost,
    record_type: recordType,
    ip: createdA?.content || targetIpv4 || null,
    ipv6: enableIpv6 ? (createdAaaa?.content || targetIpv6 || null) : null,
    ttl: reportedTtl,
    proxied: savedProxied,
    proxy_status: savedProxied ? "Proxied" : "DNS Only",
  });
}

async function updateCloudflareRecords(apiToken, zoneId, hostname, targetIpv4, targetIpv6, enableIpv6, ttl, requestedProxied, forceUpdate) {
  const cleanHost = normalizeHostname(hostname);
  const state = await getAuthoritativeRecordsState(apiToken, zoneId, cleanHost);
  if (!state.ok) return state.errorResponse;

  if (!state.found) {
    return jsonResponse(
      {
        ok: false,
        error_code: "INVALID_HOSTNAME",
        error: `Hostname "${cleanHost}" is not available or it is not managed by this DDNS worker`,
      },
      404
    );
  }

  const targetProxied = typeof requestedProxied === "boolean" ? requestedProxied : Boolean(state.proxied);
  const effectiveTtl = targetProxied ? 1 : ttl;

  const prevIpv4 = state.aRecord?.content || null;
  const prevIpv6 = state.aaaaRecord?.content || null;

  const finalIpv4 = targetIpv4 || prevIpv4;
  const finalIpv6 = enableIpv6 ? (targetIpv6 || prevIpv6) : null;

  const aNeedsWrite = Boolean(finalIpv4) && (
    forceUpdate ||
    !state.aRecord ||
    state.aRecord.content !== finalIpv4 ||
    Boolean(state.aRecord.proxied) !== targetProxied ||
    (!targetProxied && Number(state.aRecord.ttl) !== effectiveTtl)
  );

  const aaaaNeedsWrite = Boolean(enableIpv6 && finalIpv6) && (
    forceUpdate ||
    !state.aaaaRecord ||
    state.aaaaRecord.content !== finalIpv6 ||
    Boolean(state.aaaaRecord.proxied) !== targetProxied ||
    (!targetProxied && Number(state.aaaaRecord.ttl) !== effectiveTtl)
  );

  if (!aNeedsWrite && !aaaaNeedsWrite) {
    return jsonResponse({
      ok: true,
      updated: false,
      hostname: cleanHost,
      record_type: state.recordType,
      proxied: Boolean(state.proxied),
      proxy_status: state.proxied ? "Proxied" : "DNS Only",
      previous_ip: prevIpv4,
      previous_ipv6: enableIpv6 ? prevIpv6 : null,
      ip: finalIpv4,
      ipv6: enableIpv6 ? finalIpv6 : null,
      ttl: state.ttl,
    });
  }

  let updatedA = state.aRecord;
  let updatedAaaa = state.aaaaRecord;

  if (aNeedsWrite && finalIpv4) {
    const resA = await upsertSingleRecord(apiToken, zoneId, cleanHost, "A", finalIpv4, effectiveTtl, targetProxied, state.aRecord);
    if (!resA.ok) {
      return jsonResponse({ ok: false, error_code: resA.code, error: resA.error }, 400);
    }
    updatedA = resA.record;
  }

  if (aaaaNeedsWrite && finalIpv6) {
    const resAaaa = await upsertSingleRecord(apiToken, zoneId, cleanHost, "AAAA", finalIpv6, effectiveTtl, targetProxied, state.aaaaRecord);
    if (!resAaaa.ok) {
      return jsonResponse({ ok: false, error_code: resAaaa.code, error: resAaaa.error }, 400);
    }
    updatedAaaa = resAaaa.record;
  }

  let recordType = "None";
  if (updatedA && updatedAaaa) recordType = "A + AAAA";
  else if (updatedA) recordType = "A";
  else if (updatedAaaa) recordType = "AAAA";

  const savedProxied = Boolean((updatedA || updatedAaaa)?.proxied ?? targetProxied);
  const reportedTtl = normalizeStaticRecordTtl((updatedA || updatedAaaa)?.ttl, effectiveTtl, savedProxied);

  return jsonResponse({
    ok: true,
    updated: true,
    hostname: cleanHost,
    record_type: recordType,
    previous_ip: prevIpv4,
    previous_ipv6: enableIpv6 ? prevIpv6 : null,
    ip: updatedA?.content || finalIpv4 || null,
    ipv6: enableIpv6 ? (updatedAaaa?.content || finalIpv6 || null) : null,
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

      if (url.pathname === "/api/logout") {
        return jsonResponse({ ok: true });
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
          const sanitized = incomingSlots.map((item) => {
            const enableIpv6 = Boolean(item?.enableIpv6);
            return {
              enabled: Boolean(item?.enabled),
              hostname: String(item?.hostname || "").trim(),
              worker: String(item?.worker || "").trim(),
              secret: String(item?.secret || "").trim(),
              ip: String(item?.ip || "").trim(),
              enableIpv6,
              ipv6: enableIpv6 ? String(item?.ipv6 || "").trim() : "",
              ttl: TTL_ALLOWED.has(Number(item?.ttl)) ? Number(item.ttl) : 1,
              proxied: Boolean(item?.proxied),
            };
          });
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
    const customIpv6 = String(payload?.ipv6 || "").trim();
    const enableIpv6 = payload?.enable_ipv6 === true || (payload?.enable_ipv6 !== false && Boolean(customIpv6));
    const ttl = Number(payload?.ttl ?? 1);
    const requestedProxied = typeof payload?.proxied === "boolean" ? payload.proxied : null;

    if (!hostname) {
      return jsonResponse({ ok: false, error_code: "MISSING_HOSTNAME", error: "Hostname is required" }, 400);
    }
    if (!TTL_ALLOWED.has(ttl)) {
      return jsonResponse({ ok: false, error_code: "INVALID_TTL", error: "Invalid TTL value" }, 400);
    }

    try {
      const externalIpv4 = await detectExternalIpv4(request).catch(() => null);
      const externalIpv6 = enableIpv6
        ? await detectExternalIpv6(request).catch(() => null)
        : null;

      if (customIp && !isValidIpv4(customIp)) {
        return jsonResponse({ ok: false, error_code: "INVALID_IP", error: "Invalid custom IPv4 address" }, 400);
      }
      if (enableIpv6 && customIpv6 && !isValidIpv6(customIpv6)) {
        return jsonResponse({ ok: false, error_code: "INVALID_IPV6", error: "Invalid custom IPv6 address" }, 400);
      }

      const targetIpv4 = customIp || externalIpv4 || null;
      const targetIpv6 = enableIpv6 ? (customIpv6 || externalIpv6 || null) : null;

      if (!targetIpv4 && !targetIpv6 && action !== "check") {
        throw new Error("Unable to detect external IP address.");
      }

      if (action === "create") {
        return await createCloudflareRecords(
          reqCheck.apiToken,
          reqCheck.zoneId,
          hostname,
          targetIpv4,
          targetIpv6,
          enableIpv6,
          ttl,
          requestedProxied
        );
      }

      const [dnsInfo, recState] = await Promise.all([
        getDnsInfo(hostname),
        getAuthoritativeRecordsState(reqCheck.apiToken, reqCheck.zoneId, hostname),
      ]);
      if (!recState.ok) {
        return recState.errorResponse;
      }

      const configuredIpv4 = recState.configuredIpv4 || dnsInfo.ipv4 || null;
      const configuredIpv6 = enableIpv6 ? (recState.configuredIpv6 || dnsInfo.ipv6 || null) : null;
      const effectiveRecordType = enableIpv6
        ? (recState.found ? recState.recordType : dnsInfo.recordType)
        : (recState.aRecord || dnsInfo.ipv4 ? "A" : "None");

      if (action === "check") {
        if (!recState.found && !dnsInfo.ipv4 && !(enableIpv6 && dnsInfo.ipv6)) {
          return jsonResponse(
            {
              ok: false,
              error_code: "HOSTNAME_NOT_FOUND",
              error: `Hostname "${hostname}" not found`,
            },
            404
          );
        }

        const proxiedFlag = typeof recState.proxied === "boolean" ? recState.proxied : null;
        const proxyStatus =
          proxiedFlag === true
            ? "Proxied"
            : proxiedFlag === false
              ? "DNS Only"
              : "Unknown";

        const ipv4Match = !externalIpv4 || configuredIpv4 === externalIpv4;
        const ipv6Match = !enableIpv6 || !externalIpv6 || configuredIpv6 === externalIpv6;

        return jsonResponse({
          ok: true,
          hostname,
          record_type: effectiveRecordType,
          proxied: proxiedFlag,
          proxy_status: proxyStatus,
          configured_ip: configuredIpv4,
          configured_ipv6: enableIpv6 ? configuredIpv6 : null,
          external_ip: externalIpv4,
          external_ipv6: enableIpv6 ? externalIpv6 : null,
          ttl: recState.ttl,
          found_in_zone: recState.found,
          match: Boolean(ipv4Match && ipv6Match && (configuredIpv4 || (enableIpv6 && configuredIpv6))),
        });
      }

      return await updateCloudflareRecords(
        reqCheck.apiToken,
        reqCheck.zoneId,
        hostname,
        targetIpv4,
        targetIpv6,
        enableIpv6,
        ttl,
        requestedProxied,
        action === "force_update"
      );
    } catch (err) {
      return jsonResponse({ ok: false, error_code: "INTERNAL_ERROR", error: err?.message || "Unexpected error" }, 500);
    }
  },
};