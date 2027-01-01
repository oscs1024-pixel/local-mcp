"use strict";

const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { DEFAULT_CF_EDGE_TARGETS } = require("./system-proxy.cjs");

const DEFAULT_CF_EDGE_HOSTNAMES = Object.freeze(
  Array.from(
    new Set(
      (Array.isArray(DEFAULT_CF_EDGE_TARGETS) ? DEFAULT_CF_EDGE_TARGETS : [])
        .map((item) => String(item?.host || "").trim())
        .filter(Boolean)
    )
  )
);

const DEFAULT_DOH_ENDPOINTS = Object.freeze([
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
]);

const OFFICIAL_CF_EDGES = new Set([
  ...[167, 67, 57, 107, 27, 7, 227, 47, 37, 77].map(n => "198.41.192." + n + ":7844"),
  ...[13, 193, 33, 233, 53, 63, 113, 73, 43, 23].map(n => "198.41.200." + n + ":7844"),
]);
const BUILTIN_CF_EDGE_CANDIDATES = Object.freeze([
  "198.41.192.107:7844",
  "198.41.192.77:7844",
  "198.41.200.63:7844",
  "198.41.200.13:7844",
]);

const CF_EDGE_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const DEFAULT_DOH_TIMEOUT_MS = 2500;
const DEFAULT_TCP_PROBE_TIMEOUT_MS = 1200;
const CF_EDGE_CACHE_FILENAME = "cf-edge-cache.json";

function isFakeOrPrivateIpv4(ip) {
  const clean = String(ip || "").trim();
  if (!net.isIPv4(clean)) return true;
  const parts = clean.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  // Proxy TUN Fake-IP benchmark range (RFC 2544: 198.18.0.0/15)
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isCloudflareDnsOrBlockedEdgeError(err, msg) {
  if (!err && !msg) return false;
  if (err?.isTunnelLeaseConflict) return false;
  if (err?.cfTunnelRegistered) return false;
  if (err?.cfControlPlaneError) return false;
  if (err?.cfEnteredTunnelRun === false) return false;
  const text = [msg || err?.message || String(err || ""), err?.cfLastErrLine, err?.code].filter(Boolean).join(" ");
  if (/\b(?:401|403)\b|permission denied|forbidden|access denied|api\.trycloudflare\.com|api\.cloudflare\.com/i.test(text)) return false;
  if (/\b429\b|限流|rate limit/i.test(text)) return false;
  if (
    /绑定域名|未填写|授权登录|取消授权|缺少或无效的隧道凭证|already exists|unauthorized|invalid tunnel|provided tunnel token|failed to parse credentials|tunnel not found|tunnel.*deleted|does not exist|cert\.pem|error\s*(?:code\s*[=:]\s*)?1003\b/i.test(
      text
    )
  ) {
    return false;
  }
  return Boolean(
    err?.cfTimeout ||
      err?.cfFakeIpDetected ||
      err?.cfQuicFailure ||
      /no such host|ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|i\/o timeout|dial tcp|network is unreachable|connection timed out|lookup\b|dns|超时|timeout|timed out|暂未就绪|198\.(?:18|19)\.\d{1,3}\.\d{1,3}/i.test(
        text
      )
  );
}

function parseEdgeHostPort(edgeAddr) {
  const addr = String(edgeAddr || "").trim();
  if (!OFFICIAL_CF_EDGES.has(addr)) return null;
  return { host: addr.split(":")[0], port: 7844 };
}

async function resolveCloudflareEdgeIpsViaDoH(
  hostnames = DEFAULT_CF_EDGE_HOSTNAMES,
  {
    fetchFn = null,
    timeoutMs = DEFAULT_DOH_TIMEOUT_MS,
    endpoints = DEFAULT_DOH_ENDPOINTS,
    ports = [7844],
  } = {}
) {
  const doFetch = typeof fetchFn === "function" ? fetchFn : globalThis.fetch;
  if (typeof doFetch !== "function") return [];

  const cleanHosts = Array.from(
    new Set(
      (Array.isArray(hostnames) ? hostnames : [hostnames])
        .map((h) => String(h || "").trim().replace(/\.$/, ""))
        .filter(Boolean)
    )
  );
  if (cleanHosts.length === 0) return [];

  const seenAddrs = new Set();
  const out = [];

  for (const host of cleanHosts) {
    let hostIps = [];
    for (const endpoint of endpoints) {
      const sep = endpoint.includes("?") ? "&" : "?";
      const url = `${endpoint}${sep}name=${encodeURIComponent(host)}&type=A`;
      try {
        const resp = await doFetch(url, {
          method: "GET",
          headers: { accept: "application/dns-json" },
          redirect: "error",
          signal: AbortSignal.timeout(Math.max(200, Number(timeoutMs) || DEFAULT_DOH_TIMEOUT_MS)),
        });
        if (!resp || !resp.ok) continue;
        const json = await resp.json().catch(() => null);
        if (json?.Status != null && Number(json.Status) !== 0) continue;
        const ips = Array.from(
          new Set(
            (Array.isArray(json?.Answer) ? json.Answer : [])
              .filter((a) => Number(a?.type) === 1 && typeof a?.data === "string")
              .map((a) => a.data.trim())
              .filter((ip) => !isFakeOrPrivateIpv4(ip) && OFFICIAL_CF_EDGES.has(ip + ":7844"))
          )
        );
        if (ips.length > 0) {
          hostIps = ips;
          break;
        }
      } catch {
        // Try next DoH endpoint
      }
    }
    for (const ip of hostIps) {
      for (const port of ports) {
        const addr = `${ip}:${port}`;
        if (OFFICIAL_CF_EDGES.has(addr) && !seenAddrs.has(addr)) {
          seenAddrs.add(addr);
          out.push(addr);
        }
      }
    }
  }

  return out;
}

function tcpProbeEdge(edgeAddr, { timeoutMs = DEFAULT_TCP_PROBE_TIMEOUT_MS, connectFn = null } = {}) {
  const parsed = parseEdgeHostPort(edgeAddr);
  if (!parsed) {
    return Promise.resolve({ addr: String(edgeAddr || ""), reachable: false, error: "invalid_edge_addr" });
  }
  const effectiveTimeoutMs = Math.max(50, Number(timeoutMs) || DEFAULT_TCP_PROBE_TIMEOUT_MS);
  const start = Date.now();

  if (typeof connectFn === "function") {
    return Promise.resolve()
      .then(() => connectFn(parsed.host, parsed.port, effectiveTimeoutMs))
      .then((ok) => ({
        addr: `${parsed.host}:${parsed.port}`,
        reachable: Boolean(ok),
        latencyMs: Date.now() - start,
      }))
      .catch((err) => ({
        addr: `${parsed.host}:${parsed.port}`,
        reachable: false,
        error: String(err?.message || err || "probe_failed"),
      }));
  }

  return new Promise((resolve) => {
    let settled = false;
    const sock = new net.Socket();
    const done = (reachable, error = null) => {
      if (settled) return;
      settled = true;
      sock.removeAllListeners();
      try {
        sock.destroy();
      } catch {}
      resolve({
        addr: `${parsed.host}:${parsed.port}`,
        reachable,
        latencyMs: Date.now() - start,
        ...(error ? { error } : {}),
      });
    };

    sock.setTimeout(effectiveTimeoutMs);
    sock.once("connect", () => done(true));
    sock.once("timeout", () => done(false, "timeout"));
    sock.once("error", (err) => done(false, String(err?.message || err || "connect_error")));
    try {
      sock.connect(parsed.port, parsed.host);
    } catch (err) {
      done(false, String(err?.message || err || "connect_throw"));
    }
  });
}

function pickFirstReachableEdge(candidates, { timeoutMs = DEFAULT_TCP_PROBE_TIMEOUT_MS, connectFn = null } = {}) {
  const list = Array.from(
    new Set(
      (Array.isArray(candidates) ? candidates : [])
        .map((c) => String(c || "").trim())
        .filter((c) => Boolean(parseEdgeHostPort(c)))
    )
  );
  if (list.length === 0) return Promise.resolve(null);

  return new Promise((resolve) => {
    let settled = false;
    let remaining = list.length;

    for (const addr of list) {
      tcpProbeEdge(addr, { timeoutMs, connectFn }).then((res) => {
        if (settled) return;
        if (res.reachable) {
          settled = true;
          resolve(res.addr);
          return;
        }
        remaining -= 1;
        if (remaining <= 0) {
          settled = true;
          resolve(null);
        }
      });
    }
  });
}

function readCachedEdge(cachePath, { now = Date.now(), ttlMs = CF_EDGE_CACHE_TTL_MS } = {}) {
  if (!cachePath) return null;
  try {
    if (!fs.existsSync(cachePath)) return null;
    const raw = fs.readFileSync(cachePath, "utf8");
    const data = JSON.parse(raw);
    const edge = String(data?.edge || "").trim();
    const updatedAt = Number(data?.updatedAt || 0);
    if (!edge || !parseEdgeHostPort(edge)) return null;
    if (!Number.isFinite(updatedAt) || updatedAt <= 0 || updatedAt > now || now - updatedAt > ttlMs) return null;
    return edge;
  } catch {
    return null;
  }
}

function writeCachedEdge(cachePath, edge, { now = Date.now(), source = "probe" } = {}) {
  if (!cachePath || !edge || !parseEdgeHostPort(edge)) return false;
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(
      cachePath,
      JSON.stringify({ edge: String(edge).trim(), source, updatedAt: now }, null, 2),
      "utf8"
    );
    return true;
  } catch {
    return false;
  }
}

function invalidateCachedEdge(cachePath, failedEdge = "") {
  if (!cachePath) return false;
  try {
    if (!fs.existsSync(cachePath)) return false;
    if (failedEdge) {
      const data = JSON.parse(fs.readFileSync(cachePath, "utf8"));
      const cached = String(data?.edge || "").trim();
      if (cached && cached !== String(failedEdge).trim()) return false;
    }
    fs.unlinkSync(cachePath);
    return true;
  } catch {
    return false;
  }
}

async function resolveCloudflareEdgeFallback({
  cachePath = "",
  fetchFn = null,
  connectFn = null,
  dohEndpoints = DEFAULT_DOH_ENDPOINTS,
  edgeHostnames = DEFAULT_CF_EDGE_HOSTNAMES,
  edgeCandidates = BUILTIN_CF_EDGE_CANDIDATES,
  dohTimeoutMs = DEFAULT_DOH_TIMEOUT_MS,
  probeTimeoutMs = DEFAULT_TCP_PROBE_TIMEOUT_MS,
  ttlMs = CF_EDGE_CACHE_TTL_MS,
  now = Date.now(),
  cacheProbe = true,
  excludeEdges = [],
  onLog = () => {},
} = {}) {
  const excluded = new Set(
    (Array.isArray(excludeEdges) ? excludeEdges : []).map((e) => String(e || "").trim()).filter(Boolean)
  );
  const filterExcluded = (list) => list.filter((addr) => !excluded.has(addr));

  // 0. Check cached edge first
  const cached = readCachedEdge(cachePath, { now, ttlMs });
  if (cached && !excluded.has(cached)) {
    const probe = await tcpProbeEdge(cached, { timeoutMs: probeTimeoutMs, connectFn });
    if (probe.reachable) {
      onLog("info", `Cloudflare edge fallback using reachable cached edge ${cached}`);
      return { edge: cached, source: "cache", triedDoh: false, triedBuiltin: false };
    }
    onLog("warn", `Cached Cloudflare edge ${cached} is unreachable; invalidating cache and re-probing`);
    invalidateCachedEdge(cachePath, cached);
    excluded.add(cached);
  } else if (cached && excluded.has(cached)) {
    invalidateCachedEdge(cachePath, cached);
  }

  // Layer 1: DoH re-resolution of official argotunnel hostnames
  const dohCandidates = filterExcluded(
    await resolveCloudflareEdgeIpsViaDoH(edgeHostnames, {
      fetchFn,
      timeoutMs: dohTimeoutMs,
      endpoints: dohEndpoints,
    })
  );
  if (dohCandidates.length > 0) {
    const winner = await pickFirstReachableEdge(dohCandidates, {
      timeoutMs: probeTimeoutMs,
      connectFn,
    });
    if (winner) {
      if (cacheProbe) writeCachedEdge(cachePath, winner, { now, source: "doh" });
      onLog("info", `Cloudflare edge fallback resolved reachable DoH edge ${winner}`);
      return { edge: winner, source: "doh", triedDoh: true, triedBuiltin: false };
    }
  }

  // Layer 2: Official built-in argotunnel edge candidate probe
  const builtinCandidates = filterExcluded(Array.from(edgeCandidates || BUILTIN_CF_EDGE_CANDIDATES));
  if (builtinCandidates.length > 0) {
    const winner = await pickFirstReachableEdge(builtinCandidates, {
      timeoutMs: probeTimeoutMs,
      connectFn,
    });
    if (winner) {
      if (cacheProbe) writeCachedEdge(cachePath, winner, { now, source: "builtin" });
      onLog("info", `Cloudflare edge fallback selected reachable built-in edge ${winner}`);
      return { edge: winner, source: "builtin", triedDoh: true, triedBuiltin: true };
    }
  }

  return { edge: null, source: null, triedDoh: true, triedBuiltin: true };
}

async function retryCloudflareEdge(baseErr, options, connect, isCurrent = () => true) {
  if (!isCurrent() || !isCloudflareDnsOrBlockedEdgeError(baseErr)) throw baseErr;
  const tried = [];
  let last = baseErr;
  while (tried.length < 2) {
    const { edge, source } = await resolveCloudflareEdgeFallback({
      ...options, cacheProbe: false, excludeEdges: tried,
    });
    if (!isCurrent()) return "";
    if (!edge) break;
    tried.push(edge);
    try {
      const result = await connect(edge, source);
      if (result && isCurrent()) writeCachedEdge(options.cachePath, edge, { source });
      return result;
    } catch (err) {
      if (!isCurrent() || !isCloudflareDnsOrBlockedEdgeError(err)) throw err;
      invalidateCachedEdge(options.cachePath, edge);
      last = err;
    }
  }
  const error = new Error(buildCloudflareFallbackFailureMessage(last), { cause: last });
  error.cfTimeout = Boolean(last?.cfTimeout);
  error.cfFakeIpDetected = Boolean(last?.cfFakeIpDetected);
  throw error;
}

function buildCloudflareFallbackFailureMessage(originalErr) {
  const detail = String(originalErr?.message || originalErr || "").trim();
  const base =
    "Cloudflare 隧道连接失败（默认链路、DoH 解析与官方边缘节点探测均不可达）。请检查本机网络/DNS 设置，或切换至备用隧道（如 FRP / Tailscale）。";
  return detail ? `${base} 原始错误: ${detail}` : base;
}

module.exports = {
  BUILTIN_CF_EDGE_CANDIDATES,
  CF_EDGE_CACHE_FILENAME,
  CF_EDGE_CACHE_TTL_MS,
  DEFAULT_CF_EDGE_HOSTNAMES,
  DEFAULT_DOH_ENDPOINTS,
  DEFAULT_DOH_TIMEOUT_MS,
  DEFAULT_TCP_PROBE_TIMEOUT_MS,
  buildCloudflareFallbackFailureMessage,
  invalidateCachedEdge,
  isCloudflareDnsOrBlockedEdgeError,
  isFakeOrPrivateIpv4,
  parseEdgeHostPort,
  pickFirstReachableEdge,
  readCachedEdge,
  resolveCloudflareEdgeFallback,
  resolveCloudflareEdgeIpsViaDoH,
  retryCloudflareEdge,
  tcpProbeEdge,
  writeCachedEdge,
};
