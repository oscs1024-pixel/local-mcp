import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import os from "node:os";
import path from "node:path";
import { mkdtemp, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const root = path.resolve(import.meta.dirname, "../..");
const {
  BUILTIN_CF_EDGE_CANDIDATES,
  CF_EDGE_CACHE_FILENAME,
  buildCloudflareFallbackFailureMessage,
  invalidateCachedEdge,
  isCloudflareDnsOrBlockedEdgeError,
  isFakeOrPrivateIpv4,
  pickFirstReachableEdge,
  readCachedEdge,
  resolveCloudflareEdgeFallback,
  resolveCloudflareEdgeIpsViaDoH,
  writeCachedEdge,
} = require(path.join(root, "src/core/cf-edge-fallback.cjs"));
const { startTunnel } = await import(pathToFileURL(path.join(root, "src/cli/tunnel.js")).href);

async function makeTempDir(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "lmcp-cf-edge-fb-"));
  t.after(async () => {
    await rm(dir, { recursive: true, force: true }).catch(() => {});
  });
  return dir;
}

function makeMockChild(behavior, stderrText = "") {
  const child = new EventEmitter();
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  child.killed = false;
  child.kill = () => {
    child.killed = true;
    queueMicrotask(() => child.emit("exit", 0));
  };
  setTimeout(() => {
    if (behavior === "ok") {
      child.stderr.emit("data", Buffer.from("INF https://cf-edge-pass.trycloudflare.com\n"));
    } else {
      if (stderrText) {
        child.stderr.emit("data", Buffer.from(`${stderrText}\n`));
      }
      child.emit("exit", 1);
    }
  }, 10);
  return child;
}

test("isFakeOrPrivateIpv4 filters Fake-IP and RFC1918 while allowing official argotunnel IPv4", () => {
  assert.equal(isFakeOrPrivateIpv4("198.18.0.1"), true);
  assert.equal(isFakeOrPrivateIpv4("198.19.255.10"), true);
  assert.equal(isFakeOrPrivateIpv4("127.0.0.1"), true);
  assert.equal(isFakeOrPrivateIpv4("10.0.0.5"), true);
  assert.equal(isFakeOrPrivateIpv4("192.168.1.1"), true);
  assert.equal(isFakeOrPrivateIpv4("not-an-ip"), true);
  assert.equal(isFakeOrPrivateIpv4("198.41.192.107"), false);
  assert.equal(isFakeOrPrivateIpv4("198.41.200.63"), false);
});

test("isCloudflareDnsOrBlockedEdgeError classifies eligible vs non-eligible errors", () => {
  assert.equal(isCloudflareDnsOrBlockedEdgeError(new Error("dial tcp: lookup region1.v2.argotunnel.com: no such host")), true);
  assert.equal(isCloudflareDnsOrBlockedEdgeError(new Error("ERR dial tcp 198.18.0.12:7844: i/o timeout")), true);
  assert.equal(isCloudflareDnsOrBlockedEdgeError(Object.assign(new Error("x"), { cfTimeout: true })), true);
  assert.equal(isCloudflareDnsOrBlockedEdgeError(new Error("HTTP 429 rate limit exceeded")), false);
  assert.equal(isCloudflareDnsOrBlockedEdgeError(new Error("unauthorized: invalid tunnel token")), false);
  assert.equal(isCloudflareDnsOrBlockedEdgeError(Object.assign(new Error("timeout"), { isTunnelLeaseConflict: true })), false);
  assert.equal(isCloudflareDnsOrBlockedEdgeError(Object.assign(new Error("timeout"), { cfControlPlaneError: true })), false);
});

test("resolveCloudflareEdgeIpsViaDoH queries AliDNS/DNSPod fallback and strips Fake-IP answers", async () => {
  const seenUrls = [];
  const ips = await resolveCloudflareEdgeIpsViaDoH(["region1.v2.argotunnel.com"], {
    endpoints: ["https://dns.alidns.com/resolve", "https://doh.pub/dns-query"],
    timeoutMs: 800,
    fetchFn: async (url) => {
      seenUrls.push(url);
      if (url.startsWith("https://dns.alidns.com/")) {
        throw new Error("alidns blocked");
      }
      return {
        ok: true,
        json: async () => ({
          Answer: [
            { type: 1, data: "198.18.0.88" },
            { type: 1, data: "198.41.192.107" },
            { type: 1, data: "198.41.200.63" },
            { type: 28, data: "2606:4700::1" },
          ],
        }),
      };
    },
  });

  assert.equal(seenUrls.length, 2);
  assert.ok(seenUrls[0].startsWith("https://dns.alidns.com/resolve?name=region1.v2.argotunnel.com&type=A"));
  assert.ok(seenUrls[1].startsWith("https://doh.pub/dns-query?name=region1.v2.argotunnel.com&type=A"));
  assert.deepEqual(ips, ["198.41.192.107:7844", "198.41.200.63:7844"]);
});

test("pickFirstReachableEdge selects the first reachable candidate concurrently", async () => {
  const winner = await pickFirstReachableEdge(
    ["198.41.192.107:7844", "198.41.192.77:7844", "198.41.200.63:7844"],
    {
      timeoutMs: 300,
      connectFn: async (host) => {
        if (host === "198.41.192.107") {
          await new Promise((r) => setTimeout(r, 80));
          return false;
        }
        if (host === "198.41.192.77") {
          await new Promise((r) => setTimeout(r, 15));
          return true;
        }
        await new Promise((r) => setTimeout(r, 60));
        return true;
      },
    }
  );
  assert.equal(winner, "198.41.192.77:7844");
});

test("resolveCloudflareEdgeFallback caches winner, reuses healthy cache, and invalidates failed cached IP", async (t) => {
  const dir = await makeTempDir(t);
  const cachePath = path.join(dir, CF_EDGE_CACHE_FILENAME);
  let dohCalls = 0;

  const first = await resolveCloudflareEdgeFallback({
    cachePath,
    edgeHostnames: ["region1.v2.argotunnel.com"],
    edgeCandidates: ["198.41.200.13:7844"],
    fetchFn: async () => {
      dohCalls += 1;
      return {
        ok: true,
        json: async () => ({ Answer: [{ type: 1, data: "198.41.192.77" }] }),
      };
    },
    connectFn: async (host) => host === "198.41.192.77",
  });
  assert.equal(first.edge, "198.41.192.77:7844");
  assert.equal(first.source, "doh");
  assert.equal(dohCalls, 1);
  assert.equal(readCachedEdge(cachePath), "198.41.192.77:7844");

  // Reuses healthy cached edge without calling DoH
  const second = await resolveCloudflareEdgeFallback({
    cachePath,
    edgeHostnames: ["region1.v2.argotunnel.com"],
    fetchFn: async () => {
      dohCalls += 1;
      throw new Error("should not call DoH when cache is reachable");
    },
    connectFn: async (host) => host === "198.41.192.77",
  });
  assert.equal(second.edge, "198.41.192.77:7844");
  assert.equal(second.source, "cache");
  assert.equal(dohCalls, 1);

  // Cached IP becomes unreachable -> invalidated and re-probed to built-in candidate
  const third = await resolveCloudflareEdgeFallback({
    cachePath,
    edgeHostnames: ["region1.v2.argotunnel.com"],
    edgeCandidates: ["198.41.200.13:7844", "198.41.200.63:443"],
    fetchFn: async () => {
      dohCalls += 1;
      return { ok: true, json: async () => ({ Answer: [] }) };
    },
    connectFn: async (host) => host === "198.41.200.63",
  });
  assert.equal(third.edge, "198.41.200.63:443");
  assert.equal(third.source, "builtin");
  // 1 successful call from first + 0 from cached second + 2 DoH endpoints tried on empty Answer in third
  assert.equal(dohCalls, 3);
  assert.equal(readCachedEdge(cachePath), "198.41.200.63:443");

  // Manual invalidation only removes matching edge
  assert.equal(invalidateCachedEdge(cachePath, "198.41.192.107:7844"), false);
  assert.equal(readCachedEdge(cachePath), "198.41.200.63:443");
  assert.equal(invalidateCachedEdge(cachePath, "198.41.200.63:443"), true);
  assert.equal(readCachedEdge(cachePath), null);
});

test("CLI startTunnel happy path never triggers DoH or edge probing", async (t) => {
  const dir = await makeTempDir(t);
  let dohCalled = false;
  let probeCalled = false;
  const calls = [];

  const res = await startTunnel(
    {
      tunnel: "cloudflare_quick",
      cloudflaredBin: "/fake/cloudflared",
      cfTimeoutMs: 1000,
      detectSystemProxy: async () => null,
      edgeFallback: {
        fetchFn: async () => {
          dohCalled = true;
          throw new Error("should not run");
        },
        connectFn: async () => {
          probeCalled = true;
          return true;
        },
      },
      spawnFn: (_bin, args) => {
        calls.push(args);
        return makeMockChild("ok");
      },
    },
    18080,
    dir
  );

  assert.equal(res.origin, "https://cf-edge-pass.trycloudflare.com");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].includes("--edge"), false);
  assert.equal(dohCalled, false);
  assert.equal(probeCalled, false);
  res.stop();
});

test("CLI startTunnel falls back to DoH + --edge http2 on DNS error and invalidates dead cached IP", async (t) => {
  const dir = await makeTempDir(t);
  const cachePath = path.join(dir, CF_EDGE_CACHE_FILENAME);
  writeCachedEdge(cachePath, "198.41.192.107:7844", { source: "stale" });

  let dohCalls = 0;
  const spawnArgs = [];

  const res = await startTunnel(
    {
      tunnel: "cloudflare_quick",
      cloudflaredBin: "/fake/cloudflared",
      cfTimeoutMs: 1000,
      detectSystemProxy: async () => null,
      edgeFallback: {
        cachePath,
        edgeHostnames: ["region1.v2.argotunnel.com"],
        edgeCandidates: ["198.41.200.63:7844"],
        fetchFn: async () => {
          dohCalls += 1;
          return {
            ok: true,
            json: async () => ({
              Answer: [
                { type: 1, data: "198.18.0.5" },
                { type: 1, data: "198.41.192.77" },
              ],
            }),
          };
        },
        connectFn: async (host) => host === "198.41.192.107" || host === "198.41.192.77",
      },
      spawnFn: (_bin, args) => {
        spawnArgs.push(args);
        const edgeIdx = args.indexOf("--edge");
        const edgeVal = edgeIdx >= 0 ? args[edgeIdx + 1] : "";
        if (edgeVal === "198.41.192.77:7844") {
          return makeMockChild("ok");
        }
        return makeMockChild("fail", "ERR dial tcp: lookup region1.v2.argotunnel.com: no such host");
      },
    },
    18080,
    dir
  );

  assert.equal(res.origin, "https://cf-edge-pass.trycloudflare.com");
  assert.equal(dohCalls, 1);
  // auto, http2, cached edge (fails -> invalidated), DoH edge (succeeds)
  assert.equal(spawnArgs.length, 4);
  assert.ok(spawnArgs[2].includes("198.41.192.107:7844"));
  assert.ok(spawnArgs[3].includes("198.41.192.77:7844"));
  assert.equal(spawnArgs[3][spawnArgs[3].indexOf("--protocol") + 1], "http2");
  assert.equal(readCachedEdge(cachePath), "198.41.192.77:7844");
  res.stop();
});

test("CLI startTunnel all-fail path returns clean actionable hint without hanging or third-party URLs", async (t) => {
  const dir = await makeTempDir(t);
  await assert.rejects(
    () =>
      startTunnel(
        {
          tunnel: "cloudflare_quick",
          cloudflaredBin: "/fake/cloudflared",
          cfTimeoutMs: 500,
          detectSystemProxy: async () => null,
          edgeFallback: {
            edgeHostnames: ["region1.v2.argotunnel.com"],
            edgeCandidates: BUILTIN_CF_EDGE_CANDIDATES.slice(0, 2),
            fetchFn: async () => {
              throw new Error("doh offline");
            },
            connectFn: async () => false,
          },
          spawnFn: () => makeMockChild("fail", "ERR dial tcp 198.18.0.9:7844: i/o timeout"),
        },
        18080,
        dir
      ),
    (err) => {
      const msg = String(err?.message || "");
      assert.match(msg, /DoH 解析与官方边缘节点探测均不可达/);
      assert.match(msg, /FRP/);
      assert.doesNotMatch(msg, /https?:\/\//i);
      return true;
    }
  );

  const hint = buildCloudflareFallbackFailureMessage(new Error("no such host"));
  assert.match(hint, /no such host/);
  assert.doesNotMatch(hint, /https?:\/\//i);
});
