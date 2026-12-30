import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { renderQrSvg } from "../../src/ui/qr.js";
import { transferQrSelection } from "../../src/ui/public/file-transfer-module.js";
import { RuntimeManager } from "../../desktop/runtime-manager.cjs";
import { createFileTransferStore } from "../../src/core/file-transfer-store.js";
import { createFileTransferCoordinator } from "../../src/core/file-transfer-peer.js";
import { createFileTransferRoutes } from "../../src/ui/file-transfer-routes.js";

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

test("desktop workbenchApiRequest whitelists transfer routes, binary chunk uploads, DELETE, and HMAC save proof", async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "lmcp-ft-wb-"));
  const recvDir = path.join(root, "recv");
  const outsideDir = path.join(root, "outside");
  const secretDir = path.join(root, ".ssh");
  const envFile = path.join(root, ".env");
  const outsideTarget = path.join(outsideDir, "saved.bin");
  const approvedSecretTarget = path.join(secretDir, "id_rsa");
  writeFileSync(envFile, "TOP_SECRET=1");

  const secretKey = "test-desktop-secret-key-for-hmac-proof";
  const uiToken = "test-desktop-ui-token";
  const config = {
    state: {
      port: 0,
      host: "0.0.0.0",
      publicMcpUrl: "https://share.example.com/mcp?private=never-include",
      serverName: "DesktopTest",
      allowPublicShare: true,
      readOnly: false,
      secretKey,
      allowedRoots: [],
    },
  };
  const store = createFileTransferStore({
    config, receiveDir: recvDir,
    lanCandidatesProvider: (port) => ({
      lanCandidates: ["127.0.0.1", "127.0.0.2", "169.254.0.4", "198.18.0.1", "192.168.1.42", "192.168.1.42"]
        .map((ip) => ({ ip, port })),
    }),
  });
  const coord = createFileTransferCoordinator({ config, transferStore: store });
  const routes = createFileTransferRoutes({
    config,
    transferStore: store,
    transferCoordinator: coord,
    webrtcMgr: { createPeer: () => { throw new Error("unused"); }, getPeer: () => null },
    getBrowserIceServers: () => [],
    sendSsrHtml: (_req, res, html, headers, status = 200) => {
      res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", ...headers });
      res.end(html);
    },
    getAssetVersion: () => "test",
    resolveUiAuth: () => ({ authenticated: true, isOwner: true }),
    resolveStrictLivePermission: () => ({ permission: "owner", canWrite: true }),
    securityHeaders: { "X-Frame-Options": "DENY" },
  });

  const server = http.createServer((req, res) => {
    const auth = String(req.headers.authorization || "");
    if (auth !== `Bearer ${uiToken}`) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "Unauthorized" }));
      return;
    }
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname === "/api/ui/transfer" || url.pathname.startsWith("/api/ui/transfer/")) {
      return void routes.handleAuthenticatedApi(req, res, url, { authenticated: true, isOwner: true });
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  config.state.port = port;

  const harness = Object.create(RuntimeManager.prototype);
  harness.sessionSecret = secretKey;
  harness.ensureDesktopWorkbench = async () => ({ ready: true, port, uiToken });
  harness._getLivePeerBackendEndpoint = () => ({ port, secret: secretKey });

  try {
    // 1. Disallowed paths / methods rejected before HTTP call
    const badPath = await harness.workbenchApiRequest({ method: "GET", pathname: "/api/ui/transfer/../../etc/passwd" });
    assert.equal(badPath.ok, false);
    const badOther = await harness.workbenchApiRequest({ method: "GET", pathname: "/api/ui/transfer2/rooms" });
    assert.equal(badOther.ok, false);
    const badMethod = await harness.workbenchApiRequest({ method: "PATCH", pathname: "/api/ui/transfer/rooms" });
    assert.equal(badMethod.ok, false);

    // 2. Top-level response shape matches desktop renderer expectations (no res.data wrapper)
    const sumRes = await harness.workbenchApiRequest({ method: "GET", pathname: "/api/ui/transfer/summary" });
    assert.equal(sumRes.ok, true);
    assert.equal("data" in sumRes, false);
    assert.equal(sumRes.personal.roomId, "personal");

    // 3. Create room, fetch QR, revoke with DELETE
    const createRes = await harness.workbenchApiRequest({
      method: "POST",
      pathname: "/api/ui/transfer/rooms",
      body: { ttlKey: "1h", title: "DesktopQR" },
    });
    assert.equal(createRes.ok, true);
    assert.equal(createRes.room.title, "DesktopQR");
    assert.ok(createRes.qrSvg.includes("<svg"));

    const qrRes = await harness.workbenchApiRequest({
      method: "GET",
      pathname: `/api/ui/transfer/rooms/${encodeURIComponent(createRes.room.roomId)}/qr`,
    });
    assert.equal(qrRes.ok, true);
    assert.ok(qrRes.dropUrl.includes("/drop/"));
    const expectBoth = (result) => {
      const { current, choices } = transferQrSelection(result);
      assert.deepEqual(choices.map((q) => q.kind), ["public", "lan"]);
      assert.equal(current.host, "share.example.com");
      assert.equal(current.url, result.publicUrl);
      assert.equal(result.dropUrl, current.url);
      assert.equal(new URL(current.url).search, "");
      assert.equal(result.lanUrls.length, 1);
      const lan = transferQrSelection(result, "lan").current;
      assert.equal(lan.host, `192.168.1.42:${port}`);
      assert.equal(new URL(lan.url).pathname, new URL(current.url).pathname);
      for (const choice of choices) assert.equal(choice.svg, renderQrSvg(choice.url, { size: 180, margin: 4 }));
    };
    expectBoth(createRes);
    expectBoth(qrRes);
    assert.equal(createRes.dropUrl, qrRes.dropUrl);
    const getPersonal = () => harness.workbenchApiRequest({ method: "GET", pathname: "/api/ui/transfer/rooms/personal/qr" });
    const before = await getPersonal();
    const rotated = await harness.workbenchApiRequest({ method: "POST", pathname: "/api/ui/transfer/rooms/personal/rotate-token" });
    expectBoth(rotated);
    assert.notEqual(before.dropUrl, rotated.dropUrl);
    assert.equal((await getPersonal()).dropUrl, rotated.dropUrl);
    const publicMcpUrl = config.state.publicMcpUrl;
    for (const unusable of ["", "http://localhost:7000", "http://127.0.0.9", "http://0.0.0.0", "http://[::1]", "http://[::ffff:127.0.0.1]", "https://name:pass@host.invalid"]) {
      config.state.publicMcpUrl = unusable;
      const lanOnly = await getPersonal();
      assert.equal(lanOnly.dropUrl, rotated.lanUrls[0]);
      assert.equal(transferQrSelection(lanOnly).current.kind, "lan");
    }
    assert.equal(transferQrSelection({ dropUrl: "http://127.0.0.1:8787/drop/old", qrSvg: "<svg/>" }).current, undefined);
    config.state.publicMcpUrl = "http://192.168.1.42:" + port;
    const privateOnly = await getPersonal();
    assert.equal(privateOnly.publicUrl, "");
    assert.deepEqual(privateOnly.lanUrls, rotated.lanUrls);
    assert.equal(transferQrSelection(privateOnly, "public").current.kind, "lan");
    config.state.publicMcpUrl = "";
    config.state.host = "127.0.0.1";
    const none = await getPersonal();
    assert.equal(none.dropUrl, "");
    assert.equal(none.qrSvg, "");
    assert.deepEqual(none.lanUrls, []);
    config.state.publicMcpUrl = publicMcpUrl;
    const publicOnly = await getPersonal();
    assert.equal(publicOnly.dropUrl, rotated.publicUrl);
    assert.deepEqual(publicOnly.lanUrls, []);
    config.state.host = "0.0.0.0";
    config.state.connectionMode = "local";
    assert.equal((await getPersonal()).dropUrl, "");
    config.state.connectionMode = "tunnel";
    config.state.allowPublicShare = false;
    assert.equal((await getPersonal()).dropUrl, "");
    config.state.allowPublicShare = true;

    const delRes = await harness.workbenchApiRequest({
      method: "DELETE",
      pathname: `/api/ui/transfer/rooms/${encodeURIComponent(createRes.room.roomId)}`,
    });
    assert.equal(delRes.ok, true);

    // 4. Chunked base64 binary upload of 300 KB (>256 KB) succeeds cleanly
    const payload = Buffer.alloc(300 * 1024);
    for (let i = 0; i < payload.length; i += 1) payload[i] = i % 253;
    const initRes = await harness.workbenchApiRequest({
      method: "POST",
      pathname: "/api/ui/transfer/rooms/personal/items/upload/init",
      body: { name: "clipboard-shot.bin", size: payload.length, mime: "application/octet-stream" },
    });
    assert.equal(initRes.ok, true);
    assert.ok(initRes.uploadId);

    const chunk1 = payload.subarray(0, 200 * 1024);
    const chunk2 = payload.subarray(200 * 1024);
    const c1Res = await harness.workbenchApiRequest({
      method: "POST",
      pathname: `/api/ui/transfer/rooms/personal/items/upload/chunk?uploadId=${encodeURIComponent(initRes.uploadId)}&offset=0`,
      bodyBase64: chunk1.toString("base64"),
      headers: { "Content-Type": "application/octet-stream", "X-Drop-Offset": "0" },
    });
    assert.equal(c1Res.ok, true);
    assert.equal(c1Res.receivedBytes, chunk1.length);

    // Oversized base64 chunk rejected
    const tooBig = await harness.workbenchApiRequest({
      method: "POST",
      pathname: `/api/ui/transfer/rooms/personal/items/upload/chunk?uploadId=${encodeURIComponent(initRes.uploadId)}&offset=${chunk1.length}`,
      bodyBase64: "A".repeat(6 * 1024 * 1024 + 4),
    });
    assert.equal(tooBig.ok, false);
    assert.equal(tooBig.status, 413);

    const c2Res = await harness.workbenchApiRequest({
      method: "POST",
      pathname: `/api/ui/transfer/rooms/personal/items/upload/chunk?uploadId=${encodeURIComponent(initRes.uploadId)}&offset=${chunk1.length}`,
      bodyBase64: chunk2.toString("base64"),
      headers: { "Content-Type": "application/octet-stream", "X-Drop-Offset": String(chunk1.length) },
    });
    assert.equal(c2Res.ok, true);

    const doneRes = await harness.workbenchApiRequest({
      method: "POST",
      pathname: "/api/ui/transfer/rooms/personal/items/upload/complete",
      body: { uploadId: initRes.uploadId, sha256: sha256(payload) },
    });
    assert.equal(doneRes.ok, true);
    const itemId = doneRes.item.itemId;
    assert.equal(sha256(readFileSync(doneRes.item.savedPath)), sha256(payload));

    // 5. Save As outside receiveDir: denied without dialog approval, allowed with HMAC proof, still denied for sensitive paths
    const deniedOutside = await harness.workbenchApiRequest({
      method: "POST",
      pathname: `/api/ui/transfer/rooms/personal/items/${encodeURIComponent(itemId)}/receive`,
      body: { destPath: outsideTarget },
    });
    assert.equal(deniedOutside.ok, false);
    assert.equal(deniedOutside.status, 403);

    harness.registerApprovedTransferSavePath(outsideTarget);
    const okOutside = await harness.workbenchApiRequest({
      method: "POST",
      pathname: `/api/ui/transfer/rooms/personal/items/${encodeURIComponent(itemId)}/receive`,
      body: { destPath: outsideTarget },
    });
    assert.equal(okOutside.ok, true);
    assert.equal(sha256(readFileSync(outsideTarget)), sha256(payload));

    harness.registerApprovedTransferSavePath(approvedSecretTarget);
    const deniedSensitive = await harness.workbenchApiRequest({
      method: "POST",
      pathname: `/api/ui/transfer/rooms/personal/items/${encodeURIComponent(itemId)}/receive`,
      body: { destPath: approvedSecretTarget },
    });
    assert.equal(deniedSensitive.ok, false);
    assert.equal(deniedSensitive.status, 403);

    // Confirm receiveDir inside root stays untouched & valid
    assert.equal(realpathSync.native(store.getReceiveDir()).toLowerCase().includes("recv"), true);

    // 6. Plain-object .call() without RuntimeManager prototype helpers works cleanly
    const plainCaller = {
      ensureDesktopWorkbench: async () => ({ ready: true, mode: "idle", port, uiToken }),
      idleWorkbenchPort: port,
      idleWorkbenchSecret: secretKey,
      sessionPort: 99999,
      sessionSecret: "wrong-session-secret",
    };
    const plainSum = await RuntimeManager.prototype.workbenchApiRequest.call(plainCaller, {
      method: "GET",
      pathname: "/api/ui/transfer/summary",
    });
    assert.equal(plainSum.ok, true);
    const delPolicy = await RuntimeManager.prototype.workbenchApiRequest.call(plainCaller, {
      method: "DELETE",
      pathname: "/api/ui/policy",
    });
    assert.equal(delPolicy.ok, false);
    assert.equal(delPolicy.error, "Unsupported workbench API path");

    // 7. Empty chunk upload (bodyBase64 === "") keeps application/octet-stream
    let seenChunkCt = "";
    const probeSrv = http.createServer((req, res) => {
      seenChunkCt = String(req.headers["content-type"] || "");
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, receivedBytes: 0 }));
      });
    });
    await new Promise((r) => probeSrv.listen(0, "127.0.0.1", r));
    try {
      const probePort = probeSrv.address().port;
      const probeCaller = {
        ensureDesktopWorkbench: async () => ({ ready: true, mode: "idle", port: probePort, uiToken }),
      };
      const emptyChunkRes = await RuntimeManager.prototype.workbenchApiRequest.call(probeCaller, {
        method: "POST",
        pathname: "/api/ui/transfer/rooms/personal/items/upload/chunk?uploadId=up_test&offset=0",
        bodyBase64: "",
      });
      assert.equal(emptyChunkRes.ok, true);
      assert.equal(seenChunkCt, "application/octet-stream");
    } finally {
      probeSrv.closeAllConnections?.();
      await new Promise((r) => probeSrv.close(r));
    }

    // 8. wb.mode="idle" picks idleWorkbenchSecret over sessionSecret for HMAC proof
    const outsideTarget2 = path.join(outsideDir, "saved-idle.bin");
    const idleHarness = Object.create(RuntimeManager.prototype);
    idleHarness.idleWorkbenchPort = port;
    idleHarness.idleWorkbenchSecret = secretKey;
    idleHarness.sessionPort = 99999;
    idleHarness.sessionSecret = "mismatched-session-secret";
    idleHarness.ensureDesktopWorkbench = async () => ({ ready: true, mode: "idle", port, uiToken });
    idleHarness.registerApprovedTransferSavePath(outsideTarget2);
    const idleProofRes = await idleHarness.workbenchApiRequest({
      method: "POST",
      pathname: `/api/ui/transfer/rooms/personal/items/${encodeURIComponent(itemId)}/receive`,
      body: { destPath: outsideTarget2 },
    });
    assert.equal(idleProofRes.ok, true);
    assert.equal(sha256(readFileSync(outsideTarget2)), sha256(payload));

    // 9. Static regression guard for FileTransferView.jsx response shape & chunked base64
    const viewSrc = readFileSync(
      path.resolve(process.cwd(), "desktop", "renderer-src", "FileTransferView.jsx"),
      "utf8"
    );
    assert.equal(/\b(?:res|rRes|jRes|lRes|initRes)\??\.data\b/.test(viewSrc), false, "FileTransferView must not read .data wrapper");
    assert.equal(/String\.fromCharCode\(\s*\.\.\./.test(viewSrc), false, "FileTransferView must not spread Uint8Array into String.fromCharCode");
    assert.equal(/\bfile\.arrayBuffer\(/.test(viewSrc), false, "FileTransferView must not read full file via file.arrayBuffer()");
    assert.equal(viewSrc.includes("file.slice("), true, "FileTransferView must slice blobs in chunks");
  } finally {
    routes.dispose();
    store.dispose();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    rmSync(root, { recursive: true, force: true });
  }
});
