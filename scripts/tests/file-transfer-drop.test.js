import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  createFileTransferStore,
  isUnsafeWindowsPathSyntax,
  isValidDropToken,
  resolveUniqueTargetPath,
  sanitizeDropFilename,
  sanitizeTransferMime,
} from "../../src/core/file-transfer-store.js";
import { createScopedDropP2pHandler } from "../../src/core/file-transfer-p2p.js";
import { createFileTransferCoordinator } from "../../src/core/file-transfer-peer.js";
import { decodeFileChunkFrame, encodeFileChunkFrame } from "../../src/core/file-share-p2p.js";
import { createFileTransferRoutes } from "../../src/ui/file-transfer-routes.js";
import { createRuntimeConfig } from "../../src/core/config.js";
import { createAuthService } from "../../src/core/auth.js";
import { createAuditLogger } from "../../src/core/audit.js";
import { createUiRouter } from "../../src/ui/api.js";
import { probeDropLanBase, uploadDropFile } from "../../src/ui/public/file-drop-transport.js";

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makeTempDir(prefix = "lmcp-ft-drop-") {
  return mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("workbench reopens transfers, pauses unfinished jobs and preserves revocation across restarts", async () => {
  const root = makeTempDir();
  const config = createRuntimeConfig({ cwd: root, env: { LOCAL_CONTROL_ROOTS: root, SECRET_KEY: "test-transfer-restart" } });
  const open = (fileTransferStore) => createUiRouter({
    config,
    fileTransferStore,
    auth: createAuthService({ config }),
    audit: createAuditLogger({ auditDir: path.join(root, "audit") }),
    homeDir: root,
    dbPath: path.join(root, "ui-cache.sqlite"),
  });
  let router;
  try {
    router = open();
    const first = router.fileTransferStore;
    const personal = first.ensurePersonalRoom();
    const receiveDir = await first.setReceiveDir(path.join(root, "received"));
    const room = first.createDropRoom({ ttlKey: "1h", title: "Restart" });
    const item = first.addTextItem(room.roomId, "Before restart");
    const job = first.createJob({ roomId: room.roomId, itemId: item.itemId, status: "running", totalBytes: 64, transferredBytes: 32 });
    router.close();
    router = open();
    const second = router.fileTransferStore;
    assert.equal(second.resolveRoomByToken(room.token)?.roomId, room.roomId);
    assert.equal(second.resolveRoomByToken(personal.token)?.roomId, "personal");
    assert.equal(second.getItem(item.itemId)?.textContent, "Before restart");
    assert.equal(second.getReceiveDir(), receiveDir);
    assert.equal(second.getJob(job.jobId)?.status, "paused");
    assert.equal(second.getJob(job.jobId)?.transferredBytes, 32);
    assert.equal(second.revokeDropRoom(room.roomId), true);
    router.close();
    router = open(createFileTransferStore({ config, receiveDir }));
    const third = router.fileTransferStore;
    assert.equal(third.resolveRoomByToken(room.token), null);
    assert.equal(third.getRoom(room.roomId), null);
    assert.equal(third.getItem(item.itemId), null);
    assert.equal(third.resolveRoomByToken(personal.token)?.roomId, "personal");
  } finally {
    router?.close();
    rmSync(root, { recursive: true, force: true, maxRetries: 6, retryDelay: 150 });
  }
});

test("sanitizeDropFilename and resolveUniqueTargetPath prevent traversal and collisions", async () => {
  const dir = makeTempDir();
  try {
    assert.equal(sanitizeDropFilename("../../etc/passwd"), "passwd");
    assert.equal(sanitizeDropFilename("..\\..\\windows\\system32\\cmd.exe"), "cmd.exe");
    assert.equal(sanitizeDropFilename("CON.txt"), "_CON.txt");
    assert.equal(sanitizeDropFilename("..."), "file");

    const r1 = await resolveUniqueTargetPath(dir, "report.pdf");
    writeFileSync(r1.targetPath, "a");
    const r2 = await resolveUniqueTargetPath(dir, "report.pdf");
    assert.equal(path.basename(r2.targetPath), "report (1).pdf");
    assert.equal(path.dirname(r2.targetPath).toLowerCase(), realpathSync.native(dir).toLowerCase());
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero-copy register blocks sensitive paths, never leaks sourcePath, and re-verifies symlink drift", async () => {
  const root = makeTempDir();
  const recvDir = path.join(root, "recv");
  const secretFile = path.join(root, ".env");
  const normalFile = path.join(root, "hello.txt");
  const evilLink = path.join(root, "swap.txt");
  const realTarget = path.join(root, "target.txt");
  try {
    writeFileSync(secretFile, "SECRET=123");
    writeFileSync(normalFile, "hello transfer");
    writeFileSync(realTarget, "safe data");

    const store = createFileTransferStore({
      config: { state: { port: 24992, serverName: "TestPC", readOnly: false } },
      receiveDir: recvDir,
    });
    const dropRoom = store.createDropRoom({ ttlKey: "1h", title: "Phone Drop" });
    assert.equal(isValidDropToken(dropRoom.token), true);
    assert.ok(Buffer.from(dropRoom.token, "base64url").length >= 32, "token must be >=256-bit");

    await assert.rejects(() => store.registerLocalFiles(dropRoom.roomId, [secretFile]), /Sensitive path/);

    const [item] = await store.registerLocalFiles(dropRoom.roomId, [normalFile], { senderName: "WinPC" });
    const dropView = store.serializeItemForDrop(item);
    assert.equal("sourcePath" in dropView, false);
    assert.equal("savedPath" in dropView, false);
    assert.equal("senderDeviceId" in dropView, false);

    // Verify openItemReadStream works for valid file
    const opened = await store.openItemReadStream(item.itemId, { roomId: dropRoom.roomId });
    assert.equal(opened.totalSize, 14);
    opened.stream.destroy();

    // Symlink swap check (skip gracefully if Windows lacks symlink privilege)
    try {
      symlinkSync(realTarget, evilLink);
      const [linkItem] = await store.registerLocalFiles(dropRoom.roomId, [evilLink]);
      // Tamper internal target to simulate post-register symlink replacement
      store.getItem(linkItem.itemId).sourcePath = evilLink;
      await assert.rejects(() => store.openItemReadStream(linkItem.itemId, { roomId: dropRoom.roomId }), /symlink|Sensitive/i);
    } catch (err) {
      if (err?.code !== "EPERM") throw err;
    }

    store.dispose();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("drop HTTP endpoints enforce sandbox headers, Range resume, chunk upload, and SHA-256", async () => {
  const root = makeTempDir();
  const recvDir = path.join(root, "recv");
  const sampleFile = path.join(root, "xss.html");
  const samplePayload = Buffer.from("<script>alert(1)</script>" + "A".repeat(140_000));
  const sampleSha = sha256(samplePayload);
  writeFileSync(sampleFile, samplePayload);

  const store = createFileTransferStore({
    config: { state: { port: 8787, host: "0.0.0.0", serverName: "HostPC", allowPublicShare: true, readOnly: false } },
    receiveDir: recvDir,
    lanCandidatesProvider: () => [{ ip: "192.168.1.42" }],
  });
  const room = store.createDropRoom({ ttlKey: "15m", title: "Room1" });
  const [registered] = await store.registerLocalFiles(room.roomId, [sampleFile]);

  const routes = createFileTransferRoutes({
    config: { state: { port: 0, serverName: "HostPC", allowPublicShare: true, readOnly: false } },
    transferStore: store,
    transferCoordinator: {
      listOwnPeerDevices: () => [],
      broadcastPersonalItem: async () => {},
      syncPersonalFromPeer: async () => 0,
    },
    webrtcMgr: { createPeer: () => { throw new Error("not used"); }, getPeer: () => null },
    getBrowserIceServers: () => [],
    sendSsrHtml: (req, res, html, headers, status = 200) => {
      res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", ...headers });
      res.end(html);
    },
    getAssetVersion: () => "test",
    resolveUiAuth: () => ({ authenticated: true, isOwner: true }),
    resolveStrictLivePermission: () => ({ permission: "owner", canWrite: true }),
    securityHeaders: { "X-Frame-Options": "DENY" },
  });

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname.startsWith("/drop/")) return void routes.handlePublicDropPage(req, res, url);
    if (url.pathname.startsWith("/api/drop/")) return void routes.handlePublicDropApi(req, res, url);
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const origin = `http://127.0.0.1:${port}`;

  try {
    // 1. Public drop HTML renders without leaking private host state
    const pageRes = await fetch(`${origin}/drop/${room.token}`);
    assert.equal(pageRes.status, 200);
    const pageHtml = await pageRes.text();
    assert.ok(pageHtml.includes("Room1"));
    assert.equal(pageHtml.includes(sampleFile), false);
    assert.equal(store.buildDropLanApiBases(room.token).length, 1);
    assert.equal(pageHtml.includes("192.168.1.42"), false);
    const guest = await fetch(`${origin}/api/drop/${room.token}/state`, {
      headers: { "X-Forwarded-Proto": "https" },
    });
    assert.deepEqual((await guest.json()).lanApiBases, []);

    // 2. Download enforces attachment + nosniff + sandbox CSP (anti-XSS)
    const dlRes = await fetch(`${origin}/api/drop/${room.token}/items/${registered.itemId}/download`, {
      headers: { Range: "bytes=10-99" },
    });
    assert.equal(dlRes.status, 206);
    assert.match(dlRes.headers.get("content-disposition") || "", /^attachment;/i);
    assert.equal(dlRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(dlRes.headers.get("content-security-policy"), "sandbox");
    const slice = Buffer.from(await dlRes.arrayBuffer());
    assert.deepEqual(slice, samplePayload.subarray(10, 100));

    // 3. Full download matches SHA-256
    const fullRes = await fetch(`${origin}/api/drop/${room.token}/items/${registered.itemId}/download`);
    assert.equal(fullRes.status, 200);
    assert.equal(sha256(Buffer.from(await fullRes.arrayBuffer())), sampleSha);

    // 4. Upload via client helper (LAN HTTP chunks)
    const upBuf = Buffer.alloc(180_000, 0x42);
    const fakeFile = {
      name: "../../mobile-photo.bin",
      size: upBuf.length,
      type: "application/octet-stream",
      slice: (s, e) => ({ arrayBuffer: async () => upBuf.subarray(s, e).buffer.slice(upBuf.subarray(s, e).byteOffset, upBuf.subarray(s, e).byteOffset + (e - s)) }),
    };
    const upRes = await uploadDropFile({
      file: fakeFile,
      token: room.token,
      origin,
      pageProtocol: "http:",
      pageHostname: "127.0.0.1",
      rtcPeerConnectionCtor: null,
    });
    assert.equal(upRes.transport, "lan");
    assert.equal(upRes.item.fileName, "mobile-photo.bin");
    const savedPath = store.getItem(upRes.item.itemId).savedPath;
    assert.equal(path.dirname(savedPath).toLowerCase(), realpathSync.native(path.join(recvDir, "Drop")).toLowerCase());
    assert.equal(sha256(readFileSync(savedPath)), sha256(upBuf));

    // 5. Revoked room returns 404
    store.revokeDropRoom(room.roomId);
    const goneRes = await fetch(`${origin}/api/drop/${room.token}/state`);
    assert.equal(goneRes.status, 404);
  } finally {
    routes.dispose();
    store.dispose();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    rmSync(root, { recursive: true, force: true });
  }
});

test("bidirectional WebRTC DataChannel handler supports pull and push 64KB frames", async () => {
  const root = makeTempDir();
  const recvDir = path.join(root, "recv");
  const srcPath = path.join(root, "p2p.bin");
  const srcData = Buffer.alloc(150_000);
  for (let i = 0; i < srcData.length; i += 1) srcData[i] = i % 251;
  writeFileSync(srcPath, srcData);

  const store = createFileTransferStore({
    config: { state: { port: 0, serverName: "Host" } },
    receiveDir: recvDir,
  });
  const room = store.createDropRoom({ ttlKey: "1h" });
  const [srcItem] = await store.registerLocalFiles(room.roomId, [srcPath]);
  const handler = createScopedDropP2pHandler({ roomId: room.roomId, transferStore: store, chunkBytes: 32768 });

  const sentJson = [];
  const pulledChunks = [];
  const fakeChannel = {
    isOpen: () => true,
    getBufferedBytes: () => 0,
    sendJson: (obj) => { sentJson.push(obj); return true; },
    sendBinary: (buf) => { pulledChunks.push(decodeFileChunkFrame(buf).payload); return true; },
  };

  try {
    // Pull direction
    await handler.handleMessage(fakeChannel, {
      isBinary: false,
      data: JSON.stringify({ type: "file_pull_req", itemId: srcItem.itemId, offset: 0 }),
    });
    assert.equal(sha256(Buffer.concat(pulledChunks)), sha256(srcData));
    assert.ok(sentJson.some((m) => m.type === "file_pull_done"));

    // Push direction
    const pushData = Buffer.from("Hello over WebRTC P2P upload! ".repeat(2000));
    await handler.handleMessage(fakeChannel, {
      isBinary: false,
      data: JSON.stringify({ type: "file_push_init", name: "p2p-up.txt", size: pushData.length, sha256: sha256(pushData) }),
    });
    await handler.handleMessage(fakeChannel, {
      isBinary: true,
      data: encodeFileChunkFrame(0, pushData.subarray(0, 30000)),
    });
    await handler.handleMessage(fakeChannel, {
      isBinary: true,
      data: encodeFileChunkFrame(30000, pushData.subarray(30000)),
    });
    await handler.handleMessage(fakeChannel, {
      isBinary: false,
      data: JSON.stringify({ type: "file_push_done", sha256: sha256(pushData) }),
    });
    const okMsg = sentJson.find((m) => m.type === "file_push_ok");
    assert.ok(okMsg, "expected file_push_ok");
    assert.equal(okMsg.item.fileName, "p2p-up.txt");
    assert.equal(sha256(readFileSync(store.getItem(okMsg.item.itemId).savedPath)), sha256(pushData));
  } finally {
    store.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test("security regressions: P0-1 destPath/roomId, P0-2 readonly token redaction, P1-2 origin, P1-3 uploads, P1-4 paths, P1-5 FD/URI, P1-6 P2P revoke", async () => {
  const root = makeTempDir("lmcp-ft-sec-");
  const recvDir = path.join(root, "recv");
  const allowedExtra = path.join(root, "allowed");
  const outsideDir = path.join(root, "outside");
  const gitHooksDir = path.join(root, "repo", ".git", "hooks");
  mkdirSync(recvDir, { recursive: true });
  mkdirSync(allowedExtra, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  mkdirSync(gitHooksDir, { recursive: true });

  const goodFile = path.join(allowedExtra, "report.txt");
  const goodData = Buffer.from("important-source-bytes");
  writeFileSync(goodFile, goodData);

  const fakePng = path.join(allowedExtra, "evil.png");
  writeFileSync(fakePng, Buffer.from("<script>alert(1)</script>"));

  const emptyFile = path.join(allowedExtra, "empty.txt");
  writeFileSync(emptyFile, Buffer.alloc(0));

  const envFile = path.join(root, ".env.local");
  writeFileSync(envFile, "API_KEY=secret");

  let syncCalled = 0;
  let fakePeerClosed = "";
  const activePeers = new Map();
  const config = {
    state: {
      port: 8787,
      publicMcpUrl: "https://tunnel.example.com",
      serverName: "SecHost",
      allowPublicShare: true,
      readOnly: false,
      allowedRoots: [allowedExtra],
    },
  };
  let routesRef = null;
  const store = createFileTransferStore({
    config,
    receiveDir: recvDir,
    maxDropRoomBytes: 2 * 1024 * 1024,
    onEvent: (ev) => routesRef?.handleStoreEvent?.(ev),
  });
  const coord = createFileTransferCoordinator({ config, transferStore: store });
  coord.syncPersonalFromPeer = async () => {
    syncCalled += 1;
    return 0;
  };
  routesRef = createFileTransferRoutes({
    config,
    transferStore: store,
    transferCoordinator: coord,
    webrtcMgr: {
      createPeer: (opts) => {
        const peer = {
          clientId: opts.clientId,
          acceptOffer: async () => ({ peerId: "peer-drop-1", sdp: "v=0", candidates: [] }),
          addRemoteCandidate: () => {},
          close: (reason) => {
            fakePeerClosed = reason;
            activePeers.delete("peer-drop-1");
            opts.onClose?.();
          },
        };
        activePeers.set("peer-drop-1", peer);
        return peer;
      },
      getPeer: (id) => activePeers.get(id) || null,
    },
    getBrowserIceServers: () => [],
    sendSsrHtml: (_req, res, html, headers, status = 200) => {
      res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", ...headers });
      res.end(html);
    },
    getAssetVersion: () => "test",
    resolveUiAuth: () => ({ authenticated: true, isOwner: true }),
    resolveStrictLivePermission: ({ isOwner, peerAuth }) =>
      isOwner && !peerAuth ? { permission: "owner", canWrite: true } : { permission: "readonly", canWrite: false },
    securityHeaders: { "X-Frame-Options": "DENY" },
  });

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname.startsWith("/api/drop/")) return void routesRef.handlePublicDropApi(req, res, url);
    if (url.pathname === "/api/ui/transfer" || url.pathname.startsWith("/api/ui/transfer/")) {
      const isReadonly = req.headers["x-test-role"] === "readonly";
      return void routesRef.handleAuthenticatedApi(
        req,
        res,
        url,
        isReadonly
          ? { authenticated: true, isOwner: false, peerAuth: { permission: "readonly" } }
          : { authenticated: true, isOwner: true }
      );
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const origin = `http://127.0.0.1:${port}`;

  try {
    // P2 filename/MIME/path/LAN probe helpers
    assert.equal(sanitizeDropFilename("a\u202Egpj.exe"), "agpj.exe");
    assert.equal(sanitizeDropFilename("COM0.txt"), "_COM0.txt");
    assert.equal(sanitizeDropFilename("lpt0"), "_lpt0");
    const longCjk = sanitizeDropFilename(`${"文".repeat(120)}.txt`);
    assert.ok(Buffer.byteLength(longCjk, "utf8") <= 200);
    assert.equal(sanitizeTransferMime("text/plain\r\nX-Injected: 1", "a.txt"), "text/plain; charset=utf-8");
    if (process.platform === "win32") {
      assert.equal(isUnsafeWindowsPathSyntax("\\\\server\\share\\file.txt"), true);
      assert.equal(isUnsafeWindowsPathSyntax("\\\\.\\PhysicalDrive0"), true);
      assert.equal(isUnsafeWindowsPathSyntax("C:\\temp\\a.txt:$DATA"), true);
    }
    assert.equal(
      await probeDropLanBase(["http://example.com/api/drop/abc"], { pageProtocol: "http:" }),
      null
    );

    // P1-4 setReceiveDir rejects sensitive path & symlink to sensitive dir
    await assert.rejects(() => store.setReceiveDir(path.join(root, ".ssh")), /Sensitive/);
    await assert.rejects(() => store.setReceiveDir(gitHooksDir), /Sensitive/);
    try {
      const symToHooks = path.join(root, "hooks-link");
      symlinkSync(gitHooksDir, symToHooks);
      await assert.rejects(() => store.setReceiveDir(symToHooks), /Sensitive/);
    } catch (err) {
      if (err?.code !== "EPERM") throw err;
    }

    // Create personal item + drop room
    const [personalItem] = await store.registerLocalFiles("personal", [goodFile]);
    const [fakeImgItem] = await store.registerLocalFiles("personal", [fakePng]);
    const [emptyItem] = await store.registerLocalFiles("personal", [emptyFile]);
    const dropRoom = store.createDropRoom({ ttlKey: "15m", title: "TempQR" });
    await store.registerLocalFiles("personal", [goodFile]); // extra item

    // P0-1 receive destPath guards & roomId isolation
    await assert.rejects(
      () => coord.receiveRoomItem(personalItem.itemId, { roomId: "personal", destPath: goodFile }),
      /same as source/i
    );
    assert.deepEqual(readFileSync(goodFile), goodData);
    await assert.rejects(
      () => coord.receiveRoomItem(personalItem.itemId, { roomId: "personal", destPath: path.join(outsideDir, "x.txt") }),
      /allowed root|receive directory/i
    );
    await assert.rejects(
      () => coord.receiveRoomItem(personalItem.itemId, { roomId: "personal", destPath: path.join(gitHooksDir, "pre-commit") }),
      /Sensitive/i
    );
    await assert.rejects(
      () => coord.receiveRoomItem(personalItem.itemId, { roomId: dropRoom.roomId, destPath: path.join(recvDir, "ok.txt") }),
      /not found/i
    );
    assert.equal(store.deleteItem(personalItem.itemId, { roomId: dropRoom.roomId }), false);
    assert.ok(store.getItem(personalItem.itemId));

    // P0-2 readonly peer cannot see tokens, drop rooms, savedPath, or trigger ?sync=1
    const roSum = await (await fetch(`${origin}/api/ui/transfer/summary`, { headers: { "x-test-role": "readonly" } })).json();
    assert.equal("token" in roSum.personal, false);
    assert.equal(roSum.receiveDir, "");
    const roRooms = await (await fetch(`${origin}/api/ui/transfer/rooms`, { headers: { "x-test-role": "readonly" } })).json();
    assert.equal(roRooms.rooms.length, 1);
    assert.equal(roRooms.rooms[0].roomId, "personal");
    assert.equal("token" in roRooms.rooms[0], false);
    const roQr = await fetch(`${origin}/api/ui/transfer/rooms/personal/qr`, { headers: { "x-test-role": "readonly" } });
    assert.equal(roQr.status, 403);
    const roDropItems = await fetch(`${origin}/api/ui/transfer/rooms/${dropRoom.roomId}/items`, { headers: { "x-test-role": "readonly" } });
    assert.equal(roDropItems.status, 403);
    const roPersonalItems = await (await fetch(`${origin}/api/ui/transfer/rooms/personal/items?sync=1`, { headers: { "x-test-role": "readonly" } })).json();
    assert.equal(syncCalled, 0);
    assert.ok(roPersonalItems.items.every((it) => it.savedPath === ""));

    // P1-2 extractRequestOrigin behind reverse proxy uses configured public origin
    const ownerQr = await (
      await fetch(`${origin}/api/ui/transfer/rooms/${dropRoom.roomId}/qr`, {
        headers: { "X-Forwarded-For": "203.0.113.10" },
      })
    ).json();
    assert.ok(ownerQr.dropUrl.startsWith("https://tunnel.example.com/drop/"), `unexpected dropUrl: ${ownerQr.dropUrl}`);

    // P1-4 .env blocked on openItemReadStream even if tampered directly
    const origSource = personalItem.sourcePath;
    store.getItem(personalItem.itemId).sourcePath = envFile;
    await assert.rejects(() => store.openItemReadStream(personalItem.itemId), /symlink|Sensitive/i);
    store.getItem(personalItem.itemId).sourcePath = origSource;

    // P1-5 & P2: malformed URI -> 400; disguised PNG thumb -> 415; HEAD works; 0-byte startOffset>0 -> 416; proxy transport tag
    const badUri = await fetch(`${origin}/api/drop/%E0%A4%A/state`);
    assert.equal(badUri.status, 400);
    const badThumb = await fetch(`${origin}/api/ui/transfer/rooms/personal/items/${fakeImgItem.itemId}/thumb`);
    assert.equal(badThumb.status, 415);
    const headDl = await fetch(`${origin}/api/ui/transfer/rooms/personal/items/${personalItem.itemId}/download`, { method: "HEAD" });
    assert.equal(headDl.status, 200);
    const emptyCheck = await store.openItemReadStream(emptyItem.itemId, { roomId: "personal", startOffset: 1 });
    assert.equal(emptyCheck.range.kind, "unsatisfiable");
    const [dropGood] = await store.registerLocalFiles(dropRoom.roomId, [goodFile]);
    const proxyDl = await fetch(`${origin}/api/drop/${dropRoom.token}/items/${dropGood.itemId}/download?via=lan`, {
      headers: { "X-Forwarded-For": "198.51.100.2" },
    });
    assert.equal(proxyDl.headers.get("x-drop-transport"), "tunnel");
    await proxyDl.arrayBuffer();

    // P1-3 upload quotas, per-IP slot cap, queue recovery after 409, complete size check & lock, abort & revoke
    const up = await store.initUpload(dropRoom.roomId, { fileName: "q.bin", size: 10, clientIp: "10.0.0.1", isPublicDrop: true });
    await assert.rejects(() => store.writeUploadChunk(up.uploadId, Buffer.alloc(12), 0, { roomId: dropRoom.roomId }), /declared/i);
    await assert.rejects(() => store.writeUploadChunk(up.uploadId, Buffer.from("abc"), 5, { roomId: dropRoom.roomId }), /mismatch/i);
    // Queue must NOT be poisoned after 409!
    const okChunk = await store.writeUploadChunk(up.uploadId, Buffer.from("0123456789"), 0, { roomId: dropRoom.roomId });
    assert.equal(okChunk.receivedBytes, 10);
    const doneUp = await store.completeUpload(up.uploadId, { roomId: dropRoom.roomId });
    assert.equal(doneUp.fileSize, 10);

    const incomplete = await store.initUpload(dropRoom.roomId, { fileName: "inc.bin", size: 20, clientIp: "10.0.0.1", isPublicDrop: true });
    await store.writeUploadChunk(incomplete.uploadId, Buffer.from("12345"), 0, { roomId: dropRoom.roomId });
    await assert.rejects(() => store.completeUpload(incomplete.uploadId, { roomId: dropRoom.roomId }), /size mismatch/i);

    // Per-IP cap (4 active uploads max)
    const ipUps = [];
    for (let i = 0; i < 4; i += 1) {
      ipUps.push(await store.initUpload(dropRoom.roomId, { fileName: `f${i}.bin`, size: 100, clientIp: "10.0.0.9", isPublicDrop: true }));
    }
    await assert.rejects(
      () => store.initUpload(dropRoom.roomId, { fileName: "f5.bin", size: 100, clientIp: "10.0.0.9", isPublicDrop: true }),
      /Too many concurrent uploads/i
    );
    // In-flight room quota check (maxDropRoomBytes = 2 MiB)
    await assert.rejects(
      () => store.initUpload(dropRoom.roomId, { fileName: "huge.bin", size: 3 * 1024 * 1024, clientIp: "10.0.0.2", isPublicDrop: true }),
      /storage limit/i
    );

    // P1-6 WebRTC P2P offer tracked and forcibly closed on room revoke
    const offerRes = await fetch(`${origin}/api/drop/${dropRoom.token}/webrtc/signal`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "offer", sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n" }),
    });
    assert.equal(offerRes.status, 200);
    assert.equal(activePeers.size, 1);

    // Revoking room closes WebRTC peer & aborts active uploads
    store.revokeDropRoom(dropRoom.roomId);
    assert.equal(activePeers.size, 0);
    assert.equal(fakePeerClosed, "revoked");
    await assert.rejects(() => store.writeUploadChunk(ipUps[0].uploadId, Buffer.from("a"), 0), /not found|aborted/i);

    // allowPublicShare=false aborts public drop uploads and closes connections via closeAllPublicDropConnections
    const dropRoom2 = store.createDropRoom({ ttlKey: "15m", title: "TempQR2" });
    const pubUp = await store.initUpload(dropRoom2.roomId, { fileName: "pub.bin", size: 10, clientIp: "10.0.0.5", isPublicDrop: true });
    config.state.allowPublicShare = false;
    routesRef.closeAllPublicDropConnections("public_share_disabled");
    store.abortDropUploads();
    await assert.rejects(() => store.writeUploadChunk(pubUp.uploadId, Buffer.from("a"), 0), /not found|aborted/i);
  } finally {
    routesRef.dispose();
    store.dispose();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    rmSync(root, { recursive: true, force: true });
  }
});
