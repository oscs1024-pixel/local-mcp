import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright";

import { createAgentHub } from "../../src/agents/hub.js";
import { createAuditLogger } from "../../src/core/audit.js";
import { createAuthService } from "../../src/core/auth.js";
import { createRuntimeConfig } from "../../src/core/config.js";
import { createFileTransferStore } from "../../src/core/file-transfer-store.js";
import { createUiRouter } from "../../src/ui/api.js";
import { createFileTransferRoutes } from "../../src/ui/file-transfer-routes.js";
import { createTransferPane, readTransferPane, renderFileTransferEntryCardMarkup, renderFileTransferViewMarkup, transferBreadcrumbs } from "../../src/ui/public/file-transfer-module.js";
import { getUiCopy } from "../../src/ui/copy.js";
import { renderQrSvg } from "../../src/ui/qr.js";

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

const testPeers = [
  { deviceId: "mac1", alias: "MacBook Air", platform: "darwin", online: true, directLan: true, permission: "full" },
  { deviceId: "phone1", alias: "Android", platform: "android", online: false, permission: "full" },
];
const localPath = "C:\\Users\\Demo\\Downloads";
const remotePath = "/Users/Demo/Documents";

test("transfer paths preserve drive, share, Unix and Android roots", () => {
  for (const [path, expected] of [
    [localPath, ["C:\\", "C:\\Users", "C:\\Users\\Demo", localPath]],
    ["\\\\NAS\\share\\A B\\中文", ["\\\\NAS\\share\\", "\\\\NAS\\share\\A B", "\\\\NAS\\share\\A B\\中文"]],
    ["/Users/a\\b", ["/", "/Users", "/Users/a\\b"]],
    ["storage:DCIM/Camera", ["storage:", "storage:DCIM", "storage:DCIM/Camera"]],
    ["inbox:", ["inbox:"]],
    ["/", ["/"]],
  ]) assert.deepEqual(transferBreadcrumbs(path).map((part) => part.path), expected);
});

test("default paths prefer device Downloads and only fall back on unreadable folders", async () => {
  const pane = createTransferPane("mac1");
  const downloads = "/Volumes/Shared/Incoming";
  const roots = [
    { id: "desktop", path: "/Desktop" }, { id: "downloads", path: downloads }, { id: "home", path: "/Home" },
  ];
  const calls = [];
  const read = async (url) => {
    const loc = new URL(url, "http://desktop.test");
    if (loc.pathname.endsWith("/roots")) return { ok: true, roots };
    const dir = loc.searchParams.get("path");
    calls.push(dir);
    if (dir === downloads) return { ok: false, error: "EPERM: operation not permitted, scandir" };
    return { ok: true, path: dir, entries: [] };
  };
  const chosen = await readTransferPane(pane, read);
  assert.deepEqual(calls, [downloads, "/Desktop"]);
  assert.equal(chosen.path, "/Desktop");
  assert.deepEqual(chosen.history, []);
  assert.deepEqual(chosen.entries, []);
  const denied = await readTransferPane(chosen, read, downloads);
  assert.equal(denied.failed, true);
  assert.equal(denied.retryPath, downloads);
  assert.deepEqual(calls, [downloads, "/Desktop", downloads]);
  const blocked = await readTransferPane(pane, async (url) => {
    if (url.includes("/roots?")) return { ok: true, roots };
    return { ok: false, status: 403, error: "Peer device not found or forbidden." };
  });
  assert.equal(blocked.failed, true);
  assert.equal(blocked.retryOnConnect, false);
  assert.equal(blocked.path, "");
});

test("switching devices cancels automatic retries and ignores superseded folder requests", async () => {
  let current = true;
  let calls = 0;
  const pane = createTransferPane("mac1");
  const result = readTransferPane(pane, async () => {
    calls++;
    return { ok: false, status: 404, error: "Peer device not found or forbidden." };
  }, "", false, () => current);
  await new Promise((resolve) => setTimeout(resolve, 30));
  current = false;
  assert.equal(await result, pane);
  assert.equal(calls, 1);
});

function fixtureDirectory(url) {
  const local = url.searchParams.get("deviceId") === "local";
  const base = local ? localPath : remotePath;
  const sep = local ? "\\" : "/";
  if (url.pathname.endsWith("/roots")) {
    const paths = local ? [base, "C:\\", "D:\\", "E:\\", "F:\\", "G:\\", "H:\\", "C:\\"] : [base, "/"];
    return { ok: true, roots: paths.map((path) => ({ label: path, path })) };
  }
  const current = url.searchParams.get("path");
  const crumbs = transferBreadcrumbs(current);
  const prefix = current.endsWith(sep) ? current : current + sep;
  const names = local ? ["产品图片", "设计稿", "商品清单.xlsx", "样品照片.zip"] : ["项目资料", "宣传视频", "拍摄计划.pdf", "产品说明.txt"];
  return {
    ok: true, path: current, parent: crumbs.at(-2)?.path || "",
    entries: names.map((name, i) => ({ name, path: prefix + name, isDir: i < 2, size: 19800 * (i + 1) })),
  };
}

async function checkNavigation(page, copy) {
  const local = page.locator('[data-transfer-pane="local"]');
  const remote = page.locator('[data-transfer-pane="remote"]');
  const location = (el) => el.locator('[aria-current="location"]');
  await location(local).filter({ hasText: "Downloads" }).waitFor();
  await location(remote).filter({ hasText: "Documents" }).waitFor();
  await remote.getByRole("button", { name: "项目资料", exact: true }).click();
  await location(remote).filter({ hasText: "项目资料" }).waitFor();
  await remote.getByRole("button", { name: "Demo", exact: true }).click();
  await location(remote).filter({ hasText: "Demo" }).waitFor();
  await remote.getByRole("button", { name: copy.backBtn, exact: true }).click();
  await location(remote).filter({ hasText: "项目资料" }).waitFor();
  await remote.getByRole("button", { name: copy.goUp, exact: true }).click();
  await location(remote).filter({ hasText: "Documents" }).waitFor();
  assert.equal(await location(local).innerText(), "Downloads");
  const places = local.getByRole("combobox");
  assert.equal(await places.locator("option").count(), 8);
  await places.selectOption("H:\\");
  await location(local).filter({ hasText: "H:\\" }).waitFor();
  await location(local).click();
  const input = local.getByRole("textbox");
  await input.fill(localPath);
  await input.press("Enter");
  await location(local).filter({ hasText: "Downloads" }).waitFor();
  await location(remote).click();
  await remote.getByRole("textbox").press("Escape");
  assert.equal(await location(remote).innerText(), "Documents");
}

test("Desktop transfer navigation uses the built renderer, native folder open and independent device state", async (t) => {
  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 840 }, locale: "zh-CN", reducedMotion: "reduce" });
  const errors = [];
  page.on("pageerror", (err) => errors.push(err.message));
  page.on("console", (msg) => { if (msg.type() === "error") errors.push(msg.text()); });
  page.setDefaultTimeout(7000);
  const dist = path.resolve("desktop/renderer-dist");
  await page.route("http://desktop.test/**", (route) => {
    const rel = new URL(route.request().url()).pathname.slice(1) || "index.html";
    return route.fulfill({ path: path.join(dist, rel) });
  });
  const actions = [];
  let retry = false;
  let macOnline = true;
  const publicUrl = "https://share.example.com/drop/test-only";
  const lanUrl = "http://192.168.1.42:8787/drop/test-only";
  const qrInfo = { ok: true, publicUrl, dropUrl: publicUrl, lanUrls: [lanUrl], qrSvg: renderQrSvg(publicUrl), lanQrSvg: renderQrSvg(lanUrl) };
  let macRootAttempts = 0;
  await page.exposeFunction("desktopInvoke", (name, payload) => {
    if (name === "getPeersState") return { peers: [{ ...testPeers[0], online: macOnline }, testPeers[1]] };
    if (name === "workbenchApi" && payload.pathname.endsWith("/personal/qr")) return qrInfo;
    if (name === "workbenchApi" && payload.pathname.includes("/transfer/fs/")) {
      const url = new URL(payload.pathname, "http://desktop.test");
      if (url.pathname.endsWith("/mkdir")) {
        actions.push(["mkdir", payload.body]);
        return { ok: true };
      }
      if (url.searchParams.get("deviceId") === "mac1" && url.pathname.endsWith("/roots")) {
        macRootAttempts++;
        if (!macOnline || macRootAttempts === 1) {
          return { ok: false, status: 404, error: "Peer device not found or forbidden." };
        }
      }
      if (url.searchParams.get("deviceId") === "phone1" && !retry) {
        retry = true;
        return { ok: false, error: "Method not found: transfer/fs_roots" };
      }
      return fixtureDirectory(url);
    }
    if (name === "copyText" || name === "openPath") actions.push([name, payload]);
    return { ok: true };
  });
  await page.addInitScript(() => {
    const subscribe = () => () => {};
    window.mcpDesktop = {
      platform: "win32", arch: "x64",
      onState: subscribe, onLogLine: subscribe, onUsage: subscribe, onWindowActivity: subscribe, onAuditEvent: subscribe,
      onPeerEvent: (cb) => { window.updatePeers = cb; return () => {}; },
      invoke: async (name, payload) => {
        if (name === "getState") return {
          phase: "connected", platform: "win32", updateInfo: { currentVersion: "0.3.2" },
          settings: { language: "zh", theme: "dark", onboardingDone: true, onboardingDismissed: true, permissions: {}, allowedRoots: [] },
        };
        return window.desktopInvoke(name, payload);
      },
    };
  });
  await page.goto("http://desktop.test/");
  await page.locator("[data-file-transfer-card]").click();
  const copy = getUiCopy("zh").transfer;
  const qrCopy = page.getByRole("button", { name: copy.qrCopyBtn, exact: true });
  const assertQrFits = async (kind) => {
    const qr = page.locator(`[data-transfer-qr="${kind}"]`);
    await qr.locator("svg").waitFor();
    assert.ok(await qr.evaluate((box) => {
      const svg = box.querySelector("svg").getBoundingClientRect();
      const frame = box.getBoundingClientRect();
      return svg.width >= 160 && svg.height === svg.width &&
        svg.left >= frame.left && svg.top >= frame.top && svg.right <= frame.right && svg.bottom <= frame.bottom;
    }), `${kind} QR must be square and fully visible`);
  };
  await assertQrFits("public");
  await page.getByText("share.example.com", { exact: true }).waitFor();
  if (process.env.LOCALMCP_FT_SCREENSHOTS) {
    await page.screenshot({ path: path.join(process.env.LOCALMCP_FT_SCREENSHOTS, "qr-desktop.png") });
  }
  await qrCopy.click();
  await page.getByRole("button", { name: copy.qrLan, exact: true }).click();
  await assertQrFits("lan");
  if (process.env.LOCALMCP_FT_SCREENSHOTS) {
    await page.screenshot({ path: path.join(process.env.LOCALMCP_FT_SCREENSHOTS, "qr-lan.png") });
  }
  await page.getByText("192.168.1.42:8787", { exact: true }).waitFor();
  await qrCopy.click();
  assert.deepEqual(actions.splice(0), [["copyText", { text: publicUrl }], ["copyText", { text: lanUrl }]]);
  await page.locator('[data-transfer-nav-device="mac1"]').click();
  await checkNavigation(page, copy);
  assert.equal(macRootAttempts, 2, "first transient failure must recover without clicking retry");
  const local = page.locator('[data-transfer-pane="local"]');
  const remote = page.locator('[data-transfer-pane="remote"]');
  if (process.env.LOCALMCP_FT_SCREENSHOTS) {
    await page.mouse.move(10, 10);
    await page.screenshot({ path: path.join(process.env.LOCALMCP_FT_SCREENSHOTS, "desktop.png") });
  }
  await local.getByRole("button", { name: copy.openFolderBtn }).click();
  await remote.getByRole("button", { name: copy.copyPath }).click();
  assert.equal(await remote.getByRole("button", { name: copy.openFolderBtn }).count(), 0);
  assert.deepEqual(actions, [["openPath", { path: localPath }], ["copyText", { text: remotePath }]]);
  await local.getByRole("button", { name: copy.newFolderBtn, exact: true }).click();
  await local.getByRole("textbox", { name: copy.newFolderPrompt }).fill("Sample");
  await local.getByRole("textbox", { name: copy.newFolderPrompt }).press("Enter");
  await local.getByText("商品清单.xlsx").waitFor();
  assert.deepEqual(actions.at(-1), ["mkdir", { deviceId: "local", parentPath: localPath, name: "Sample" }]);
  await page.locator('[data-transfer-nav-device="phone1"]').click();
  await remote.getByRole("alert").getByText(copy.updatePeer).waitFor();
  assert.equal(await remote.getByText(copy.emptyDir).count(), 0);
  assert.equal(await remote.locator('[aria-current="location"]').count(), 0);
  await local.locator('input[type="checkbox"]').first().check();
  assert.equal(await local.getByRole("button", { name: copy.pushBtn }).isDisabled(), true);
  await remote.getByRole("button", { name: copy.retryDir }).click();
  await remote.locator('[aria-current="location"]').waitFor();
  assert.equal(await local.getByRole("button", { name: copy.pushBtn }).isEnabled(), true);

  macOnline = false;
  await page.evaluate(() => window.updatePeers());
  const mac = page.locator('[data-transfer-nav-device="mac1"]');
  await mac.getByText(copy.offlineLabel).waitFor();
  await mac.click();
  await remote.getByRole("alert").getByText(copy.dirFailed).waitFor({ timeout: 10000 });
  assert.equal(macRootAttempts, 6, "retries must stop while offline");
  macOnline = true;
  await page.evaluate(() => window.updatePeers());
  await remote.locator('[aria-current="location"]').filter({ hasText: "Documents" }).waitFor();
  assert.equal(macRootAttempts, 7, "returning online should reopen the default directory");
  assert.equal(await local.locator('[aria-current="location"]').innerText(), "Downloads");
  assert.deepEqual(errors, []);
});

test("Real workbench serves transfer modules, fits the sessions pane and shares text with a guest", { timeout: 90000 }, async (t) => {
  const root = mkdtempSync(path.join(os.tmpdir(), "lmcp-ft-router-"));
  const key = randomUUID();
  const config = createRuntimeConfig({ cwd: root, env: { SECRET_KEY: key, LOCAL_CONTROL_ROOTS: root, UI_LANGUAGE: "zh", PUBLIC_MCP_URL: "https://share.example.com/mcp", HOST: "0.0.0.0" } });
  const hub = createAgentHub({ baseDir: path.join(root, "tasks"), defaultCwd: root, homeDir: root, providers: new Map() });
  const router = createUiRouter({
    config,
    fileTransferStore: createFileTransferStore({ config, receiveDir: path.join(root, "recv"), lanCandidatesProvider: () => [{ ip: "192.168.1.42" }] }),
    auth: createAuthService({ config }),
    audit: createAuditLogger({ auditDir: path.join(root, "audit") }),
    agentHub: hub,
    homeDir: root,
    dbPath: path.join(root, "ui-cache.sqlite"),
    publicDistDir: "",
  });
  const server = http.createServer(async (req, res) => {
    if (!await router.handle(req, res, new URL(req.url, "http://127.0.0.1"))) res.writeHead(404).end();
  });
  server.on("upgrade", (req, socket, head) => {
    if (!router.handleUpgrade(req, socket, head, new URL(req.url, "http://127.0.0.1"))) socket.destroy();
  });
  let browser;
  t.after(async () => {
    await browser?.close();
    router.close();
    await hub.close();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    rmSync(root, { recursive: true, force: true, maxRetries: 6, retryDelay: 150 });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ locale: "zh-CN", viewport: { width: 1440, height: 900 } });
  const guest = await browser.newPage({ viewport: { width: 375, height: 812 } });
  await page.addInitScript(() => {
    window.qrClipboard = [];
    Object.defineProperty(navigator, "clipboard", { value: { writeText: async (text) => { window.qrClipboard.push(text); } } });
  });
  const errors = [];
  for (const tab of [page, guest]) {
    tab.on("response", (response) => {
      if (response.status() >= 400) errors.push([response.status(), new URL(response.url()).pathname.replace(/\/drop\/[^/]+/, "/drop/...")]);
    });
    tab.on("pageerror", (err) => errors.push(err.message));
    tab.on("console", (msg) => { if (msg.type() === "error") errors.push(msg.text()); });
  }
  await page.route("**/api/peers/mac1/ui/sessions*", (route) => route.fulfill({ json: { ok: true, sessions: [] } }));
  await page.route("**/api/ui/peers", (route) => route.fulfill({ json: { ok: true, devices: testPeers } }));
  let remoteOpening = true;
  await page.route("**/api/ui/transfer/fs/**", (route) => {
    const url = new URL(route.request().url());
    if (remoteOpening && url.searchParams.get("deviceId") === "mac1" && url.pathname.endsWith("/list")) {
      remoteOpening = false;
      return route.fulfill({ json: { ok: false, error: "Peer connection timed out" } });
    }
    return route.fulfill({ json: fixtureDirectory(url) });
  });
  const login = await page.request.post(origin + "/api/ui/login", { data: { key }, headers: { Origin: origin } });
  assert.equal(login.status(), 200);
  await page.goto(origin + "/remote/chat", { waitUntil: "domcontentloaded" });
  await page.locator('[data-mobile-tab="connect"]:visible').first().click();
  const entry = page.locator('[data-action="ft-open-view"]');
  assert.equal(await entry.locator(".ft-entry-title").innerText(), getUiCopy("zh").transfer.title);
  const qr = page.waitForResponse((res) => res.url().endsWith("/transfer/rooms/personal/qr"));
  await entry.click();
  const { dropUrl, lanUrls } = await (await qr).json();
  assert.equal(new URL(dropUrl).origin, "https://share.example.com");
  assert.equal(new URL(lanUrls[0]).hostname, "192.168.1.42");
  await page.locator("#ft-text-input").fill("Workbench transfer test");
  await page.locator('[data-action="ft-send-text"]').click();
  await page.locator(".ft-item-text").filter({ hasText: "Workbench transfer test" }).waitFor();
  await guest.goto(origin + new URL(dropUrl).pathname, { waitUntil: "domcontentloaded" });
  await guest.getByText("Workbench transfer test").waitFor();

  for (const [width, height] of [[375, 812], [768, 1024], [1024, 768], [1180, 820], [1440, 900], [2560, 1080], [812, 375]]) {
    await page.setViewportSize({ width, height });
    const pane = page.locator(".ft-workbench");
    const assertFits = async (selector) => {
      await page.waitForFunction((selector) => {
        const el = document.querySelector(".ft-workbench");
        if (!el) return false;
        const outer = el.getBoundingClientRect();
        const box = el.querySelector(selector)?.getBoundingClientRect();
        return document.documentElement.scrollWidth <= innerWidth + 1 && el.scrollWidth <= el.clientWidth + 1 &&
          box?.width > 0 && box.height > 0 && box.left >= Math.max(outer.left, 0) - 1 &&
          box.right <= Math.min(outer.right, innerWidth) + 1 && box.top >= Math.max(outer.top, 0) - 1 &&
          box.bottom <= Math.min(outer.bottom, innerHeight) + 1;
      }, selector, { timeout: 5000 }).catch((err) => assert.fail(`${selector} clipped at ${width}x${height}: ${err.message}`));
    };
    for (const selector of [".ft-item-text", "#ft-text-input", '[data-action="ft-send-text"]']) {
      await assertFits(selector);
    }
    await pane.locator('.ft-main-actions [data-action="ft-toggle-qr"]').click();
    await pane.locator(".ft-qr-box svg").waitFor();
    await assertFits(".ft-qr-box svg");
    await assertFits(".ft-qr-networks");
    await assertFits('[data-action="ft-copy-qr-url"]');
    const host = pane.locator(".ft-qr-host");
    await pane.locator('[data-action="ft-qr-network"][data-kind="lan"]').click();
    assert.equal(await host.innerText(), new URL(lanUrls[0]).host);
    const copyButton = pane.locator('[data-action="ft-copy-qr-url"]');
    await copyButton.click();
    await pane.locator('[data-action="ft-qr-network"][data-kind="public"]').click();
    assert.equal(await host.innerText(), new URL(dropUrl).host);
    await copyButton.click();
    assert.deepEqual(await page.evaluate(() => window.qrClipboard.splice(0)), [lanUrls[0], dropUrl]);
    if (width === 375 && process.env.LOCALMCP_FT_SCREENSHOTS) await page.screenshot({ path: path.join(process.env.LOCALMCP_FT_SCREENSHOTS, "qr-mobile.png") });
    await pane.locator(".ft-qr-close").click();
  }
  await page.locator('[data-action="ft-mobile-list"]:visible').click({ timeout: 5000 });
  await page.locator('[data-action="ft-select-device"][data-device-id="mac1"]').click({ timeout: 5000 });
  page.setDefaultTimeout(6000);
  await checkNavigation(page, getUiCopy("zh").transfer);
  assert.equal(remoteOpening, false);
  const remote = page.locator('[data-transfer-pane="remote"]');
  const local = page.locator('[data-transfer-pane="local"]');
  await local.getByRole("checkbox").first().check();
  assert.equal(await local.locator('[data-action="ft-dual-push"]').isEnabled(), true);
  await remote.locator('[aria-current="location"]').click();
  const input = remote.getByRole("textbox");
  await input.fill("/Users/Demo/Documents/Folder with spaces/项目存档/2026/12/30/照片 & <旅行>");
  await input.press("Enter");
  await remote.locator('[aria-current="location"]').filter({ hasText: "照片 & <旅行>" }).waitFor();
  for (const [width, height] of [[375, 812], [768, 1024], [1024, 768], [1180, 820], [1440, 900], [2560, 1080], [812, 375]]) {
    await page.setViewportSize({ width, height });
    await page.waitForFunction(() => {
      const panes = [...document.querySelectorAll(".ft-pane")];
      const remoteBar = panes[1]?.querySelector(".ft-pane-path");
      remoteBar?.scrollIntoView({ block: "nearest" });
      const bar = remoteBar?.getBoundingClientRect();
      if (!bar || bar.top < 0 || bar.bottom > innerHeight + 1) return false;
      return panes.length === 2 && document.documentElement.scrollWidth <= innerWidth + 1 && panes.every((pane) => {
        const box = pane.querySelector(".ft-crumbs").getBoundingClientRect();
        const leaf = pane.querySelector('[aria-current="location"]')?.getBoundingClientRect();
        return box.width > 0 && leaf?.right <= box.right + 1 && leaf.left >= box.left - 1 &&
          pane.scrollWidth <= pane.clientWidth + 1 && box.left > 0 && box.right < innerWidth;
      });
    }, null, { timeout: 4000 }).catch(() => assert.fail(`Transfer bar clipped at ${width}x${height}`));
    if (process.env.LOCALMCP_FT_SCREENSHOTS && width === 375) {
      await page.screenshot({ path: path.join(process.env.LOCALMCP_FT_SCREENSHOTS, "mobile.png") });
    }
  }
  assert.deepEqual(errors, []);
});

test("Playwright verifies /drop/<token> live sync across PC & mobile viewports plus workbench markup", async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "lmcp-ft-pw-"));
  const recvDir = path.join(root, "recv");
  const pcFile = path.join(root, "host-demo.txt");
  const pcContent = Buffer.from("Live drop from Windows PC!");
  writeFileSync(pcFile, pcContent);

  const staticDir = path.resolve("src/ui/public");
  let routesRef = null;
  const store = createFileTransferStore({
    config: { state: { port: 0, serverName: "WinPC", allowPublicShare: true, readOnly: false } },
    receiveDir: recvDir,
    onEvent: (ev) => routesRef?.handleStoreEvent?.(ev),
  });
  const room = store.createDropRoom({ ttlKey: "1h", title: "SyncRoom" });
  await store.registerLocalFiles(room.roomId, [pcFile], { senderName: "WinPC" });

  const routes = createFileTransferRoutes({
    config: { state: { port: 0, serverName: "WinPC", allowPublicShare: true, readOnly: false } },
    transferStore: store,
    transferCoordinator: {
      listOwnPeerDevices: () => [{ deviceId: "mac1", alias: "MacBook-Air", online: true, directLan: true }],
      broadcastPersonalItem: async () => {},
      syncPersonalFromPeer: async () => 0,
    },
    webrtcMgr: { createPeer: () => { throw new Error("stub"); }, getPeer: () => null },
    getBrowserIceServers: () => [],
    sendSsrHtml: (req, res, html, headers, status = 200) => {
      res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", ...headers });
      res.end(html);
    },
    getAssetVersion: () => "pw",
    resolveUiAuth: () => ({ authenticated: true, isOwner: true }),
    resolveStrictLivePermission: () => ({ permission: "owner", canWrite: true }),
    securityHeaders: { "X-Frame-Options": "DENY" },
  });
  routesRef = routes;

  const mimeMap = { ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".woff2": "font/woff2" };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname.startsWith("/drop/")) return void routes.handlePublicDropPage(req, res, url);
    if (url.pathname.startsWith("/api/drop/")) return void routes.handlePublicDropApi(req, res, url);
    if (url.pathname === "/wb-mock") {
      const zh = getUiCopy("zh").transfer;
      const html = `<!doctype html><html data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/assets/styles.css"></head><body style="margin:0;height:100vh;background:#111110;color:#f2efe9">
        <div style="padding:12px;max-width:340px">${renderFileTransferEntryCardMarkup({ copy: zh, unreadCount: 2 })}</div>
        <div style="height:calc(100vh - 90px)">${renderFileTransferViewMarkup({
          ftState: { selected: { kind: "room", id: "personal" }, rooms: store.listRooms(), items: store.listItems(room.roomId), qrOpen: true, qrInfo: { dropUrl: "https://share.example.com/drop/sample", qrSvg: "<svg viewBox='0 0 10 10'><rect width='10' height='10'/></svg>" } },
          peers: [{ deviceId: "mac1", alias: "MacBook-Air", online: true, directLan: true }],
          copy: zh,
        })}</div>
      </body></html>`;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (url.pathname.startsWith("/assets/")) {
      const rel = url.pathname.slice("/assets/".length);
      const fp = path.join(staticDir, rel);
      try {
        const buf = readFileSync(fp);
        res.writeHead(200, { "Content-Type": mimeMap[path.extname(fp)] || "application/octet-stream" });
        res.end(buf);
      } catch {
        res.writeHead(404);
        res.end();
      }
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({ headless: true });

  try {
    // 1. Check workbench mock layout across viewports (1440, 1024, 375)
    for (const vp of [{ width: 1440, height: 900 }, { width: 1024, height: 768 }, { width: 375, height: 812 }]) {
      const ctx = await browser.newContext({ viewport: vp });
      const page = await ctx.newPage();
      const errs = [];
      page.on("pageerror", (e) => errs.push(e.message));
      await page.goto(`${origin}/wb-mock`, { waitUntil: "domcontentloaded" });
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      assert.equal(overflow, false, `Horizontal overflow at ${vp.width}x${vp.height}`);
      assert.equal(errs.length, 0, `Page errors at ${vp.width}x${vp.height}: ${errs.join("; ")}`);
      await ctx.close();
    }

    // 2. Two independent browser contexts (PC desktop + Mobile phone) open /drop/<token> and sync live
    const pcCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const phoneCtx = await browser.newContext({ viewport: { width: 375, height: 812 }, isMobile: true });
    const pcPage = await pcCtx.newPage();
    const phonePage = await phoneCtx.newPage();
    const errs = [];
    pcPage.on("pageerror", (e) => errs.push(`pc:${e.message}`));
    phonePage.on("pageerror", (e) => errs.push(`phone:${e.message}`));

    await pcPage.goto(`${origin}/drop/${room.token}`, { waitUntil: "domcontentloaded" });
    await phonePage.goto(`${origin}/drop/${room.token}`, { waitUntil: "domcontentloaded" });

    await pcPage.waitForSelector('text=host-demo.txt');
    await phonePage.waitForSelector('text=host-demo.txt');

    // Phone checks zero horizontal overflow
    const phoneOverflow = await phonePage.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    assert.equal(phoneOverflow, false, "Phone /drop overflow detected");

    // Phone sends text -> PC receives live via SSE
    await phonePage.fill("#drop-text-input", "SYNC_FROM_PHONE_42");
    await phonePage.click("#drop-send-btn");
    await pcPage.waitForSelector('text=SYNC_FROM_PHONE_42', { timeout: 5000 });

    // Phone uploads a file -> PC receives live via SSE and saved file matches SHA-256
    const phoneUploadPath = path.join(root, "phone-pic.bin");
    const phonePayload = Buffer.alloc(96_000, 0x5a);
    writeFileSync(phoneUploadPath, phonePayload);
    await phonePage.setInputFiles("#drop-file-input", phoneUploadPath);
    await pcPage.waitForSelector('text=phone-pic.bin', { timeout: 8000 });

    const uploadedItem = store.listItems(room.roomId).find((i) => i.fileName === "phone-pic.bin");
    assert.ok(uploadedItem, "uploaded item missing in store");
    assert.equal(sha256(readFileSync(uploadedItem.savedPath)), sha256(phonePayload));
    assert.equal(errs.length, 0, errs.join("; "));

    await pcCtx.close();
    await phoneCtx.close();
  } finally {
    await browser.close();
    routes.dispose();
    store.dispose();
    await new Promise((r) => server.close(r));
    rmSync(root, { recursive: true, force: true });
  }
});
