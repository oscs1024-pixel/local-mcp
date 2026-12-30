import { createHmac, randomUUID } from "node:crypto";
import path from "node:path";

import { detectAuthPageLanguage } from "../core/auth-page.js";
import { createScopedDropP2pHandler } from "../core/file-transfer-p2p.js";
import {
  isPreviewableRasterImageMime,
  PERSONAL_TRANSFER_ROOM_ID,
  TRANSFER_CHUNK_BYTES,
} from "../core/file-transfer-store.js";
import { readJsonBody } from "../core/protocol.js";
import { isLoopbackAddress, isPrivateOrLanIp, isVirtualTunIpv4 } from "../core/endpoints.js";
import { normalizeHttpOrigin } from "../core/remote-links.js";
import { safeEqualStr } from "../core/safe-equal.js";
import { detectMagicBytes, readFileHead } from "./file-sniff.js";
import { DROP_PAGE_CSP, renderDropRoomPageHtml, renderDropUnavailableHtml } from "./file-transfer-drop-page.js";
import { renderQrSvg } from "./qr.js";

const RASTER_MAGIC_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "image/bmp",
  "image/avif",
]);
const AVIF_BRANDS = new Set(["avif", "avis", "mif1", "msf1"]);

function safeDecodeUriSegment(raw) {
  try {
    return { ok: true, value: decodeURIComponent(String(raw ?? "")) };
  } catch {
    return { ok: false, value: "" };
  }
}

function hasForwardedHeaders(req) {
  const h = req?.headers || {};
  return Boolean(
    h["x-forwarded-for"] ||
      h["x-forwarded-host"] ||
      h["x-forwarded-proto"] ||
      h["x-real-ip"] ||
      h["cf-connecting-ip"] ||
      h["forwarded"]
  );
}

async function verifyRasterThumb(item, filePath) {
  if (!isPreviewableRasterImageMime(item?.mime, item?.fileName)) return "";
  const ext = path.extname(String(item?.fileName || "")).toLowerCase();
  let head;
  try {
    head = await readFileHead(filePath, 1024);
  } catch {
    return "";
  }
  if (!Buffer.isBuffer(head) || head.length < 4) return "";
  const detected = detectMagicBytes(head, ext);
  if (detected?.category === "image" && RASTER_MAGIC_MIMES.has(detected.mime)) {
    return detected.mime;
  }
  if (ext === ".avif" && head.length >= 12 && head.toString("ascii", 4, 8) === "ftyp") {
    const brand = head.toString("ascii", 8, 12).toLowerCase();
    if (AVIF_BRANDS.has(brand)) return "image/avif";
  }
  return "";
}

const DROP_API_HEADERS = Object.freeze({
  "Cache-Control": "no-store",
  "X-Robots-Tag": "noindex, nofollow",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "sandbox",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Range, X-Drop-Offset",
  "Access-Control-Expose-Headers":
    "Accept-Ranges, Content-Range, Content-Length, X-Drop-Transport, X-Drop-Sha256",
});

function readRawBody(req, maxBytes = 4 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const cleanup = () => {
      req.off?.("data", onData);
      req.off?.("end", onEnd);
      req.off?.("error", onErr);
      req.off?.("aborted", onAbort);
      req.off?.("close", onClose);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };
    const onData = (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error("Request body too large.");
        err.statusCode = 413;
        fail(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks));
    };
    const onErr = (err) => fail(err);
    const onAbort = () => {
      const err = new Error("Request aborted.");
      err.statusCode = 499;
      fail(err);
    };
    const onClose = () => {
      if (!settled) {
        const err = new Error("Connection closed before body finished.");
        err.statusCode = 499;
        fail(err);
      }
    };
    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onErr);
    req.on("aborted", onAbort);
    req.on("close", onClose);
  });
}

function sendRawJson(res, status, payload, headers = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
  res.end(JSON.stringify(payload));
}

function clientIpKey(req) {
  return String(req.socket?.remoteAddress || "unknown").replace(/^::ffff:/, "");
}

// The desktop bridge connects to loopback even with a live tunnel. Only use
// the configured endpoint and local interfaces, never client-supplied headers.
function buildDropQr(config, token, transferStore) {
  const state = config?.state || {};
  const disabled = state.allowPublicShare === false;
  const lanUrls = disabled ? [] : transferStore.buildDropLanUrls(token);
  const origin = !disabled && state.connectionMode !== "local" && normalizeHttpOrigin(state.publicMcpUrl);
  let publicUrl = "";
  if (origin) {
    const host = new URL(origin).hostname.replace(/^\[|\]$|\.$/g, "");
    if (!isLoopbackAddress(host) && !host.endsWith(".localhost") && host !== "0.0.0.0" &&
        host !== "::" && !host.startsWith("::ffff:") && !isVirtualTunIpv4(host)) {
      const url = `${origin}/drop/${encodeURIComponent(token)}`;
      if (host.endsWith(".local") || (/^[\d.]+$|:/.test(host) && isPrivateOrLanIp(host))) {
        if (!lanUrls.includes(url)) lanUrls.unshift(url);
      } else {
        publicUrl = url;
      }
    }
  }
  const dropUrl = publicUrl || lanUrls[0] || "";
  const svg = (url) => url ? renderQrSvg(url, { size: 180, margin: 4 }) : "";
  return {
    dropUrl, publicUrl, lanUrls, disabled,
    qrSvg: svg(dropUrl),
    lanQrSvg: publicUrl ? svg(lanUrls[0]) : "",
  };
}

export function createFileTransferRoutes({
  config,
  transferStore,
  transferCoordinator,
  webrtcMgr,
  getBrowserIceServers,
  sendSsrHtml,
  getAssetVersion,
  resolveUiAuth,
  resolveStrictLivePermission,
  securityHeaders = {},
} = {}) {
  const dropSseClients = new Map(); // roomId -> Set<res>
  const dropP2pPeers = new Map(); // roomId -> Set<{ peer, handler }>

  function closeDropRoomConnections(roomId, reason = "room_closed") {
    const sseSet = dropSseClients.get(roomId);
    if (sseSet) {
      for (const res of Array.from(sseSet)) {
        try {
          if (!res.writableEnded && !res.destroyed) {
            res.write(`data: ${JSON.stringify({ type: "room_closed", reason })}\n\n`);
            res.end();
          }
        } catch {}
      }
      dropSseClients.delete(roomId);
    }
    const p2pSet = dropP2pPeers.get(roomId);
    if (p2pSet) {
      for (const entry of Array.from(p2pSet)) {
        try { entry.handler?.abortActive?.(); } catch {}
        try { entry.peer?.close?.(reason); } catch {}
      }
      dropP2pPeers.delete(roomId);
    }
  }

  function closeAllPublicDropConnections(reason = "public_share_disabled") {
    const roomIds = new Set([...dropSseClients.keys(), ...dropP2pPeers.keys()]);
    for (const roomId of roomIds) {
      closeDropRoomConnections(roomId, reason);
    }
  }

  function broadcastDropRoomEvent(roomId, payload) {
    const set = dropSseClients.get(roomId);
    if (!set || set.size === 0) return;
    const msg = `data: ${JSON.stringify(payload)}\n\n`;
    for (const res of Array.from(set)) {
      try {
        if (!res.writableEnded && !res.destroyed) {
          res.write(msg);
        } else {
          set.delete(res);
        }
      } catch {
        set.delete(res);
      }
    }
  }

  function handleStoreEvent(ev) {
    if (!ev || !ev.roomId) return;
    if (ev.type === "transfer_item_added" && ev.item) {
      const dropItem = transferStore.getItem(ev.item.itemId);
      if (dropItem) {
        broadcastDropRoomEvent(ev.roomId, {
          type: "item_added",
          item: transferStore.serializeItemForDrop(dropItem),
        });
      }
    } else if (ev.type === "transfer_item_deleted") {
      broadcastDropRoomEvent(ev.roomId, { type: "item_deleted", itemId: ev.itemId });
    } else if (ev.type === "transfer_rooms_updated") {
      const room = transferStore.getRoom(ev.roomId);
      if (!room || ev.reason === "token_rotated" || ev.reason === "expired" || ev.reason === "revoked") {
        closeDropRoomConnections(ev.roomId, ev.reason || "room_closed");
      }
    }
  }

  function getLivePerm(authState) {
    return resolveStrictLivePermission({
      isOwner: Boolean(authState?.isOwner),
      peerAuth: authState?.peerAuth || null,
      peerRecord: authState?.peerRecord || null,
    });
  }

  function requireFullWrite(authState, res) {
    const perm = getLivePerm(authState);
    if (!perm.canWrite) {
      sendRawJson(
        res,
        403,
        { ok: false, code: "PERMISSION_DENIED", permission: perm.permission, error: "Full permission required." },
        { ...securityHeaders, "Cache-Control": "no-store" }
      );
      return false;
    }
    return true;
  }

  function verifySaveProof(req, authState, destPath) {
    if (!authState?.isOwner || !destPath) return false;
    const secret = String(config?.state?.secretKey || "").trim();
    const rawProof = String(req?.headers?.["x-localmcp-save-proof"] || "").trim();
    if (!secret || !rawProof) return false;
    const dot = rawProof.indexOf(".");
    if (dot <= 0) return false;
    const expStr = rawProof.slice(0, dot);
    const sig = rawProof.slice(dot + 1);
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || Date.now() > exp || !/^[a-f0-9]{64}$/i.test(sig)) return false;
    const expected = createHmac("sha256", secret)
      .update(`${expStr}\n${path.resolve(String(destPath))}`)
      .digest("hex");
    return safeEqualStr(sig.toLowerCase(), expected.toLowerCase());
  }

  // A public visitor can be on a different LAN. Never have their browser
  // probe our private addresses with a room token.
  function guestLanApiBases(req, token) {
    if (hasForwardedHeaders(req)) return [];
    const local = String(req.socket?.localAddress || "").replace(/^::ffff:/, "");
    if (!isPrivateOrLanIp(local) || isLoopbackAddress(local)) return [];
    return transferStore.buildDropLanApiBases(token).filter((url) => new URL(url).hostname === local);
  }

  async function handlePublicDropPage(req, res, url) {
    const rawToken = url.pathname.slice("/drop/".length).replace(/\/+$/, "");
    let token = "";
    try {
      token = decodeURIComponent(rawToken).trim();
    } catch {
      token = "";
    }
    const { lang } = detectAuthPageLanguage(req, url.searchParams.get("lang") || "", config?.state?.uiLanguage || "auto");
    const pageHeaders = { "Content-Security-Policy": DROP_PAGE_CSP, "X-Robots-Tag": "noindex, nofollow" };

    if (config?.state?.allowPublicShare === false) {
      return sendSsrHtml(req, res, renderDropUnavailableHtml({ reason: "disabled", lang, assetVersion: getAssetVersion() }), pageHeaders, 403);
    }
    const room = transferStore.resolveRoomByToken(token);
    if (!room) {
      return sendSsrHtml(req, res, renderDropUnavailableHtml({ reason: "not_found", lang, assetVersion: getAssetVersion() }), pageHeaders, 404);
    }
    const html = renderDropRoomPageHtml({
      token,
      room: transferStore.serializeRoomForDrop(room),
      items: transferStore.listItems(room.roomId, { forDrop: true }),
      lanApiBases: guestLanApiBases(req, token),
      iceServers: getBrowserIceServers(),
      lang,
      serverName: config?.state?.serverName || "LocalMCP",
      assetVersion: getAssetVersion(),
    });
    return sendSsrHtml(req, res, html, pageHeaders, 200);
  }

  async function handlePublicDropApi(req, res, url) {
    const headers = { ...securityHeaders, ...DROP_API_HEADERS };
    if (req.method === "OPTIONS") {
      res.writeHead(204, headers);
      res.end();
      return true;
    }
    if (config?.state?.allowPublicShare === false) {
      sendRawJson(res, 403, { ok: false, code: "PUBLIC_SHARE_DISABLED", error: "Public sharing is disabled." }, headers);
      return true;
    }
    const rest = url.pathname.slice("/api/drop/".length);
    const parts = rest.split("/").filter(Boolean);
    const decodedToken = parts.length >= 1 ? safeDecodeUriSegment(parts[0]) : { ok: true, value: "" };
    if (!decodedToken.ok) {
      sendRawJson(res, 400, { ok: false, error: "Invalid URL encoding." }, headers);
      return true;
    }
    const token = decodedToken.value.trim();
    const room = transferStore.resolveRoomByToken(token);
    if (!room) {
      sendRawJson(res, 404, { ok: false, code: "DROP_NOT_FOUND", error: "Drop room not found or expired." }, headers);
      return true;
    }

    const ip = clientIpKey(req);

    // GET /api/drop/<token>/state
    if ((req.method === "GET" || req.method === "HEAD") && parts.length === 2 && parts[1] === "state") {
      if (req.method === "HEAD") {
        res.writeHead(200, { ...headers, "Content-Type": "application/json; charset=utf-8" });
        res.end();
        return true;
      }
      sendRawJson(res, 200, {
        ok: true,
        room: transferStore.serializeRoomForDrop(room),
        items: transferStore.listItems(room.roomId, { forDrop: true }),
        lanApiBases: guestLanApiBases(req, token),
        iceServers: getBrowserIceServers(),
      }, headers);
      return true;
    }

    // GET /api/drop/<token>/events (SSE)
    if (req.method === "GET" && parts.length === 2 && parts[1] === "events") {
      res.writeHead(200, {
        ...headers,
        "Content-Type": "text/event-stream; charset=utf-8",
        Connection: "keep-alive",
      });
      res.write(`data: ${JSON.stringify({ type: "ready", roomId: room.roomId })}\n\n`);
      let set = dropSseClients.get(room.roomId);
      if (!set) {
        set = new Set();
        dropSseClients.set(room.roomId, set);
      }
      set.add(res);
      const keepAlive = setInterval(() => {
        try {
          if (!res.writableEnded && !res.destroyed) res.write(": keepalive\n\n");
        } catch {}
      }, 20_000);
      keepAlive.unref?.();
      req.on("close", () => {
        clearInterval(keepAlive);
        set.delete(res);
        if (set.size === 0) dropSseClients.delete(room.roomId);
      });
      return true;
    }

    // POST /api/drop/<token>/text
    if (req.method === "POST" && parts.length === 2 && parts[1] === "text") {
      if (!transferStore.checkRateLimit(`drop:text:${ip}:${room.roomId}`, 30, 60_000)) {
        sendRawJson(res, 429, { ok: false, error: "Too many messages. Please slow down." }, headers);
        return true;
      }
      let body;
      try {
        body = await readJsonBody(req, 320 * 1024);
      } catch {
        sendRawJson(res, 400, { ok: false, error: "Invalid JSON body." }, headers);
        return true;
      }
      try {
        const item = transferStore.addTextItem(room.roomId, body.text || "", {
          senderName: String(body.senderName || "Guest").slice(0, 40),
        });
        if (room.roomId === PERSONAL_TRANSFER_ROOM_ID) {
          void transferCoordinator?.broadcastPersonalItem?.(item);
        }
        sendRawJson(res, 200, { ok: true, item: transferStore.serializeItemForDrop(item) }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Failed to send text." }, headers);
      }
      return true;
    }

    // POST /api/drop/<token>/upload/init
    if (req.method === "POST" && parts.length === 3 && parts[1] === "upload" && parts[2] === "init") {
      if (!transferStore.checkRateLimit(`drop:upinit:${ip}:${room.roomId}`, 40, 60_000)) {
        sendRawJson(res, 429, { ok: false, error: "Upload rate limit exceeded." }, headers);
        return true;
      }
      let body;
      try {
        body = await readJsonBody(req, 32 * 1024);
      } catch {
        sendRawJson(res, 400, { ok: false, error: "Invalid JSON body." }, headers);
        return true;
      }
      try {
        const init = await transferStore.initUpload(room.roomId, {
          fileName: body.name || "file",
          size: Number(body.size) || 0,
          mime: body.mime || "",
          senderName: String(body.senderName || "Guest").slice(0, 40),
          sha256: body.sha256 || "",
          clientIp: ip,
          isPublicDrop: true,
        });
        sendRawJson(res, 200, { ok: true, ...init }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Upload init failed." }, headers);
      }
      return true;
    }

    // POST /api/drop/<token>/upload/chunk?uploadId=...&offset=...
    if (req.method === "POST" && parts.length === 3 && parts[1] === "upload" && parts[2] === "chunk") {
      const uploadId = String(url.searchParams.get("uploadId") || "").trim();
      const offsetRaw = req.headers["x-drop-offset"] ?? url.searchParams.get("offset");
      const offset = offsetRaw !== null && offsetRaw !== undefined && offsetRaw !== "" ? Number(offsetRaw) : null;
      let rawBuf;
      try {
        rawBuf = await readRawBody(req, 4 * 1024 * 1024);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Invalid chunk." }, headers);
        return true;
      }
      try {
        const result = await transferStore.writeUploadChunk(uploadId, rawBuf, offset, { roomId: room.roomId });
        sendRawJson(res, 200, { ok: true, ...result }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, {
          ok: false,
          error: err?.message || "Chunk write failed.",
          ...(err?.expectedOffset !== undefined ? { expectedOffset: err.expectedOffset } : {}),
        }, headers);
      }
      return true;
    }

    // POST /api/drop/<token>/upload/complete
    if (req.method === "POST" && parts.length === 3 && parts[1] === "upload" && parts[2] === "complete") {
      let body;
      try {
        body = await readJsonBody(req, 16 * 1024);
      } catch {
        sendRawJson(res, 400, { ok: false, error: "Invalid JSON body." }, headers);
        return true;
      }
      try {
        const item = await transferStore.completeUpload(String(body.uploadId || ""), {
          roomId: room.roomId,
          expectedSha256: body.sha256 || "",
        });
        if (room.roomId === PERSONAL_TRANSFER_ROOM_ID) {
          void transferCoordinator?.broadcastPersonalItem?.(item);
        }
        sendRawJson(res, 200, { ok: true, item: transferStore.serializeItemForDrop(item) }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Upload complete failed." }, headers);
      }
      return true;
    }

    // GET/HEAD /api/drop/<token>/items/<itemId>/download | thumb
    if ((req.method === "GET" || req.method === "HEAD") && parts.length === 4 && parts[1] === "items") {
      const decItem = safeDecodeUriSegment(parts[2] || "");
      if (!decItem.ok) {
        sendRawJson(res, 400, { ok: false, error: "Invalid URL encoding." }, headers);
        return true;
      }
      const itemId = decItem.value.trim();
      const action = parts[3];
      if (action !== "download" && action !== "thumb") {
        sendRawJson(res, 404, { ok: false, error: "Not found" }, headers);
        return true;
      }
      const isThumb = action === "thumb";
      let opened;
      try {
        opened = await transferStore.openItemReadStream(itemId, {
          roomId: room.roomId,
          rangeHeader: isThumb ? "" : req.headers.range,
          skipStream: req.method === "HEAD" || isThumb,
        });
      } catch (err) {
        sendRawJson(res, err?.statusCode || 404, { ok: false, error: err?.message || "File unavailable." }, headers);
        return true;
      }
      if (opened.range?.kind === "unsatisfiable") {
        res.writeHead(416, { ...headers, "Accept-Ranges": "bytes", "Content-Range": `bytes */${opened.totalSize}` });
        res.end();
        return true;
      }
      let thumbMime = "";
      if (isThumb) {
        thumbMime = await verifyRasterThumb(opened.item, opened.filePath);
        if (!thumbMime) {
          sendRawJson(res, 415, { ok: false, error: "Not a valid raster image." }, headers);
          return true;
        }
        if (req.method !== "HEAD") {
          try {
            opened = await transferStore.openItemReadStream(itemId, { roomId: room.roomId, skipStream: false });
          } catch (err) {
            sendRawJson(res, err?.statusCode || 404, { ok: false, error: err?.message || "File unavailable." }, headers);
            return true;
          }
        }
      }
      const isPartial = !isThumb && opened.range?.kind === "range";
      const remoteAddr = clientIpKey(req);
      const forwarded = hasForwardedHeaders(req);
      const isLoopbackRemote = /^(?:127\.|::1$)/.test(remoteAddr);
      const isLanRemote = !forwarded && /^(?:127\.|::1$|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(remoteAddr);
      const via = String(url.searchParams.get("via") || "").toLowerCase();
      const transportTag =
        forwarded && isLoopbackRemote
          ? "tunnel"
          : via === "tunnel"
            ? "tunnel"
            : via === "lan" && !forwarded
              ? "lan"
              : isLanRemote
                ? "lan"
                : "tunnel";

      const respHeaders = {
        ...headers,
        "Content-Type": isThumb ? thumbMime : "application/octet-stream",
        "Content-Disposition": isThumb ? "inline" : opened.contentDisposition,
        "Accept-Ranges": "bytes",
        "Content-Length": String(opened.contentLength),
        "X-Drop-Transport": transportTag,
        ...(opened.item.sha256 ? { "X-Drop-Sha256": opened.item.sha256 } : {}),
        ...(isPartial ? { "Content-Range": `bytes ${opened.start}-${opened.end}/${opened.totalSize}` } : {}),
      };
      res.writeHead(isPartial ? 206 : 200, respHeaders);
      if (req.method === "HEAD" || !opened.stream) {
        res.end();
        return true;
      }
      opened.stream.on("error", () => {
        try { if (!res.writableEnded) res.destroy(); } catch {}
      });
      res.on("close", () => {
        try { opened.stream.destroy(); } catch {}
      });
      opened.stream.pipe(res);
      return true;
    }

    // POST /api/drop/<token>/webrtc/signal
    if (req.method === "POST" && parts.length === 3 && parts[1] === "webrtc" && parts[2] === "signal") {
      let body;
      try {
        body = await readJsonBody(req, 128 * 1024);
      } catch {
        sendRawJson(res, 400, { ok: false, error: "Invalid signaling payload." }, headers);
        return true;
      }
      const action = String(body.action || "offer").trim().toLowerCase();
      const scopePrefix = `drop:${room.roomId}:`;
      if (action === "offer") {
        const sdp = String(body.sdp || "");
        if (!sdp.trim()) {
          sendRawJson(res, 400, { ok: false, error: "Missing SDP offer." }, headers);
          return true;
        }
        let peer = null;
        let peerEntry = null;
        try {
          const p2pHandler = createScopedDropP2pHandler({
            roomId: room.roomId,
            transferStore,
            clientIp: ip,
            isAccessAllowed: () =>
              config?.state?.allowPublicShare !== false && Boolean(transferStore.getRoom(room.roomId)),
          });
          peer = webrtcMgr.createPeer({
            clientId: `${scopePrefix}${randomUUID()}`,
            replaceExisting: false,
            onMessage: (ev) => {
              void p2pHandler.handleMessage(peer, ev);
            },
            onClose: () => {
              p2pHandler.abortActive();
              const set = dropP2pPeers.get(room.roomId);
              if (set && peerEntry) {
                set.delete(peerEntry);
                if (set.size === 0) dropP2pPeers.delete(room.roomId);
              }
            },
          });
          peerEntry = { peer, handler: p2pHandler };
          let set = dropP2pPeers.get(room.roomId);
          if (!set) {
            set = new Set();
            dropP2pPeers.set(room.roomId, set);
          }
          set.add(peerEntry);
          const ans = await peer.acceptOffer(sdp);
          sendRawJson(res, 200, {
            ok: true,
            peerId: ans.peerId,
            sdp: ans.sdp,
            candidates: ans.candidates,
            iceServers: getBrowserIceServers(),
          }, headers);
        } catch (err) {
          if (peerEntry) {
            const set = dropP2pPeers.get(room.roomId);
            if (set) {
              set.delete(peerEntry);
              if (set.size === 0) dropP2pPeers.delete(room.roomId);
            }
          }
          if (peer) { try { peer.close("drop_offer_failed"); } catch {} }
          sendRawJson(res, Number(err?.statusCode) === 429 ? 429 : 400, { ok: false, error: err?.message || "WebRTC offer failed." }, headers);
        }
        return true;
      }
      if (action === "candidate") {
        const peer = webrtcMgr.getPeer(String(body.peerId || "").trim());
        if (!peer || !String(peer.clientId || "").startsWith(scopePrefix)) {
          sendRawJson(res, 404, { ok: false, error: "WebRTC peer not found." }, headers);
          return true;
        }
        if (body.candidate) peer.addRemoteCandidate(String(body.candidate));
        sendRawJson(res, 200, { ok: true }, headers);
        return true;
      }
      if (action === "close") {
        const peer = webrtcMgr.getPeer(String(body.peerId || "").trim());
        if (peer && String(peer.clientId || "").startsWith(scopePrefix)) {
          peer.close("client_signal_close");
        }
        sendRawJson(res, 200, { ok: true }, headers);
        return true;
      }
      sendRawJson(res, 400, { ok: false, error: "Unsupported signaling action." }, headers);
      return true;
    }

    sendRawJson(res, 404, { ok: false, error: "Not found" }, headers);
    return true;
  }

  async function handleAuthenticatedApi(req, res, url, authState) {
    const pathname = url.pathname;
    if (pathname !== "/api/ui/transfer" && !pathname.startsWith("/api/ui/transfer/")) return false;
    const headers = { ...securityHeaders, "Cache-Control": "no-store" };
    const perm = getLivePerm(authState);

    // GET /api/ui/transfer/summary
    if (req.method === "GET" && pathname === "/api/ui/transfer/summary") {
      sendRawJson(res, 200, { ok: true, ...transferStore.getSummary({ includeSecrets: perm.canWrite }) }, headers);
      return true;
    }

    // POST /api/ui/transfer/settings
    if (req.method === "POST" && pathname === "/api/ui/transfer/settings") {
      if (!requireFullWrite(authState, res)) return true;
      const body = await readJsonBody(req, 16 * 1024);
      try {
        const receiveDir = await transferStore.setReceiveDir(body.receiveDir || "");
        sendRawJson(res, 200, { ok: true, receiveDir }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Invalid receiveDir." }, headers);
      }
      return true;
    }

    // GET /api/ui/transfer/rooms
    if (req.method === "GET" && pathname === "/api/ui/transfer/rooms") {
      sendRawJson(res, 200, {
        ok: true,
        rooms: transferStore.listRooms({ includeSecrets: perm.canWrite, personalOnly: !perm.canWrite }),
        receiveDir: perm.canWrite ? transferStore.getReceiveDir() : "",
        peers: transferCoordinator.listOwnPeerDevices(),
      }, headers);
      return true;
    }

    // POST /api/ui/transfer/rooms (create temp drop room)
    if (req.method === "POST" && pathname === "/api/ui/transfer/rooms") {
      if (!requireFullWrite(authState, res)) return true;
      const body = await readJsonBody(req, 16 * 1024);
      try {
        const room = transferStore.createDropRoom({
          ttlKey: body.ttlKey || "1h",
          ttlMinutes: body.ttlMinutes || null,
          title: body.title || "",
        });
        sendRawJson(res, 200, { ok: true, room, ...buildDropQr(config, room.token, transferStore) }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Create room failed." }, headers);
      }
      return true;
    }

    // Room subroutes: /api/ui/transfer/rooms/<roomId>/...
    const roomMatch = pathname.match(/^\/api\/ui\/transfer\/rooms\/([^/]+)(?:\/(.*))?$/);
    if (roomMatch) {
      const decRoom = safeDecodeUriSegment(roomMatch[1]);
      if (!decRoom.ok) {
        sendRawJson(res, 400, { ok: false, error: "Invalid URL encoding." }, headers);
        return true;
      }
      const roomId = decRoom.value;
      const sub = roomMatch[2] || "";

      if (req.method === "DELETE" && !sub) {
        if (!requireFullWrite(authState, res)) return true;
        const ok = transferStore.revokeDropRoom(roomId);
        if (ok) closeDropRoomConnections(roomId, "revoked");
        sendRawJson(res, ok ? 200 : 404, { ok }, headers);
        return true;
      }

      if (req.method === "GET" && sub === "qr") {
        if (!requireFullWrite(authState, res)) return true;
        const room = transferStore.getRoom(roomId);
        if (!room) {
          sendRawJson(res, 404, { ok: false, error: "Room not found." }, headers);
          return true;
        }
        sendRawJson(res, 200, { ok: true, roomId: room.roomId, ...buildDropQr(config, room.token, transferStore) }, headers);
        return true;
      }

      if (req.method === "POST" && sub === "rotate-token") {
        if (!requireFullWrite(authState, res)) return true;
        if (roomId !== PERSONAL_TRANSFER_ROOM_ID) {
          sendRawJson(res, 400, { ok: false, error: "Only personal room token can rotate." }, headers);
          return true;
        }
        const room = transferStore.rotatePersonalToken();
        sendRawJson(res, 200, { ok: true, room, ...buildDropQr(config, room.token, transferStore) }, headers);
        return true;
      }

      if (req.method === "POST" && sub === "extend") {
        if (!requireFullWrite(authState, res)) return true;
        const body = await readJsonBody(req, 8 * 1024);
        const room = transferStore.extendDropRoom(roomId, { ttlKey: body.ttlKey || "1h" });
        if (!room) {
          sendRawJson(res, 404, { ok: false, error: "Drop room not found." }, headers);
          return true;
        }
        sendRawJson(res, 200, { ok: true, room }, headers);
        return true;
      }

      if (req.method === "GET" && sub === "items") {
        if (!perm.canWrite && roomId !== PERSONAL_TRANSFER_ROOM_ID) {
          sendRawJson(res, 403, { ok: false, code: "PERMISSION_DENIED", permission: perm.permission, error: "Full permission required." }, headers);
          return true;
        }
        if (perm.canWrite && url.searchParams.get("sync") === "1" && roomId === PERSONAL_TRANSFER_ROOM_ID) {
          const peers = transferCoordinator.listOwnPeerDevices();
          await Promise.allSettled(peers.map((p) => transferCoordinator.syncPersonalFromPeer(p.deviceId)));
        }
        const items = transferStore.listItems(roomId, {
          redactPaths: !perm.canWrite,
          limit: Number(url.searchParams.get("limit")) || 200,
        });
        sendRawJson(res, 200, { ok: true, roomId, items }, headers);
        return true;
      }

      if (req.method === "POST" && sub === "items/text") {
        if (!requireFullWrite(authState, res)) return true;
        const body = await readJsonBody(req, 320 * 1024);
        try {
          const item = transferStore.addTextItem(roomId, body.text || "", {
            senderDeviceId: "self",
            senderName: config?.state?.serverName || "LocalMCP",
          });
          if (roomId === PERSONAL_TRANSFER_ROOM_ID) {
            void transferCoordinator.broadcastPersonalItem(item);
          }
          sendRawJson(res, 200, { ok: true, item: transferStore.serializeItemForOwner(item) }, headers);
        } catch (err) {
          sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Send text failed." }, headers);
        }
        return true;
      }

      if (req.method === "POST" && sub === "items/local-files") {
        if (!requireFullWrite(authState, res)) return true;
        const body = await readJsonBody(req, 64 * 1024);
        try {
          const items = await transferStore.registerLocalFiles(roomId, body.paths || [], {
            senderDeviceId: "self",
            senderName: config?.state?.serverName || "LocalMCP",
          });
          if (roomId === PERSONAL_TRANSFER_ROOM_ID) {
            for (const item of items) {
              void transferCoordinator.broadcastPersonalItem(item);
            }
          }
          sendRawJson(res, 200, {
            ok: true,
            items: items.map((it) => transferStore.serializeItemForOwner(it)),
          }, headers);
        } catch (err) {
          sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Register files failed." }, headers);
        }
        return true;
      }

      if (req.method === "POST" && sub === "items/upload/init") {
        if (!requireFullWrite(authState, res)) return true;
        const body = await readJsonBody(req, 32 * 1024);
        try {
          const init = await transferStore.initUpload(roomId, {
            fileName: body.name || "file",
            size: Number(body.size) || 0,
            mime: body.mime || "",
            senderDeviceId: "self",
            senderName: String(body.senderName || config?.state?.serverName || "Web").slice(0, 60),
            sha256: body.sha256 || "",
            clientIp: clientIpKey(req),
          });
          sendRawJson(res, 200, { ok: true, ...init, chunkBytes: TRANSFER_CHUNK_BYTES }, headers);
        } catch (err) {
          sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Init upload failed." }, headers);
        }
        return true;
      }

      if (req.method === "POST" && sub === "items/upload/chunk") {
        if (!requireFullWrite(authState, res)) return true;
        const uploadId = String(url.searchParams.get("uploadId") || "").trim();
        const offsetRaw = req.headers["x-drop-offset"] ?? url.searchParams.get("offset");
        const offset = offsetRaw !== null && offsetRaw !== undefined && offsetRaw !== "" ? Number(offsetRaw) : null;
        try {
          const buf = await readRawBody(req, 4 * 1024 * 1024);
          const result = await transferStore.writeUploadChunk(uploadId, buf, offset, { roomId });
          sendRawJson(res, 200, { ok: true, ...result }, headers);
        } catch (err) {
          sendRawJson(res, err?.statusCode || 400, {
            ok: false,
            error: err?.message || "Chunk failed.",
            ...(err?.expectedOffset !== undefined ? { expectedOffset: err.expectedOffset } : {}),
          }, headers);
        }
        return true;
      }

      if (req.method === "POST" && sub === "items/upload/complete") {
        if (!requireFullWrite(authState, res)) return true;
        const body = await readJsonBody(req, 16 * 1024);
        try {
          const item = await transferStore.completeUpload(String(body.uploadId || ""), {
            roomId,
            expectedSha256: body.sha256 || "",
          });
          if (roomId === PERSONAL_TRANSFER_ROOM_ID) {
            void transferCoordinator.broadcastPersonalItem(item);
          }
          sendRawJson(res, 200, { ok: true, item: transferStore.serializeItemForOwner(item) }, headers);
        } catch (err) {
          sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Complete failed." }, headers);
        }
        return true;
      }

      const itemMatch = sub.match(/^items\/([^/]+)(?:\/(receive|download|thumb))?$/);
      if (itemMatch) {
        const decItem = safeDecodeUriSegment(itemMatch[1]);
        if (!decItem.ok) {
          sendRawJson(res, 400, { ok: false, error: "Invalid URL encoding." }, headers);
          return true;
        }
        const itemId = decItem.value;
        const itemAct = itemMatch[2] || "";
        if (req.method === "DELETE" && !itemAct) {
          if (!requireFullWrite(authState, res)) return true;
          const ok = transferStore.deleteItem(itemId, { roomId });
          sendRawJson(res, ok ? 200 : 404, { ok }, headers);
          return true;
        }
        if (req.method === "POST" && itemAct === "receive") {
          if (!requireFullWrite(authState, res)) return true;
          const body = await readJsonBody(req, 16 * 1024).catch(() => ({}));
          const destPath = String(body?.destPath || "");
          const saveApproved = verifySaveProof(req, authState, destPath);
          try {
            const result = await transferCoordinator.receiveRoomItem(itemId, {
              roomId,
              destPath,
              saveApproved,
            });
            sendRawJson(res, 200, result, headers);
          } catch (err) {
            sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Receive failed." }, headers);
          }
          return true;
        }
        if ((req.method === "GET" || req.method === "HEAD") && (itemAct === "download" || itemAct === "thumb")) {
          if (!perm.canWrite && roomId !== PERSONAL_TRANSFER_ROOM_ID) {
            sendRawJson(res, 403, { ok: false, code: "PERMISSION_DENIED", permission: perm.permission, error: "Full permission required." }, headers);
            return true;
          }
          const isThumb = itemAct === "thumb";
          try {
            let opened = await transferStore.openItemReadStream(itemId, {
              roomId,
              rangeHeader: isThumb ? "" : req.headers.range,
              skipStream: req.method === "HEAD" || isThumb,
            });
            if (opened.range?.kind === "unsatisfiable") {
              res.writeHead(416, { ...headers, "Accept-Ranges": "bytes", "Content-Range": `bytes */${opened.totalSize}` });
              res.end();
              return true;
            }
            let thumbMime = "";
            if (isThumb) {
              thumbMime = await verifyRasterThumb(opened.item, opened.filePath);
              if (!thumbMime) {
                sendRawJson(res, 415, { ok: false, error: "Not a valid raster image." }, headers);
                return true;
              }
              if (req.method !== "HEAD") {
                opened = await transferStore.openItemReadStream(itemId, { roomId, skipStream: false });
              }
            }
            const respHeaders = {
              ...headers,
              "X-Content-Type-Options": "nosniff",
              "Content-Security-Policy": "sandbox",
              "Content-Type": isThumb ? thumbMime : "application/octet-stream",
              "Content-Disposition": isThumb ? "inline" : opened.contentDisposition,
              "Accept-Ranges": "bytes",
              "Content-Length": String(opened.contentLength),
              ...(!isThumb && opened.range?.kind === "range"
                ? { "Content-Range": `bytes ${opened.start}-${opened.end}/${opened.totalSize}` }
                : {}),
            };
            res.writeHead(!isThumb && opened.range?.kind === "range" ? 206 : 200, respHeaders);
            if (req.method === "HEAD" || !opened.stream) {
              res.end();
              return true;
            }
            opened.stream.on("error", () => { try { if (!res.writableEnded) res.destroy(); } catch {} });
            res.on("close", () => { try { opened.stream.destroy(); } catch {} });
            opened.stream.pipe(res);
          } catch (err) {
            sendRawJson(res, err?.statusCode || 404, { ok: false, error: err?.message || "Download failed." }, headers);
          }
          return true;
        }
      }
    }

    // Dual-pane FS routes (strict full/owner permission required)
    if (req.method === "GET" && pathname === "/api/ui/transfer/fs/roots") {
      if (!requireFullWrite(authState, res)) return true;
      try {
        const deviceId = String(url.searchParams.get("deviceId") || "local");
        const result = await transferCoordinator.listFsRoots(deviceId);
        sendRawJson(res, 200, { ok: true, ...result }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Failed to list roots." }, headers);
      }
      return true;
    }

    if (req.method === "GET" && pathname === "/api/ui/transfer/fs/list") {
      if (!requireFullWrite(authState, res)) return true;
      try {
        const deviceId = String(url.searchParams.get("deviceId") || "local");
        const dirPath = String(url.searchParams.get("path") || "");
        const result = await transferCoordinator.listFsDir(deviceId, dirPath);
        sendRawJson(res, 200, { ok: true, ...result }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Failed to list directory." }, headers);
      }
      return true;
    }

    if (req.method === "POST" && pathname === "/api/ui/transfer/fs/mkdir") {
      if (!requireFullWrite(authState, res)) return true;
      const body = await readJsonBody(req, 16 * 1024);
      try {
        const result = await transferCoordinator.mkdirFs(body.deviceId || "local", body.parentPath || "", body.name || "");
        sendRawJson(res, 200, { ok: true, ...result }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Failed to create folder." }, headers);
      }
      return true;
    }

    // Transfer queue job routes
    if (req.method === "GET" && pathname === "/api/ui/transfer/jobs") {
      sendRawJson(res, 200, { ok: true, jobs: transferStore.listJobs({ redactPaths: !perm.canWrite }) }, headers);
      return true;
    }

    if (req.method === "POST" && pathname === "/api/ui/transfer/jobs/start") {
      if (!requireFullWrite(authState, res)) return true;
      const body = await readJsonBody(req, 32 * 1024);
      try {
        const items = Array.isArray(body.items) && body.items.length > 0
          ? body.items
          : [{ sourcePath: body.sourcePath, fileName: body.fileName, totalBytes: body.totalBytes }];
        const created = [];
        for (const it of items.slice(0, 50)) {
          if (!it?.sourcePath) continue;
          const job = await transferCoordinator.startDeviceJob({
            direction: body.direction === "push" ? "push" : "pull",
            peerDeviceId: body.peerDeviceId || "",
            sourcePath: it.sourcePath,
            destDir: body.destDir || "",
            fileName: it.fileName || path.basename(String(it.sourcePath)),
            totalBytes: Number(it.totalBytes) || 0,
          });
          created.push(job);
        }
        sendRawJson(res, 200, { ok: true, jobs: created }, headers);
      } catch (err) {
        sendRawJson(res, err?.statusCode || 400, { ok: false, error: err?.message || "Failed to start job." }, headers);
      }
      return true;
    }

    if (req.method === "POST" && pathname === "/api/ui/transfer/jobs/clear-finished") {
      if (!requireFullWrite(authState, res)) return true;
      sendRawJson(res, 200, { ok: true, ...transferStore.clearFinishedJobs() }, headers);
      return true;
    }

    const jobMatch = pathname.match(/^\/api\/ui\/transfer\/jobs\/([^/]+)\/(pause|resume|cancel)$/);
    if (req.method === "POST" && jobMatch) {
      if (!requireFullWrite(authState, res)) return true;
      const decJob = safeDecodeUriSegment(jobMatch[1]);
      if (!decJob.ok) {
        sendRawJson(res, 400, { ok: false, error: "Invalid URL encoding." }, headers);
        return true;
      }
      const jobId = decJob.value;
      const act = jobMatch[2];
      const ok =
        act === "pause"
          ? transferCoordinator.pauseJob(jobId)
          : act === "resume"
            ? transferCoordinator.resumeJob(jobId)
            : transferCoordinator.cancelJob(jobId);
      sendRawJson(res, ok ? 200 : 404, { ok }, headers);
      return true;
    }

    sendRawJson(res, 404, { ok: false, error: "Not found" }, headers);
    return true;
  }

  return {
    handleStoreEvent,
    handlePublicDropPage,
    handlePublicDropApi,
    handleAuthenticatedApi,
    closeDropRoomConnections,
    closeAllPublicDropConnections,
    dispose() {
      closeAllPublicDropConnections("server_dispose");
    },
  };
}
