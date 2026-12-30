import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream, existsSync, mkdirSync } from "node:fs";
import { lstat, mkdir, open, readdir, realpath, rename, rm, stat } from "node:fs/promises";
import { isIPv4 } from "node:net";
import os from "node:os";
import path from "node:path";

import { isPathInside, isSensitiveReadOnlyPath } from "./config.js";
import {
  buildFileContentDisposition,
  computeFileSha256,
  FILE_SHARE_CHUNK_BYTES,
  FILE_SHARE_TTL_PRESETS_MIN,
  normalizeFileShareTtlMinutes,
  parseByteRange,
} from "./file-share-store.js";
import { safeEqualStr } from "./safe-equal.js";
import { collectLocalNetworkCandidates } from "../peers/transport.js";
import { isLoopbackAddress, isPrivateOrLanIp, isVirtualTunInterfaceName, isVirtualTunIpv4 } from "./endpoints.js";
import { classifyExtensionMedia } from "../ui/file-sniff.js";

export const PERSONAL_TRANSFER_ROOM_ID = "personal";
export const TRANSFER_CHUNK_BYTES = FILE_SHARE_CHUNK_BYTES; // 64 KB
export const DEFAULT_MAX_DROP_FILE_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB
export const DEFAULT_MAX_DROP_ROOM_BYTES = 8 * 1024 * 1024 * 1024; // 8 GiB
export const DEFAULT_MAX_DROP_ROOMS = 64;
export const DEFAULT_MAX_ROOM_ITEMS = 500;
export const DEFAULT_MAX_UPLOAD_SESSIONS = 32;
export const DEFAULT_MAX_UPLOADS_PER_ROOM = 8;
export const DEFAULT_MAX_UPLOADS_PER_IP = 4;
export const DEFAULT_UPLOAD_TTL_MS = 2 * 60 * 60 * 1000;
export const DEFAULT_TEXT_MAX_BYTES = 256 * 1024;
export const MAX_RATE_BUCKETS = 4096;
export const MAX_JOBS_MEM = 200;
export const DROP_TOKEN_BYTES = 32; // 256-bit CSPRNG entropy
const DROP_TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;

const RASTER_IMAGE_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "image/bmp",
  "image/avif",
]);
const RASTER_IMAGE_EXTS = new Set([".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".avif"]);
const SAFE_MIME_RE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+(?:;\s*charset=[a-z0-9._-]+)?$/i;
const PERSISTENCE_DIR_SEGMENTS = new Set([".git", ".ssh", ".gnupg", ".aws", ".kube"]);
const PERSISTENCE_RC_FILENAMES = new Set([
  ".bashrc",
  ".bash_profile",
  ".profile",
  ".zshrc",
  ".zprofile",
  ".zshenv",
  ".cshrc",
  ".tcshrc",
  ".kshrc",
  "config.fish",
  "profile.ps1",
  "microsoft.powershell_profile.ps1",
]);
const PERSISTENCE_SUBPATH_RE =
  /(?:^|\/)(?:library\/launchagents|library\/launchdaemons|start menu\/programs\/startup|\.config\/autostart|\.config\/systemd)(?:\/|$)/i;
const UNIX_SYSTEM_PATH_RE = /^\/etc\/(?:cron|systemd|profile|sudoers)(?:[./-]|\/|$)/i;
const WIN_SYSTEM_PATH_RE = /^[a-z]:\/(?:windows|program files|program files \(x86\))(?:\/|$)/i;

const EXTRA_MIME_BY_EXT = Object.freeze({
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".svg": "image/svg+xml",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".ts": "text/typescript; charset=utf-8",
  ".pdf": "application/pdf",
  ".zip": "application/zip",
  ".gz": "application/gzip",
  ".tar": "application/x-tar",
  ".7z": "application/x-7z-compressed",
  ".rar": "application/vnd.rar",
  ".apk": "application/vnd.android.package-archive",
  ".dmg": "application/x-apple-diskimage",
  ".msi": "application/x-msi",
  ".exe": "application/vnd.microsoft.portable-executable",
  ".doc": "application/msword",
  ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ".xls": "application/vnd.ms-excel",
  ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ".ppt": "application/vnd.ms-powerpoint",
  ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
});

export function stripWindowsVerbatimPrefix(p) {
  const s = String(p || "");
  if (process.platform !== "win32") return s;
  if (s.startsWith("\\\\?\\UNC\\")) return "\\\\" + s.slice(8);
  if (s.startsWith("\\\\?\\")) return s.slice(4);
  return s;
}

export function hashDropToken(token) {
  return createHash("sha256").update(String(token || ""), "utf8").digest("hex");
}

export function generateDropToken() {
  return randomBytes(DROP_TOKEN_BYTES).toString("base64url");
}

export function isValidDropToken(raw) {
  return typeof raw === "string" && DROP_TOKEN_RE.test(raw);
}

export function guessTransferMime(fileNameOrPath) {
  const media = classifyExtensionMedia(fileNameOrPath);
  if (media?.mime && media.mime !== "application/octet-stream") return media.mime;
  const ext = path.extname(String(fileNameOrPath || "")).toLowerCase();
  return EXTRA_MIME_BY_EXT[ext] || "application/octet-stream";
}

export function isUnsafeWindowsPathSyntax(rawPath) {
  if (typeof rawPath !== "string") return true;
  if (rawPath.includes("\0")) return true;
  const s = rawPath.trim();
  if (!s) return true;
  if (/^\\\\[^?.\s]/.test(s) || /^\/\/[^/\s]/.test(s) || /^\\\\\?\\UNC\\/i.test(s)) return true;
  if (/^\\\\[.?]\\/.test(s) || /^\/\/[.?]\//.test(s)) return true;
  const withoutDrive = /^[A-Za-z]:/.test(s) ? s.slice(2) : s;
  if (process.platform === "win32" && withoutDrive.includes(":")) return true;
  if (/:\$DATA\b/i.test(withoutDrive)) return true;
  return false;
}

export function isTransferSensitivePath(candidate, { homeDir = os.homedir(), forWrite = false } = {}) {
  const raw = String(candidate || "").trim();
  if (!raw) return false;
  if (isSensitiveReadOnlyPath(raw, { homeDir })) return true;
  const normalized = raw.replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean);
  if (segments.length === 0) return false;
  const lowerSegments = segments.map((s) => s.toLowerCase());
  const baseName = lowerSegments[lowerSegments.length - 1];
  const lower = normalized.toLowerCase();

  for (const seg of lowerSegments) {
    if (seg === ".env" || seg.startsWith(".env.")) return true;
  }

  if (forWrite) {
    for (const seg of lowerSegments) {
      if (PERSISTENCE_DIR_SEGMENTS.has(seg)) return true;
    }
    if (PERSISTENCE_RC_FILENAMES.has(baseName)) return true;
    if (PERSISTENCE_SUBPATH_RE.test(lower)) return true;
    if (UNIX_SYSTEM_PATH_RE.test(lower)) return true;
    if (WIN_SYSTEM_PATH_RE.test(lower)) return true;
  }
  return false;
}

export async function resolveExistingAncestorRealpath(absPath) {
  let cur = path.resolve(String(absPath || ""));
  const tail = [];
  while (true) {
    try {
      const ancestorReal = stripWindowsVerbatimPrefix(await realpath(cur));
      const relTail = tail.length > 0 ? path.join(...tail) : "";
      const projectedReal = tail.length > 0 ? path.join(ancestorReal, ...tail) : ancestorReal;
      return { ancestorReal, relTail, projectedReal };
    } catch (err) {
      if (err?.code !== "ENOENT" && err?.code !== "ENOTDIR") {
        throw err;
      }
      const parent = path.dirname(cur);
      if (parent === cur) {
        return {
          ancestorReal: cur,
          relTail: tail.length > 0 ? path.join(...tail) : "",
          projectedReal: path.resolve(String(absPath || "")),
        };
      }
      tail.unshift(path.basename(cur));
      cur = parent;
    }
  }
}

export function sanitizeTransferMime(rawMime, fileName = "") {
  const clean = String(rawMime || "").trim();
  if (clean && !/[\r\n\0]/.test(clean) && SAFE_MIME_RE.test(clean)) {
    return clean;
  }
  return guessTransferMime(fileName);
}

export function isPreviewableRasterImageMime(mime, fileName = "") {
  const m = String(mime || "").toLowerCase().split(";")[0].trim();
  if (!RASTER_IMAGE_MIMES.has(m)) return false;
  if (fileName) {
    const ext = path.extname(String(fileName)).toLowerCase();
    return RASTER_IMAGE_EXTS.has(ext);
  }
  return true;
}

function truncateUtf8(str, maxBytes) {
  const limit = Math.max(0, Math.floor(Number(maxBytes) || 0));
  if (limit === 0) return "";
  let out = "";
  let used = 0;
  for (const ch of String(str || "")) {
    const bytes = Buffer.byteLength(ch, "utf8");
    if (used + bytes > limit) break;
    out += ch;
    used += bytes;
  }
  return out;
}

/**
 * Strip directory segments, control/BiDi chars, Windows reserved characters/names,
 * and trailing dots/spaces, capping length to 200 UTF-8 bytes.
 */
export function sanitizeDropFilename(rawName, fallback = "file") {
  const stripped = String(rawName ?? "").replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, "");
  const norm = stripped.replace(/\\/g, "/");
  let base = path.posix.basename(norm);
  base = base.replace(/[\x00-\x1f\x7f<>:"/\\|?*]+/g, "_").trim();
  base = base.replace(/^\.+/, "").replace(/[. ]+$/, "").trim();
  if (!base || base === "." || base === "..") {
    base = fallback;
  }
  const stemExt = path.parse(base);
  if (/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])$/i.test(stemExt.name)) {
    base = `_${base}`;
  }
  if (Buffer.byteLength(base, "utf8") > 200) {
    const parsed = path.parse(base);
    const ext = truncateUtf8(parsed.ext, 24);
    const maxStemBytes = Math.max(1, 200 - Buffer.byteLength(ext, "utf8"));
    base = `${truncateUtf8(parsed.name, maxStemBytes)}${ext}`;
  }
  return base || fallback;
}

/**
 * Resolve a collision-free file path strictly inside baseDir.
 */
export async function resolveUniqueTargetPath(baseDir, rawName) {
  await mkdir(baseDir, { recursive: true });
  const baseReal = stripWindowsVerbatimPrefix(await realpath(baseDir));
  const safeName = sanitizeDropFilename(rawName);
  const parsed = path.parse(safeName);
  const stem = parsed.name || "file";
  const ext = parsed.ext || "";

  for (let i = 0; i < 1000; i += 1) {
    const candidateName = i === 0 ? safeName : `${stem} (${i})${ext}`;
    const candidate = path.join(baseReal, candidateName);
    if (!isPathInside(baseReal, candidate)) {
      throw new Error("Target path escapes transfer directory.");
    }
    try {
      await lstat(candidate);
    } catch (err) {
      if (err?.code === "ENOENT") {
        return { targetPath: candidate, fileName: candidateName, baseReal };
      }
      throw err;
    }
  }
  const fallbackName = `${stem}-${Date.now().toString(36)}${ext}`;
  const fallbackPath = path.join(baseReal, fallbackName);
  if (!isPathInside(baseReal, fallbackPath)) {
    throw new Error("Target path escapes transfer directory.");
  }
  return { targetPath: fallbackPath, fileName: fallbackName, baseReal };
}

export function defaultTransferReceiveDir() {
  return path.join(os.homedir(), "Downloads", "LocalMCP-Transfer");
}

function makeOpaqueId(prefix = "tr") {
  return `${prefix}_${randomBytes(12).toString("base64url")}`;
}

export function createFileTransferStore({
  config,
  uiDb = null,
  receiveDir = "",
  now = () => Date.now(),
  lanCandidatesProvider = null,
  onEvent = null,
  maxDropFileBytes = DEFAULT_MAX_DROP_FILE_BYTES,
  maxDropRoomBytes = DEFAULT_MAX_DROP_ROOM_BYTES,
  maxDropRooms = DEFAULT_MAX_DROP_ROOMS,
  maxRoomItems = DEFAULT_MAX_ROOM_ITEMS,
} = {}) {
  const roomsMem = new Map();
  const itemsMem = new Map();
  const jobsMem = new Map();
  const uploadsMem = new Map();
  const tokenToRoomId = new Map();
  const rateBuckets = new Map(); // key -> { count, resetAt }

  let configuredReceiveDir = String(receiveDir || "").trim() || defaultTransferReceiveDir();
  const stagingDir = () => path.join(configuredReceiveDir, ".incoming");

  function emit(event) {
    try {
      onEvent?.(event);
    } catch {}
  }

  let dbHandle = uiDb || null;

  function hasDb() {
    return Boolean(dbHandle && typeof dbHandle.getDb === "function");
  }

  function initDbSchema() {
    if (!hasDb()) return;
    const db = dbHandle.getDb();
    db.exec(`
      CREATE TABLE IF NOT EXISTS transfer_rooms (
        room_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL DEFAULT 'drop',
        title TEXT NOT NULL DEFAULT '',
        token_hash TEXT NOT NULL DEFAULT '',
        token TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER,
        max_bytes INTEGER NOT NULL DEFAULT 0,
        revoked_at_ms INTEGER,
        settings_json TEXT NOT NULL DEFAULT '{}'
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS idx_transfer_rooms_token_hash ON transfer_rooms(token_hash);
      CREATE INDEX IF NOT EXISTS idx_transfer_rooms_expires ON transfer_rooms(expires_at_ms);

      CREATE TABLE IF NOT EXISTS transfer_items (
        item_id TEXT PRIMARY KEY,
        room_id TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'file',
        sender_device_id TEXT NOT NULL DEFAULT '',
        sender_name TEXT NOT NULL DEFAULT '',
        text_content TEXT NOT NULL DEFAULT '',
        file_name TEXT NOT NULL DEFAULT '',
        file_size INTEGER NOT NULL DEFAULT 0,
        mime TEXT NOT NULL DEFAULT '',
        sha256 TEXT NOT NULL DEFAULT '',
        source_mode TEXT NOT NULL DEFAULT 'local_ref',
        source_path TEXT NOT NULL DEFAULT '',
        source_peer_id TEXT NOT NULL DEFAULT '',
        source_item_id TEXT NOT NULL DEFAULT '',
        saved_path TEXT NOT NULL DEFAULT '',
        receive_status TEXT NOT NULL DEFAULT 'ready',
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS idx_transfer_items_room_created ON transfer_items(room_id, created_at_ms);
      CREATE INDEX IF NOT EXISTS idx_transfer_items_expires ON transfer_items(expires_at_ms);

      CREATE TABLE IF NOT EXISTS transfer_jobs (
        job_id TEXT PRIMARY KEY,
        direction TEXT NOT NULL DEFAULT 'pull',
        peer_device_id TEXT NOT NULL DEFAULT '',
        room_id TEXT NOT NULL DEFAULT '',
        item_id TEXT NOT NULL DEFAULT '',
        file_name TEXT NOT NULL DEFAULT '',
        source_path TEXT NOT NULL DEFAULT '',
        target_path TEXT NOT NULL DEFAULT '',
        total_bytes INTEGER NOT NULL DEFAULT 0,
        transferred_bytes INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'queued',
        transport TEXT NOT NULL DEFAULT '',
        speed_bps INTEGER NOT NULL DEFAULT 0,
        sha256 TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS idx_transfer_jobs_updated ON transfer_jobs(updated_at_ms);
    `);

    const savedSettings = db.prepare("SELECT value FROM ui_meta WHERE key = 'transfer_settings'").get();
    if (!receiveDir && savedSettings?.value) {
      try {
        const parsed = JSON.parse(savedSettings.value);
        if (parsed && typeof parsed.receiveDir === "string" && parsed.receiveDir.trim()) {
          configuredReceiveDir = path.resolve(parsed.receiveDir.trim());
        }
      } catch {}
    }

    tokenToRoomId.clear();
    const roomRows = db.prepare("SELECT * FROM transfer_rooms").all();
    for (const r of roomRows) {
      const room = {
        roomId: r.room_id,
        kind: r.kind,
        title: r.title,
        tokenHash: r.token_hash,
        token: r.token,
        createdAtMs: Number(r.created_at_ms) || 0,
        expiresAtMs: r.expires_at_ms === null ? null : Number(r.expires_at_ms),
        maxBytes: Number(r.max_bytes) || maxDropRoomBytes,
        revokedAtMs: r.revoked_at_ms === null ? null : Number(r.revoked_at_ms),
        settings: safeJsonObj(r.settings_json),
      };
      roomsMem.set(room.roomId, room);
    }
    for (const room of roomsMem.values()) {
      if (room.tokenHash && !room.revokedAtMs) {
        tokenToRoomId.set(room.tokenHash, room.roomId);
      }
    }

    const itemRows = db.prepare("SELECT * FROM transfer_items ORDER BY created_at_ms ASC").all();
    for (const r of itemRows) {
      itemsMem.set(r.item_id, {
        itemId: r.item_id,
        roomId: r.room_id,
        kind: r.kind,
        senderDeviceId: r.sender_device_id,
        senderName: r.sender_name,
        textContent: r.text_content,
        fileName: r.file_name,
        fileSize: Number(r.file_size) || 0,
        mime: r.mime,
        sha256: r.sha256,
        sourceMode: r.source_mode,
        sourcePath: r.source_path,
        sourcePeerId: r.source_peer_id,
        sourceItemId: r.source_item_id || "",
        savedPath: r.saved_path,
        receiveStatus: r.receive_status,
        createdAtMs: Number(r.created_at_ms) || 0,
        expiresAtMs: r.expires_at_ms === null ? null : Number(r.expires_at_ms),
      });
    }

    const jobRows = db.prepare("SELECT * FROM transfer_jobs ORDER BY updated_at_ms DESC LIMIT 200").all();
    for (const r of jobRows) {
      const status = ["running", "queued"].includes(r.status) ? "paused" : r.status;
      jobsMem.set(r.job_id, {
        jobId: r.job_id,
        direction: r.direction,
        peerDeviceId: r.peer_device_id,
        roomId: r.room_id,
        itemId: r.item_id,
        fileName: r.file_name,
        sourcePath: r.source_path,
        targetPath: r.target_path,
        totalBytes: Number(r.total_bytes) || 0,
        transferredBytes: Number(r.transferred_bytes) || 0,
        status,
        transport: r.transport,
        speedBps: 0,
        sha256: r.sha256,
        error: r.error,
        createdAtMs: Number(r.created_at_ms) || 0,
        updatedAtMs: Number(r.updated_at_ms) || 0,
      });
    }
  }

  function safeJsonObj(raw) {
    try {
      const parsed = JSON.parse(String(raw || "{}"));
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  function persistRoom(room) {
    if (!hasDb()) return;
    try {
      dbHandle.getDb().prepare(`
        INSERT INTO transfer_rooms (
          room_id, kind, title, token_hash, token, created_at_ms, expires_at_ms, max_bytes, revoked_at_ms, settings_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(room_id) DO UPDATE SET
          kind=excluded.kind,
          title=excluded.title,
          token_hash=excluded.token_hash,
          token=excluded.token,
          expires_at_ms=excluded.expires_at_ms,
          max_bytes=excluded.max_bytes,
          revoked_at_ms=excluded.revoked_at_ms,
          settings_json=excluded.settings_json
      `).run(
        room.roomId,
        room.kind,
        room.title,
        room.tokenHash,
        room.token,
        room.createdAtMs,
        room.expiresAtMs,
        room.maxBytes,
        room.revokedAtMs,
        JSON.stringify(room.settings || {})
      );
    } catch {}
  }

  function persistItem(item) {
    if (!hasDb()) return;
    try {
      dbHandle.getDb().prepare(`
        INSERT INTO transfer_items (
          item_id, room_id, kind, sender_device_id, sender_name, text_content,
          file_name, file_size, mime, sha256, source_mode, source_path,
          source_peer_id, source_item_id, saved_path, receive_status, created_at_ms, expires_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(item_id) DO UPDATE SET
          text_content=excluded.text_content,
          sha256=excluded.sha256,
          saved_path=excluded.saved_path,
          receive_status=excluded.receive_status,
          file_size=excluded.file_size,
          expires_at_ms=excluded.expires_at_ms
      `).run(
        item.itemId,
        item.roomId,
        item.kind,
        item.senderDeviceId,
        item.senderName,
        item.textContent,
        item.fileName,
        item.fileSize,
        item.mime,
        item.sha256,
        item.sourceMode,
        item.sourcePath,
        item.sourcePeerId,
        item.sourceItemId || "",
        item.savedPath,
        item.receiveStatus,
        item.createdAtMs,
        item.expiresAtMs
      );
    } catch {}
  }

  function persistJob(job) {
    if (!hasDb()) return;
    try {
      dbHandle.getDb().prepare(`
        INSERT INTO transfer_jobs (
          job_id, direction, peer_device_id, room_id, item_id, file_name,
          source_path, target_path, total_bytes, transferred_bytes, status,
          transport, speed_bps, sha256, error, created_at_ms, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(job_id) DO UPDATE SET
          transferred_bytes=excluded.transferred_bytes,
          status=excluded.status,
          transport=excluded.transport,
          speed_bps=excluded.speed_bps,
          sha256=excluded.sha256,
          error=excluded.error,
          target_path=excluded.target_path,
          updated_at_ms=excluded.updated_at_ms
      `).run(
        job.jobId,
        job.direction,
        job.peerDeviceId,
        job.roomId,
        job.itemId,
        job.fileName,
        job.sourcePath,
        job.targetPath,
        job.totalBytes,
        job.transferredBytes,
        job.status,
        job.transport,
        Math.max(0, Math.round(Number(job.speedBps) || 0)),
        job.sha256,
        job.error,
        job.createdAtMs,
        job.updatedAtMs
      );
    } catch {}
  }

  function persistSettings() {
    if (!hasDb()) return;
    try {
      dbHandle.getDb()
        .prepare("INSERT OR REPLACE INTO ui_meta (key, value) VALUES ('transfer_settings', ?)")
        .run(JSON.stringify({ receiveDir: configuredReceiveDir }));
    } catch {}
  }

  function ensurePersonalRoom() {
    const existing = roomsMem.get(PERSONAL_TRANSFER_ROOM_ID);
    if (existing && !existing.revokedAtMs) {
      if (!existing.tokenHash) {
        const tok = generateDropToken();
        existing.token = tok;
        existing.tokenHash = hashDropToken(tok);
        tokenToRoomId.set(existing.tokenHash, existing.roomId);
        persistRoom(existing);
      }
      return existing;
    }
    const nowMs = now();
    const tok = generateDropToken();
    const room = {
      roomId: PERSONAL_TRANSFER_ROOM_ID,
      kind: "personal",
      title: "",
      token: tok,
      tokenHash: hashDropToken(tok),
      createdAtMs: nowMs,
      expiresAtMs: null,
      maxBytes: maxDropRoomBytes,
      revokedAtMs: null,
      settings: { personalQrEnabled: true },
    };
    roomsMem.set(room.roomId, room);
    tokenToRoomId.set(room.tokenHash, room.roomId);
    persistRoom(room);
    return room;
  }

  function runDbTransaction(fn) {
    if (!hasDb()) return;
    const db = dbHandle.getDb();
    db.exec("BEGIN IMMEDIATE");
    try {
      fn(db);
      db.exec("COMMIT");
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {}
      throw err;
    }
  }

  async function cleanupOrphanStagingParts() {
    const dir = stagingDir();
    let names = [];
    try {
      names = await readdir(dir);
    } catch {
      return 0;
    }
    let removed = 0;
    for (const name of names) {
      if (!name.endsWith(".part")) continue;
      const uploadId = name.slice(0, -".part".length);
      if (uploadsMem.has(uploadId)) continue;
      await rm(path.join(dir, name), { force: true }).catch(() => {});
      removed += 1;
    }
    return removed;
  }

  try {
    initDbSchema();
  } catch {
    // Fall back cleanly to in-memory store if DB is unavailable
  }
  ensurePersonalRoom();
  void cleanupOrphanStagingParts();

  function isRoomActive(room, nowMs = now()) {
    if (!room) return false;
    if (room.revokedAtMs) return false;
    if (room.expiresAtMs !== null && Number.isFinite(room.expiresAtMs) && room.expiresAtMs <= nowMs) {
      return false;
    }
    return true;
  }

  function abortUploadsForRoom(roomId) {
    const ids = [];
    for (const [uploadId, u] of uploadsMem.entries()) {
      if (u.roomId === roomId) ids.push(uploadId);
    }
    for (const id of ids) {
      void abortUpload(id);
    }
    return ids.length;
  }

  function abortDropUploads() {
    const ids = [];
    for (const [uploadId, u] of uploadsMem.entries()) {
      const room = roomsMem.get(u.roomId);
      if (u.isPublicDrop || room?.kind === "drop") {
        ids.push(uploadId);
      }
    }
    for (const id of ids) {
      void abortUpload(id);
    }
    return ids.length;
  }

  function pruneExpired(nowMs = now()) {
    let removedRooms = 0;
    let removedItems = 0;
    for (const [roomId, room] of Array.from(roomsMem.entries())) {
      if (roomId === PERSONAL_TRANSFER_ROOM_ID) continue;
      if (!isRoomActive(room, nowMs)) {
        abortUploadsForRoom(roomId);
        if (room.tokenHash) tokenToRoomId.delete(room.tokenHash);
        roomsMem.delete(roomId);
        removedRooms += 1;
        for (const [itemId, item] of Array.from(itemsMem.entries())) {
          if (item.roomId === roomId) {
            itemsMem.delete(itemId);
            removedItems += 1;
          }
        }
        if (hasDb()) {
          try {
            runDbTransaction((db) => {
              db.prepare("DELETE FROM transfer_items WHERE room_id = ?").run(roomId);
              db.prepare("DELETE FROM transfer_rooms WHERE room_id = ?").run(roomId);
            });
          } catch {}
        }
        emit({ type: "transfer_rooms_updated", roomId, reason: "expired" });
      }
    }
    for (const [itemId, item] of Array.from(itemsMem.entries())) {
      if (item.expiresAtMs !== null && Number.isFinite(item.expiresAtMs) && item.expiresAtMs <= nowMs) {
        itemsMem.delete(itemId);
        removedItems += 1;
        if (hasDb()) {
          try {
            dbHandle.getDb().prepare("DELETE FROM transfer_items WHERE item_id = ?").run(itemId);
          } catch {}
        }
      }
    }
    for (const [uploadId, u] of Array.from(uploadsMem.entries())) {
      if (u.expiresAtMs <= nowMs) {
        void abortUpload(uploadId);
      }
    }
    for (const [key, b] of Array.from(rateBuckets.entries())) {
      if (b.resetAt <= nowMs) rateBuckets.delete(key);
    }
    return { removedRooms, removedItems };
  }

  const pruneTimer = setInterval(() => {
    pruneExpired();
  }, 60_000);
  pruneTimer.unref?.();

  function checkRateLimit(bucketKey, limit = 60, windowMs = 60_000) {
    const nowMs = now();
    let entry = rateBuckets.get(bucketKey);
    if (!entry || entry.resetAt <= nowMs) {
      if (rateBuckets.size >= MAX_RATE_BUCKETS) {
        for (const [k, b] of Array.from(rateBuckets.entries())) {
          if (b.resetAt <= nowMs) rateBuckets.delete(k);
        }
        if (rateBuckets.size >= MAX_RATE_BUCKETS) {
          const oldestKey = rateBuckets.keys().next().value;
          if (oldestKey !== undefined) rateBuckets.delete(oldestKey);
        }
      }
      entry = { count: 0, resetAt: nowMs + windowMs };
      rateBuckets.set(bucketKey, entry);
    }
    entry.count += 1;
    return entry.count <= limit;
  }

  function serializeRoomForOwner(room, { includeSecrets = true } = {}) {
    if (!room) return null;
    let itemCount = 0;
    let totalBytes = 0;
    let lastActivityMs = room.createdAtMs;
    let lastPreview = "";
    for (const item of itemsMem.values()) {
      if (item.roomId !== room.roomId) continue;
      itemCount += 1;
      totalBytes += Number(item.fileSize) || 0;
      if (item.createdAtMs >= lastActivityMs) {
        lastActivityMs = item.createdAtMs;
        lastPreview = item.kind === "text" ? item.textContent.slice(0, 60) : item.fileName;
      }
    }
    const base = {
      roomId: room.roomId,
      kind: room.kind,
      title: room.title,
      createdAtMs: room.createdAtMs,
      expiresAtMs: room.expiresAtMs,
      remainingMs: room.expiresAtMs ? Math.max(0, room.expiresAtMs - now()) : null,
      maxBytes: room.maxBytes,
      revoked: Boolean(room.revokedAtMs),
      itemCount,
      totalBytes,
      lastActivityMs,
      lastPreview,
    };
    if (includeSecrets) {
      base.token = room.token;
    }
    return base;
  }

  function serializeRoomForDrop(room) {
    if (!room) return null;
    return {
      roomId: room.roomId,
      kind: room.kind,
      title: room.title,
      createdAtMs: room.createdAtMs,
      expiresAtMs: room.expiresAtMs,
      remainingMs: room.expiresAtMs ? Math.max(0, room.expiresAtMs - now()) : null,
      maxFileBytes: maxDropFileBytes,
      maxRoomBytes: room.maxBytes,
    };
  }

  function serializeItemForOwner(item, { redactPaths = false } = {}) {
    return {
      itemId: item.itemId,
      roomId: item.roomId,
      kind: item.kind,
      senderDeviceId: item.senderDeviceId,
      senderName: item.senderName,
      textContent: item.textContent,
      fileName: item.fileName,
      fileSize: item.fileSize,
      mime: item.mime,
      sha256: item.sha256,
      sourceMode: item.sourceMode,
      sourcePeerId: item.sourcePeerId,
      sourceItemId: item.sourceItemId || "",
      hasLocalFile: Boolean(item.savedPath || (item.sourceMode !== "peer_ref" && item.sourcePath)),
      savedPath: redactPaths ? "" : item.savedPath || "",
      receiveStatus: item.receiveStatus,
      isImage: item.kind === "image" || isPreviewableRasterImageMime(item.mime, item.fileName),
      createdAtMs: item.createdAtMs,
      expiresAtMs: item.expiresAtMs,
    };
  }

  // Strictly omit sourcePath, savedPath, senderDeviceId, and sourcePeerId for public /drop/ clients.
  function serializeItemForDrop(item) {
    return {
      itemId: item.itemId,
      kind: item.kind,
      senderName: item.senderName || "Host",
      textContent: item.textContent,
      fileName: item.fileName,
      fileSize: item.fileSize,
      mime: item.mime,
      sha256: item.sha256,
      isImage: item.kind === "image" || isPreviewableRasterImageMime(item.mime, item.fileName),
      downloadable: item.kind !== "text" && item.sourceMode !== "peer_ref",
      createdAtMs: item.createdAtMs,
    };
  }

  function serializeJob(job, { redactPaths = false } = {}) {
    return {
      jobId: job.jobId,
      direction: job.direction,
      peerDeviceId: job.peerDeviceId,
      roomId: job.roomId,
      itemId: job.itemId,
      fileName: job.fileName,
      totalBytes: job.totalBytes,
      transferredBytes: job.transferredBytes,
      status: job.status,
      transport: job.transport,
      speedBps: job.speedBps,
      sha256: job.sha256,
      error: job.error,
      targetPath: redactPaths ? "" : job.targetPath,
      createdAtMs: job.createdAtMs,
      updatedAtMs: job.updatedAtMs,
    };
  }

  function listRooms({ includeSecrets = true, personalOnly = false } = {}) {
    pruneExpired();
    ensurePersonalRoom();
    const out = [];
    for (const room of roomsMem.values()) {
      if (!isRoomActive(room)) continue;
      if (personalOnly && room.kind !== "personal") continue;
      out.push(serializeRoomForOwner(room, { includeSecrets }));
    }
    out.sort((a, b) => {
      if (a.kind === "personal" && b.kind !== "personal") return -1;
      if (b.kind === "personal" && a.kind !== "personal") return 1;
      return (b.lastActivityMs || b.createdAtMs) - (a.lastActivityMs || a.createdAtMs);
    });
    return out;
  }

  function getRoom(roomId) {
    pruneExpired();
    if (roomId === PERSONAL_TRANSFER_ROOM_ID) return ensurePersonalRoom();
    const room = roomsMem.get(String(roomId || ""));
    return isRoomActive(room) ? room : null;
  }

  function resolveRoomByToken(token) {
    pruneExpired();
    const raw = String(token || "").trim();
    if (!isValidDropToken(raw)) return null;
    const targetHash = hashDropToken(raw);
    for (const [hashKey, roomId] of tokenToRoomId.entries()) {
      if (safeEqualStr(hashKey, targetHash)) {
        const room = roomsMem.get(roomId);
        if (!isRoomActive(room)) return null;
        if (room.kind === "personal" && room.settings?.personalQrEnabled === false) {
          return null;
        }
        return room;
      }
    }
    return null;
  }

  function rotatePersonalToken() {
    const room = ensurePersonalRoom();
    if (room.tokenHash) tokenToRoomId.delete(room.tokenHash);
    const tok = generateDropToken();
    room.token = tok;
    room.tokenHash = hashDropToken(tok);
    tokenToRoomId.set(room.tokenHash, room.roomId);
    persistRoom(room);
    emit({ type: "transfer_rooms_updated", roomId: room.roomId, reason: "token_rotated" });
    return serializeRoomForOwner(room);
  }

  function createDropRoom({ ttlKey = "1h", ttlMinutes = null, title = "", maxBytes = maxDropRoomBytes } = {}) {
    pruneExpired();
    const activeDropCount = Array.from(roomsMem.values()).filter(
      (r) => r.kind === "drop" && isRoomActive(r)
    ).length;
    if (activeDropCount >= maxDropRooms) {
      const err = new Error(`Maximum active drop rooms (${maxDropRooms}) reached.`);
      err.statusCode = 429;
      throw err;
    }
    const mins = normalizeFileShareTtlMinutes({ ttlKey, ttlMinutes });
    const nowMs = now();
    const roomId = makeOpaqueId("dr");
    const tok = generateDropToken();
    const room = {
      roomId,
      kind: "drop",
      title: String(title || "").trim().slice(0, 80) || `Drop #${roomId.slice(-4).toUpperCase()}`,
      token: tok,
      tokenHash: hashDropToken(tok),
      createdAtMs: nowMs,
      expiresAtMs: nowMs + mins * 60_000,
      maxBytes: Math.max(1024 * 1024, Math.min(maxDropRoomBytes, Number(maxBytes) || maxDropRoomBytes)),
      revokedAtMs: null,
      settings: {},
    };
    roomsMem.set(roomId, room);
    tokenToRoomId.set(room.tokenHash, roomId);
    persistRoom(room);
    emit({ type: "transfer_rooms_updated", roomId });
    return serializeRoomForOwner(room);
  }

  function extendDropRoom(roomId, { ttlKey = "1h", ttlMinutes = null } = {}) {
    const room = getRoom(roomId);
    if (!room || room.kind !== "drop") return null;
    const addMins = normalizeFileShareTtlMinutes({ ttlKey, ttlMinutes });
    const base = Math.max(now(), room.expiresAtMs || now());
    room.expiresAtMs = base + addMins * 60_000;
    persistRoom(room);
    emit({ type: "transfer_rooms_updated", roomId: room.roomId });
    return serializeRoomForOwner(room);
  }

  function revokeDropRoom(roomId) {
    const room = roomsMem.get(String(roomId || ""));
    if (!room || room.kind !== "drop") return false;
    abortUploadsForRoom(room.roomId);
    room.revokedAtMs = now();
    if (room.tokenHash) tokenToRoomId.delete(room.tokenHash);
    roomsMem.delete(room.roomId);
    for (const [itemId, item] of Array.from(itemsMem.entries())) {
      if (item.roomId === room.roomId) itemsMem.delete(itemId);
    }
    if (hasDb()) {
      try {
        runDbTransaction((db) => {
          db.prepare("DELETE FROM transfer_items WHERE room_id = ?").run(room.roomId);
          db.prepare("DELETE FROM transfer_rooms WHERE room_id = ?").run(room.roomId);
        });
      } catch {}
    }
    emit({ type: "transfer_rooms_updated", roomId: room.roomId, reason: "revoked" });
    return true;
  }

  function getRoomBytes(roomId) {
    let total = 0;
    for (const item of itemsMem.values()) {
      if (item.roomId === roomId) total += Number(item.fileSize) || 0;
    }
    return total;
  }

  function getRoomInFlightBytes(roomId, excludeUploadId = "") {
    let total = 0;
    for (const u of uploadsMem.values()) {
      if (u.roomId !== roomId || u.aborted || u.uploadId === excludeUploadId) continue;
      total += Math.max(Number(u.declaredSize) || 0, Number(u.receivedBytes) || 0);
    }
    return total;
  }

  function trimRoomItems(roomId) {
    const list = [];
    for (const item of itemsMem.values()) {
      if (item.roomId === roomId) list.push(item);
    }
    if (list.length <= maxRoomItems) return;
    list.sort((a, b) => a.createdAtMs - b.createdAtMs);
    const dropCount = list.length - maxRoomItems;
    for (let i = 0; i < dropCount; i += 1) {
      const victim = list[i];
      itemsMem.delete(victim.itemId);
      if (hasDb()) {
        try {
          dbHandle.getDb().prepare("DELETE FROM transfer_items WHERE item_id = ?").run(victim.itemId);
        } catch {}
      }
    }
  }

  function listItems(roomId, { forDrop = false, redactPaths = false, limit = 200 } = {}) {
    pruneExpired();
    const room = getRoom(roomId);
    if (!room) return [];
    const maxN = Math.max(1, Math.min(500, Number(limit) || 200));
    const items = [];
    for (const item of itemsMem.values()) {
      if (item.roomId === room.roomId) items.push(item);
    }
    items.sort((a, b) => a.createdAtMs - b.createdAtMs);
    const sliced = items.slice(-maxN);
    return sliced.map((it) =>
      forDrop ? serializeItemForDrop(it) : serializeItemForOwner(it, { redactPaths })
    );
  }

  function getItem(itemId) {
    pruneExpired();
    const item = itemsMem.get(String(itemId || ""));
    if (!item) return null;
    if (!getRoom(item.roomId)) return null;
    return item;
  }

  function addTextItem(roomId, text, { senderDeviceId = "", senderName = "", itemId = "", createdAtMs = 0 } = {}) {
    const room = getRoom(roomId);
    if (!room) {
      const err = new Error("Transfer room not found or expired.");
      err.statusCode = 404;
      throw err;
    }
    const content = String(text ?? "").trim();
    if (!content) {
      const err = new Error("Text content is required.");
      err.statusCode = 400;
      throw err;
    }
    if (Buffer.byteLength(content, "utf8") > DEFAULT_TEXT_MAX_BYTES) {
      const err = new Error("Text message exceeds size limit.");
      err.statusCode = 413;
      throw err;
    }
    const id = itemId && /^tr_[A-Za-z0-9_-]{8,64}$/.test(itemId) ? itemId : makeOpaqueId("tr");
    const existing = itemsMem.get(id);
    if (existing) return existing;

    const item = {
      itemId: id,
      roomId: room.roomId,
      kind: "text",
      senderDeviceId: String(senderDeviceId || ""),
      senderName: String(senderName || config?.state?.serverName || "LocalMCP").slice(0, 80),
      textContent: content,
      fileName: "",
      fileSize: 0,
      mime: "text/plain; charset=utf-8",
      sha256: "",
      sourceMode: "text",
      sourcePath: "",
      sourcePeerId: "",
      sourceItemId: "",
      savedPath: "",
      receiveStatus: "received",
      createdAtMs: createdAtMs > 0 ? createdAtMs : now(),
      expiresAtMs: room.expiresAtMs,
    };
    itemsMem.set(id, item);
    persistItem(item);
    trimRoomItems(room.roomId);
    emit({ type: "transfer_item_added", roomId: room.roomId, item: serializeItemForOwner(item) });
    return item;
  }

  /**
   * Zero-copy host file registration: validate realpath + sensitive path guard,
   * never copy the file, and never expose sourcePath to external /drop/ clients.
   */
  async function assertSafeLocalReadableFile(rawPath) {
    if (typeof rawPath !== "string" || !rawPath.trim()) {
      const err = new Error("File path is required.");
      err.statusCode = 400;
      throw err;
    }
    if (isUnsafeWindowsPathSyntax(rawPath)) {
      const err = new Error("Invalid path syntax.");
      err.statusCode = 400;
      throw err;
    }
    const abs = path.resolve(rawPath.trim());
    if (isTransferSensitivePath(abs)) {
      const err = new Error("Sensitive path blocked by sensitive path guard.");
      err.statusCode = 403;
      throw err;
    }
    const real = stripWindowsVerbatimPrefix(await realpath(abs));
    if (isTransferSensitivePath(real)) {
      const err = new Error("Sensitive path blocked by sensitive path guard.");
      err.statusCode = 403;
      throw err;
    }
    const st = await stat(real);
    if (!st.isFile()) {
      const err = new Error("Only regular files can be sent.");
      err.statusCode = 400;
      throw err;
    }
    return { realPath: real, stat: st };
  }

  async function registerLocalFiles(roomId, filePaths = [], { senderDeviceId = "", senderName = "" } = {}) {
    const room = getRoom(roomId);
    if (!room) {
      const err = new Error("Transfer room not found or expired.");
      err.statusCode = 404;
      throw err;
    }
    const list = Array.isArray(filePaths) ? filePaths.filter((p) => typeof p === "string" && p.trim()) : [];
    if (list.length === 0) {
      const err = new Error("At least one file path is required.");
      err.statusCode = 400;
      throw err;
    }
    if (list.length > 50) {
      const err = new Error("Too many files in one batch (max 50).");
      err.statusCode = 400;
      throw err;
    }
    const created = [];
    for (const rawPath of list) {
      const { realPath, stat: st } = await assertSafeLocalReadableFile(rawPath);
      const fileName = sanitizeDropFilename(path.basename(realPath));
      const mime = guessTransferMime(realPath);
      const isImg = isPreviewableRasterImageMime(mime, fileName);
      const item = {
        itemId: makeOpaqueId("tr"),
        roomId: room.roomId,
        kind: isImg ? "image" : "file",
        senderDeviceId: String(senderDeviceId || ""),
        senderName: String(senderName || config?.state?.serverName || "LocalMCP").slice(0, 80),
        textContent: "",
        fileName,
        fileSize: st.size,
        mime,
        sha256: "",
        sourceMode: "local_ref",
        sourcePath: realPath,
        sourcePeerId: "",
        sourceItemId: "",
        savedPath: "",
        receiveStatus: "sent",
        createdAtMs: now(),
        expiresAtMs: room.expiresAtMs,
      };
      itemsMem.set(item.itemId, item);
      persistItem(item);
      created.push(item);
      emit({ type: "transfer_item_added", roomId: room.roomId, item: serializeItemForOwner(item) });
    }
    trimRoomItems(room.roomId);
    return created;
  }

  function registerPeerAnnouncedItem(payload = {}, { fromPeerId = "", fromAlias = "" } = {}) {
    const room = ensurePersonalRoom();
    const rawSourceItemId = String(payload.itemId || "").trim();
    const dedupKey = `pr_${hashDropToken(`${fromPeerId}:${rawSourceItemId}`).slice(0, 20)}`;
    if (itemsMem.has(dedupKey)) return itemsMem.get(dedupKey);

    const kind = payload.kind === "text" ? "text" : payload.kind === "image" ? "image" : "file";
    const item = {
      itemId: dedupKey,
      roomId: room.roomId,
      kind,
      senderDeviceId: String(fromPeerId || payload.senderDeviceId || ""),
      senderName: String(fromAlias || payload.senderName || fromPeerId || "Peer").slice(0, 80),
      textContent: kind === "text" ? String(payload.textContent || "").slice(0, DEFAULT_TEXT_MAX_BYTES) : "",
      fileName: kind === "text" ? "" : sanitizeDropFilename(payload.fileName || "file"),
      fileSize: kind === "text" ? 0 : Math.max(0, Number(payload.fileSize) || 0),
      mime: kind === "text" ? "text/plain; charset=utf-8" : sanitizeTransferMime(payload.mime || "", payload.fileName || ""),
      sha256: String(payload.sha256 || "").toLowerCase(),
      sourceMode: kind === "text" ? "text" : "peer_ref",
      sourcePath: "",
      sourcePeerId: String(fromPeerId || ""),
      sourceItemId: rawSourceItemId,
      savedPath: "",
      receiveStatus: kind === "text" ? "received" : "ready",
      createdAtMs: Number(payload.createdAtMs) > 0 ? Number(payload.createdAtMs) : now(),
      expiresAtMs: null,
    };
    itemsMem.set(item.itemId, item);
    persistItem(item);
    trimRoomItems(room.roomId);
    emit({ type: "transfer_item_added", roomId: room.roomId, item: serializeItemForOwner(item) });
    return item;
  }

  /**
   * Re-verify realpath and sensitive path guard on EVERY read stream open.
   */
  async function openItemReadStream(itemId, { roomId = "", rangeHeader = "", startOffset = null, skipStream = false } = {}) {
    const item = getItem(itemId);
    if (!item || item.kind === "text") {
      const err = new Error("Transfer file item not found or expired.");
      err.statusCode = 404;
      throw err;
    }
    if (roomId && item.roomId !== roomId) {
      const err = new Error("Transfer file item not found in this room.");
      err.statusCode = 404;
      throw err;
    }
    const candidatePath = item.savedPath || item.sourcePath;
    if (!candidatePath) {
      const err = new Error("File is stored on a remote peer and has not been received locally yet.");
      err.statusCode = 409;
      err.code = "REMOTE_FILE_NOT_RECEIVED";
      throw err;
    }
    if (isUnsafeWindowsPathSyntax(candidatePath)) {
      const err = new Error("Invalid file path syntax.");
      err.statusCode = 400;
      throw err;
    }
    const currentReal = stripWindowsVerbatimPrefix(await realpath(candidatePath));
    const expectedReal = stripWindowsVerbatimPrefix(candidatePath);
    if (currentReal.toLowerCase() !== expectedReal.toLowerCase() && process.platform === "win32") {
      const err = new Error("Source file symlink target changed.");
      err.statusCode = 403;
      throw err;
    }
    if (currentReal !== expectedReal && process.platform !== "win32") {
      const err = new Error("Source file symlink target changed.");
      err.statusCode = 403;
      throw err;
    }
    if (isTransferSensitivePath(currentReal)) {
      const err = new Error("Sensitive path blocked by sensitive path guard.");
      err.statusCode = 403;
      throw err;
    }
    const st = await stat(currentReal);
    if (!st.isFile()) {
      const err = new Error("Source target is no longer a regular file.");
      err.statusCode = 404;
      throw err;
    }
    item.fileSize = st.size;

    let range = { kind: "none" };
    if (typeof startOffset === "number" && Number.isFinite(startOffset) && startOffset > 0) {
      if (startOffset >= st.size) {
        range = { kind: "unsatisfiable" };
      } else {
        range = { kind: "range", start: Math.floor(startOffset), end: st.size - 1 };
      }
    } else if (rangeHeader) {
      range = parseByteRange(rangeHeader, st.size);
    }

    if (range.kind === "unsatisfiable") {
      return { item, filePath: currentReal, totalSize: st.size, range, stream: null };
    }
    const start = range.kind === "range" ? range.start : 0;
    const end = range.kind === "range" ? range.end : Math.max(0, st.size - 1);
    const stream =
      skipStream || st.size === 0
        ? null
        : createReadStream(currentReal, { start, end, highWaterMark: TRANSFER_CHUNK_BYTES });
    return {
      item,
      filePath: currentReal,
      totalSize: st.size,
      range,
      start,
      end,
      contentLength: st.size === 0 ? 0 : end - start + 1,
      contentDisposition: buildFileContentDisposition(item.fileName, false),
      stream,
    };
  }

  async function ensureItemSha256(itemId) {
    const item = getItem(itemId);
    if (!item || item.kind === "text") return "";
    if (item.sha256) return item.sha256;
    const target = item.savedPath || item.sourcePath;
    if (!target) return "";
    const digest = await computeFileSha256(target);
    item.sha256 = digest;
    persistItem(item);
    return digest;
  }

  async function initUpload(
    roomId,
    {
      fileName = "file",
      size = 0,
      mime = "",
      senderDeviceId = "",
      senderName = "",
      sha256 = "",
      clientIp = "",
      isPublicDrop = false,
    } = {}
  ) {
    pruneExpired();
    const room = getRoom(roomId);
    if (!room) {
      const err = new Error("Transfer room not found or expired.");
      err.statusCode = 404;
      throw err;
    }
    const declaredSize = Math.max(0, Math.floor(Number(size) || 0));
    if (declaredSize > maxDropFileBytes) {
      const err = new Error("File exceeds single-file upload limit.");
      err.statusCode = 413;
      throw err;
    }
    if (getRoomBytes(room.roomId) + getRoomInFlightBytes(room.roomId) + declaredSize > room.maxBytes) {
      const err = new Error("Room storage limit exceeded.");
      err.statusCode = 413;
      throw err;
    }
    if (uploadsMem.size >= DEFAULT_MAX_UPLOAD_SESSIONS) {
      const err = new Error("Too many concurrent uploads.");
      err.statusCode = 429;
      throw err;
    }
    let roomActiveUploads = 0;
    let ipActiveUploads = 0;
    const cleanIp = String(clientIp || "").trim();
    for (const u of uploadsMem.values()) {
      if (u.aborted) continue;
      if (u.roomId === room.roomId) roomActiveUploads += 1;
      if (cleanIp && u.clientIp === cleanIp) ipActiveUploads += 1;
    }
    if (roomActiveUploads >= DEFAULT_MAX_UPLOADS_PER_ROOM) {
      const err = new Error("Too many concurrent uploads in this room.");
      err.statusCode = 429;
      throw err;
    }
    if (cleanIp && ipActiveUploads >= DEFAULT_MAX_UPLOADS_PER_IP) {
      const err = new Error("Too many concurrent uploads from this client.");
      err.statusCode = 429;
      throw err;
    }
    const safeName = sanitizeDropFilename(fileName);
    const incDir = stagingDir();
    await mkdir(incDir, { recursive: true });
    const uploadId = makeOpaqueId("up");
    const partPath = path.join(incDir, `${uploadId}.part`);
    const fh = await open(partPath, "w");
    await fh.close();

    const upload = {
      uploadId,
      roomId: room.roomId,
      fileName: safeName,
      declaredSize,
      receivedBytes: 0,
      mime: sanitizeTransferMime(mime, safeName),
      senderDeviceId: String(senderDeviceId || ""),
      senderName: String(senderName || "Guest").slice(0, 80),
      expectedSha256: String(sha256 || "").trim().toLowerCase(),
      clientIp: cleanIp,
      isPublicDrop: Boolean(isPublicDrop || room.kind === "drop"),
      aborted: false,
      completing: false,
      partPath,
      hash: createHash("sha256"),
      expiresAtMs: now() + DEFAULT_UPLOAD_TTL_MS,
      queue: Promise.resolve(),
    };
    uploadsMem.set(uploadId, upload);
    return {
      uploadId,
      fileName: safeName,
      chunkBytes: TRANSFER_CHUNK_BYTES,
      maxFileBytes: maxDropFileBytes,
    };
  }

  function writeUploadChunk(uploadId, chunkBuf, offset = null, { roomId = "" } = {}) {
    const upload = uploadsMem.get(String(uploadId || ""));
    if (!upload || (roomId && upload.roomId !== roomId) || upload.aborted) {
      const err = new Error("Upload session not found or expired.");
      err.statusCode = 404;
      return Promise.reject(err);
    }
    if (upload.completing) {
      const err = new Error("Upload session is already completing.");
      err.statusCode = 409;
      return Promise.reject(err);
    }
    const buf = Buffer.isBuffer(chunkBuf) ? chunkBuf : Buffer.from(chunkBuf || []);
    if (buf.length > 4 * 1024 * 1024) {
      const err = new Error("Chunk too large (max 4 MB).");
      err.statusCode = 413;
      return Promise.reject(err);
    }
    const run = upload.queue.catch(() => {}).then(async () => {
      if (upload.aborted || !uploadsMem.has(upload.uploadId)) {
        const err = new Error("Upload session aborted or expired.");
        err.statusCode = 404;
        throw err;
      }
      const room = getRoom(upload.roomId);
      if (!room || !isRoomActive(room)) {
        const err = new Error("Transfer room expired or revoked.");
        err.statusCode = 404;
        throw err;
      }
      if (offset !== null && offset !== undefined) {
        const expected = upload.receivedBytes;
        const given = Math.floor(Number(offset));
        if (!Number.isFinite(given) || given !== expected) {
          const err = new Error(`Upload offset mismatch: expected ${expected}, got ${given}.`);
          err.statusCode = 409;
          err.expectedOffset = expected;
          throw err;
        }
      }
      const nextReceived = upload.receivedBytes + buf.length;
      if (nextReceived > maxDropFileBytes) {
        const err = new Error("Upload exceeded single-file size limit.");
        err.statusCode = 413;
        throw err;
      }
      if (nextReceived > upload.declaredSize) {
        const err = new Error("Upload exceeded declared file size.");
        err.statusCode = 413;
        throw err;
      }
      if (getRoomBytes(room.roomId) + getRoomInFlightBytes(room.roomId, upload.uploadId) + nextReceived > room.maxBytes) {
        const err = new Error("Room storage limit exceeded.");
        err.statusCode = 413;
        throw err;
      }
      const fh = await open(upload.partPath, "a");
      try {
        await fh.write(buf, 0, buf.length, null);
      } finally {
        await fh.close();
      }
      upload.hash.update(buf);
      upload.receivedBytes = nextReceived;
      upload.expiresAtMs = now() + DEFAULT_UPLOAD_TTL_MS;
      return { uploadId: upload.uploadId, receivedBytes: upload.receivedBytes };
    });
    upload.queue = run.catch(() => {});
    return run;
  }

  async function completeUpload(uploadId, { roomId = "", expectedSha256 = "" } = {}) {
    const upload = uploadsMem.get(String(uploadId || ""));
    if (!upload || (roomId && upload.roomId !== roomId) || upload.aborted) {
      const err = new Error("Upload session not found or expired.");
      err.statusCode = 404;
      throw err;
    }
    if (upload.completing) {
      const err = new Error("Upload is already finalizing.");
      err.statusCode = 409;
      err.code = "UPLOAD_ALREADY_COMPLETING";
      throw err;
    }
    upload.completing = true;
    await upload.queue.catch(() => {});
    if (upload.aborted || !uploadsMem.has(upload.uploadId)) {
      await rm(upload.partPath, { force: true }).catch(() => {});
      const err = new Error("Upload session aborted or expired.");
      err.statusCode = 404;
      throw err;
    }
    uploadsMem.delete(upload.uploadId);

    const room = getRoom(upload.roomId);
    if (!room || !isRoomActive(room)) {
      await rm(upload.partPath, { force: true }).catch(() => {});
      const err = new Error("Transfer room expired before upload completed.");
      err.statusCode = 404;
      throw err;
    }
    if (upload.receivedBytes !== upload.declaredSize) {
      await rm(upload.partPath, { force: true }).catch(() => {});
      const err = new Error(`Upload size mismatch: expected ${upload.declaredSize}, got ${upload.receivedBytes}.`);
      err.statusCode = 400;
      err.code = "UPLOAD_SIZE_MISMATCH";
      throw err;
    }
    if (getRoomBytes(room.roomId) + getRoomInFlightBytes(room.roomId, upload.uploadId) + upload.receivedBytes > room.maxBytes) {
      await rm(upload.partPath, { force: true }).catch(() => {});
      const err = new Error("Room storage limit exceeded.");
      err.statusCode = 413;
      throw err;
    }

    const actualSha = upload.hash.digest("hex");
    const wantSha = String(expectedSha256 || upload.expectedSha256 || "").trim().toLowerCase();
    if (wantSha && actualSha !== wantSha) {
      await rm(upload.partPath, { force: true }).catch(() => {});
      const err = new Error(`SHA-256 mismatch: expected ${wantSha.slice(0, 12)}, got ${actualSha.slice(0, 12)}.`);
      err.statusCode = 400;
      err.code = "SHA256_MISMATCH";
      throw err;
    }

    const targetDir = room.kind === "drop" ? path.join(configuredReceiveDir, "Drop") : configuredReceiveDir;
    const { targetPath, fileName } = await resolveUniqueTargetPath(targetDir, upload.fileName);
    await rename(upload.partPath, targetPath);
    const st = await stat(targetPath);
    const isImg = isPreviewableRasterImageMime(upload.mime, fileName);

    const item = {
      itemId: makeOpaqueId("tr"),
      roomId: room.roomId,
      kind: isImg ? "image" : "file",
      senderDeviceId: upload.senderDeviceId,
      senderName: upload.senderName,
      textContent: "",
      fileName,
      fileSize: st.size,
      mime: upload.mime,
      sha256: actualSha,
      sourceMode: "staged",
      sourcePath: targetPath,
      sourcePeerId: "",
      sourceItemId: "",
      savedPath: targetPath,
      receiveStatus: "received",
      createdAtMs: now(),
      expiresAtMs: room.expiresAtMs,
    };
    itemsMem.set(item.itemId, item);
    persistItem(item);
    trimRoomItems(room.roomId);
    emit({ type: "transfer_item_added", roomId: room.roomId, item: serializeItemForOwner(item) });
    return item;
  }

  async function abortUpload(uploadId) {
    const upload = uploadsMem.get(String(uploadId || ""));
    if (!upload) return false;
    upload.aborted = true;
    uploadsMem.delete(upload.uploadId);
    await upload.queue.catch(() => {});
    await rm(upload.partPath, { force: true }).catch(() => {});
    return true;
  }

  function markItemSaved(itemId, { savedPath, receiveStatus = "received", sha256 = "", fileSize = null } = {}) {
    const item = itemsMem.get(String(itemId || ""));
    if (!item) return null;
    if (savedPath !== undefined) item.savedPath = String(savedPath || "");
    if (receiveStatus) item.receiveStatus = String(receiveStatus);
    if (sha256) item.sha256 = String(sha256).toLowerCase();
    if (typeof fileSize === "number" && Number.isFinite(fileSize)) item.fileSize = Math.max(0, fileSize);
    persistItem(item);
    emit({ type: "transfer_item_updated", roomId: item.roomId, item: serializeItemForOwner(item) });
    return item;
  }

  function deleteItem(itemId, { roomId = "" } = {}) {
    const item = itemsMem.get(String(itemId || ""));
    if (!item) return false;
    if (roomId && item.roomId !== roomId) return false;
    itemsMem.delete(item.itemId);
    if (hasDb()) {
      try {
        dbHandle.getDb().prepare("DELETE FROM transfer_items WHERE item_id = ?").run(item.itemId);
      } catch {}
    }
    emit({ type: "transfer_item_deleted", roomId: item.roomId, itemId: item.itemId });
    return true;
  }

  function createJob(fields = {}) {
    const nowMs = now();
    const job = {
      jobId: makeOpaqueId("job"),
      direction: String(fields.direction || "pull"),
      peerDeviceId: String(fields.peerDeviceId || ""),
      roomId: String(fields.roomId || ""),
      itemId: String(fields.itemId || ""),
      fileName: sanitizeDropFilename(fields.fileName || "file"),
      sourcePath: String(fields.sourcePath || ""),
      destDir: String(fields.destDir || ""),
      targetPath: String(fields.targetPath || ""),
      totalBytes: Math.max(0, Number(fields.totalBytes) || 0),
      transferredBytes: Math.max(0, Number(fields.transferredBytes) || 0),
      status: String(fields.status || "queued"),
      transport: String(fields.transport || ""),
      speedBps: 0,
      sha256: String(fields.sha256 || ""),
      error: String(fields.error || ""),
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
    };
    if (jobsMem.size >= MAX_JOBS_MEM) {
      const finished = Array.from(jobsMem.values())
        .filter((j) => ["done", "error", "canceled"].includes(j.status))
        .sort((a, b) => a.updatedAtMs - b.updatedAtMs);
      for (const old of finished) {
        if (jobsMem.size < MAX_JOBS_MEM) break;
        jobsMem.delete(old.jobId);
      }
      if (jobsMem.size >= MAX_JOBS_MEM) {
        const oldestKey = jobsMem.keys().next().value;
        if (oldestKey !== undefined) jobsMem.delete(oldestKey);
      }
    }
    jobsMem.set(job.jobId, job);
    persistJob(job);
    emit({ type: "transfer_job_updated", job: serializeJob(job) });
    return job;
  }

  function updateJob(jobId, patch = {}, { silent = false } = {}) {
    const job = jobsMem.get(String(jobId || ""));
    if (!job) return null;
    Object.assign(job, patch, { updatedAtMs: now() });
    persistJob(job);
    if (!silent) {
      emit({ type: "transfer_job_updated", job: serializeJob(job) });
    }
    return job;
  }

  function getJob(jobId) {
    return jobsMem.get(String(jobId || "")) || null;
  }

  function listJobs({ redactPaths = false } = {}) {
    return Array.from(jobsMem.values())
      .sort((a, b) => b.updatedAtMs - a.updatedAtMs)
      .slice(0, 100)
      .map((j) => serializeJob(j, { redactPaths }));
  }

  function clearFinishedJobs() {
    let removed = 0;
    for (const [id, job] of Array.from(jobsMem.entries())) {
      if (["done", "error", "canceled"].includes(job.status)) {
        jobsMem.delete(id);
        removed += 1;
        if (hasDb()) {
          try {
            dbHandle.getDb().prepare("DELETE FROM transfer_jobs WHERE job_id = ?").run(id);
          } catch {}
        }
      }
    }
    if (removed > 0) emit({ type: "transfer_jobs_cleared", removed });
    return { removed };
  }

  function getReceiveDir() {
    return configuredReceiveDir;
  }

  async function setReceiveDir(nextDir) {
    const raw = String(nextDir || "").trim();
    if (isUnsafeWindowsPathSyntax(raw)) {
      const err = new Error("Invalid receive directory.");
      err.statusCode = 400;
      throw err;
    }
    const resolved = path.resolve(raw);
    if (isTransferSensitivePath(resolved, { forWrite: true })) {
      const err = new Error("Sensitive directory cannot be used as receive directory.");
      err.statusCode = 403;
      throw err;
    }
    const { ancestorReal, projectedReal } = await resolveExistingAncestorRealpath(resolved);
    if (
      isTransferSensitivePath(ancestorReal, { forWrite: true }) ||
      isTransferSensitivePath(projectedReal, { forWrite: true })
    ) {
      const err = new Error("Sensitive directory cannot be used as receive directory.");
      err.statusCode = 403;
      throw err;
    }
    await mkdir(resolved, { recursive: true });
    const finalReal = stripWindowsVerbatimPrefix(await realpath(resolved));
    const st = await stat(finalReal);
    if (!st.isDirectory()) {
      const err = new Error("Receive path is not a directory.");
      err.statusCode = 400;
      throw err;
    }
    if (isTransferSensitivePath(finalReal, { forWrite: true })) {
      const err = new Error("Sensitive directory cannot be used as receive directory.");
      err.statusCode = 403;
      throw err;
    }
    configuredReceiveDir = finalReal;
    persistSettings();
    void cleanupOrphanStagingParts();
    emit({ type: "transfer_settings_updated", receiveDir: configuredReceiveDir });
    return configuredReceiveDir;
  }

  function buildDropLanUrls(token) {
    const { host, port: rawPort, connectionMode } = config?.state || {};
    const port = Number(rawPort);
    if (connectionMode === "local" || !Number.isInteger(port) || port < 1 || port > 65535) return [];
    if (isLoopbackAddress(host)) return [];
    let snapshot;
    try {
      snapshot = typeof lanCandidatesProvider === "function"
        ? lanCandidatesProvider(port)
        : collectLocalNetworkCandidates({
            directPort: port,
            networkInterfacesFn: () => Object.fromEntries(
              Object.entries(os.networkInterfaces()).filter(([name]) => !isVirtualTunInterfaceName(name))
            ),
          });
    } catch {
      return [];
    }
    const candidates = Array.isArray(snapshot) ? snapshot : snapshot?.lanCandidates;
    if (!Array.isArray(candidates)) return [];
    const urls = new Set();
    for (const entry of candidates) {
      const { ip, kind } = entry || {};
      if (!isIPv4(ip) || !isPrivateOrLanIp(ip) || isLoopbackAddress(ip) || ip.startsWith("169.254.") ||
          isVirtualTunIpv4(ip) || kind === "virtual") continue;
      if (host && host !== "0.0.0.0" && host !== "::" && host !== ip) continue;
      urls.add(`http://${ip}:${port}/drop/${encodeURIComponent(token)}`);
    }
    return [...urls];
  }

  function buildDropLanApiBases(token) {
    return buildDropLanUrls(token).map((url) => url.replace("/drop/", "/api/drop/"));
  }

  function getSummary({ includeSecrets = true } = {}) {
    pruneExpired();
    const personal = serializeRoomForOwner(ensurePersonalRoom(), { includeSecrets });
    const unreadCount = listItems(PERSONAL_TRANSFER_ROOM_ID, { redactPaths: !includeSecrets }).filter(
      (it) => it.kind !== "text" && it.receiveStatus === "ready"
    ).length;
    return {
      receiveDir: includeSecrets ? configuredReceiveDir : "",
      personal,
      unreadCount,
      roomCount: includeSecrets ? listRooms().length : 1,
      activeJobs: listJobs().filter((j) => ["running", "queued"].includes(j.status)).length,
    };
  }

  function dispose() {
    clearInterval(pruneTimer);
    for (const u of uploadsMem.values()) {
      u.aborted = true;
      void rm(u.partPath, { force: true }).catch(() => {});
    }
    uploadsMem.clear();
  }

  function bindUiDb(nextDb) {
    if (!nextDb || nextDb === dbHandle || typeof nextDb.getDb !== "function") return;
    dbHandle = nextDb;
    try {
      const pendingPersonal = roomsMem.get(PERSONAL_TRANSFER_ROOM_ID);
      initDbSchema();
      // A store supplied by the host may already have created an in-memory QR.
      // Never overwrite the saved room when reopening an existing database.
      if (ensurePersonalRoom() === pendingPersonal) persistRoom(pendingPersonal);
      void cleanupOrphanStagingParts();
    } catch {}
  }

  return {
    PERSONAL_TRANSFER_ROOM_ID,
    TTL_PRESETS: FILE_SHARE_TTL_PRESETS_MIN,
    bindUiDb,
    listRooms,
    getRoom,
    ensurePersonalRoom,
    resolveRoomByToken,
    rotatePersonalToken,
    createDropRoom,
    extendDropRoom,
    revokeDropRoom,
    listItems,
    getItem,
    addTextItem,
    assertSafeLocalReadableFile,
    registerLocalFiles,
    registerPeerAnnouncedItem,
    openItemReadStream,
    ensureItemSha256,
    initUpload,
    writeUploadChunk,
    completeUpload,
    abortUpload,
    abortUploadsForRoom,
    abortDropUploads,
    cleanupOrphanStagingParts,
    markItemSaved,
    deleteItem,
    createJob,
    updateJob,
    getJob,
    listJobs,
    clearFinishedJobs,
    getReceiveDir,
    setReceiveDir,
    checkRateLimit,
    serializeRoomForOwner,
    serializeRoomForDrop,
    serializeItemForOwner,
    serializeItemForDrop,
    serializeJob,
    buildDropLanUrls,
    buildDropLanApiBases,
    getSummary,
    pruneExpired,
    dispose,
  };
}
