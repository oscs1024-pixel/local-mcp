// Web / Android shared File Transfer workbench module (compact, zero-dependency).

// Paths belong to the device being browsed. Never resolve them with the host OS.
export function transferBreadcrumbs(path) {
  if (!path) return [];
  const root = /^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+\\?|\/|(?:inbox|storage):\/?)/.exec(path)?.[0];
  if (!root) return [{ label: path, path }];
  const crumbs = [{ label: root, path: root }];
  const parts = root.includes("\\") ? /[^\\]+/g : /[^/]+/g;
  parts.lastIndex = root.length;
  for (const part of path.matchAll(parts)) {
    crumbs.push({ label: part[0], path: path.slice(0, part.index + part[0].length) });
  }
  crumbs.at(-1).path = path;
  return crumbs;
}

export function createTransferPane(deviceId) {
  return { deviceId, roots: [], path: "", parent: "", entries: [], history: [], selected: new Set() };
}

export function transferPaneReady(pane) {
  return Boolean(pane?.path && !pane.loading && !pane.failed);
}

// A device can be listed before its route is ready, especially after a reload.
// Retry only initial reads. Never repeat a write or redirect explicit navigation.
function temporaryDirectoryFailure(err) {
  if (err.status === 401 || err.status === 403) return false;
  return [408, 502, 503, 504].includes(err.status) ||
    /Peer device not found or forbidden|offline|not connected|disconnected|not ready|unavailable|timed? ?out|network error|failed to fetch|fetch failed|ECONNRESET/i.test(err.message);
}

export async function readTransferPane(pane, read, target = "", back = false, isCurrent = () => true) {
  const device = `deviceId=${encodeURIComponent(pane.deviceId)}`;
  const initial = !target && !pane.path;
  const connect = initial && pane.deviceId !== "local";
  let roots = pane.roots;
  const request = async (url) => {
    const res = await read(url);
    if (!res?.ok) throw Object.assign(new Error(res?.error), { status: res?.status });
    return res;
  };
  const list = async (dir) => {
    const res = await request(`/api/ui/transfer/fs/list?${device}&path=${encodeURIComponent(dir)}`);
    if (!Array.isArray(res.entries)) throw new Error();
    const path = res.path || dir;
    let history = pane.history;
    if (back) history = history.slice(0, -1);
    else if (pane.path && pane.path !== path) history = [...history.slice(-49), pane.path];
    return {
      deviceId: pane.deviceId, roots, path, parent: res.parent || "", entries: res.entries,
      history, selected: new Set(),
    };
  };

  const delays = [500, 1500, 3000];
  for (let attempt = 0; isCurrent(); attempt++) {
    try {
      if (target) return await list(target);
      const res = await request(`/api/ui/transfer/fs/roots?${device}`);
      if (!Array.isArray(res.roots)) throw new Error();
      const seen = new Set();
      roots = res.roots.filter((root) => {
        if (!root?.path || seen.has(root.path)) return false;
        seen.add(root.path);
        return true;
      });
      if (!roots.length) throw new Error();
      // Use the device's own paths, including redirected Downloads and Android Inbox.
      const preferred = roots.find((root) => root.id === "downloads" || root.id === "inbox") || roots[0];
      const alternatives = roots.filter((root) => root !== preferred && ["desktop", "documents", "home"].includes(root.id));
      const choices = [preferred, ...alternatives];
      for (const root of choices) {
        if (!isCurrent()) return pane;
        try {
          return await list(root.path);
        } catch (err) {
          if (err.status === 401 || err.status === 403 || root === choices.at(-1) ||
              !/^(?:ENOENT|ENOTDIR|EACCES|EPERM)\b/i.test(err.message)) throw err;
        }
      }
    } catch (err) {
      const needsUpdate = pane.deviceId !== "local" && /Method not found: transfer\/fs_/i.test(err?.message || "");
      const retryOnConnect = connect && !needsUpdate && temporaryDirectoryFailure(err);
      if (!retryOnConnect || attempt >= delays.length || !isCurrent()) {
        return { ...pane, roots, loading: false, failed: true, needsUpdate, retryOnConnect, error: err?.message, retryPath: target, retryBack: back };
      }
      await new Promise((resolve) => setTimeout(resolve, delays[attempt]));
    }
  }
  return pane;
}

// Keep the QR and the clipboard target together, including with an older host.
export function transferQrSelection(info = {}, preferred = "public") {
  const choices = [];
  const add = (kind, url, svg) => {
    if (!url || !svg) return;
    try {
      const parsed = new URL(url);
      if (!/^https?:$/.test(parsed.protocol) || parsed.username || parsed.password ||
          /^(?:127\.|0\.0\.0\.0$|(?:.*\.)?localhost\.?$|\[::(?:1|ffff:.*)?\]$)/i.test(parsed.hostname)) return;
      choices.push({ kind, url, svg, host: parsed.host });
    } catch {}
  };
  const lan = info.lanUrls?.[0];
  if (info.dropUrl !== lan) add("public", info.dropUrl, info.qrSvg);
  add("lan", lan, info.dropUrl === lan ? info.qrSvg : info.lanQrSvg);
  return { choices, current: choices.find((entry) => entry.kind === preferred) || choices[0] };
}

function esc(v) {
  return String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function fmtBytes(n) {
  const num = Math.max(0, Number(n) || 0);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function fmtTime(ms) {
  try {
    return new Date(Number(ms) || Date.now()).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

export function renderFileTransferEntryCardMarkup({ copy = {}, unreadCount = 0, lastPreview = "", icons = {} } = {}) {
  const badge =
    unreadCount > 0
      ? `<span class="ft-entry-badge">${esc(String(copy.cardBadgeNew || "{n} new").replace("{n}", String(unreadCount)))}</span>`
      : "";
  const sub = lastPreview || copy.cardSub || "My Drop · Drop files or images to send";
  return `
    <button type="button" class="ft-entry-card" data-action="ft-open-view" data-file-transfer-entry="true">
      <span class="ft-entry-icon">${icons.arrowLeftRight || icons.share || ""}</span>
      <span class="ft-entry-body">
        <span class="ft-entry-title-row">
          <span class="ft-entry-title">${esc(copy.title || "File Transfer")}</span>
          ${badge}
        </span>
        <span class="ft-entry-sub">${esc(sub)}</span>
      </span>
      <span class="ft-entry-chev">${icons.chevronRight || ""}</span>
    </button>
  `;
}

export function renderFileTransferViewMarkup({
  ftState = {},
  peers = [],
  copy = {},
  icons = {},
} = {}) {
  const selected = ftState.selected || { kind: "room", id: "personal" };
  const rooms = Array.isArray(ftState.rooms) ? ftState.rooms : [];
  const items = Array.isArray(ftState.items) ? ftState.items : [];
  const jobs = Array.isArray(ftState.jobs) ? ftState.jobs : [];
  const qrOpen = ftState.qrOpen !== false;
  const qrInfo = ftState.qrInfo || {};
  const ownPeers = (Array.isArray(peers) ? peers : []).filter((d) => d && !d.isSelf && d.contactType !== "contact");
  const dropRooms = rooms.filter((r) => r.kind === "drop");

  const activeRoom = selected.kind === "room" ? rooms.find((r) => r.roomId === selected.id) : null;
  const activePeer = selected.kind === "device" ? ownPeers.find((p) => p.deviceId === selected.id) : null;

  const navHtml = `
    <aside class="ft-sidebar">
      <div class="ft-sidebar-head hg-hatch">
        <button type="button" class="btn btn-compact" data-action="ft-close-view">${icons.chevronLeft || ""}<span>${esc(copy.backBtn || "Back")}</span></button>
        <button type="button" class="btn btn-gold btn-compact" data-action="ft-new-qr">${icons.qrCode || ""}<span>${esc(copy.newQrBtn || "+ QR")}</span></button>
      </div>
      <div class="ft-sidebar-body">
        <button type="button" class="ft-nav-item${selected.kind === "room" && selected.id === "personal" ? " is-active" : ""}" data-action="ft-select-room" data-room-id="personal">
          <span class="ft-nav-title">${esc(copy.personalRoom || "My Drop")}</span>
          <span class="ft-nav-sub">${esc(copy.personalSub || "Synced across devices")}</span>
        </button>
        <div class="ft-nav-label">${esc(copy.devicePullGroup || "Browse Devices")}</div>
        ${ownPeers.map((p) => {
          const online = Boolean(p.online || p.status === "online");
          const isAct = selected.kind === "device" && selected.id === p.deviceId;
          return `
            <button type="button" class="ft-nav-item${isAct ? " is-active" : ""}" data-action="ft-select-device" data-device-id="${esc(p.deviceId)}">
              <span class="ft-nav-title"><span class="status-dot ${online ? "tone-ok" : "tone-gold"}"></span>${esc(p.alias || p.hostname || p.deviceId)}</span>
              <span class="ft-nav-sub">${esc(online ? (p.directLan ? copy.onlineDirect || "Direct" : copy.onlineRelay || "Relay") : copy.offlineLabel || "Offline")}</span>
            </button>`;
        }).join("")}
        ${dropRooms.length > 0 ? `
          <div class="ft-nav-label">${esc(copy.dropRoomsGroup || "Temporary QR Rooms")}</div>
          ${dropRooms.map((r) => `
            <button type="button" class="ft-nav-item${selected.kind === "room" && selected.id === r.roomId ? " is-active" : ""}" data-action="ft-select-room" data-room-id="${esc(r.roomId)}">
              <span class="ft-nav-title">${esc(r.title)}</span>
              <span class="ft-nav-sub">${esc(r.itemCount || 0)}</span>
            </button>`).join("")}
        ` : ""}
      </div>
    </aside>
  `;

  let mainHtml = "";
  if (selected.kind === "room") {
    const feedHtml = items.length === 0
      ? `<div class="ft-empty">${esc(copy.emptyRoom || "Drop files, paste images, or send text.")}</div>`
      : items.map((it) => {
          if (it.kind === "text") {
            return `
              <article class="ft-item is-text">
                <div class="ft-item-meta">${esc(fmtTime(it.createdAtMs))} · ${esc(it.senderName || "Local")}</div>
                <div class="ft-item-text-row">
                  <pre class="ft-item-text">${esc(it.textContent)}</pre>
                  <button type="button" class="btn btn-compact" data-action="ft-copy-text" data-text="${esc(it.textContent)}">${esc(copy.copyTextBtn || "Copy")}</button>
                </div>
              </article>`;
          }
          const dlUrl = `/api/ui/transfer/rooms/${encodeURIComponent(it.roomId)}/items/${encodeURIComponent(it.itemId)}/download`;
          return `
            <article class="ft-item is-file">
              <div class="ft-item-meta">${esc(fmtTime(it.createdAtMs))} · ${esc(it.senderName || "Local")} · ${esc(it.receiveStatus || "ready")}</div>
              <div class="ft-item-file-row">
                <div class="ft-item-file-info">
                  <div class="ft-item-name">${esc(it.fileName)}</div>
                  <div class="ft-item-size">${esc(fmtBytes(it.fileSize))}</div>
                </div>
                ${it.hasLocalFile
                  ? `<a class="btn btn-gold btn-compact" href="${esc(dlUrl)}" download="${esc(it.fileName)}">${esc(copy.receiveBtn || "Receive")}</a>`
                  : `<button type="button" class="btn btn-gold btn-compact" data-action="ft-receive-item" data-room-id="${esc(it.roomId)}" data-item-id="${esc(it.itemId)}">${esc(copy.receiveBtn || "Receive")}</button>`}
              </div>
            </article>`;
        }).join("");

    const { choices, current } = transferQrSelection(qrInfo, ftState.qrKind);
    const qrCard = qrOpen
      ? `<div class="ft-qr-card">
          <div class="ft-qr-head"><span>${esc(copy.qrTitle || "Scan to share")}</span><button type="button" class="ft-qr-close" aria-label="${esc(copy.qrToggleBtn)}" data-action="ft-toggle-qr">x</button></div>
          ${current ? `<div class="ft-qr-networks">${choices.map(({ kind }) =>
            `<button type="button" class="btn btn-compact" data-action="ft-qr-network" data-kind="${kind}" aria-pressed="${current.kind === kind}" ${choices.length === 1 ? "disabled" : ""}>${esc(kind === "lan" ? copy.qrLan : copy.qrPublic)}</button>`
          ).join("")}</div>
          <div class="ft-qr-box">${current.svg}</div>
          <div class="ft-qr-host" title="${esc(current.host)}">${esc(current.host)}</div>
          <button type="button" class="btn btn-compact" data-action="ft-copy-qr-url">${esc(copy.qrCopyBtn || "Copy Link")}</button>`
          : `<span role="status">${esc(qrInfo.loading ? copy.qrLoading : qrInfo.disabled ? copy.qrDisabled : copy.qrUnavailable)}</span>`}
        </div>`
      : "";

    mainHtml = `
      <div class="ft-main" data-ft-drop-zone="true">
        <header class="ft-main-head hg-hatch">
          <button type="button" class="btn btn-compact ft-mobile-back" data-action="ft-mobile-list">${icons.chevronLeft || ""}<span>${esc(copy.backBtn || "Back")}</span></button>
          <span class="ft-main-title">${esc(selected.id === "personal" ? copy.personalRoom || "My Drop" : activeRoom?.title || "Drop")}</span>
          <div class="ft-main-actions">
            ${selected.id !== "personal" ? `<button type="button" class="btn btn-compact" data-action="ft-revoke-room" data-room-id="${esc(selected.id)}">${esc(copy.revokeRoomBtn || "Revoke")}</button>` : ""}
            <button type="button" class="btn btn-compact" data-action="ft-toggle-qr">${esc(copy.qrToggleBtn || "QR")}</button>
          </div>
        </header>
        <div class="ft-room-body">
          <div class="ft-feed" id="ft-feed">${feedHtml}</div>
          ${qrCard}
        </div>
        <footer class="ft-composer">
          <input type="file" id="ft-file-input" multiple hidden />
          <button type="button" class="btn btn-compact" data-action="ft-pick-file">${icons.plus || "+"}<span>${esc(copy.pickFilesBtn || "Files")}</span></button>
          <input type="text" id="ft-text-input" class="ft-text-input" placeholder="${esc(copy.inputPlaceholder || "Paste or type text...")}" autocomplete="off" />
          <button type="button" class="btn btn-gold btn-compact" data-action="ft-send-text">${esc(copy.sendBtn || "Send")}</button>
        </footer>
      </div>`;
  } else {
    const ready = transferPaneReady(ftState.local) && transferPaneReady(ftState.remote);
    function renderPane(side, label, action, actionLabel) {
      const pane = ftState[side] || createTransferPane("");
      const { entries, path, parent, history, roots, selected } = pane;
      const crumbs = transferBreadcrumbs(path);
      const tool = (name, title, icon, disabled) => `
        <button type="button" class="ft-path-tool" data-action="ft-fs-${name}" data-side="${side}" aria-label="${esc(title)}" title="${esc(title)}" ${disabled ? "disabled" : ""}>${icon}</button>`;
      const navigation = `
        <nav class="ft-pane-path" aria-label="${esc(label)} ${esc(copy.folderPath)}">
          <label class="ft-places" title="${esc(copy.quickAccess)}">
            ${icons.monitor || ""}${icons.chevronDown || ""}
            <select aria-label="${esc(copy.quickAccess)}" data-ft-places="${side}" ${roots.length ? "" : "disabled"}>
              <option disabled value="" selected>${esc(copy.quickAccess)}</option>
              ${roots.map((root) => `<option value="${esc(root.path)}">${esc(root.label === root.path ? root.path : `${root.label} - ${root.path}`)}</option>`).join("")}
            </select>
          </label>
          <div class="ft-crumbs" dir="rtl" title="${esc(path)}">
            <div dir="ltr"${path ? ` data-action="ft-fs-edit" data-side="${side}"` : ""}>${crumbs.map((crumb, i) => {
              const current = i === crumbs.length - 1;
              return `${i ? icons.chevronRight || "&gt;" : ""}
                <button type="button" data-action="${current ? "ft-fs-edit" : "ft-fs-open"}" data-side="${side}" data-path="${esc(crumb.path)}"
                  title="${esc(current ? `${copy.editPath} - ${path}` : crumb.path)}" ${current ? 'aria-current="location"' : ""}>${esc(crumb.label)}</button>`;
            }).join("")}</div>
          </div>
          <input hidden type="text" data-ft-address="${side}" value="${esc(path)}" aria-label="${esc(copy.folderPath)}" spellcheck="false" autocomplete="off" />
          ${tool("copy", copy.copyPath, icons.copy, !path)}
        </nav>`;
      let listing;
      if (pane.failed) {
        listing = `<div class="ft-dir-status" role="alert"><span title="${esc(pane.error)}">${esc(pane.needsUpdate ? copy.updatePeer : copy.dirFailed)}</span>
          <button type="button" class="btn btn-compact" data-action="ft-fs-retry" data-side="${side}">${esc(copy.retryDir)}</button></div>`;
      } else if (pane.loading || !path || !entries.length) {
        listing = `<div class="ft-dir-status" role="status">${esc(pane.loading || !path ? copy.loadingDir : copy.emptyDir)}</div>`;
      } else {
        listing = entries.map((en) => {
          const checked = selected.has(en.path);
          return `
            <div class="ft-fs-row${checked ? " is-selected" : ""}">
              ${en.isDir ? `<span class="ft-fs-chk">${icons.folder || ""}</span>` : `<input type="checkbox" aria-label="${esc(en.name)}" data-ft-sel-side="${side}" data-ft-sel-path="${esc(en.path)}" ${checked ? "checked" : ""} />`}
              <button type="button" class="ft-fs-name" data-action="${en.isDir ? "ft-fs-open" : "ft-fs-toggle"}" data-side="${side}" data-path="${esc(en.path)}" title="${esc(en.path)}">${esc(en.name)}</button>
              <span class="ft-fs-size">${esc(en.isDir ? "--" : fmtBytes(en.size))}</span>
            </div>`;
        }).join("");
      }
      return `
        <div class="ft-pane" data-transfer-pane="${side}">
          <div class="ft-pane-head">
            <span class="ft-pane-badge">${esc(label)}</span>
            <div class="ft-pane-btns">
              ${tool("back", copy.backBtn, icons.chevronRight, !history.length)}
              ${tool("up", copy.goUp, icons.arrowUp, !parent)}
              ${tool("refresh", copy.refreshDir, icons.refresh, pane.loading)}
              <button type="button" class="btn btn-gold btn-compact" data-action="${action}" ${!ready || !selected.size ? "disabled" : ""}>${esc(actionLabel)}</button>
            </div>
          </div>
          ${navigation}
          <div class="ft-pane-list">${listing}</div>
        </div>`;
    }

    const queueHtml = jobs.length === 0 ? "" : `
      <div class="ft-queue">
        <div class="ft-queue-head">
          <span>${esc(copy.queueTitle || "Queue")} (${jobs.length})</span>
          <button type="button" class="btn btn-compact" data-action="ft-clear-done">${esc(copy.clearDoneBtn || "Clear Done")}</button>
        </div>
        <div class="ft-queue-list">
          ${jobs.slice(0, 8).map((j) => {
            const pct = j.totalBytes > 0 ? Math.min(100, Math.round((j.transferredBytes / j.totalBytes) * 100)) : j.status === "done" ? 100 : 0;
            return `<div class="ft-job-row"><span class="ft-job-name">${esc(j.fileName)}</span><span class="ft-job-tier">${esc(j.transport || "--")}</span><span class="ft-job-pct">${pct}%</span></div>`;
          }).join("")}
        </div>
      </div>`;

    mainHtml = `
      <div class="ft-main">
        <header class="ft-main-head hg-hatch">
          <button type="button" class="btn btn-compact ft-mobile-back" data-action="ft-mobile-list">${icons.chevronLeft || ""}<span>${esc(copy.backBtn || "Back")}</span></button>
          <span class="ft-main-title">${esc(activePeer?.alias || activePeer?.hostname || selected.id)}</span>
          <button type="button" class="btn btn-compact" data-action="ft-select-room" data-room-id="personal">${esc(copy.sendToDropBtn || "My Drop")}</button>
        </header>
        <div class="ft-dual-grid">
          ${renderPane("local", copy.localBadge || "Local", "ft-dual-push", copy.pushBtn || "Send")}
          ${renderPane("remote", copy.remoteBadge || "Remote", "ft-dual-pull", copy.pullBtn || "Pull")}
        </div>
        ${queueHtml}
      </div>`;
  }

  return `
    <div class="ft-workbench${ftState.mobileDetailOpen ? " is-detail-open" : ""}" data-file-transfer-workbench="true">
      ${navHtml}
      ${mainHtml}
    </div>
  `;
}
