import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowLeftRight,
  ArrowRight,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Monitor,
  Copy,
  Download,
  File,
  Folder,
  FolderOpen,
  FolderPlus,
  Image as ImageIcon,
  Pause,
  Play,
  Plus,
  QrCode,
  RefreshCw,
  RotateCw,
  Send,
  Trash2,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { ICON_CLS, ICON_SIZE, ICON_STROKE } from "@/lib/icons";
import { createTransferPane, readTransferPane, transferBreadcrumbs, transferPaneReady, transferQrSelection } from "../../src/ui/public/file-transfer-module.js";

function fmtBytes(n) {
  const num = Math.max(0, Number(n) || 0);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function fmtSpeed(bps) {
  const num = Math.max(0, Number(bps) || 0);
  if (num <= 0) return "";
  return `${fmtBytes(num)}/s`;
}

function fmtTime(ms) {
  try {
    return new Date(Number(ms) || Date.now()).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

function fmtRemain(ms) {
  if (!ms || ms <= 0) return "0m";
  const mins = Math.max(1, Math.round(ms / 60000));
  if (mins >= 60) return `${Math.floor(mins / 60)}h ${mins % 60}m`;
  return `${mins}m`;
}

function uint8ToBase64(u8) {
  let binary = "";
  const block = 8192;
  for (let i = 0; i < u8.length; i += block) {
    const slice = u8.subarray(i, Math.min(u8.length, i + block));
    binary += String.fromCharCode.apply(null, slice);
  }
  return btoa(binary);
}

async function wbApi(api, method, pathname, body = undefined) {
  const res = await api.invoke("workbenchApi", { method, pathname, ...(body !== undefined ? { body } : {}) });
  return res || { ok: false, error: "Request failed" };
}

function useTransferPane(api, deviceId, online = false) {
  const [state, setState] = useState(() => createTransferPane(deviceId));
  const pane = deviceId && state.deviceId !== deviceId ? createTransferPane(deviceId) : state;
  const latest = useRef(pane);
  const activeRequest = useRef(null);
  useEffect(() => { latest.current = pane; }, [pane]);

  const navigate = async (target, back = false) => {
    if (latest.current !== pane) return;
    const pending = { ...pane, loading: true, failed: false };
    activeRequest.current = pending;
    setState(pending);
    const result = await readTransferPane(pending, (url) => wbApi(api, "GET", url), target, back,
      () => activeRequest.current === pending);
    if (activeRequest.current !== pending) return;
    activeRequest.current = null;
    // A different device or a newer navigation may have won the race.
    setState((current) => current === pending ? result : current);
  };

  useEffect(() => {
    if (deviceId) void navigate(pane.path);
    return () => { activeRequest.current = null; };
  }, [deviceId]);

  useEffect(() => {
    if (online && !activeRequest.current && pane.failed && pane.retryOnConnect) void navigate("");
  }, [online]);

  const setSelected = (selected) => setState((current) => current === pane ? { ...pane, selected } : current);
  return { ...pane, navigate, setSelected };
}

function TransferAddress({ pane, copy, api, onToast }) {
  const [editing, setEditing] = useState(false);
  const { path, roots, navigate } = pane;
  const crumbs = transferBreadcrumbs(path);
  const copyPath = async () => {
    const result = await api.invoke("copyText", { text: path }).catch(() => null);
    if (!result?.canceled) onToast?.(result?.ok ? copy.copiedTextToast : copy.copyFailed);
  };
  return (
    <nav aria-label={`${pane.badge} ${copy.folderPath}`} className="flex h-11 min-w-0 shrink-0 items-center gap-1 border-b border-border px-2">
      <div className="flex min-w-0 flex-1 items-center rounded-[2px] border border-border bg-card/60 focus-within:border-[var(--hg-accent)]">
        <label title={copy.quickAccess} className="relative flex h-8 w-11 shrink-0 items-center justify-center border-r border-border text-muted-foreground hover:bg-muted hover:text-foreground">
          <Monitor size={15} strokeWidth={ICON_STROKE} />
          <ChevronDown size={13} strokeWidth={ICON_STROKE} />
          <select
            className="absolute inset-0 h-full w-full cursor-pointer text-[13px] opacity-0"
            aria-label={copy.quickAccess}
            value=""
            disabled={!roots.length}
            onChange={(event) => void navigate(event.target.value)}
          >
            <option value="" disabled>{copy.quickAccess}</option>
            {roots.map((root) => <option key={root.path} value={root.path}>{root.label === root.path ? root.path : `${root.label}  -  ${root.path}`}</option>)}
          </select>
        </label>
        {editing ? (
          <Input
            autoFocus defaultValue={path} aria-label={copy.folderPath}
            className="h-8 flex-1 border-0 bg-transparent px-2 text-[13px] focus-visible:ring-0"
            onFocus={(event) => event.target.select()}
            onBlur={() => setEditing(false)}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing) return;
              if (event.key !== "Enter" && event.key !== "Escape") return;
              event.preventDefault();
              event.stopPropagation();
              setEditing(false);
              const target = event.currentTarget.value.trim();
              if (event.key === "Enter" && target) void navigate(target);
            }}
          />
        ) : (
          <div key={path} dir="rtl" title={path} className="h-8 min-w-0 flex-1 overflow-x-auto overflow-y-hidden [scrollbar-width:none]">
            <div dir="ltr" className="flex h-8 w-max min-w-full items-center px-1">
              {crumbs.map((crumb, i) => {
                const current = i === crumbs.length - 1;
                return (
                  <React.Fragment key={crumb.path}>
                    {i > 0 && <ChevronRight size={13} strokeWidth={ICON_STROKE} className="shrink-0 text-muted-foreground" />}
                    <Button
                      type="button" variant="ghost" size="xs"
                      aria-current={current ? "location" : undefined}
                      title={current ? `${copy.editPath} - ${path}` : crumb.path}
                      className={`h-8 min-w-8 cursor-pointer px-1.5 ${current ? "font-semibold text-[var(--hg-accent)]" : "text-muted-foreground hover:text-foreground"}`}
                      onClick={() => current ? setEditing(true) : void navigate(crumb.path)}
                    >
                      {crumb.label}
                    </Button>
                  </React.Fragment>
                );
              })}
              {path && <button type="button" tabIndex={-1} className="h-full flex-1 cursor-text" title={copy.editPath} aria-label={copy.editPath} onClick={() => setEditing(true)} />}
            </div>
          </div>
        )}
        <Button type="button" variant="ghost" size="icon-sm" className="size-8 text-muted-foreground" title={copy.copyPath} aria-label={copy.copyPath} disabled={!path} onClick={copyPath}>
          <Copy size={14} strokeWidth={ICON_STROKE} />
        </Button>
      </div>
      {pane.side === "local" && (
        <Button
          type="button" variant="ghost" size="icon-sm" className="size-8" disabled={!path}
          title={copy.openFolderBtn} aria-label={copy.openFolderBtn}
          onClick={async () => {
            const res = await api.invoke("openPath", { path }).catch(() => null);
            if (!res?.ok) onToast?.(copy.dirFailed);
          }}
        >
          <FolderOpen size={15} strokeWidth={ICON_STROKE} />
        </Button>
      )}
    </nav>
  );
}

export function FileTransferView({
  api,
  copy = {},
  peers = [],
  onBack,
  onToast,
}) {
  const [rooms, setRooms] = useState([]);
  const [receiveDir, setReceiveDir] = useState("");
  const [selectedMode, setSelectedMode] = useState({ kind: "room", id: "personal" });
  const [items, setItems] = useState([]);
  const [jobs, setJobs] = useState([]);
  const [qrOpen, setQrOpen] = useState(true);
  const [qrInfo, setQrInfo] = useState(null);
  const [qrKind, setQrKind] = useState("public");
  const qrRequest = useRef(0);
  const qrRoomId = qrOpen && selectedMode.kind === "room" ? selectedMode.id : "";
  const qrReady = qrRoomId && qrInfo?.roomId === qrRoomId;
  const { choices, current: qr } = transferQrSelection(qrReady ? qrInfo : {}, qrKind);
  const [textDraft, setTextDraft] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [copiedId, setCopiedId] = useState("");
  const [busy, setBusy] = useState(false);

  // Dual-pane state (mode B)
  const deviceId = selectedMode.kind === "device" ? selectedMode.id : "";
  const ownPeers = useMemo(
    () => (Array.isArray(peers) ? peers.filter((d) => d && !d.isSelf && d.contactType !== "contact") : []),
    [peers]
  );

  const activePeer = deviceId ? ownPeers.find((p) => p.deviceId === deviceId) : null;
  const local = useTransferPane(api, deviceId ? "local" : "");
  const remote = useTransferPane(api, deviceId, Boolean(activePeer?.online || activePeer?.status === "online"));
  const canTransfer = transferPaneReady(local) && transferPaneReady(remote);
  const [newFolderSide, setNewFolderSide] = useState("");
  useEffect(() => { setNewFolderSide(""); }, [deviceId, local.path, remote.path]);
  useEffect(() => {
    if (local.selected.size) local.setSelected(new Set());
  }, [deviceId]);
  const [queueOpen, setQueueOpen] = useState(true);

  const feedEndRef = useRef(null);

  const loadRoomsAndJobs = useCallback(async () => {
    const [rRes, jRes] = await Promise.all([
      wbApi(api, "GET", "/api/ui/transfer/rooms"),
      wbApi(api, "GET", "/api/ui/transfer/jobs"),
    ]);
    if (rRes?.ok) {
      setRooms(Array.isArray(rRes.rooms) ? rRes.rooms : []);
      if (rRes.receiveDir) setReceiveDir(rRes.receiveDir);
    }
    if (jRes?.ok) {
      setJobs(Array.isArray(jRes.jobs) ? jRes.jobs : []);
    }
  }, [api]);

  const loadRoomItems = useCallback(async (roomId, sync = false) => {
    const q = sync ? "?sync=1" : "";
    const res = await wbApi(api, "GET", `/api/ui/transfer/rooms/${encodeURIComponent(roomId)}/items${q}`);
    if (res?.ok) {
      setItems(Array.isArray(res.items) ? res.items : []);
    }
  }, [api]);

  useEffect(() => {
    setQrKind("public");
    setQrInfo(null);
    if (!qrRoomId) return;
    const refresh = async () => {
      const seq = ++qrRequest.current;
      const res = await wbApi(api, "GET", `/api/ui/transfer/rooms/${encodeURIComponent(qrRoomId)}/qr`).catch(() => null);
      if (seq === qrRequest.current) setQrInfo({ ...(res?.ok ? res : {}), roomId: qrRoomId });
    };
    void refresh();
    const timer = setInterval(refresh, 30000);
    window.addEventListener("online", refresh);
    return () => {
      qrRequest.current++;
      clearInterval(timer);
      window.removeEventListener("online", refresh);
    };
  }, [api, qrRoomId]);

  useEffect(() => {
    void loadRoomsAndJobs();
    const timer = setInterval(() => {
      void loadRoomsAndJobs();
      if (selectedMode.kind === "room") {
        void loadRoomItems(selectedMode.id, false);
      }
    }, 2000);
    return () => clearInterval(timer);
  }, [loadRoomsAndJobs, loadRoomItems, selectedMode]);

  useEffect(() => {
    if (selectedMode.kind === "room") {
      void loadRoomItems(selectedMode.id, selectedMode.id === "personal");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedMode]);

  useEffect(() => {
    if (selectedMode.kind === "room") {
      feedEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
    }
  }, [items.length, selectedMode.kind]);

  const sendLocalFilePaths = async (paths) => {
    if (selectedMode.kind !== "room" || !paths.length) return;
    setBusy(true);
    try {
      const res = await wbApi(
        api,
        "POST",
        `/api/ui/transfer/rooms/${encodeURIComponent(selectedMode.id)}/items/local-files`,
        { paths }
      );
      if (res?.ok) {
        await loadRoomItems(selectedMode.id, false);
      } else {
        onToast?.(res?.error || "Failed to send files");
      }
    } finally {
      setBusy(false);
    }
  };

  const uploadBlobFiles = async (files) => {
    if (selectedMode.kind !== "room") return;
    setBusy(true);
    try {
      for (const file of files) {
        const total = Math.max(0, Number(file.size) || 0);
        const initRes = await wbApi(
          api,
          "POST",
          `/api/ui/transfer/rooms/${encodeURIComponent(selectedMode.id)}/items/upload/init`,
          { name: file.name || "pasted.png", size: total, mime: file.type || "application/octet-stream" }
        );
        if (!initRes?.ok || !initRes.uploadId) {
          onToast?.(initRes?.error || "Upload init failed");
          continue;
        }
        const uploadId = initRes.uploadId;
        let offset = 0;
        const step = 256 * 1024;
        let failed = false;
        while (offset < total) {
          const end = Math.min(total, offset + step);
          const sliceBuf = new Uint8Array(await file.slice(offset, end).arrayBuffer());
          const chunkRes = await api.invoke("workbenchApi", {
            method: "POST",
            pathname: `/api/ui/transfer/rooms/${encodeURIComponent(selectedMode.id)}/items/upload/chunk?uploadId=${encodeURIComponent(uploadId)}&offset=${offset}`,
            bodyBase64: uint8ToBase64(sliceBuf),
            headers: { "Content-Type": "application/octet-stream", "X-Drop-Offset": String(offset) },
          });
          if (!chunkRes?.ok) {
            onToast?.(chunkRes?.error || "Chunk upload failed");
            failed = true;
            break;
          }
          offset = Number(chunkRes.receivedBytes ?? end);
        }
        if (failed) continue;
        const doneRes = await wbApi(
          api,
          "POST",
          `/api/ui/transfer/rooms/${encodeURIComponent(selectedMode.id)}/items/upload/complete`,
          { uploadId }
        );
        if (!doneRes?.ok) {
          onToast?.(doneRes?.error || "Upload finalize failed");
        }
      }
      await loadRoomItems(selectedMode.id, false);
    } finally {
      setBusy(false);
    }
  };

  const handleSendText = async () => {
    const clean = textDraft.trim();
    if (!clean || selectedMode.kind !== "room") return;
    setTextDraft("");
    const res = await wbApi(
      api,
      "POST",
      `/api/ui/transfer/rooms/${encodeURIComponent(selectedMode.id)}/items/text`,
      { text: clean }
    );
    if (res?.ok) {
      await loadRoomItems(selectedMode.id, false);
    } else {
      onToast?.(res?.error || "Failed to send text");
    }
  };

  const handleCreateQrRoom = async () => {
    const res = await wbApi(api, "POST", "/api/ui/transfer/rooms", { ttlKey: "1h" });
    if (res?.ok && res.room) {
      await loadRoomsAndJobs();
      setSelectedMode({ kind: "room", id: res.room.roomId });
      setQrOpen(true);
    } else {
      onToast?.(res?.error || "Failed to create QR room");
    }
  };

  const handlePickFiles = async () => {
    const picked = await api.invoke("pickTransferFiles");
    if (!picked?.canceled && Array.isArray(picked?.paths) && picked.paths.length > 0) {
      await sendLocalFilePaths(picked.paths);
    }
  };

  const handlePickReceiveDir = async () => {
    const picked = await api.invoke("pickTransferFolder");
    if (!picked?.canceled && picked?.path) {
      const res = await wbApi(api, "POST", "/api/ui/transfer/settings", { receiveDir: picked.path });
      if (res?.ok && res.receiveDir) {
        setReceiveDir(res.receiveDir);
        onToast?.(res.receiveDir);
      } else if (!res?.ok) {
        onToast?.(res?.error || "Failed to update receive directory");
      }
    }
  };

  const handleReceiveItem = async (item, saveAs = false) => {
    let destPath = "";
    if (saveAs) {
      const picked = await api.invoke("pickTransferSavePath", { fileName: item.fileName });
      if (picked?.canceled || !picked?.path) return;
      destPath = picked.path;
    }
    const res = await wbApi(
      api,
      "POST",
      `/api/ui/transfer/rooms/${encodeURIComponent(item.roomId)}/items/${encodeURIComponent(item.itemId)}/receive`,
      destPath ? { destPath } : {}
    );
    if (res?.ok) {
      await loadRoomItems(selectedMode.id, false);
      await loadRoomsAndJobs();
    } else {
      onToast?.(res?.error || "Receive failed");
    }
  };

  const handleRoomDrop = async (e) => {
    e.preventDefault();
    setDragActive(false);
    const files = Array.from(e.dataTransfer?.files || []);
    if (files.length === 0) return;
    const paths = files.map((f) => window.mcpDesktop?.getPathForFile?.(f) || f?.path || "").filter(Boolean);
    if (paths.length > 0) {
      await sendLocalFilePaths(paths);
    } else {
      await uploadBlobFiles(files);
    }
  };

  const handlePaste = async (e) => {
    if (selectedMode.kind !== "room") return;
    const dt = e.clipboardData;
    if (!dt || !dt.files || dt.files.length === 0) return;
    e.preventDefault();
    const files = Array.from(dt.files);
    const paths = files.map((f) => window.mcpDesktop?.getPathForFile?.(f) || f?.path || "").filter(Boolean);
    if (paths.length > 0) await sendLocalFilePaths(paths);
    else await uploadBlobFiles(files);
  };

  const handleDualTransfer = async (direction) => {
    if (!canTransfer || !deviceId) return;
    const source = direction === "push" ? local : remote;
    const chosen = source.entries.filter((en) => !en.isDir && source.selected.has(en.path));
    if (chosen.length === 0) return;
    const res = await wbApi(api, "POST", "/api/ui/transfer/jobs/start", {
      direction,
      peerDeviceId: selectedMode.id,
      destDir: direction === "push" ? remote.path : local.path,
      items: chosen.map((en) => ({ sourcePath: en.path, fileName: en.name, totalBytes: en.size })),
    });
    if (res?.ok) {
      setQueueOpen(true);
      await loadRoomsAndJobs();
      source.setSelected(new Set());
    } else {
      onToast?.(res?.error || "Transfer start failed");
    }
  };

  const handleMkdir = async (event, pane) => {
    event.preventDefault();
    const { deviceId, path: parentPath } = pane;
    const name = event.currentTarget.elements.folderName.value.trim();
    if (!name || !transferPaneReady(pane)) return;
    setNewFolderSide("");
    const res = await wbApi(api, "POST", "/api/ui/transfer/fs/mkdir", {
      deviceId,
      parentPath,
      name,
    });
    if (res?.ok) {
      await pane.navigate(parentPath);
    } else {
      onToast?.(res?.error || "Create folder failed");
    }
  };

  const jobByItemId = useMemo(() => {
    const m = new Map();
    for (const j of jobs) {
      if (j.itemId && !m.has(j.itemId)) m.set(j.itemId, j);
    }
    return m;
  }, [jobs]);

  const activeRoom = selectedMode.kind === "room" ? rooms.find((r) => r.roomId === selectedMode.id) : null;
  const dropRooms = rooms.filter((r) => r.kind === "drop");
  const activeJobsCount = jobs.filter((j) => ["running", "queued"].includes(j.status)).length;

  return (
    <section
      data-file-transfer-view="true"
      className="hg-view-enter relative z-10 flex h-full min-h-0 flex-1 gap-2 overflow-hidden p-[var(--hg-page-pad)]"
    >
      {/* Left rail: Return / New QR + My Drop + Device Pull + Temp QR Rooms */}
      <aside className="hg-panel flex w-[256px] shrink-0 flex-col overflow-hidden rounded-[2px]">
        <div className="hg-hatch flex h-11 shrink-0 items-center justify-between gap-1.5 border-b border-border px-2.5">
          <Button type="button" variant="outline" size="xs" className="h-8 gap-1 px-2 text-[13px]" onClick={onBack}>
            <ArrowLeft size={ICON_SIZE.xs} strokeWidth={ICON_STROKE} className={ICON_CLS.xs} />
            <span>{copy.backBtn || "Back"}</span>
          </Button>
          <Button type="button" variant="default" size="xs" className="hg-accent-btn h-8 gap-1 px-2 text-[13px]" onClick={handleCreateQrRoom}>
            <QrCode size={ICON_SIZE.xs} strokeWidth={ICON_STROKE} className={ICON_CLS.xs} />
            <span>{copy.newQrBtn || "+ QR"}</span>
          </Button>
        </div>

        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-2.5">
          <button
            type="button"
            data-transfer-nav="personal"
            onClick={() => setSelectedMode({ kind: "room", id: "personal" })}
            className={`flex w-full cursor-pointer items-center gap-2 rounded-[2px] border px-2.5 py-2 text-left transition-colors ${
              selectedMode.kind === "room" && selectedMode.id === "personal"
                ? "border-[var(--hg-accent)] bg-[var(--hg-accent)]/14"
                : "border-border bg-card/60 hover:bg-muted/50"
            }`}
          >
            <ArrowLeftRight size={ICON_SIZE.sm} strokeWidth={ICON_STROKE} className="shrink-0 text-[var(--hg-accent)]" />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[13.5px] font-semibold text-foreground">{copy.personalRoom || "My Drop"}</span>
              <span className="block truncate text-[13px] text-muted-foreground">{copy.personalSub || "Synced across devices"}</span>
            </span>
          </button>

          <div className="flex flex-col gap-1.5">
            <div className="px-1 text-[13px] font-medium text-muted-foreground">{copy.devicePullGroup || "Browse Devices"}</div>
            {ownPeers.map((peer) => {
              const isOnline = Boolean(peer.online || peer.status === "online");
              const selected = selectedMode.kind === "device" && selectedMode.id === peer.deviceId;
              const name = peer.alias || peer.hostname || peer.deviceId;
              const linkText = isOnline
                ? peer.directLan
                  ? copy.onlineDirect || "Direct"
                  : copy.onlineRelay || "Relay"
                : copy.offlineLabel || "Offline";
              return (
                <button
                  key={peer.deviceId}
                  type="button"
                  data-transfer-nav-device={peer.deviceId}
                  onClick={() => {
                    if (selected && remote.failed) void remote.navigate(remote.retryPath, remote.retryBack);
                    else setSelectedMode({ kind: "device", id: peer.deviceId });
                  }}
                  className={`flex w-full cursor-pointer items-center gap-2 rounded-[2px] border px-2.5 py-2 text-left transition-colors ${
                    selected
                      ? "border-[var(--hg-accent)] bg-[var(--hg-accent)]/14"
                      : "border-border/70 bg-card/40 hover:bg-muted/45"
                  }`}
                >
                  <span className={`size-2 shrink-0 rounded-full ${isOnline ? "bg-[#3fb984]" : "bg-[#e59934]"}`} />
                  <DeviceTypeIcon kind={peer.os || peer.platform || "desktop"} size={14} className="shrink-0 opacity-85" />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13.5px] font-medium text-foreground">{name}</span>
                    <span className="block truncate font-mono text-[13px] text-muted-foreground">{linkText}</span>
                  </span>
                </button>
              );
            })}
          </div>

          {dropRooms.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <div className="px-1 text-[13px] font-medium text-muted-foreground">{copy.dropRoomsGroup || "Temporary QR Rooms"}</div>
              {dropRooms.map((rm) => {
                const selected = selectedMode.kind === "room" && selectedMode.id === rm.roomId;
                return (
                  <button
                    key={rm.roomId}
                    type="button"
                    onClick={() => setSelectedMode({ kind: "room", id: rm.roomId })}
                    className={`flex w-full cursor-pointer items-center gap-2 rounded-[2px] border px-2.5 py-1.5 text-left transition-colors ${
                      selected
                        ? "border-[var(--hg-accent)] bg-[var(--hg-accent)]/14"
                        : "border-border/70 bg-card/40 hover:bg-muted/45"
                    }`}
                  >
                    <QrCode size={13} strokeWidth={ICON_STROKE} className="shrink-0 text-muted-foreground" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] font-medium text-foreground">{rm.title}</span>
                      <span className="block truncate font-mono text-[13px] text-muted-foreground">{fmtRemain(rm.remainingMs)}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </aside>

      {/* Main area: Mode A (Room) or Mode B (Dual-pane Device Pull) */}
      <main className="hg-panel relative flex min-w-0 flex-1 flex-col overflow-hidden rounded-[2px]">
        {selectedMode.kind === "room" ? (
          <div
            className="relative flex min-h-0 flex-1 flex-col overflow-hidden"
            onDragEnter={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setDragActive(false); }}
            onDrop={(e) => void handleRoomDrop(e)}
            onPaste={(e) => void handlePaste(e)}
          >
            <header className="hg-hatch flex h-11 shrink-0 items-center justify-between gap-2 border-b border-border px-3">
              <div className="flex min-w-0 items-center gap-2">
                <ArrowLeftRight size={ICON_SIZE.sm} strokeWidth={ICON_STROKE} className="shrink-0 text-[var(--hg-accent)]" />
                <span className="truncate text-[14px] font-semibold text-foreground">
                  {selectedMode.id === "personal" ? copy.personalRoom || "My Drop" : activeRoom?.title || "Drop"}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <Button type="button" variant="outline" size="xs" className="h-8 gap-1 px-2 text-[13px]" onClick={handlePickReceiveDir} title={receiveDir}>
                  <FolderOpen size={ICON_SIZE.xs} strokeWidth={ICON_STROKE} />
                  <span>{copy.receiveDirBtn || "Inbox"}</span>
                </Button>
                {selectedMode.id !== "personal" && (
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="h-8 gap-1 px-2 text-[13px]"
                    onClick={async () => {
                      await wbApi(api, "DELETE", `/api/ui/transfer/rooms/${encodeURIComponent(selectedMode.id)}`);
                      setSelectedMode({ kind: "room", id: "personal" });
                      await loadRoomsAndJobs();
                    }}
                  >
                    <Trash2 size={ICON_SIZE.xs} strokeWidth={ICON_STROKE} />
                    <span>{copy.revokeRoomBtn || "Revoke"}</span>
                  </Button>
                )}
                <Button type="button" variant={qrOpen ? "default" : "outline"} size="xs" className="h-8 gap-1 px-2 text-[13px]" onClick={() => setQrOpen((v) => !v)}>
                  <QrCode size={ICON_SIZE.xs} strokeWidth={ICON_STROKE} />
                  <span>{copy.qrToggleBtn || "QR"}</span>
                </Button>
              </div>
            </header>

            {qrOpen && (
              <div className="absolute top-13 right-3 z-20 flex max-h-[calc(100%-64px)] w-[208px] flex-col gap-2 overflow-y-auto rounded-[3px] border border-border bg-card/95 p-3 shadow-md backdrop-blur">
                <div className="flex items-center justify-between gap-1">
                  <span className="truncate text-[13px] font-semibold text-foreground">{copy.qrTitle}</span>
                  <button type="button" aria-label={copy.qrToggleBtn} className="cursor-pointer text-muted-foreground hover:text-foreground" onClick={() => setQrOpen(false)}>
                    <X size={14} strokeWidth={ICON_STROKE} />
                  </button>
                </div>
                {qr ? (
                  <>
                    <div className="flex gap-1">
                      {choices.map(({ kind }) => (
                        <Button key={kind} type="button" size="xs" variant="outline"
                          aria-pressed={qr.kind === kind} disabled={choices.length === 1}
                          className={`h-7 flex-1 text-[13px] disabled:opacity-100 ${qr.kind === kind ? "hg-accent-btn" : ""}`}
                          onClick={() => setQrKind(kind)}>
                          {kind === "lan" ? copy.qrLan : copy.qrPublic}
                        </Button>
                      ))}
                    </div>
                    <div data-transfer-qr={qr.kind} className="aspect-square w-full shrink-0 overflow-hidden rounded-[2px] bg-white [&>svg]:size-full" dangerouslySetInnerHTML={{ __html: qr.svg }} />
                    <div className="truncate text-center text-[13px] text-muted-foreground" title={qr.host}>{qr.host}</div>
                    <div className="flex gap-1.5">
                      <Button type="button" variant="outline" size="xs" className="h-7 flex-1 gap-1 text-[13px]"
                        onClick={async () => {
                          const res = await api.invoke("copyText", { text: qr.url }).catch(() => null);
                          onToast?.(res?.ok ? copy.qrCopiedToast : copy.copyFailed);
                        }}>
                        <Copy size={13} strokeWidth={ICON_STROKE} />
                        <span>{copy.qrCopyBtn}</span>
                      </Button>
                      {qrRoomId === "personal" && (
                        <Button type="button" variant="outline" size="xs" className="h-7 w-7 px-0" title={copy.qrRotateBtn}
                          aria-label={copy.qrRotateBtn} onClick={async () => {
                            const seq = ++qrRequest.current;
                            setQrInfo(null);
                            const res = await wbApi(api, "POST", "/api/ui/transfer/rooms/personal/rotate-token").catch(() => null);
                            if (seq === qrRequest.current) setQrInfo({ ...(res?.ok ? res : {}), roomId: qrRoomId });
                          }}>
                          <RotateCw size={13} strokeWidth={ICON_STROKE} />
                        </Button>
                      )}
                    </div>
                  </>
                ) : (
                  <div role="status" className="text-[13px] text-muted-foreground">
                    {!qrReady ? copy.qrLoading : qrInfo.disabled ? copy.qrDisabled : copy.qrUnavailable}
                  </div>
                )}
              </div>
            )}

            {/* Chat-style feed */}
            <div className={`flex min-h-0 flex-1 flex-col gap-2.5 overflow-y-auto p-3 ${qrOpen ? "pr-[232px]" : ""}`}>
              {items.length === 0 ? (
                <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded-[3px] border border-dashed border-border p-8 text-center text-[13.5px] text-muted-foreground">
                  <ArrowLeftRight size={24} strokeWidth={ICON_STROKE} className="opacity-50" />
                  <span>{copy.emptyRoom || "Drop files, paste images, or send text."}</span>
                </div>
              ) : (
                items.map((it) => {
                  const job = jobByItemId.get(it.itemId);
                  const pct = job && job.totalBytes > 0 ? Math.round((job.transferredBytes / job.totalBytes) * 100) : 0;
                  return (
                    <article key={it.itemId} className="flex flex-col gap-1 rounded-[3px] border border-border bg-card/75 p-2.5">
                      <div className="flex items-center justify-between gap-2 text-[13px] text-muted-foreground">
                        <span className="truncate font-mono">{fmtTime(it.createdAtMs)} · {it.senderName || "Local"}</span>
                        {it.kind !== "text" && (
                          <span className="shrink-0 font-mono uppercase">{job?.transport || it.receiveStatus}</span>
                        )}
                      </div>
                      {it.kind === "text" ? (
                        <div className="flex items-start justify-between gap-2">
                          <pre className="min-w-0 flex-1 font-sans text-[13.5px] whitespace-pre-wrap break-words text-foreground">{it.textContent}</pre>
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
                            className="h-7 shrink-0 gap-1 px-2 text-[13px]"
                            onClick={async () => {
                              try {
                                await navigator.clipboard?.writeText?.(it.textContent || "");
                                setCopiedId(it.itemId);
                                setTimeout(() => setCopiedId(""), 1200);
                              } catch {}
                            }}
                          >
                            {copiedId === it.itemId ? <Check size={13} /> : <Copy size={13} />}
                            <span>{copiedId === it.itemId ? copy.copiedTextToast || "Copied" : copy.copyTextBtn || "Copy"}</span>
                          </Button>
                        </div>
                      ) : (
                        <div className="flex flex-col gap-2">
                          <div className="flex items-center gap-2.5">
                            <span className="flex size-9 shrink-0 items-center justify-center rounded-[2px] border border-border bg-muted/40 text-muted-foreground">
                              {it.isImage ? <ImageIcon size={16} strokeWidth={ICON_STROKE} /> : <File size={16} strokeWidth={ICON_STROKE} />}
                            </span>
                            <div className="min-w-0 flex-1">
                              <div className="truncate text-[13.5px] font-medium text-foreground">{it.fileName}</div>
                              <div className="font-mono text-[13px] text-muted-foreground tabular-nums">{fmtBytes(it.fileSize)}</div>
                            </div>
                            <div className="flex shrink-0 items-center gap-1.5">
                              {!it.hasLocalFile && (
                                <Button type="button" variant="default" size="xs" className="hg-accent-btn h-7 gap-1 px-2 text-[13px]" onClick={() => void handleReceiveItem(it, false)}>
                                  <Download size={13} />
                                  <span>{copy.receiveBtn || "Receive"}</span>
                                </Button>
                              )}
                              <Button type="button" variant="outline" size="xs" className="h-7 gap-1 px-2 text-[13px]" onClick={() => void handleReceiveItem(it, true)}>
                                <span>{copy.saveAsBtn || "Save As"}</span>
                              </Button>
                              {it.hasLocalFile && (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="xs"
                                  className="h-7 gap-1 px-2 text-[13px]"
                                  onClick={() => void api.invoke("openPath", { path: it.savedPath || receiveDir, reveal: true })}
                                >
                                  <FolderOpen size={13} />
                                  <span>{copy.openFolderBtn || "Reveal"}</span>
                                </Button>
                              )}
                            </div>
                          </div>
                          {job && job.status === "running" && (
                            <div className="flex items-center gap-2">
                              <div className="h-1.5 flex-1 overflow-hidden rounded-[2px] bg-muted">
                                <div className="h-full bg-[var(--hg-accent)]" style={{ width: `${pct}%` }} />
                              </div>
                              <span className="shrink-0 font-mono text-[13px] tabular-nums text-muted-foreground">
                                {pct}% {fmtSpeed(job.speedBps)}
                              </span>
                            </div>
                          )}
                        </div>
                      )}
                    </article>
                  );
                })
              )}
              <div ref={feedEndRef} />
            </div>

            {dragActive && (
              <div className="pointer-events-none absolute inset-2 z-30 flex items-center justify-center rounded-[3px] border-2 border-dashed border-[var(--hg-accent)] bg-background/85 text-[14px] font-semibold text-foreground">
                {copy.dropHint || "Drop files here to send immediately"}
              </div>
            )}

            <footer className="flex shrink-0 items-center gap-2 border-t border-border bg-card/70 px-3 py-2">
              <Button type="button" variant="outline" size="sm" className="h-8 gap-1 px-2.5 text-[13px]" disabled={busy} onClick={() => void handlePickFiles()}>
                <Plus size={14} strokeWidth={ICON_STROKE} />
                <span>{copy.pickFilesBtn || "Files"}</span>
              </Button>
              <Input
                value={textDraft}
                onChange={(e) => setTextDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void handleSendText();
                  }
                }}
                placeholder={copy.inputPlaceholder || "Paste image/file (Ctrl+V) or type text..."}
                className="h-8 flex-1 text-[13.5px]"
              />
              <Button type="button" variant="default" size="sm" className="hg-accent-btn h-8 gap-1 px-3 text-[13px]" onClick={() => void handleSendText()}>
                <Send size={13} strokeWidth={ICON_STROKE} />
                <span>{copy.sendBtn || "Send"}</span>
              </Button>
            </footer>
          </div>
        ) : (
          /* Mode B: UU-style dual-pane file browser */
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <header className="hg-hatch flex h-11 shrink-0 items-center justify-between gap-2 border-b border-border px-3">
              <div className="flex min-w-0 items-center gap-2">
                <DeviceTypeIcon kind={activePeer?.os || activePeer?.platform || "desktop"} size={15} />
                <span className="truncate text-[14px] font-semibold text-foreground">
                  {activePeer?.alias || activePeer?.hostname || selectedMode.id}
                </span>
              </div>
              <Button type="button" variant="outline" size="xs" className="h-8 gap-1 px-2 text-[13px]" onClick={() => setSelectedMode({ kind: "room", id: "personal" })}>
                <ArrowLeftRight size={13} strokeWidth={ICON_STROKE} />
                <span>{copy.sendToDropBtn || "My Drop"}</span>
              </Button>
            </header>

            <div className="grid min-h-0 flex-1 grid-cols-2 divide-x divide-border overflow-hidden max-[920px]:grid-cols-1 max-[920px]:grid-rows-2 max-[920px]:divide-x-0 max-[920px]:divide-y">
              {[
                { ...local, side: "local", badge: copy.localBadge, actionLabel: copy.pushBtn, actionDir: "push" },
                { ...remote, side: "remote", badge: copy.remoteBadge, actionLabel: copy.pullBtn, actionDir: "pull" },
              ].map((pane) => (
                <div key={pane.side} data-transfer-pane={pane.side} className="flex min-h-0 min-w-0 flex-col overflow-hidden">
                  <div className="flex min-h-10 shrink-0 flex-wrap items-center justify-between gap-1 bg-muted/20 px-2 pt-1">
                    <span className="rounded-[2px] border border-border bg-card px-1.5 py-0.5 text-[13px] font-medium text-foreground">
                      {pane.badge}
                    </span>
                    <div className="flex items-center gap-0.5">
                      <Button type="button" variant="ghost" size="icon-sm" className="size-8" title={copy.backBtn} aria-label={copy.backBtn} disabled={!pane.history.length} onClick={() => void pane.navigate(pane.history.at(-1), true)}>
                        <ArrowLeft size={14} strokeWidth={ICON_STROKE} />
                      </Button>
                      <Button type="button" variant="ghost" size="icon-sm" className="size-8" title={copy.goUp} aria-label={copy.goUp} disabled={!pane.parent} onClick={() => void pane.navigate(pane.parent)}>
                        <ArrowUp size={14} strokeWidth={ICON_STROKE} />
                      </Button>
                      <Button type="button" variant="ghost" size="icon-sm" className="size-8" title={copy.refreshDir} aria-label={copy.refreshDir} disabled={pane.loading} onClick={() => void pane.navigate(pane.path)}>
                        <RefreshCw size={14} strokeWidth={ICON_STROKE} className={pane.loading ? "motion-safe:animate-spin" : ""} />
                      </Button>
                      <Button type="button" variant="ghost" size="icon-sm" className="size-8" title={copy.newFolderBtn} aria-label={copy.newFolderBtn} disabled={!transferPaneReady(pane)} onClick={() => setNewFolderSide(pane.side)}>
                        <FolderPlus size={14} strokeWidth={ICON_STROKE} />
                      </Button>
                      <Button
                        type="button"
                        variant="default"
                        size="xs"
                        disabled={!canTransfer || pane.selected.size === 0}
                        className="hg-accent-btn ml-1 h-8 gap-1 px-2 text-[13px]"
                        onClick={() => void handleDualTransfer(pane.actionDir)}
                      >
                        {pane.actionDir === "pull" && <ArrowLeft size={13} />}
                        <span>{pane.actionLabel}</span>
                        {pane.actionDir === "push" && <ArrowRight size={13} />}
                      </Button>
                    </div>
                  </div>
                  <TransferAddress key={pane.deviceId} pane={pane} copy={copy} api={api} onToast={onToast} />
                  {newFolderSide === pane.side && transferPaneReady(pane) && (
                    <form className="flex shrink-0 items-center gap-1 border-b border-border p-2" onSubmit={(event) => void handleMkdir(event, pane)}>
                      <Input autoFocus name="folderName" required placeholder={copy.newFolderPrompt} aria-label={copy.newFolderPrompt}
                        onKeyDown={(event) => { if (event.key === "Escape") setNewFolderSide(""); }} />
                      <Button type="submit" size="icon-sm" aria-label={copy.newFolderBtn}><Check /></Button>
                      <Button type="button" variant="ghost" size="icon-sm" aria-label={copy.cancelBtn} onClick={() => setNewFolderSide("")}><X /></Button>
                    </form>
                  )}
                  <div key={pane.path} className="min-h-0 flex-1 divide-y divide-border/50 overflow-y-auto">
                    {pane.failed ? (
                      <div role="alert" className="flex flex-wrap items-center justify-center gap-2 p-3 text-[13px] text-muted-foreground">
                        <span title={pane.error}>{pane.needsUpdate ? copy.updatePeer : copy.dirFailed}</span>
                        <Button type="button" variant="outline" size="xs" onClick={() => void pane.navigate(pane.retryPath, pane.retryBack)}>{copy.retryDir}</Button>
                      </div>
                    ) : pane.loading || !pane.path || !pane.entries.length ? (
                      <div role="status" className="p-4 text-center text-[13px] text-muted-foreground">{pane.loading || !pane.path ? copy.loadingDir : copy.emptyDir}</div>
                    ) : (
                      pane.entries.map((en) => {
                        const checked = pane.selected.has(en.path);
                        return (
                          <div
                            key={en.path}
                            className={`flex h-9 items-center gap-2 px-2.5 text-[13px] ${checked ? "bg-[var(--hg-accent)]/12" : "hover:bg-muted/35"}`}
                          >
                            {!en.isDir ? (
                              <input
                                type="checkbox"
                                aria-label={en.name}
                                checked={checked}
                                onChange={(e) => {
                                  const next = new Set(pane.selected);
                                  if (e.target.checked) next.add(en.path);
                                  else next.delete(en.path);
                                  pane.setSelected(next);
                                }}
                              />
                            ) : (
                              <span className="w-3.5 shrink-0" />
                            )}
                            <button
                              type="button"
                              title={en.path}
                              className="flex h-full min-w-0 flex-1 cursor-pointer items-center gap-1.5 text-left"
                              onClick={() => {
                                if (en.isDir) {
                                  void pane.navigate(en.path);
                                } else {
                                  const next = new Set(pane.selected);
                                  if (next.has(en.path)) next.delete(en.path);
                                  else next.add(en.path);
                                  pane.setSelected(next);
                                }
                              }}
                            >
                              {en.isDir ? <Folder size={14} className="shrink-0 text-[var(--hg-accent)]" /> : <File size={14} className="shrink-0 text-muted-foreground" />}
                              <span className="truncate text-foreground">{en.name}</span>
                            </button>
                            <span className="shrink-0 font-mono text-[13px] text-muted-foreground tabular-nums">
                              {en.isDir ? "--" : fmtBytes(en.size)}
                            </span>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              ))}
            </div>

            {/* Collapsible unified transfer queue */}
            <div className="shrink-0 border-t border-border bg-card/85">
              <div className="flex h-9 items-center justify-between gap-2 px-3">
                <button
                  type="button"
                  className="cursor-pointer text-[13px] font-semibold text-foreground"
                  onClick={() => setQueueOpen((v) => !v)}
                >
                  {copy.queueTitle || "Transfer Queue"} ({activeJobsCount}/{jobs.length})
                </button>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="h-7 px-2 text-[13px]"
                    onClick={async () => {
                      await wbApi(api, "POST", "/api/ui/transfer/jobs/clear-finished");
                      await loadRoomsAndJobs();
                    }}
                  >
                    {copy.clearDoneBtn || "Clear Done"}
                  </Button>
                </div>
              </div>
              {queueOpen && jobs.length > 0 && (
                <div className="max-h-[140px] divide-y divide-border/50 overflow-y-auto border-t border-border">
                  {jobs.slice(0, 20).map((j) => {
                    const pct = j.totalBytes > 0 ? Math.min(100, Math.round((j.transferredBytes / j.totalBytes) * 100)) : j.status === "done" ? 100 : 0;
                    return (
                      <div key={j.jobId} className="flex h-9 items-center gap-2 px-3 text-[13px]">
                        <span className="min-w-0 flex-1 truncate text-foreground">{j.fileName}</span>
                        <span className="shrink-0 font-mono uppercase text-muted-foreground">{j.transport || "--"}</span>
                        <span className="w-[100px] shrink-0 overflow-hidden rounded-[2px] bg-muted h-1.5">
                          <span className="block h-full bg-[var(--hg-accent)]" style={{ width: `${pct}%` }} />
                        </span>
                        <span className="w-[74px] shrink-0 text-right font-mono tabular-nums text-muted-foreground">
                          {j.status === "running" ? `${pct}%` : j.status}
                        </span>
                        {j.status === "running" && (
                          <Button type="button" variant="outline" size="xs" className="h-6 w-6 px-0" onClick={async () => { await wbApi(api, "POST", `/api/ui/transfer/jobs/${encodeURIComponent(j.jobId)}/pause`); await loadRoomsAndJobs(); }}>
                            <Pause size={12} />
                          </Button>
                        )}
                        {(j.status === "paused" || j.status === "error") && (
                          <Button type="button" variant="outline" size="xs" className="h-6 w-6 px-0" onClick={async () => { await wbApi(api, "POST", `/api/ui/transfer/jobs/${encodeURIComponent(j.jobId)}/resume`); await loadRoomsAndJobs(); }}>
                            <Play size={12} />
                          </Button>
                        )}
                        {["running", "paused", "queued"].includes(j.status) && (
                          <Button type="button" variant="outline" size="xs" className="h-6 w-6 px-0" onClick={async () => { await wbApi(api, "POST", `/api/ui/transfer/jobs/${encodeURIComponent(j.jobId)}/cancel`); await loadRoomsAndJobs(); }}>
                            <X size={12} />
                          </Button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}
      </main>
    </section>
  );
}
