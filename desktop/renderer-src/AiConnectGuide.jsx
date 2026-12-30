import React, { useEffect, useRef, useState } from "react";
import { Tabs } from "radix-ui";
import { Check, Copy, KeyRound, Link2, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { DialogClose, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { ICON_CLS, ICON_SIZE, ICON_STROKE, ICON_STROKE_CHECK } from "@/lib/icons";

function guideConnection(state, local) {
  if (local || state.phase !== "connected" || (state.tunnelState && state.tunnelState !== "online")) return null;
  // RuntimeManager.getConnectorUrl appends the raw session secret, including any literal "+" or "&".
  const raw = state.connectorUrl || "";
  const separator = "?secret-key=";
  const index = raw.indexOf(separator);
  if (index < 0) return null;
  const url = raw.slice(0, index);
  const key = raw.slice(index + separator.length);
  if (!key || !URL.canParse(url)) return null;
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash ||
      parsed.pathname !== "/mcp" || /^(localhost|127\..*|\[::1\])$/i.test(parsed.hostname)) return null;
  return { url, key, display: state.settings.urlMaskMode === "full" ? "https://••••••••/mcp" : url };
}

function useGuideClipboard(api, connection) {
  const [feedback, setFeedback] = useState(null);
  const request = useRef(0);
  useEffect(() => {
    setFeedback(null);
    return () => { request.current += 1; };
  }, [connection?.url, connection?.key]);
  useEffect(() => {
    if (!feedback || feedback.pending) return;
    const timer = setTimeout(() => setFeedback(null), 2000);
    return () => clearTimeout(timer);
  }, [feedback]);
  const write = async (kind, text) => {
    const id = ++request.current;
    setFeedback({ kind, pending: true });
    try {
      // The desktop bridge confirms sensitive copies and can return a cancellation.
      const result = kind === "connector"
        ? await api.invoke("copyConnectorUrl")
        : await api.invoke("copyText", { text });
      if (id === request.current) setFeedback(result?.canceled ? null : { kind, ok: result?.ok });
    } catch {
      if (id === request.current) setFeedback({ kind, ok: false });
    }
  };
  return { feedback, write };
}

function CopyBlock({ desktop, clipboard, kind, label, children, value, primary = false }) {
  const { feedback, write } = clipboard;
  const active = feedback?.kind === kind;
  const copied = active && feedback.ok;
  const action = copied ? desktop.about.copiedInfoBtn : desktop.about.copyBtn;
  return (
    <div>
      <div className="flex min-w-0 items-center gap-3 rounded-[3px] border border-border bg-muted/60 py-1.5 pr-1.5 pl-3">
        <div className="min-w-0 flex-1 text-[13.5px] leading-5 [overflow-wrap:anywhere]">{children}</div>
        <Button
          type="button"
          data-ai-copy={kind}
          size="sm"
          variant={primary ? "default" : "outline"}
          className={`w-24 px-2 ${primary ? "hg-accent-btn" : ""}`}
          disabled={!value || feedback?.pending}
          aria-label={`${action} ${label}`}
          onClick={() => write(kind, value)}
        >
          {copied ? <Check strokeWidth={ICON_STROKE_CHECK} /> : <Copy strokeWidth={ICON_STROKE} />}
          <span aria-live="polite">{action}</span>
        </Button>
      </div>
      {active && !feedback.pending && !copied && (
        <p role="alert" className="mt-1 text-[13px] text-destructive">{desktop.aiConnect.copyError}</p>
      )}
    </div>
  );
}

function Step({ number, title, children }) {
  return (
    <section className="grid grid-cols-[24px_minmax(0,1fr)] gap-x-2 gap-y-2">
      <span className="font-mono text-[14px] font-semibold leading-5 text-[var(--hg-accent-text)]">{number}</span>
      <h3 className="text-[14px] font-semibold leading-5">{title}</h3>
      <div className="col-start-2 space-y-2 text-[13.5px] leading-5">{children}</div>
    </section>
  );
}

function GuideSteps({ client, desktop, endpoint, onSetupFixed, api }) {
  const copy = desktop.aiConnect;
  const grok = client === "grokbot";
  const muse = client === "muse";
  // Quick tunnels require a key even for OAuth discovery. Never put it in a login URL.
  const needsFixed = endpoint && !grok && onSetupFixed;
  const connection = needsFixed ? null : endpoint;
  const address = connection?.display || copy.url;
  const instructions = (url) => copy.agentPrompt.replace("{url}", () => url);
  const clipboard = useGuideClipboard(api, connection);
  return (
    <div className={`px-5 py-5 ${muse ? "space-y-5" : "space-y-8"}`}>
      {!endpoint && <p role="status" className="text-[13.5px] text-[var(--hg-accent-text)]">{copy.needsTunnel}</p>}
      {needsFixed && (
        <div className="flex items-center justify-between gap-3 text-[13.5px]">
          <p role="status">{copy.needsFixed}</p>
          <Button type="button" size="sm" className="hg-accent-btn" onClick={onSetupFixed}>
            {desktop.quickGuide.steps.domain.title}
          </Button>
        </div>
      )}
      <Step number="01" title={grok ? copy.grokStep : muse ? copy.museStep : copy.geminiStep}>
        {client === "gemini" && <p className="text-muted-foreground">{copy.geminiPath}</p>}
        <CopyBlock
          desktop={desktop}
          clipboard={clipboard}
          kind={grok ? "connector" : "url"}
          label={copy.url}
          primary
          value={connection?.url}
        >
          <span className="font-mono">{address}{grok && connection ? "?secret-key=••••••••" : ""}</span>
        </CopyBlock>
        {muse && connection && (
          <>
            <p className="pt-1 text-muted-foreground">{copy.museAgent}</p>
            <CopyBlock
              desktop={desktop}
              clipboard={clipboard}
              kind="prompt"
              label={copy.instructions.replace("{app}", "Muse")}
              value={instructions(connection.url)}
            >
              {instructions(address)}
            </CopyBlock>
          </>
        )}
      </Step>
      <Step number="02" title={grok ? copy.grokAdd : copy.approve}>
        <p className="text-muted-foreground">{grok ? copy.grokHint : copy.approveHint}</p>
        {!grok && (
          <CopyBlock desktop={desktop} clipboard={clipboard} kind="key" label={copy.key} value={connection?.key}>
            <span className="flex flex-wrap items-center gap-2">
              <KeyRound size={ICON_SIZE.sm} strokeWidth={ICON_STROKE} className={ICON_CLS.sm} />
              {copy.key}
              <span aria-hidden="true" className="tracking-widest text-muted-foreground">••••••••</span>
            </span>
          </CopyBlock>
        )}
      </Step>
      <Step number="03" title={copy.verify}>
        <CopyBlock desktop={desktop} clipboard={clipboard} kind="verify" label={copy.verify} value={copy.testPrompt}>
          {copy.testPrompt}
        </CopyBlock>
      </Step>
    </div>
  );
}

export default function AiConnectGuide({ clients, desktop, state, local, onSetupFixed, BrandIcon, api }) {
  const connection = guideConnection(state, local);
  return (
    <DialogContent
      data-ai-connect-guide="true"
      showCloseButton={false}
      aria-describedby={undefined}
      onOpenAutoFocus={(event) => {
        event.preventDefault();
        event.currentTarget.querySelector('[role="tab"][aria-selected="true"]')?.focus();
      }}
      className="grid h-[min(496px,calc(100dvh-32px))] w-[calc(100vw-32px)] max-w-[768px] grid-rows-[44px_minmax(0,1fr)] gap-0 overflow-hidden border-border p-0 shadow-2xl"
    >
      <div className="hg-hatch flex items-center justify-between border-b border-border pr-2 pl-4">
        <DialogTitle className="flex items-center gap-2 text-[15px]">
          <Link2 size={ICON_SIZE.md} strokeWidth={ICON_STROKE} className="text-[var(--hg-accent-text)]" />
          {desktop.aiConnect.title}
        </DialogTitle>
        <DialogClose asChild>
          <Button type="button" variant="ghost" size="icon" className="size-8" aria-label={desktop.quickGuide.close}>
            <X size={ICON_SIZE.md} strokeWidth={ICON_STROKE} className={ICON_CLS.md} />
          </Button>
        </DialogClose>
      </div>
      <Tabs.Root defaultValue="grokbot" orientation="vertical" className="flex min-h-0">
        <Tabs.List aria-label={desktop.aiConnect.title} className="w-40 shrink-0 space-y-1 overflow-y-auto border-r border-border bg-muted/40 p-2 pt-3">
          {clients.map(([id, name]) => (
            <Tabs.Trigger key={id} value={id} asChild>
              <Button
                type="button"
                variant="ghost"
                className="h-11 w-full justify-start gap-2.5 px-3 data-[state=active]:border-l-[var(--hg-accent)] data-[state=active]:bg-[var(--hg-accent-dim)] data-[state=active]:font-semibold [&_svg]:size-5!"
              >
                <BrandIcon engine={id} size={20} />
                {name}
              </Button>
            </Tabs.Trigger>
          ))}
        </Tabs.List>
        {clients.map(([id]) => (
          <Tabs.Content key={id} value={id} className="min-w-0 flex-1 overflow-y-auto outline-none">
            <GuideSteps client={id} desktop={desktop} endpoint={connection} onSetupFixed={onSetupFixed} api={api} />
          </Tabs.Content>
        ))}
      </Tabs.Root>
    </DialogContent>
  );
}
