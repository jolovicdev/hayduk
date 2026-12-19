import { For, Show, createEffect, createSignal, on } from "solid-js";
import { ConsoleView } from "../components/ConsoleView";
import { EmptyState } from "../components/EmptyState";
import { FilterSelect } from "../components/FilterSelect";
import { LaunchDialog } from "./LaunchDialog";
import { activateTab, detach, interactOutput, interactSID, interactTabs, write } from "../stores/interact";
import { modules, sessions } from "../stores/store";
import { ws } from "../ws/singleton";
import { flash } from "../statusflash";
import { interactPrompt } from "./format";
import { Btn, runFlash } from "./form";
import { MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES, joinRemote, parentRemote, parseProcesses, type ProcessRow } from "./sessionTools";
import { base64ToBytes, bytesToBase64, downloadBytes } from "../bytes";
import type { FileTransferPayload, FsEntry, FsListPayload } from "../protocol/types";
import { errorMessage } from "../errors";

export function InteractView() {
  const session = () => sessions()[interactSID()];
  const isMeterpreter = () => session()?.type === "meterpreter";

  const [toolsOpen, setToolsOpen] = createSignal(false);
  const [toolBusy, setToolBusy] = createSignal("");
  const [toolOutput, setToolOutput] = createSignal("");
  const [processes, setProcesses] = createSignal<ProcessRow[]>([]);
  const [shot, setShot] = createSignal<{ data: string; filename: string } | null>(null);
  const [fsPath, setFsPath] = createSignal("");
  const [fsDraft, setFsDraft] = createSignal("");
  const [fsSep, setFsSep] = createSignal("/");
  const [fsEntries, setFsEntries] = createSignal<FsEntry[]>([]);
  const [fsLoaded, setFsLoaded] = createSignal(false);
  const [postOpen, setPostOpen] = createSignal(false);
  const [postModules, setPostModules] = createSignal<string[]>([]);
  const [postChoice, setPostChoice] = createSignal("");
  const [postLaunch, setPostLaunch] = createSignal<string | undefined>(undefined);

  let uploadEl!: HTMLInputElement, toolReq = 0, postReq = 0;

  async function withTool(label: string, failMsg: string, fn: (sid: string, stale: () => boolean) => Promise<void>) {
    const sid = interactSID();
    if (!sid || toolBusy()) return;
    const tok = ++toolReq, stale = () => interactSID() !== sid || toolReq !== tok;
    setToolBusy(label);
    try { await fn(sid, stale); }
    catch (e) { if (!stale()) flash(errorMessage(e) || failMsg); }
    finally { if (toolReq === tok) setToolBusy(""); }
  }

  async function fire(method: string, params: (sid: string) => unknown, okMsg: string, failMsg: string) {
    const sid = interactSID();
    if (!sid || toolBusy()) return;
    try { await ws.command(method, params(sid)); if (interactSID() === sid) flash(okMsg); }
    catch (e) { if (interactSID() === sid) flash(errorMessage(e) || failMsg); }
  }

  createEffect(on(interactSID, (sid) => {
    toolReq++; postReq++;
    setToolBusy(""); setFsLoaded(false); setFsEntries([]); setFsPath(""); setFsDraft("");
    setShot(null); setProcesses([]); setToolOutput(""); setPostOpen(false); setPostModules([]); setPostChoice("");
    setPostLaunch(undefined);
    if (sid && toolsOpen() && isMeterpreter()) void loadDir("");
  }, { defer: true }));

  const run = (label: string, command: string) => withTool(label, `${label} failed`, async (sid, stale) => {
    const res = await ws.command<{ output: string }>("session.run", { sid, command });
    if (stale()) return;
    setToolOutput(res.output || "(no output)");
    if (label === "Processes") setProcesses(parseProcesses(res.output));
  });

  const screenshot = () => withTool("Screenshot", "screenshot failed", async (sid, stale) => {
    const res = await ws.command<FileTransferPayload>("session.screenshot", { sid });
    if (stale()) return;
    if (res.dataBase64) { setShot({ data: res.dataBase64, filename: res.filename || "screenshot.jpeg" }); setToolOutput(""); }
    else setToolOutput(res.savedPath ? `Screenshot saved on the msfrpcd host at ${res.savedPath}` : res.output || "(no output)");
  });

  async function loadDirInner(sid: string, path: string, stale: () => boolean) {
    const res = await ws.command<FsListPayload>("session.fs_list", { sid, path });
    if (stale()) return;
    setFsPath(res.path); setFsDraft(res.path); setFsSep(res.separator || "/");
    setFsEntries(res.entries ?? []); setFsLoaded(true);
  }
  const loadDir = (path = "") => withTool("Files", "directory listing failed", (sid, stale) => loadDirInner(sid, path, stale));

  const downloadFile = (name: string) => withTool("Download", "download failed", async (sid, stale) => {
    const res = await ws.command<FileTransferPayload>("session.file_download", { sid, path: joinRemote(fsPath(), name, fsSep()) });
    if (stale()) return;
    if (res.dataBase64 || !res.savedPath) {
      downloadBytes(res.filename || name, res.dataBase64 ? base64ToBytes(res.dataBase64) : new Uint8Array());
      flash(`downloaded ${res.filename || name}`);
    } else { setToolOutput(res.output || ""); flash(`saved on the msfrpcd host at ${res.savedPath}`); }
  });

  async function uploadFiles(files: FileList | null) {
    const reset = () => { if (uploadEl) uploadEl.value = ""; };
    if (!files?.length || toolBusy() || !interactSID()) return reset();
    const list = Array.from(files), over = list.find(f => f.size > MAX_UPLOAD_BYTES);
    if (over) { flash(`${over.name} exceeds the 64 MiB upload limit`); return reset(); }
    const empty = list.find(f => f.size === 0);
    if (empty) { flash(`${empty.name} is empty (nothing to upload)`); return reset(); }
    const baseDir = fsPath(), sep = fsSep();
    await withTool("Upload", "upload failed", async (sid, stale) => {
      const aborted = () => { if (!stale()) return false; flash("upload aborted: session changed"); return true; };
      for (const file of list) {
        if (aborted()) return;
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (aborted()) return;
        if (bytes.length === 0) { flash(`${file.name} is empty (nothing to upload)`); return; }
        if (bytes.length > MAX_UPLOAD_BYTES) { flash(`${file.name} exceeds the 64 MiB upload limit`); return; }
        const path = joinRemote(baseDir, file.name, sep);
        for (let off = 0; off < bytes.length; off += UPLOAD_CHUNK_BYTES) {
          if (aborted()) return;
          await ws.command("session.file_upload", {
            sid, path, dataBase64: bytesToBase64(bytes.subarray(off, off + UPLOAD_CHUNK_BYTES)), append: off > 0,
          });
          if (aborted()) return;
        }
      }
      flash(`uploaded ${list.length} file${list.length === 1 ? "" : "s"} to ${baseDir}`);
      await loadDirInner(sid, baseDir, stale);
    });
    reset();
  }

  async function openPostPicker() {
    const sid = interactSID();
    if (!sid || toolBusy()) return;
    const tok = ++postReq;
    setPostOpen(true); setPostChoice("");
    try {
      const res = await ws.command<{ modules: string[] }>("session.post_modules", { sid });
      if (interactSID() === sid && postReq === tok) setPostModules(res.modules ?? []);
    } catch { if (interactSID() === sid && postReq === tok) setPostModules(modules()?.post ?? []); }
  }

  const tools: [string, () => unknown][] = [
    ["Sysinfo", () => run("Sysinfo", "sysinfo")],
    ["Processes", () => run("Processes", "ps")],
    ["Getsystem", () => run("Getsystem", "getsystem")],
    ["Exploit suggester", () => fire("session.post", sid => ({ sid, module: "multi/recon/local_exploit_suggester" }),
      "exploit suggester running; output streams in the session console", "exploit suggester failed")],
    ["Screenshot", screenshot],
    ["Keylog start", () => run("Keylog", "keylog_start")],
    ["Keylog dump", () => run("Keylog dump", "keylog_dump")],
    ["Hashdump", () => fire("module.execute", sid => ({ type: "post", name: "windows/gather/hashdump", options: { SESSION: sid } }),
      "hashdump launched; results land in Credentials and the event log", "hashdump failed")],
    ["Post module…", openPostPicker],
  ];

  return (
    <Show when={interactTabs().length > 0} fallback={
      <div class="console"><EmptyState icon="terminal-window" title="No session attached" body="Right-click a session or host and choose Interact." /></div>
    }>
      <div class="session-tabs" role="tablist" aria-label="Open session consoles">
        <For each={interactTabs()}>{(tabSid) => (
          <span class="stab" classList={{ on: tabSid === interactSID() }}>
            <button class="stab-main" role="tab" aria-selected={tabSid === interactSID()} onClick={() => activateTab(tabSid)}>
              Session {tabSid} · {sessions()[tabSid]?.type ?? "gone"}
            </button>
            <button class="stab-close" aria-label={`Close session ${tabSid} console`} onClick={() => runFlash(detach(tabSid), "detach failed")}>
              <i aria-hidden="true" class="ph ph-x"></i>
            </button>
          </span>
        )}</For>
      </div>
      <Show when={interactSID()} fallback={
        <div class="console"><EmptyState icon="terminal-window" title="No active session selected" body="Select an open session tab above, or attach from Hosts or Sessions." /></div>
      }>
        <div class="sess-head">
          <i aria-hidden="true" class="ph ph-broadcast live"></i>
          <span class="who">session {interactSID()} · {session()?.type ?? ""} · {session()?.username || session()?.targetHost || ""}</span>
          <span class="spacer"></span>
          <Show when={isMeterpreter()}>
            <button class="abtn" aria-pressed={toolsOpen()} onClick={() => {
              const next = !toolsOpen(); setToolsOpen(next);
              if (next && isMeterpreter() && !fsLoaded()) void loadDir("");
            }}><i class="ph ph-gear"></i>Tools</button>
          </Show>
          <Btn icon="x" label="Detach" onClick={() => runFlash(detach(), "detach failed")} />
        </div>
        <Show when={toolsOpen() && isMeterpreter()}>
          <div class="tools-panel">
            <div class="tools-actions">
              <For each={tools}>{([label, fn]) => <Btn label={label} disabled={!!toolBusy()} onClick={() => void fn()} />}</For>
            </div>
            <Show when={postOpen()}>
              <div class="tools-actions">
                <FilterSelect label="post modules" options={postModules().map(m => ({ value: m }))} value={postChoice()} onChange={setPostChoice} />
                <Btn cls="abtn primary" label="Configure…" disabled={!postChoice()} onClick={() => { setPostLaunch(postChoice()); setPostOpen(false); }} />
                <Btn label="Cancel" onClick={() => { postReq++; setPostOpen(false); }} />
              </div>
            </Show>
            <Show when={shot()}>{(s) => (
              <div class="shot-view">
                <img src={`data:image/jpeg;base64,${s().data}`} alt={`Screenshot from session ${interactSID()}`} />
                <div class="tools-actions">
                  <span class="dim">{s().filename}</span>
                  <Btn icon="download-simple" label="Save" onClick={() => downloadBytes(s().filename, base64ToBytes(s().data), "image/jpeg")} />
                  <Btn label="Dismiss" onClick={() => setShot(null)} />
                </div>
              </div>
            )}</Show>
            <div class="tools-fs">
              <div class="tools-actions">
                <input value={fsDraft()} onInput={(e) => setFsDraft(e.currentTarget.value)}
                  onKeyDown={(e) => { if (e.key === "Enter" && !toolBusy()) void loadDir(fsDraft()); }}
                  placeholder="remote path, e.g. C:\Users" aria-label="Remote path" />
                <Btn label="Go" disabled={!!toolBusy()} onClick={() => void loadDir(fsDraft())} />
                <Btn icon="arrow-up" label="Up" disabled={!!toolBusy() || !fsLoaded()} onClick={() => void loadDir(parentRemote(fsPath(), fsSep()))} />
                <Btn icon="upload-simple" label="Upload" disabled={!!toolBusy() || !fsLoaded()} onClick={() => uploadEl?.click()} />
                <input ref={uploadEl} type="file" multiple hidden aria-label="Upload files to the remote directory"
                  onChange={(e) => void uploadFiles(e.currentTarget.files)} />
              </div>
              <Show when={fsLoaded()}>
                <div class="tools-table" role="list" aria-label={`Files in ${fsPath()}`}>
                  <For each={fsEntries()} fallback={<div class="tools-row"><span class="dim">empty directory</span></div>}>{(f) => (
                    <div class="tools-row" role="listitem">
                      <Show when={f.kind === "dir"} fallback={<span class="fsname"><i aria-hidden="true" class="ph ph-file"></i>{f.name}</span>}>
                        <button class="fsdir" disabled={!!toolBusy()} onClick={() => void loadDir(joinRemote(fsPath(), f.name, fsSep()))}>
                          <i aria-hidden="true" class="ph ph-folder"></i>{f.name}
                        </button>
                      </Show>
                      <span class="dim">{f.kind === "dir" ? "dir" : `${f.size} B`}</span>
                      <Show when={f.kind !== "dir"}>
                        <Btn icon="download-simple" label="Download" disabled={!!toolBusy()} onClick={() => void downloadFile(f.name)} />
                      </Show>
                    </div>
                  )}</For>
                </div>
              </Show>
            </div>
            <Show when={processes().length > 0}>
              <div class="tools-table">
                <For each={processes()}>{(p) => (
                  <div class="tools-row">
                    <span class="m">{p.pid}</span><span>{p.name}</span><span class="dim">{p.detail}</span>
                    <Btn label="Kill" disabled={!!toolBusy()} onClick={() => void run("Kill", `kill ${p.pid}`)} />
                    <Btn label="Migrate" disabled={!!toolBusy()} onClick={() => void run("Migrate", `migrate ${p.pid}`)} />
                  </div>
                )}</For>
              </div>
            </Show>
            <Show when={toolOutput()}><pre class="toolout">{toolBusy() ? `${toolBusy()}…\n` : ""}{toolOutput()}</pre></Show>
          </div>
        </Show>
        <ConsoleView output={interactOutput}
          prompt={interactPrompt(session()?.type, interactSID())} busy={false} target={interactSID}
          placeholder={isMeterpreter() ? "type a meterpreter command" : "type a shell command"}
          write={(cmd, target) => runFlash(write(cmd, target ?? interactSID()), "session write failed")}
          tabComplete={async () => []} />
      </Show>
      <Show when={postLaunch()}>{(path) => (
        <LaunchDialog type="post" path={path()} prefillSession={interactSID()} onClose={() => setPostLaunch(undefined)} />
      )}</Show>
    </Show>
  );
}
