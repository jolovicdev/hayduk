import { Show, createSignal } from "solid-js";
import { DataTable } from "../components/DataTable";
import { Modal } from "../components/modal";
import { openContextMenuFor } from "../components/contextmenu";
import { copyWithFeedback } from "../clipboard";
import { connection, creds as storeCreds } from "../stores/store";
import { ws } from "../ws/singleton";
import type { CredState } from "../protocol/types";
import { LoginDialog } from "./LoginDialog";
import { parsePort } from "./connectForm";
import { Btn, DialogFooter, Field, PortInput, createSubmit, runFlash } from "./form";

export function CredsView() {
  const connected = () => connection().status === "connected";
  const rows = () => storeCreds().filter((c): c is CredState => !!c);
  const [adding, setAdding] = createSignal(false);
  const [loginCred, setLoginCred] = createSignal<{ host: string; user: string; pass: string } | undefined>(undefined);
  const [host, setHost] = createSignal(""), [port, setPort] = createSignal("22");
  const [service, setService] = createSignal("ssh"), [user, setUser] = createSignal(""), [pass, setPass] = createSignal("");
  const form = createSubmit();
  const parsedPort = () => (port().trim() === "" ? 0 : parsePort(port()));
  const portValid = () => parsedPort() !== undefined;
  const setOpen = (next: boolean) => { setHost(""); setPort("22"); setService("ssh"); setUser(""); setPass(""); form.clear(); setAdding(next); };

  function addCred() {
    const portNum = parsedPort();
    if (portNum === undefined) return form.setError("Port must be between 1 and 65535 (or blank).");
    void form.run(async () => {
      await ws.command("db.cred_add", { host: host().trim(), port: portNum, service: service().trim(), user: user().trim(), pass: pass() });
      setOpen(false);
    });
  }

  return (
    <>
      <div class="pane-bar end"><Btn cls="tbtn" icon="plus" label="Add credential" disabled={!connected()} onClick={() => setOpen(true)} /></div>
      <DataTable
        rows={rows()} rowKey={(r) => `${r.host}:${r.port}:${r.user}:${r.pass}`}
        emptyTitle="No credentials" emptyIcon="key" empty="Recovered passwords and hashes appear here."
        onRowContextMenu={(r, e) => openContextMenuFor(e, [
          { head: r.user || "(no user)", sub: `recovered credential on ${r.host}` }, { sep: true },
          { icon: "copy", label: "Copy value", fn: () => copyWithFeedback(r.pass) },
          { icon: "copy", label: "Copy user", fn: () => copyWithFeedback(r.user) },
          ...(connected() ? [
            { sep: true },
            { icon: "key", label: "Login / Pass the Hash with this cred…", fn: () => setLoginCred({ host: r.host, user: r.user, pass: r.pass }) },
            { icon: "x", label: "Delete credential", danger: true, fn: () =>
              runFlash(ws.command("db.cred_delete", { host: r.host, port: r.port, service: r.service, user: r.user }), "credential delete failed") },
          ] : []),
        ])}
        columns={[
          { key: "host", label: "Host", mono: true }, { key: "user", label: "User", render: (r) => <b>{r.user}</b> },
          { key: "type", label: "Type", mono: true, render: (r) => <span class="dim">{r.type || "password"}</span> },
          { key: "pass", label: "Value", mono: true }, { key: "service", label: "Service", render: (r) => <span class="dim">{r.service || ""}</span> },
        ]}
      />
      <Show when={adding()}>
        <Modal title="Add credential" onClose={() => setOpen(false)} width="440px">
          <div class="mform">
            <Field label="Host"><input value={host()} onInput={(e) => setHost(e.currentTarget.value)} placeholder="10.0.0.5" autocomplete="off" /></Field>
            <div class="frow even">
              <Field label="Port"><PortInput value={port()} invalid={!portValid()} onInput={setPort} /></Field>
              <Field label="Service"><input value={service()} onInput={(e) => setService(e.currentTarget.value)} autocomplete="off" /></Field>
            </div>
            <Field label="User"><input value={user()} onInput={(e) => setUser(e.currentTarget.value)} autocomplete="off" /></Field>
            <Field label="Password or hash"><input value={pass()} onInput={(e) => setPass(e.currentTarget.value)} autocomplete="off" /></Field>
          </div>
          <DialogFooter error={!portValid() ? "Port must be between 1 and 65535 (or blank)." : form.error()}
            busy={form.busy()} label="Add credential" busyLabel="Adding…" submitClass="abtn"
            disabled={!connected() || !host().trim() || !user().trim() || !portValid()} onSubmit={addCred} />
        </Modal>
      </Show>
      <Show when={loginCred()}>{(c) => <LoginDialog host={c().host} initialCred={{ user: c().user, pass: c().pass }} onClose={() => setLoginCred(undefined)} />}</Show>
    </>
  );
}
