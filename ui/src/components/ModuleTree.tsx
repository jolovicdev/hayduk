import { For, Show, createMemo, createSignal, onCleanup } from "solid-js";
import { buildModuleTree, filterTree, visibleChildren, type TreeNode } from "./tree";
import { rankChip } from "./rank";
import { copyWithFeedback } from "../clipboard";
import { moduleRanksMemo, modules } from "../stores/store";
import { openContextMenuFor } from "./contextmenu";
import { EmptyState } from "./EmptyState";

export function ModuleTree(props: { onLaunch: (type: string, path: string) => void }) {
  const [draft, setDraft] = createSignal("");
  const [query, setQuery] = createSignal("");
  const [open, setOpen] = createSignal(new Set<string>(["exploit"]));
  let timer: number | undefined;

  function onFilterInput(value: string) {
    setDraft(value);
    if (timer !== undefined) window.clearTimeout(timer);
    const trimmed = value.trim();
    if (!trimmed) { setQuery(""); return; }
    timer = window.setTimeout(() => { timer = undefined; setQuery(trimmed); }, 75);
  }

  onCleanup(() => { if (timer !== undefined) window.clearTimeout(timer); });

  const root = createMemo(() => {
    const m = modules();
    return m ? buildModuleTree(m as unknown as Record<string, string[]>) : null;
  });
  const keep = createMemo(() => (root() ? filterTree(root()!, query()) : new Set<string>()));
  const total = createMemo(() => {
    const m = modules();
    return m ? [m.exploits, m.auxiliary, m.post, m.payloads, m.encoders, m.nops, m.evasion].reduce((a, v) => a + (v?.length ?? 0), 0) : 0;
  });

  const toggle = (path: string) => setOpen(prev => {
    const next = new Set(prev);
    if (!next.delete(path)) next.add(path);
    return next;
  });

  function nodeMenu(e: MouseEvent, node: TreeNode, type: string) {
    const isLeaf = node.children.length === 0 && node.path !== type;
    openContextMenuFor(e, [
      { head: node.name, sub: node.path },
      ...(isLeaf ? [{ icon: "rocket-launch", label: "Launch…", fn: () => props.onLaunch(type, node.path) }] : []),
      { sep: true },
      { icon: "copy", label: "Copy path", fn: () => copyWithFeedback(node.path) },
    ]);
  }

  return (
    <Show when={root()} fallback={
      <nav class="tree">
        <EmptyState icon="tree" title="No modules" body={total() === 0 ? "Connect to Metasploit to browse available modules." : "No modules match this build's catalogue."} />
      </nav>
    }>
      {(r) => (
        <nav class="tree" classList={{ filtered: !!query() && keep().size === 0 }}>
          <div class="filterbox">
            <i aria-hidden="true" class="ph ph-magnifying-glass"></i>
            <input placeholder="Filter modules" value={draft()} onInput={(e) => onFilterInput(e.currentTarget.value)}
              autocomplete="off" spellcheck={false} aria-label="Filter modules" />
          </div>
          <ul>
            <For each={r().children}>{(typeNode) =>
              <Branch node={typeNode} type={typeNode.type} open={open} toggle={toggle}
                keep={keep()} query={query()} onMenu={nodeMenu} onLaunch={props.onLaunch} />
            }</For>
          </ul>
          <div class="noresult">No module matches that filter.</div>
        </nav>
      )}
    </Show>
  );
}

function Branch(props: {
  node: TreeNode; type: string; open: () => Set<string>; toggle: (p: string) => void;
  keep: Set<string>; query: string;
  onMenu: (e: MouseEvent, n: TreeNode, t: string) => void;
  onLaunch: (type: string, path: string) => void;
}) {
  const expanded = () => (props.query ? props.keep.has(props.node.path) : props.open().has(props.node.path));
  const shown = () => visibleChildren(props.node.children, expanded()).filter(c => !props.query || props.keep.has(c.path));
  return (
    <Show when={!props.query || props.keep.has(props.node.path)}>
      <li>
        <button class="trow branch" classList={{ expanded: expanded() }} aria-expanded={expanded()}
          onClick={() => props.toggle(props.node.path)} onContextMenu={(e) => props.onMenu(e, props.node, props.type)}>
          <i aria-hidden="true" class={`ph ${expanded() ? "ph-caret-down" : "ph-caret-right"} caret`}></i>
          <i aria-hidden="true" class={`ph ph-folder${expanded() ? "-open" : ""} fic`}></i>
          <span class="tlabel">{props.node.name}/</span>
          <Show when={props.node.count > 0}><span class="cnt">{props.node.count.toLocaleString()}</span></Show>
        </button>
        <ul classList={{ open: expanded() }}>
          <For each={shown()}>{(child) =>
            child.children.length === 0 ? (
              <li>
                <button class="trow leaf" title={child.path} onClick={() => props.onLaunch(props.type, child.path)}
                  onContextMenu={(e) => props.onMenu(e, child, props.type)}>
                  <i aria-hidden="true" class="ph ph-file-code mfil"></i>
                  <span class="tlabel">{child.name}</span>
                  <Show when={rankChip(moduleRanksMemo()[`${props.type}/${child.path}`])}>
                    {(chip) => <span class={`rankchip${chip().hot ? " hot" : ""}`}>{chip().label}</span>}
                  </Show>
                </button>
              </li>
            ) : (
              <Branch node={child} type={props.type} open={props.open} toggle={props.toggle}
                keep={props.keep} query={props.query} onMenu={props.onMenu} onLaunch={props.onLaunch} />
            )
          }</For>
        </ul>
      </li>
    </Show>
  );
}
