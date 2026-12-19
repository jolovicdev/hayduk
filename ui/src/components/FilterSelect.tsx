import { For, Show, createEffect, createMemo, createSignal } from "solid-js";

export interface FilterOption { value: string; group?: string }

export function FilterSelect(props: {
  options: FilterOption[]; value: string; onChange: (value: string) => void; label: string; blankLabel?: string;
}) {
  const [filter, setFilter] = createSignal("");
  let selectEl: HTMLSelectElement | undefined;

  const groups = createMemo(() => {
    const match = filter().trim().toLowerCase();
    const out = new Map<string, string[]>();
    const add = (g: string, v: string) => { const b = out.get(g); if (b) b.push(v); else out.set(g, [v]); };
    let selected = false;
    for (const o of props.options) {
      const hit = !match || o.value.toLowerCase().includes(match);
      if (o.value === props.value) selected = selected || hit;
      if (hit) add(o.group ?? "", o.value);
    }
    if (props.value && !selected) {
      add(props.options.find(o => o.value === props.value)?.group ?? "", props.value);
    }
    return [...out.entries()];
  });

  createEffect(() => {
    groups();
    if (selectEl && selectEl.value !== props.value) selectEl.value = props.value;
  });

  return (
    <div class="fselect">
      <input value={filter()} onInput={(e) => setFilter(e.currentTarget.value)}
        placeholder={`filter ${props.options.length} ${props.label}`} aria-label={`Filter ${props.label}`}
        autocomplete="off" spellcheck={false} />
      <select ref={selectEl} value={props.value} aria-label={`Select ${props.label}`}
        onChange={(e) => props.onChange(e.currentTarget.value)}>
        <Show when={props.blankLabel}><option value="">{props.blankLabel}</option></Show>
        <For each={groups()} fallback={<option value="" disabled>no matches</option>}>
          {([group, values]) => (
            <Show when={group} fallback={<For each={values}>{(v) => <option value={v}>{v}</option>}</For>}>
              <optgroup label={group}><For each={values}>{(v) => <option value={v}>{v}</option>}</For></optgroup>
            </Show>
          )}
        </For>
      </select>
    </div>
  );
}
