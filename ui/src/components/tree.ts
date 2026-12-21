export type TreeNode = { name: string; path: string; type: string; count: number; children: TreeNode[] };

const mkNode = (name: string, path: string, type: string): TreeNode => ({ name, path, type, count: 0, children: [] });

const COLLECTION_TYPES: Record<string, string> = {
  exploits: "exploit", auxiliary: "auxiliary", post: "post", payloads: "payload",
  encoders: "encoder", nops: "nop", evasion: "evasion",
};

function sortRecursive(n: TreeNode) {
  n.children.sort((a, b) => a.name.localeCompare(b.name));
  for (const c of n.children) sortRecursive(c);
}

export function buildModuleTree(index: Record<string, string[] | undefined>): TreeNode {
  const root = mkNode("", "", "");
  for (const [collection, list] of Object.entries(index)) {
    const type = COLLECTION_TYPES[collection];
    if (!type) continue;
    const typeNode = mkNode(collection, type, type);
    for (const path of list ?? []) {
      const parts = path.split("/");
      let cur = typeNode;
      cur.count++;
      for (let i = 0; i < parts.length; i++) {
        const seg = parts[i]!;
        if (i === parts.length - 1) {
          cur.children.push(mkNode(seg, path, type));
        } else {
          let next = cur.children.find(c => c.name === seg && c.children.length > 0);
          if (!next) {
            next = mkNode(seg, cur.path ? `${cur.path}/${seg}` : seg, type);
            cur.children.push(next);
          }
          next.count++;
          cur = next;
        }
      }
    }
    sortRecursive(typeNode);
    root.children.push(typeNode);
  }
  root.children.sort((a, b) => a.name.localeCompare(b.name));
  return root;
}

export const visibleChildren = (children: TreeNode[], expanded: boolean): TreeNode[] => (expanded ? children : []);

export function filterTree(root: TreeNode, query: string): Set<string> {
  const keep = new Set<string>();
  const q = query.trim().toLowerCase();
  if (!q) return keep;
  function walk(n: TreeNode): boolean {
    if (n.children.length === 0) {
      if (!n.type || n.path === n.type) return false;
      const hit = `${n.type}/${n.path}`.toLowerCase().includes(q);
      if (hit) keep.add(n.path);
      return hit;
    }
    let childHit = false;
    for (const c of n.children) childHit = walk(c) || childHit;
    if (childHit) keep.add(n.path);
    return childHit;
  }
  walk(root);
  return keep;
}
