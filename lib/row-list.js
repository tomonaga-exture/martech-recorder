// Reconcile by record identity, never by event name or timestamp. Keep only the
// mounted nodes and their display dependencies, not payloads or copies of HTML.
const lists = new WeakMap();

export function clearRows(list) {
  lists.delete(list);
  list.replaceChildren();
}

export function patchRows(list, collect) {
  const previous = lists.get(list) || new Map();
  const next = new Map();
  const changed = [];
  const html = [];
  collect((key, version, render) => {
    // Never collapse two input rows, even if a source supplied a repeated key.
    let ordinal = 1;
    const original = key;
    while (next.has(key)) key = original + ":" + ordinal++;
    const old = previous.get(key);
    if (old && old.version.length === version.length &&
        version.every((value, index) => old.version[index] === value)) {
      next.set(key, old);
    } else {
      const row = { version, node: null };
      changed.push(row);
      html.push(render().trim());
      next.set(key, row);
    }
  });

  // Each renderer produces exactly one row. Parse additions as a batch.
  if (changed.length) {
    const template = list.ownerDocument.createElement("template");
    template.innerHTML = html.join("");
    let node = template.content.firstElementChild;
    for (const row of changed) {
      row.node = node;
      node = node.nextElementSibling;
    }
  }
  const active = list.ownerDocument.activeElement;
  let refocus;
  for (const [key, row] of previous) {
    const replacement = next.get(key);
    if (replacement === row) continue;
    if (row.node === active) refocus = replacement?.node;
    row.node.remove();
  }
  // Walk the desired order, including late HAR entries and recovered queues.
  // Appending one record never detaches or re-appends the existing prefix.
  let cursor = list.firstElementChild;
  for (const { node } of next.values()) {
    if (node === cursor) cursor = cursor.nextElementSibling;
    else list.insertBefore(node, cursor);
  }
  lists.set(list, next);
  refocus?.focus({ preventScroll: true });
}
