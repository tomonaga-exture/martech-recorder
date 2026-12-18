// Keep physical HTTP counting separate from the presentation question:
// "Which recorded event and tag execution does this physical request belong to?"
// All indexes below are local to one request group and thrown away after import.
const projection = (record, keys) => keys.map(key => record?.[key] ?? null);
const requestKeys = ["method", "url", "headers", "body", "bodyState"];
const responseKeys = ["statusCode", "headers", "body", "bodyState"];
// Key insertion order in an object is not wire evidence. Array order is.
const orderedJson = value => JSON.stringify(value, (_, child) => {
  if (!child || typeof child !== "object" || Array.isArray(child)) return child;
  return Object.fromEntries(Object.keys(child).sort().map(key => [key, child[key]]));
});
const wireParts = row => [projection(row?.request, requestKeys), projection(row?.response, responseKeys)];
const text = value => typeof value === "string" && !/^\[(?:REDACTED|MASKED|PRESENT)(?::|\])/i.test(value) ? value : "";
const originalName = parent => text(parent?.originalEventData?.event_name) || text(parent?.eventData?.event_name);
const tagIndex = value => (typeof value === "number" || (typeof value === "string" && /^\d+$/.test(value))) &&
  Number.isSafeInteger(Number(value)) && Number(value) >= 0 ? Number(value) : null;
export const isExecutedTag = tag => tag && typeof tag === "object" && tag.execute != null &&
  String(tag.publicId || "").toLowerCase() !== "paused";

export function fallbackOutboundKey(row) {
  const p = row?.parentInfo;
  return orderedJson([row?.eventId ?? null, row?.isBatched === true, wireParts(row),
    projection(p, ["index", "name", "displayName", "publicId", "type", "execute"]),
    originalName(p)]);
}

function add(map, key, value) {
  if (key == null || key === "") return;
  if (!map.has(key)) map.set(key, new Set());
  map.get(key).add(value);
}
function parentConflicts(parent, tag) {
  const a = tagIndex(parent?.index), b = tagIndex(tag?.index);
  const an = text(parent?.name), bn = text(tag?.name);
  return a != null && b != null && a !== b || an && bn && an !== bn ||
    ["publicId", "type", "displayName"].some(key => text(parent?.[key]) && text(tag?.[key]) && parent[key] !== tag[key]);
}
export function parentMatches(parent, tag) {
  const index = tagIndex(parent?.index), name = text(parent?.name);
  // Template fields can veto a mirror but never identify an execution alone.
  return (index != null && index === tagIndex(tag?.index) || name && name === text(tag?.name)) &&
    !parentConflicts(parent, tag);
}
function wireKey(row) {
  // Incomplete stubs (e.g. URL alone) do not identify a matching physical HTTP.
  if (!text(row?.request?.method) || !text(row?.request?.url) || row?.response?.statusCode == null) return "";
  return orderedJson(wireParts(row));
}
const capCandidates = 64;
const base = { eventId: null, eventPosition: null, eventName: null, tagPosition: null, candidateCount: 0 };
const ref = (entry, tagPosition = null) => ({
  eventId: entry.event.id, eventPosition: entry.position, tagPosition
});

export function createFiringOriginResolver(groupId, orderedEntries, physicalRows, eventIdKey) {
  const byId = new Map(), byName = new Map(), byIndex = new Map(), byTagName = new Map();
  const byWire = new Map(), wireCache = new WeakMap();
  const keyFor = row => {
    if (!row || typeof row !== "object") return "";
    if (!wireCache.has(row)) wireCache.set(row, wireKey(row));
    return wireCache.get(row);
  };
  // Ignore tag-level logs that have no matching physical record. In particular,
  // never manufacture new physical requests from these copies.
  const physicalWire = new Map();
  for (const row of physicalRows) {
    const key = keyFor(row);
    if (!key) continue;
    if (!physicalWire.has(key)) physicalWire.set(key, { identified: new Set(), idless: 0 });
    const bucket = physicalWire.get(key), id = eventIdKey(row?.eventId);
    if (id) bucket.identified.add(id);
    else bucket.idless++;
  }
  for (const [position, { event, message }] of orderedEntries.entries()) {
    const entry = { event, position, rawId: eventIdKey(message.eventId),
      name: text(message.eventName) || text(message.eventData?.event_name) || text(message.title) };
    add(byId, entry.rawId, entry);
    add(byName, entry.name, entry);
    let tagPosition = 0;
    for (const tag of Array.isArray(message.tagInfo) ? message.tagInfo : []) {
      if (!isExecutedTag(tag)) continue;
      const exec = { entry, tag, tagPosition: tagPosition++ };
      add(byIndex, tagIndex(tag.index), exec);
      add(byTagName, text(tag.name), exec);
      for (const copy of Array.isArray(tag.serverSideHttpMessages) ? tag.serverSideHttpMessages : []) {
        if (copy?.groupId != null && String(copy.groupId) !== groupId) continue;
        if (copy?.eventId != null && copy.eventId !== "" &&
            (!eventIdKey(copy.eventId) || eventIdKey(copy.eventId) !== eventIdKey(message.eventId))) continue;
        // Many copies can carry a large body; only persist a key for physical
        // rows, not a second serialized string for every matching tag mirror.
        const key = wireCache.get(copy) ?? wireKey(copy);
        if (!physicalWire.has(key)) continue;
        if (!byWire.has(key)) byWire.set(key, new Map());
        const copies = byWire.get(key), copyId = eventIdKey(copy.eventId);
        if (!copies.has(copyId)) copies.set(copyId, new Set());
        copies.get(copyId).add(exec);
      }
    }
  }
  return row => {
    const id = eventIdKey(row?.eventId), parent = row?.parentInfo, name = originalName(parent);
    const namedEntries = name ? byName.get(name) : null;
    const identified = id ? byId.get(id) : null;
    const hasParent = tagIndex(parent?.index) != null || Boolean(text(parent?.name));
    const parentCandidates = hasParent ? [...new Set([
      ...(byIndex.get(tagIndex(parent?.index)) ?? []), ...(byTagName.get(text(parent?.name)) ?? [])
    ])] : [];
    const matchingParent = parentCandidates.filter(x => parentMatches(parent, x.tag));
    const key = keyFor(row), wire = physicalWire.get(key), byCopyId = byWire.get(key), copySet = new Set();
    for (const [copyId, executions] of byCopyId || []) {
      // An explicitly identified tag copy can never be recycled for its
      // physically separate but wire-identical ID-less sibling.
      if (copyId && (id ? copyId !== id : wire?.identified.has(copyId))) continue;
      for (const execution of executions) {
        if (!id && wire?.identified.has(execution.entry.rawId)) continue;
        if (id && !copyId && (wire?.idless || wire?.identified.size > 1) && execution.entry.rawId !== id) continue;
        copySet.add(execution);
      }
    }
    const copies = [...copySet];
    const conflict = () => ({ ...base, kind: "conflict", evidence: "conflict" });
    if (row?.groupId != null && String(row.groupId) !== groupId) return conflict();
    if (row?.eventId != null && row.eventId !== "" && !identified) return conflict();
    // An index or name was observed, but every such execution contradicts
    // another parent field. Do not silently fall back to eventId alone.
    if (parentCandidates.length && !matchingParent.length) return conflict();

    // A physical row may be mirrored even under other tags. Its enclosing
    // canonical parent identifies the sender, not the parentInfo inside a copy.
    let matchingCopies = copies.filter(x => hasParent
      ? parentMatches(parent, x.tag)
      : !parentConflicts(parent, x.tag));
    if (!matchingCopies.length && !matchingParent.length && copies.length &&
        copies.every(x => parentConflicts(parent, x.tag))) return conflict();
    if (!id && wire?.idless > 1) {
      // Two ID-less physical records may be byte-for-byte identical. A single
      // tag-local copy can't distinguish them. Only use independent parent
      // evidence to narrow their provenance; all physical rows still count.
      if (hasParent) matchingCopies = [];
      else if (!name && new Set(matchingCopies.map(x => x.entry)).size <= 1) matchingCopies = [];
    }
    let execs = matchingCopies.length ? matchingCopies : matchingParent;
    if (!matchingCopies.length && matchingParent.length && copies.length) {
      const seenIn = new Set(copies.map(x => x.entry));
      if (!matchingParent.some(x => seenIn.has(x.entry))) return conflict();
    }
    // For an ID-less batch, source name alone cannot override contradictory
    // scoped execution evidence. Nor can the outgoing GA4 en= identify its input.
    let entries = execs.length ? new Set(execs.map(x => x.entry)) : null;
    const evidence = identified ? "event-id" : matchingCopies.length ? "tag-http" :
      matchingParent.length ? "parent-tag" : name ? "parent-event-name" : "none";
    const constrain = set => {
      if (!entries) entries = new Set(set || []);
      else entries = new Set([...entries].filter(x => set?.has(x)));
    };
    if (identified) constrain(identified);
    if (name && (namedEntries || text(parent?.originalEventData?.event_name) || !identified)) {
      // If a parent explicitly names an event outside this export, don't pick
      // another event just because its tag happens to share a name.
      if (!namedEntries && !entries) {
        return { ...base, kind: "unknown", evidence: "parent-event-name", eventName: name };
      }
      constrain(namedEntries);
    }
    if (entries?.size === 0) return conflict();
    if (!entries) return { ...base, kind: "unknown", evidence };
    execs = execs.filter(x => entries.has(x.entry));
    const refs = [];
    const positions = new Map();
    for (const exec of execs) {
      if (!positions.has(exec.entry)) positions.set(exec.entry, []);
      positions.get(exec.entry).push(exec.tagPosition);
    }
    let count = 0;
    for (const entry of entries) {
      for (const pos of positions.get(entry) ?? [null]) {
        if (refs.length < capCandidates) refs.push(ref(entry, pos));
        count++;
      }
    }
    if (entries.size === 1) {
      const [entry] = entries;
      return { ...base, ...ref(entry, count === 1 ? refs[0].tagPosition : null),
        kind: "event", evidence, eventName: entry.name || name || null, candidateCount: count,
        ...(count > 1 ? { candidates: refs } : {}) };
    }
    const names = new Set([...entries].map(x => x.name));
    return { ...base, kind: "ambiguous", evidence, eventName: names.size === 1 ? [...names][0] || null : null,
      candidateCount: count, candidates: refs };
  };
}
