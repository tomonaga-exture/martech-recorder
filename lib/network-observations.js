import { utf8ReadShape } from "./response-preview.js";

// Keep the two observation streams independent. An apparent one-to-one
// match may cease to be unique on the very next onRequestFinished callback.
// The projection returned by reconcile() is disposable; neither stream ever
// uses a value inferred from the other stream as its own evidence.
function byteCount(n) {
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function responseProgress(entry, history, status, fingerprint) {
  const response = entry.response || {};
  const headers = Array.isArray(response.headers) ? response.headers : [];
  const values = name => headers.filter(h => String(h?.name).toLowerCase() === name)
    .map(h => String(h.value).trim().toLowerCase()).join(",");
  const transfer = values("transfer-encoding");
  const length = values("content-length");
  // Content-Length describes encoded bytes, never the decoded content.size.
  const declaredSize = !transfer && /^\d+$/.test(length) ? byteCount(Number(length)) : null;
  const { blocked, send, wait, receive } = entry.timings || {};
  // In Chrome these phases precede the first body byte. Unlike total time,
  // they stay fixed while receive grows. Neither a socket nor a URL is an ID.
  const timing = [blocked, send, wait, receive].every(n => Number.isFinite(n) && n >= 0) &&
    wait > 0 && (send > 0 || blocked > 0) ? fingerprint([blocked, send, wait].join("/")) : "";
  return {
    transfer, encoding: values("content-encoding"), declaredSize,
    responseSize: byteCount(response.content?.size), wireSize: byteCount(response.bodySize),
    timing, receive, connection: entry._connectionId ? fingerprint(String(entry._connectionId)) : "",
    receiving: history && status >= 200 && ![204, 205, 304].includes(status) &&
      String(entry.request?.method).toUpperCase() !== "HEAD" && !response._error
  };
}

function describe(entry, history, fingerprint) {
  const start = entry?.startedDateTime;
  const request = entry?.request || {};
  const key = Number.isFinite(Date.parse(start)) && request.url
    ? [start, String(request.method || "").toUpperCase(), fingerprint(request.url)].join("\n") : "";
  const token = entry._requestId ?? entry.requestId;
  const source = typeof token === "number" || (typeof token === "string" && token)
    ? fingerprint(String(token)) : "";
  const post = request.postData;
  const text = typeof post?.text === "string" ? post.text : "";
  const params = !text && Array.isArray(post?.params) && post.params.length > 0;
  const body = text ? fingerprint(text) : params ? fingerprint("params\n" + JSON.stringify(post.params)) : "";
  const status = Number(entry.response?.status) || 0;
  const duration = Math.max(0, Number(entry.time) || 0);
  const textSize = text ? (/[^\x00-\x7F]/.test(text) ? new TextEncoder().encode(text).length : text.length) : null;
  const requestSize = Number.isSafeInteger(request.bodySize) && request.bodySize >= 0
    ? request.bodySize : null;
  const short = textSize != null && requestSize > textSize;
  return { key, source, body, params, status, duration, requestSize, textSize,
    ...responseProgress(entry, history, status, fingerprint),
    // Compare wire prefixes before parsing. Without a shared browser ID a
    // known short prefix can only affect counts, never transfer evidence.
    prefixText: text, short, knownEmpty: !body && request.bodySize === 0,
    pending: history && !status && !duration };
}

// A fresh token for each getHAR call, including repeated snapshots. Two
// entries within the same snapshot can never replace each other.
export function prepareNetworkSnapshot() {
  return Symbol("HAR");
}

function countOnlyPrefix(a, b) {
  return a.body !== b.body && !(a.source && a.source === b.source) &&
    ((a.short && b.prefixText.startsWith(a.prefixText)) ||
     (b.short && a.prefixText.startsWith(b.prefixText)));
}

function canTransferEvidence(a, b) {
  if (a.source && a.source === b.source) return true;
  if (differentSizes(a, b) && !a.pending && !b.pending &&
      !verifiedProgress(a, b) && !verifiedProgress(b, a)) return false;
  // Equal lengths cannot identify an order when one body is unavailable.
  // Keep the HAR evidence alongside the completed row, without attributing
  // the other's status, initiator or response to it.
  return Boolean(a.body) === Boolean(b.body) && !a.short && !b.short;
}

function compatibleBody(a, b) {
  // A missing postData is not evidence of equality. In particular, a
  // provisional order must never acquire another order's failed response.
  if (a.requestSize != null && b.requestSize != null && a.requestSize !== b.requestSize) return false;
  if (!a.body && a.requestSize != null && b.textSize != null && !b.short && a.requestSize !== b.textSize) return false;
  if (!b.body && b.requestSize != null && a.textSize != null && !a.short && b.requestSize !== a.textSize) return false;
  if ((a.knownEmpty && b.body) || (b.knownEmpty && a.body)) return false;
  if (!a.body || !b.body || a.body === b.body) return true;
  if (countOnlyPrefix(a, b)) return true;
  if (a.source && a.source === b.source && a.prefixText && b.prefixText &&
      (a.prefixText.startsWith(b.prefixText) || b.prefixText.startsWith(a.prefixText))) return true;
  if (a.params || b.params) {
    // HAR params are parsed fields, not wire text. Only tolerate missing
    // fields, never a contradictory value for a field we can compare.
    const partial = a.params ? a : b;
    const full = a.params ? b : a;
    const values = full.packet?.capture.rawBody;
    const fields = Object.entries(partial.packet?.capture.rawBody || {});
    return fields.length > 0 && fields.every(([key, value]) =>
      Object.hasOwn(values || {}, key) && JSON.stringify(values[key]) === JSON.stringify(value));
  }
  return false;
}

function differentSizes(a, b) {
  return (a.responseSize != null && b.responseSize != null && a.responseSize !== b.responseSize) ||
    (a.wireSize != null && b.wireSize != null && a.wireSize !== b.wireSize);
}

function possibleProgress(early, late) {
  if (!early.receiving || early.duration >= late.duration ||
      (early.responseSize != null && late.responseSize != null && early.responseSize > late.responseSize) ||
      (early.wireSize != null && late.wireSize != null && early.wireSize > late.wireSize)) return false;
  if (early.source && early.source === late.source) return true;
  if (early.timing && early.timing === late.timing && early.receive < late.receive) return true;
  // With no browser ID or stable timings, increasing received bytes alone
  // mean at most a possible overlap, not identity.
  return early.wireSize != null && early.wireSize < late.wireSize &&
    (early.declaredSize == null || early.wireSize < early.declaredSize);
}

function verifiedProgress(early, late) {
  if (!possibleProgress(early, late)) return false;
  return (early.timing && early.timing === late.timing && early.receive < late.receive) ||
    (early.declaredSize != null && early.declaredSize === late.declaredSize &&
      early.wireSize != null && early.wireSize < early.declaredSize &&
      late.wireSize === early.declaredSize);
}

// An incomplete UTF-8 sequence can appear as a final replacement character
// in a preview. Do not treat U+FFFD as a wildcard: require independent
// progress evidence AND a byte boundary inside the next actual code point.
function splitUtf8Preview(early, late) {
  const before = early.packet.capture.response;
  const after = late.packet.capture.response;
  // A short HAR observation is distinct from a locally clipped preview.
  if (!before.body.endsWith("\uFFFD") ||
      (before.truncated && !(before.partialHarBody && before.capturedChars === before.originalChars)) ||
      !early.responseSize || !(late.responseSize > early.responseSize) ||
      !possibleProgress(early, late)) return false;
  const sameId = early.source && early.source === late.source;
  if (!sameId && !(early.connection && early.connection === late.connection &&
      early.timing && early.timing === late.timing && early.receive < late.receive)) return false;
  const prefix = before.body.slice(0, -1);
  if (!after.body.startsWith(prefix) || after.body.length <= prefix.length) return false;
  const read = utf8ReadShape(after);
  if (!read || read.bytes !== late.responseSize) return false;
  const encoder = new TextEncoder();
  const split = early.responseSize - encoder.encode(prefix).length;
  const nextBytes = read.splitPair && prefix.length === after.body.length - 1
    ? 4 : encoder.encode(String.fromCodePoint(after.body.codePointAt(prefix.length))).length;
  return split > 0 && split < nextBytes;
}

function compatible(a, b) {
  if (a.source && b.source && a.source !== b.source) return false;
  if (!a.pending && !b.pending && a.status !== b.status) return false;
  if (!compatibleBody(a, b)) return false;
  if (!a.pending && !b.pending) {
    if ((a.connection && b.connection && a.connection !== b.connection) ||
        (a.timing && b.timing && a.timing !== b.timing) ||
        (a.transfer && b.transfer && a.transfer !== b.transfer) ||
        (a.encoding && b.encoding && a.encoding !== b.encoding) ||
        (a.declaredSize != null && b.declaredSize != null && a.declaredSize !== b.declaredSize)) return false;
    if (differentSizes(a, b) && !possibleProgress(a, b) && !possibleProgress(b, a)) return false;
  }
  const x = a.packet?.capture.response;
  const y = b.packet?.capture.response;
  if (x?.body && y?.body && x.body !== y.body) {
    // Both observations supplied the same damaged inline text, but
    // only one loader repaired its own final character. Do not generalize
    // this to unrelated U+FFFDs or two disagreeing successful reads.
    const left = a.packet.inlineTail;
    const right = b.packet.inlineTail;
    if (left && right && left.repaired !== right.repaired && left.chars === right.chars &&
        x.contentSize > 0 && x.contentSize === y.contentSize &&
        x.body.slice(0, left.chars - 1) === y.body.slice(0, right.chars - 1)) return true;
    const [shorter, longer] = x.body.length < y.body.length ? [x, y] : [y, x];
    if (!longer.body.startsWith(shorter.body)) return splitUtf8Preview(a, b) || splitUtf8Preview(b, a);
    if (!shorter.truncated && !possibleProgress(a, b) && !possibleProgress(b, a) &&
        shorter.contentSize > 0 && longer.contentSize > 0 &&
        shorter.contentSize !== longer.contentSize) return false;
  }
  return true;
}

function candidates(row, others) {
  // Resolve the ID constraint before testing content. A contradiction
  // cannot make an anonymous request eligible to inherit the other ID.
  if (row.source) {
    const sameId = others.filter(other => other.source === row.source);
    if (sameId.length) return sameId.filter(other => compatible(row, other));
  }
  const matches = others.filter(other => compatible(row, other));
  // A partial HAR can tie a different, already finished request. Its
  // elapsed time cannot disqualify a still-growing response.
  if (row.duration > 0 && matches.every(s => s.duration > 0 &&
      !possibleProgress(row, s) && !possibleProgress(s, row)) &&
      matches.some(s => s.duration === row.duration))
    return matches.filter(s => s.duration === row.duration);
  return matches;
}

function hasExtraEvidence(row, matches) {
  const { capture } = row.packet;
  return capture.callerEvidence || capture.response.body || capture.response.headers.length ||
    (!row.pending && matches.some(other => differentSizes(row, other))) ||
    (!row.pending && ["loading", "not-loaded"].includes(capture.response.availability));
}

// A count-only overlap must not consume the only slot for another row.
// Find an augmenting path without ever transferring evidence along it.
function countOverlap(start, forward, occupied, reserved) {
  const queue = [start];
  const via = new Map([[start, null]]);
  const previous = new Map();
  for (let i = 0; i < queue.length; i++) {
    const h = queue[i];
    for (const l of forward.get(h)) {
      if (reserved.has(l) || previous.has(l)) continue;
      previous.set(l, h);
      const owner = occupied.get(l);
      if (!owner) {
        for (let slot = l; slot; slot = via.get(previous.get(slot)))
          occupied.set(slot, previous.get(slot));
        return true;
      }
      if (!via.has(owner)) {
        queue.push(owner);
        via.set(owner, l);
      }
    }
  }
  return false;
}

function reconcile(group) {
  const live = group.live.filter(row => row.packet);
  const history = group.history.filter(row => row.packet);
  const plan = [];
  // Reserve browser IDs before considering ID-less observations. Do not
  // eliminate alternatives based on which callback happened to arrive first.
  const forward = new Map(history.map(h => [h, candidates(h, live)]));
  const reverse = new Map(live.map(l => [l, candidates(l, history)]));
  const paired = new Set();
  for (const l of live) {
    const matches = reverse.get(l);
    const h = matches.length === 1 && matches[0];
    if (h && forward.get(h).length === 1 && forward.get(h)[0] === l && canTransferEvidence(h, l)) {
      paired.add(h);
      plan.push({ row: l, other: h, id: h.order < l.order ? h.id : l.id });
    } else {
      plan.push({ row: l, id: l.id });
    }
  }
  // Counting is separate from attribution. Even when indistinguishable,
  // two equal HAR rows and one completion still represent at least two
  // requests. Never discard more redundant rows than we have completions.
  const reserved = new Set(Array.from(paired, h => forward.get(h)[0]));
  const disputedPages = new Set();
  // A completion can cover at most one observed copy of a POST body.
  // Reserve exact payloads before allowing unknowns to consume count slots.
  // Neither matching transfers evidence or changes the display order.
  const bodySlots = new Map();
  const occupied = new Map();
  for (const h of history) {
    if (paired.has(h) || !(h.knownEmpty || h.body)) continue;
    bodySlots.set(h, forward.get(h).filter(l => h.knownEmpty ? l.knownEmpty : l.body === h.body));
    countOverlap(h, bodySlots, occupied, reserved);
  }
  const represented = new Set(occupied.values());
  const identified = new Set(live.filter(l => l.source).map(l => l.source));
  group.minimumExtraCount = 0;
  for (const h of history) {
    // Missing wire sizes or phase timings can rule out a safe merge, but
    // not a prior-page origin. Never use this weaker veto for counting.
    if ((h.pending || h.receiving) && !identified.has(h.source)) {
      for (const l of live) {
        if (h.packet.capture.capturePageId === l.packet.capture.capturePageId ||
            (h.source && l.source && h.source !== l.source)) continue;
        if ((h.pending || h.status === l.status) && compatibleBody(h, l)) disputedPages.add(l);
      }
    }
    if (paired.has(h)) continue;
    const matches = forward.get(h);
    const sameSource = h.source ? live.filter(l => h.source === l.source) : [];
    const unpaired = matches.length > 0 || sameSource.length > 0;
    // A conflicting packet with the same browser ID cannot be merged,
    // but it still disputes ownership by the current document.
    for (const l of sameSource) {
      if (h.packet.capture.capturePageId !== l.packet.capture.capturePageId) disputedPages.add(l);
    }
    // Multiple equal sends stay separate on the live side. Keep any
    // additional evidence on the HAR side without adding an extra send.
    if (matches.length) {
      // Even a count-only overlap can disprove a safe document assignment.
      // Isolate every plausible completion, not just the counting slot.
      for (const l of matches) {
        if (!reserved.has(l) && h.packet.capture.capturePageId !== l.packet.capture.capturePageId)
          disputedPages.add(l);
      }
      const overlap = represented.has(h) || countOverlap(h, forward, occupied, reserved);
      const bodyCovered = !bodySlots.has(h) || represented.has(h) || (!overlap && bodySlots.get(h).length > 0);
      if (bodyCovered && !hasExtraEvidence(h, matches)) {
        if (!overlap) plan.push({ row: h, id: h.id });
        continue;
      }
      // Two HAR observations with distinct evidence and a single possible
      // completion prove at least two sends, but not which one completed.
      if (!overlap) group.minimumExtraCount++;
    }
    plan.push({ row: h, id: h.id, unpaired });
  }
  for (const item of plan) if (disputedPages.has(item.row)) item.isolatePage = true;
  return plan;
}

export function networkRequestCounts(requests, observations) {
  const unpairedHistoryCount = requests.filter(r => r.unpairedHar).length;
  let minimumExtraCount = 0;
  if (unpairedHistoryCount) {
    for (const group of observations.values()) minimumExtraCount += group.minimumExtraCount || 0;
  }
  return {
    physicalRequestCount: requests.length - unpairedHistoryCount + minimumExtraCount,
    unpairedHistoryCount, minimumExtraCount
  };
}

export function reserveObservation(index, entry, snapshot, fingerprint, nextId) {
  const incoming = describe(entry, snapshot != null, fingerprint);
  const { key } = incoming;
  const group = index.get(key) || { live: [], history: [], displayed: new Map() };
  if (key) index.set(key, group);
  let row;
  if (snapshot != null) {
    const matches = candidates(incoming, group.history.filter(h =>
      h.snapshot !== snapshot && canTransferEvidence(h, incoming)));
    row = matches.find(h => h.body === incoming.body) || matches[0];
  }
  if (!row) {
    row = { ...incoming, id: nextId(), order: group.history.length + group.live.length };
    (snapshot != null ? group.history : group.live).push(row);
  } else {
    row.source ||= incoming.source;
    row.requestSize ??= incoming.requestSize;
    row.knownEmpty ||= incoming.knownEmpty;
    if (!incoming.pending && (row.pending || incoming.duration >= row.duration)) {
      for (const field of ["wireSize", "responseSize", "declaredSize", "receive"])
        row[field] = incoming[field] ?? row[field];
      for (const field of ["encoding", "transfer", "connection", "timing"])
        row[field] = incoming[field] || row[field];
      row.receiving = incoming.receiving;
    }
    if (incoming.status) row.status = incoming.status;
    row.duration = Math.max(row.duration, incoming.duration);
    row.pending = row.pending && incoming.pending;
    if (incoming.body && (!row.body || row.params || incoming.prefixText.length > row.prefixText.length)) {
      row.body = incoming.body;
      row.params = incoming.params;
      row.prefixText = incoming.prefixText;
      row.textSize = incoming.textSize;
      row.short = incoming.short;
    }
  }
  row.snapshot = snapshot;
  // Use this snapshot's sizes, not a different (possibly newer) replay.
  // Only compare decoded and wire bytes when the representation is plain.
  const partialHarBody = incoming.receiving && !entry._error &&
    (!incoming.encoding || incoming.encoding === "identity") &&
    incoming.declaredSize != null && incoming.wireSize != null && incoming.wireSize === incoming.responseSize &&
    incoming.wireSize < incoming.declaredSize;
  return { row, group, key, partialHarBody, reconcile: () => reconcile(group) };
}
