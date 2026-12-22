import { createResponseCapture, utf8ReadShape } from "./response-preview.js";

// Keep the two observation streams independent. An apparent one-to-one
// match may cease to be unique on the very next onRequestFinished callback.
// The projection returned by reconcile() is disposable; neither stream ever
// uses a value inferred from the other stream as its own evidence.
function byteCount(n) {
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

// HAR _error can be a free-form message. Keep arbitrary text out of the
// panel and exports, but distinguish different failures for reconciliation.
const networkErrors = new Set([
  "ERR_ABORTED", "ERR_BLOCKED_BY_CLIENT", "ERR_BLOCKED_BY_RESPONSE", "ERR_BLOCKED_BY_ORB",
  "ERR_BLOCKED_BY_ADMINISTRATOR", "ERR_FAILED", "ERR_NETWORK_CHANGED", "ERR_TIMED_OUT",
  "ERR_CONNECTION_CLOSED", "ERR_CONNECTION_TIMED_OUT", "ERR_CONNECTION_REFUSED",
  "ERR_CONNECTION_RESET", "ERR_CONNECTION_ABORTED", "ERR_CONNECTION_FAILED",
  "ERR_CONTENT_LENGTH_MISMATCH", "ERR_INCOMPLETE_CHUNKED_ENCODING", "ERR_CONTENT_DECODING_FAILED",
  "ERR_EMPTY_RESPONSE", "ERR_NAME_NOT_RESOLVED", "ERR_INTERNET_DISCONNECTED",
  "ERR_ADDRESS_UNREACHABLE", "ERR_SSL_PROTOCOL_ERROR", "ERR_CERT_AUTHORITY_INVALID",
  "ERR_CERT_DATE_INVALID", "ERR_CERT_COMMON_NAME_INVALID", "ERR_HTTP2_PROTOCOL_ERROR",
  "ERR_QUIC_PROTOCOL_ERROR", "ERR_TOO_MANY_REDIRECTS", "ERR_CACHE_MISS", "ERR_CACHE_READ_FAILURE"
]);

function responseProgress(entry, history, status, fingerprint) {
  const response = entry.response || {};
  const reasons = [...new Set([entry._error, response._error].filter(Boolean)
    .map(value => String(value).trim().replace(/^net::/, "")))].sort();
  const failed = reasons.length > 0;
  const networkError = reasons.length === 1 && networkErrors.has(reasons[0])
    ? "net::" + reasons[0] : failed ? "UNKNOWN" : "";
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
    failed, networkError, failureKey: failed ? fingerprint(JSON.stringify(reasons)) : "",
    responseSize: byteCount(response.content?.size), wireSize: byteCount(response.bodySize),
    timing, receive, connection: entry._connectionId ? fingerprint(String(entry._connectionId)) : "",
    receiving: history && status >= 200 && ![204, 205, 304].includes(status) &&
      String(entry.request?.method).toUpperCase() !== "HEAD" && !failed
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
  const progress = responseProgress(entry, history, status, fingerprint);
  const duration = Math.max(0, Number(entry.time) || 0);
  const textSize = text ? (/[^\x00-\x7F]/.test(text) ? new TextEncoder().encode(text).length : text.length) : null;
  const requestSize = Number.isSafeInteger(request.bodySize) && request.bodySize >= 0
    ? request.bodySize : null;
  const short = textSize != null && requestSize > textSize;
  return { key, source, body, params, status, duration, requestSize, textSize,
    ...progress,
    // Compare wire prefixes before parsing. Without a shared browser ID a
    // known short prefix can only affect counts, never transfer evidence.
    prefixText: text, short, knownEmpty: !body && request.bodySize === 0,
    // A terminal network error can also have zero status and duration.
    // Treating it as pending could pass its initiator to another request.
    pending: history && !status && !duration && !progress.failed };
}

// A fresh token for each getHAR call, including repeated snapshots. Two
// entries within the same snapshot can never replace each other.
export function prepareNetworkSnapshot(entries, index, fingerprint) {
  // On re-read a single old row may match several new rows. Detect the
  // ambiguity before the first row can consume it. No raw URLs are kept.
  const repeated = new WeakSet();
  if (entries?.length > 1 && index?.size && Array.from(index.values()).some(g => g.history.length)) {
    const seen = new Set();
    for (const entry of entries) {
      try {
        const incoming = describe(entry, true, fingerprint);
        for (const prior of index.get(incoming.key)?.history || []) {
          if (!canTransferEvidence(prior, incoming) || !compatible(prior, incoming)) continue;
          if (seen.has(prior)) repeated.add(prior);
          seen.add(prior);
        }
      } catch {
        // The per-entry import reports malformed rows without aborting the batch.
      }
    }
  }
  return repeated;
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
  if ((!a.body || a.short) && a.requestSize != null && b.textSize != null && !b.short && a.requestSize !== b.textSize) return false;
  if ((!b.body || b.short) && b.requestSize != null && a.textSize != null && !a.short && b.requestSize !== a.textSize) return false;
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
  // Chrome can report all compressed bytes (or no wire count) before it
  // finishes decoding. Growth in decoded bytes is a possible overlap for
  // counting only. verifiedProgress still gates any transfer of evidence.
  if (early.wireSize != null && early.wireSize < late.wireSize &&
      (early.declaredSize == null || early.wireSize < early.declaredSize)) return true;
  const encoded = early.encoding || late.encoding;
  return early.responseSize != null && early.responseSize < late.responseSize &&
    (early.wireSize == null || late.wireSize == null ||
      (early.wireSize === late.wireSize && !!encoded && encoded !== "identity"));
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
  if (a.failed && b.failed && a.failureKey !== b.failureKey) return false;
  // Chrome can retain a 200 status after an abort. A still-receiving
  // snapshot can later abort, but an already aborted one cannot succeed.
  if (a.failed !== b.failed && a.status && b.status && !(a.source && a.source === b.source)) {
    const [snapshot, failure] = a.failed ? [b, a] : [a, b];
    if (!snapshot.receiving) return false;
    // A terminal error cannot precede its own partial response. Require
    // both clocks to contradict progress, allowing for HAR rounding.
    if (snapshot.timing && snapshot.timing === failure.timing && failure.duration > 0 &&
        snapshot.duration > failure.duration + 1 && snapshot.receive > failure.receive + 1) return false;
  }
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
    (row.failed && matches.some(other => !other.failed)) ||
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

function sharedSnapshot(a, b) {
  if (a.snapshot === b.snapshot || a.previousSnapshots?.has(b.snapshot) ||
      b.previousSnapshots?.has(a.snapshot)) return true;
  if (a.previousSnapshots && b.previousSnapshots) {
    for (const snapshot of a.previousSnapshots) if (b.previousSnapshots.has(snapshot)) return true;
  }
  return false;
}

// A snapshot can refine a previous POST or decoded response. Keep every
// incomplete packet separate. For the lower bound only, one observed send
// may cover one compatible row per snapshot, never two in the same one.
function replayedObservations(history, forward) {
  const overlaps = new Set();
  if (history.length < 2 || history.every(h => h.snapshot === history[0].snapshot)) return overlaps;
  const countOnly = h => h.separateReplay || (h.packet.capture.request.method === "POST" &&
    (h.short || (!h.body && !h.knownEmpty)));
  const slots = [];
  const complete = new Map(), idOnly = new Map(), partial = new Map();
  for (const h of [...history].sort((a, b) => b.duration - a.duration)) {
    let batches = countOnly(h) ? partial : complete;
    if (h.separateReplay) {
      // Only for counting: an anonymous caller can fit either response,
      // not vice versa. Start with responses and IDs confirmed by Chrome,
      // then IDs seen only in HAR, then anonymous observations.
      if (h.packet.capture.response.body || (h.source && forward.get(h).some(l => l.source === h.source))) {
        batches = complete;
      } else if (h.source) batches = idOnly;
    }
    if (!batches.has(h.snapshot)) batches.set(h.snapshot, []);
    batches.get(h.snapshot).push(h);
  }
  // Match a snapshot as a batch: the first row without a response cannot
  // take the only possible slot for a later row with a known response.
  for (const batch of [...complete.values(), ...idOnly.values(), ...partial.values()]) {
    const edges = new Map(), occupied = new Map(), reserved = new Set();
    for (const h of batch) {
      edges.set(h, slots.filter(rows =>
        (countOnly(h) || possibleProgress(h, rows[0]) || possibleProgress(rows[0], h)) &&
        rows.every(other => !sharedSnapshot(h, other) && compatible(h, other)) &&
        // A pending HAR must not bridge a 503 and a 200 completion.
        forward.get(rows[0]).every(l => compatible(h, l))));
      if (countOverlap(h, edges, occupied, reserved)) overlaps.add(h);
    }
    for (const [slot, h] of occupied) slot.push(h);
    for (const h of batch) if (!overlaps.has(h)) slots.push([h]);
  }
  return overlaps;
}

function reconcile(group) {
  const live = group.live.filter(row => row.packet);
  const history = group.history.filter(row => row.packet);
  const plan = [];
  // Reserve browser IDs before considering ID-less observations. Do not
  // eliminate alternatives based on which callback happened to arrive first.
  const forward = new Map(history.map(h => [h, candidates(h, live)]));
  const reverse = new Map(live.map(l => [l, candidates(l, history)]));
  const replays = replayedObservations(history, forward);
  const paired = new Set();
  for (const l of live) {
    const matches = reverse.get(l);
    const h = matches.length === 1 && matches[0];
    if (h && !replays.has(h) && forward.get(h).length === 1 && forward.get(h)[0] === l && canTransferEvidence(h, l)) {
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
    if (paired.has(h) || replays.has(h) || !(h.knownEmpty || h.body)) continue;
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
    if (replays.has(h)) {
      plan.push({ row: h, id: h.id, unpaired: true });
      continue;
    }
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
    const prior = group.history.filter(h => h.snapshot !== snapshot && canTransferEvidence(h, incoming));
    // At reservation time parsing has not yet built a packet. Compare
    // available inline responses before reusing a previous snapshot's row.
    const comparison = prior.length && entry.response?.content?.text
      ? { ...incoming, packet: { capture: { response: createResponseCapture(entry.response,
        { method: entry.request.method }) } } } : incoming;
    const matches = candidates(comparison, prior);
    // Never assign new response evidence to the first of several possible
    // initiators (or vice versa). Keep the replay for counting and display.
    // Even a blank first row would consume a slot and make the next
    // nonempty row look uniquely identified just because it came last.
    const sharedId = matches.length === 1 && incoming.source && incoming.source === matches[0].source;
    const ambiguous = matches.length > 1 || (matches.length === 1 && !sharedId && snapshot.has?.(matches[0]));
    if (ambiguous && matches.some(h =>
      h.source || h.packet?.capture.callerEvidence || h.packet?.capture.response.body || h.packet?.loader)) {
      incoming.separateReplay = true;
      for (const h of matches) h.separateReplay = true;
    } else {
      row = matches.find(h => h.body === incoming.body) || matches[0];
    }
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
      row.receiving = !row.failed && incoming.receiving;
    }
    if (incoming.failed) {
      row.failed = true;
      row.failureKey = incoming.failureKey;
      row.networkError = incoming.networkError;
      row.receiving = false;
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
  if (row.snapshot != null) (row.previousSnapshots ??= new Set()).add(row.snapshot);
  row.snapshot = snapshot;
  // Use this snapshot's sizes, not a different (possibly newer) replay.
  // Only compare decoded and wire bytes when the representation is plain.
  const partialHarBody = incoming.receiving && !entry._error &&
    (!incoming.encoding || incoming.encoding === "identity") &&
    incoming.declaredSize != null && incoming.wireSize != null && incoming.wireSize === incoming.responseSize &&
    incoming.wireSize < incoming.declaredSize;
  return { row, group, key, networkError: incoming.networkError,
    pendingHar: incoming.pending, partialHarBody, reconcile: () => reconcile(group) };
}
