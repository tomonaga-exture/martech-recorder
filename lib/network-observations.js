// Keep the two observation streams independent. An apparent one-to-one
// match may cease to be unique on the very next onRequestFinished callback.
// The projection returned by reconcile() is disposable; neither stream ever
// uses a value inferred from the other stream as its own evidence.
function declaredResponseBytes(response) {
  const headers = response?.headers;
  if (!Array.isArray(headers) || headers.some(h => /^(content-encoding|transfer-encoding)$/i.test(h?.name))) return null;
  const lengths = headers.filter(h => /^content-length$/i.test(h?.name));
  if (lengths.length !== 1 || !/^\d+$/.test(lengths[0].value)) return null;
  const length = Number(lengths[0].value);
  return Number.isSafeInteger(length) ? length : null;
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
  const responseSize = entry.response?.content?.size;
  const declaredSize = declaredResponseBytes(entry.response);
  // Chrome can expose status, timings and only the bytes received so far
  // in getHAR(). A positive duration is not proof that the body finished.
  const receiving = history && status === 200 && request.method !== "HEAD" &&
    Number.isSafeInteger(responseSize) && responseSize >= 0 && responseSize < declaredSize &&
    entry.response.bodySize === responseSize;
  const short = textSize != null && requestSize > textSize;
  return { key, source, body, params, status, duration, requestSize, textSize, declaredSize, receiving,
    responseSize: Number.isSafeInteger(responseSize) && responseSize >= 0 ? responseSize : null,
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

function completesStream(snapshot, final) {
  return snapshot.receiving && snapshot.declaredSize === final.declaredSize &&
    final.responseSize === final.declaredSize && snapshot.duration < final.duration;
}

function compatible(a, b) {
  if (a.source && b.source && a.source !== b.source) return false;
  if (!a.pending && !b.pending && a.status !== b.status) return false;
  if (!compatibleBody(a, b)) return false;
  if (!a.pending && !b.pending && a.responseSize != null && b.responseSize != null &&
      a.responseSize !== b.responseSize && !completesStream(a, b) && !completesStream(b, a)) return false;
  const x = a.packet?.capture.response;
  const y = b.packet?.capture.response;
  if (x?.body && y?.body && x.body !== y.body) {
    const [shorter, longer] = x.body.length < y.body.length ? [x, y] : [y, x];
    if (!longer.body.startsWith(shorter.body)) return false;
    if (!shorter.truncated && !completesStream(a, b) && !completesStream(b, a) &&
        shorter.contentSize > 0 && longer.contentSize > 0 &&
        shorter.contentSize !== longer.contentSize) return false;
  }
  return true;
}

function candidates(row, others) {
  const matches = others.filter(other => compatible(row, other));
  if (row.source) {
    const sameId = matches.filter(other => other.source === row.source);
    if (sameId.length) return sameId;
  }
  if (row.duration > 0 && matches.every(s => s.duration > 0) &&
      matches.some(s => s.duration === row.duration))
    return matches.filter(s => s.duration === row.duration);
  return matches;
}

function hasExtraEvidence(row, matches) {
  const { capture } = row.packet;
  return capture.callerEvidence || capture.response.body || capture.response.headers.length ||
    (!row.pending && ["loading", "not-loaded"].includes(capture.response.availability)) ||
    (row.body && !matches.some(other => other.body === row.body));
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
  const occupied = new Map();
  group.minimumExtraCount = 0;
  for (const h of history) {
    if (paired.has(h)) continue;
    const matches = forward.get(h);
    const unpaired = matches.length > 0 || live.some(l => l.source && h.source === l.source);
    // Multiple equal sends stay separate on the live side. Keep any
    // additional evidence on the HAR side without adding an extra send.
    if (matches.length) {
      const overlap = countOverlap(h, forward, occupied, reserved);
      if (!hasExtraEvidence(h, matches)) {
        if (!overlap) plan.push({ row: h, id: h.id });
        continue;
      }
      // Two HAR observations with distinct evidence and a single possible
      // completion prove at least two sends, but not which one completed.
      if (!overlap) group.minimumExtraCount++;
    }
    plan.push({ row: h, id: h.id, unpaired });
  }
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
    if (!incoming.pending) row.responseSize = incoming.responseSize ?? row.responseSize;
    if (incoming.status) row.status = incoming.status;
    if (incoming.duration) row.duration = incoming.duration;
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
  return { row, group, key, reconcile: () => reconcile(group) };
}
