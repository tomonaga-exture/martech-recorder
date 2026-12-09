import { lineYahooHitDescriptor } from "./timeline-hit-line-yahoo.js";
import { socialHitDescriptor } from "./timeline-hit-social.js";
import { googleAdobeHitDescriptor } from "./timeline-hit-google-adobe.js";

// Index the unfiltered capture once. A missing ID/name is a competing possibility,
// not permission to join two rows by proximity. No network links are created.
function descriptor(event) {
  return lineYahooHitDescriptor(event) || socialHitDescriptor(event) || googleAdobeHitDescriptor(event);
}

function key(action, name, id) { return JSON.stringify([action, name, id]); }

function only(scope, action, name, id) {
  let result = null;
  for (const n of name ? [name, ""] : [""]) {
    for (const i of id ? [id, ""] : [""]) {
      const k = key(action, n, i);
      if (!scope.rows.has(k)) continue;
      const row = scope.rows.get(k);
      if (!row || result) return null; // duplicate key or competing wildcard
      result = row;
    }
  }
  return result;
}

function topInput(e) {
  return e.context?.historical === true && e.context.isTopFrame !== false &&
    (e.context.frameId === 0 || (e.context.frameId == null && e.context.isTopFrame === true)) &&
    Boolean(e.context.documentSessionId && e.context.rawPageEventId) &&
    !e.context.captureTruncation?.truncated;
}

// Chrome's HAR does not always identify the initiating frame. An explicit
// different page location in the wire data disproves the proposed placement;
// an absent location does not prove the frame or a causal link.
function differentDocument(input, hit, family) {
  const { query, body } = hit.payload || {};
  const urls = family === "meta" || family === "google" ? [query?.dl, body?.dl] :
    family === "line_legacy" ? [query?.u] :
    family === "tiktok" ? [body?.context?.page?.url, body?.page?.url] : [];
  const page = input.context.frameUrl || input.context.pageUrl;
  if (!page) return false;
  for (const url of urls) {
    if (!url) continue;
    try {
      const a = new URL(url), b = new URL(page);
      if (a.origin !== b.origin || a.pathname !== b.pathname) return true;
    } catch { return true; }
  }
  return false;
}

export function placeBeforeHits(events, positions, batches) {
  if (!batches.size) return;
  const scopes = new Map(), sends = [], queue = new Map();
  const documents = new Map();
  for (const batch of batches.values()) {
    for (const { e, index } of batch) queue.set(e, { batch, index });
  }
  for (const [order, e] of events.entries()) {
    if (e.capturePageId == null || !Number.isFinite(e.timestamp)) continue;
    if (e.stage === "page" && (e.context?.frameId === 0 || e.context?.isTopFrame === true) && e.context.documentSessionId) {
      if (!documents.has(e.capturePageId)) documents.set(e.capturePageId, new Set());
      documents.get(e.capturePageId).add(e.context.documentSessionId);
    }
    const d = descriptor(e);
    // A per-Pixel settings download isn't a send, but its ID disproves the
    // "only one observed Pixel" assumption for unaddressed social commands.
    const pixelConfig = !d && e.stage === "network" && (
      (e.platform === "meta" && e.eventName === "pixel-config-load") ||
      (e.platform === "tiktok" && e.eventName === "pixel-config-loader"));
    if (!d && !pixelConfig) continue;
    const scopeKey = JSON.stringify([e.capturePageId, d?.family ?? e.platform]);
    if (!scopes.has(scopeKey)) scopes.set(scopeKey, { rows: new Map(), ids: new Set(), unsafeInit: false });
    const scope = scopes.get(scopeKey);
    if (pixelConfig) {
      if (e.destinationId) scope.ids.add(e.destinationId);
      else scope.unsafeInit = true;
      continue;
    }
    const row = { d, e, order, scope };
    const k = key(d.action, d.name || "", d.id || "");
    scope.rows.set(k, scope.rows.has(k) ? null : row);
    if (d.id) scope.ids.add(d.id);
    if (d.action === "init" && (!d.id || d.blocked)) scope.unsafeInit = true;
    if (d.action === "send" && !d.blocked && d.name && topInput(e) && queue.has(e) &&
        positions.get(e)?.kind === "recovery-bound") sends.push(row);
  }

  const proposals = new Map();
  for (const { d, e, scope } of sends) {
    if (documents.get(e.capturePageId)?.size !== 1) continue;
    const soleInit = !d.id && d.useSoleInit && !scope.unsafeInit && scope.ids.size === 1;
    const id = d.id || (soleInit ? scope.ids.values().next().value : "");
    if (!id || only(scope, "send", d.name, id)?.e !== e) continue;
    const hit = only(scope, "hit", d.name, id);
    if (!hit || hit.d.blocked || hit.d.id !== id || hit.d.name !== d.name ||
        (d.discriminator || "") !== (hit.d.discriminator || "") ||
        differentDocument(e, hit.e, d.family) || hit.e.context?.isTopFrame === false ||
        (hit.e.context?.frameId != null && hit.e.context.frameId !== 0)) continue;
    if (["eventId", "transactionId"].some(k => e[k] && hit.e[k] && e[k] !== hit.e[k])) continue;
    const init = only(scope, "init", "", id);
    const initQueue = init && queue.get(init.e), sendQueue = queue.get(e);
    const earlierInit = initQueue && init.d.id === id && !init.d.blocked && topInput(init.e) &&
      positions.get(init.e)?.kind === "recovery-bound" &&
      initQueue.batch === sendQueue.batch && initQueue.index < sendQueue.index;
    if (soleInit && !earlierInit) continue;
    // A snapshot taken *before* the hit is already a tighter upper bound.
    // Explain the ordering, but don't move its inputs later than that snapshot.
    const pos = { kind: "before-hit", at: Math.min(e.timestamp, hit.e.timestamp), hitAt: hit.e.timestamp, hitIndex: hit.order,
      ...(hit.e.timestamp <= e.timestamp ? { beforeIndex: hit.order } : {}) };
    proposals.set(e, pos);
    if (earlierInit) {
      const previous = proposals.get(init.e);
      if (!previous || previous.hitAt > pos.hitAt || (previous.hitAt === pos.hitAt && previous.hitIndex > pos.hitIndex)) {
        proposals.set(init.e, pos);
      }
    }
  }

  // The snapshot time is an upper bound, not a conflicting execution time.
  // If a matched send must move earlier, its predecessors in this *same*
  // snapshot may share that tighter upper bound by queue order alone. They
  // did not thereby become candidates for the send's HTTP. Do not displace
  // a real clock anchor, move a successor, or resolve conflicting proposals.
  for (const batch of batches.values()) {
    if (!batch.some(({ e }) => proposals.has(e))) continue;
    let next = null;
    for (let n = batch.length - 1; n >= 0; --n) {
      const { e } = batch[n];
      if (proposals.has(e)) {
        next = proposals.get(e);
        continue;
      }
      const fallback = positions.get(e);
      if (!topInput(e) || fallback.kind !== "recovery-bound") {
        next = null;
        continue;
      }
      if (next && (fallback.at > next.at || (fallback.at === next.at && next.beforeIndex != null))) {
        proposals.set(e, { ...next, kind: "queue-before-hit" });
      }
    }
    let lastAt = -Infinity, lastIndex = -1, lastTie = -Infinity, consistent = true;
    for (const { e, index } of batch) {
      const p = proposals.get(e) || positions.get(e);
      const tie = p.beforeIndex ?? Infinity;
      if (index <= lastIndex || p.at < lastAt || (p.at === lastAt && tie < lastTie)) {
        consistent = false;
        break;
      }
      lastAt = p.at; lastIndex = index; lastTie = tie;
    }
    if (consistent) for (const { e } of batch) if (proposals.has(e)) positions.set(e, proposals.get(e));
  }
}
