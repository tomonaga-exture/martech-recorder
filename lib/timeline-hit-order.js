import { lineYahooDetailsMatch, lineYahooHitDescriptor } from "./timeline-hit-line-yahoo.js";
import { socialHitDescriptor } from "./timeline-hit-social.js";
import { activitySalesFields, googleAdobeHitDescriptor } from "./timeline-hit-google-adobe.js";
import { amount, productEvidence, productField, wireData } from "./timeline-hit-products.js";

const MAX_PAIR_DISTANCE_MS = 5000;

// Index the unfiltered capture once. A missing ID/name is a competing possibility,
// not permission to join two rows by proximity. Navigation candidates are
// local to the timeline; they aren't physical request or attribution links.
function descriptor(event) {
  const d = lineYahooHitDescriptor(event) || socialHitDescriptor(event) || googleAdobeHitDescriptor(event);
  if (event.stage === "network" && (event.context?.requestBodyIncomplete || event.context?.destinationConflict ||
      event.context?.unpairedHar)) {
    // Incomplete evidence or conflicting destinations must keep this row
    // as a competing wildcard, not a match.
    const google = ["ga4", "google_ads", "floodlight"].includes(event.platform);
    return { family: d?.family || (google ? "google" : event.platform), action: "hit", blocked: true };
  }
  return d;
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

function usableInput(e) {
  return e.context && e.context.isTopFrame !== false &&
    (e.context.frameId === 0 || (e.context.frameId == null && e.context.isTopFrame === true)) &&
    Boolean(e.context.documentSessionId && e.context.documentSessionId !== "unknown-document" && e.context.rawPageEventId) &&
    !e.context.unknownAcrossClear && !e.context.captureTruncation?.truncated;
}

function topInput(e) {
  return e.context?.historical === true && usableInput(e);
}

function liveInput(e) {
  return e.context?.historical === false && !e.context.pageInputCall?.historical && usableInput(e);
}

// A broadcast may target the one observed Pixel. Compare queue identity
// when available; direct fbq/ttq calls can follow an earlier queue snapshot.
function priorInit(init, send) {
  if (!init || init.d.blocked || !usableInput(init.e) ||
      init.e.context.documentSessionId !== send.e.context.documentSessionId) return false;
  const a = init.e.context.queueOccurrenceId, b = send.e.context.queueOccurrenceId;
  if (a && b) {
    const x = /^(.*)\|item:(\d+)$/.exec(a), y = /^(.*)\|item:(\d+)$/.exec(b);
    if (!x || !y || x[1] !== y[1] || Number(x[2]) >= Number(y[2])) return false;
  }
  return init.e.timestamp < send.e.timestamp ||
    (init.e.timestamp === send.e.timestamp && init.order < send.order);
}

// Chrome's HAR does not always identify the initiating frame. An explicit
// different page location in the wire data disproves the proposed placement;
// an absent location does not prove the frame or a causal link.
function differentDocument(input, hit, family) {
  const { query, body } = hit.payload || {};
  const urls = family === "google" ? [query?.dl, body?.dl, query?.url, body?.url] :
    family === "meta" ? [query?.dl, body?.dl] :
    family === "line_legacy" ? [query?.u, body?.u] :
    family === "line_yahoo_tag" || family === "yahoo_display_legacy" ? [query?.ref, body?.ref] :
    family === "yahoo_search" ? [query?.url, body?.url] :
    family === "tiktok" ? [body?.context?.page?.url, body?.page?.url] : [];
  // GA4 can report a virtual page rather than the current document URL.
  const override = input.platform === "ga4" && Object.hasOwn(input.payload || {}, "page_location");
  const page = override ? input.payload.page_location : input.context.frameUrl || input.context.pageUrl;
  if (override && (typeof page !== "string" || !page || !urls.some(url => url))) return true;
  for (const url of urls) {
    if (url == null || url === "") continue;
    if (!page || typeof url !== "string") return true;
    try {
      const a = new URL(url), b = new URL(page);
      // lytag builds ref from location.href.split("#")[0] in the top
      // frame. Only account for an omitted fragment, never erase one
      // actually present on the wire or discard any query parameters.
      if (family === "line_yahoo_tag" && a.href === b.href.split("#")[0]) continue;
      if (a.href !== b.href) return true;
    } catch { return true; }
  }
  return false;
}

// The legacy tag serializes cv itemIds in order, joined by commas. Reject
// repeated wire keys, ambiguous delimiters and unsafe numeric identifiers.
function lineItemIds(value, wire) {
  if (wire && typeof value !== "string") return null;
  const ids = wire ? value.split(",") : value;
  if (!Array.isArray(ids) || !ids.every(id => Number.isSafeInteger(id) ||
      typeof id === "string" && id && !/[,\x00-\x1f\[\]]/.test(id))) return null;
  return ids.join(",");
}

// Summary fields may pick just the first value. Inspect both Query and Body,
// including the provider's actual wire keys, before using any coincidence.
// Repeated or unreadable IDs and one-sided IDs cannot establish a pair.
function evidence(event, { family, name }, command) {
  const p = event.payload || {};
  const wire = event.stage === "network";
  const social = family === "meta" || family === "tiktok";
  const parts = wire ? [p.query, p.body] :
    [p, p.config, p.eventData, p.options, p.parameters, p.extra, p.argument, p.ecommerce];
  if (wire && social) {
    // Form data can embed the same object as JSON or use bracketed keys.
    for (const part of [p.query, p.body]) {
      for (const key of ["cd", "custom_data", "properties"]) {
        if (part?.[key] == null) continue;
        const data = wireData(part[key]);
        if (!data || typeof data !== "object" || Array.isArray(data)) return null;
        parts.push(data);
      }
    }
  } else if (wire) parts.push(p.body?.properties, p.body?.cd);
  const lineConversion = family === "line_legacy" && name === "cv";
  const activity = family === "google" && name === "floodlight-activity";
  if (wire && activity) {
    const fields = activitySalesFields(command, event);
    if (!fields) return null;
    parts.push(fields);
  }
  const result = {};
  const amounts = {};
  const product = new Map();
  let test;
  for (const part of parts) {
    if (!part || typeof part !== "object") continue;
    if (Array.isArray(part) || Object.hasOwn(part, "_raw")) return null;
    for (const [key, value] of Object.entries(part)) {
      const k = (wire && family === "google" ? key.replace(/^epn?\./, "") :
        wire && family === "meta" ? key.replace(/^(?:cd|custom_data)\[([^\]]+)\]$/, "$1") :
        wire && family === "tiktok" ? key.replace(/^properties\[([^\]]+)\]$/, "$1") : key).toLowerCase();
      // Event coupons are codes (including leading zeroes), independent
      // of the per-product cp in prN. An empty duplicate is still ambiguous.
      const coupon = event.platform === "ga4" && k === "coupon";
      if (value == null || value === "") {
        if (coupon) return null;
        continue;
      }
      if (productField(family, name, wire, k)) {
        // At the form/query root, an array can be a repeated key. Accept
        // arrays inside structured objects, or a single JSON-encoded list.
        if (product.has(k) || (wire && Array.isArray(value) && (part === p.query || part === p.body))) return null;
        product.set(k, value);
        continue;
      }
      if (family === "line_yahoo_tag" && k === (wire ? "test" : "istest")) {
        if (test !== undefined ||
            (wire ? !["0", "1", 0, 1].includes(value) : typeof value !== "boolean")) return null;
        test = wire ? String(value) === "1" : value;
        continue;
      }
      if (lineConversion && k === (wire ? "d1" : "itemids")) {
        const ids = lineItemIds(value, wire);
        if (Object.hasOwn(result, "itemIds") || ids === null) return null;
        if (ids) result.itemIds = ids;
        continue;
      }
      const quantity = activity && (k === "quantity" || k === "qty") || (social && k === "quantity") ||
        lineConversion && k === (wire ? "d6" : "quantity");
      const price = (lineConversion && k === (wire ? "d4" : "price")) || (social && ["price", "item_price"].includes(k));
      if (event.platform === "ga4" && (k === "shipping" || k === "tax")) {
        // Custom events also use e.g. shipping="ground" as a category.
        const normalized = amount(value) ?? (typeof value === "string" &&
          !/^[\s\[]|[\x00-\x1f]/.test(value) ? "text:" + value : null);
        if (normalized == null || (amounts[k] != null && amounts[k] !== normalized)) return null;
        amounts[k] = normalized;
        continue;
      }
      if (quantity || price || ["value", "revenue", "pricetotal", "gv", "conversion_value",
          "yahoo_conversion_value", "yahoo_ydn_conv_value"].includes(k) ||
          (lineConversion && wire && k === "d10") || (activity && k === "cost") ||
          (family === "yahoo_display_legacy" && k === "yahoo_ydn_conv_amount")) {
        const field = quantity ? "quantity" : price ? "price" : "value";
        const normalized = amount(value);
        if (normalized == null || (amounts[field] != null && amounts[field] !== normalized)) return null;
        amounts[field] = normalized;
        continue;
      }
      if (["currency", "currency_code", "currencycode", "cu"].includes(k) || (lineConversion && wire && k === "d5")) {
        if (typeof value !== "string" || !/^[a-z]{3}$/i.test(value)) return null;
        const normalized = value.toUpperCase();
        if (amounts.currency && amounts.currency !== normalized) return null;
        amounts.currency = normalized;
        continue;
      }
      let field;
      if (/^(transaction_?id|order_?id|purchase_?id|x-order-id)$/.test(k) ||
          (family === "google" && wire && k === "oid") ||
          (family === "line_yahoo_tag" && wire && k === "txid") ||
          (lineConversion && wire && k === "d7") ||
          (family === "yahoo_search" && k === (wire ? "y_ssa_oid" : "yahoo_ssa_order_id")) ||
          (family === "yahoo_display_legacy" && k === "yahoo_ydn_conv_transaction_id")) field = "transactionId";
      else if (/^_?event_?id$/.test(k) || (family === "meta" && wire && k === "eid")) field = "eventId";
      else if (coupon) field = "coupon";
      else if (social && ["content_type", "content_name", "content_category", "num_items"].includes(k)) field = k;
      else if (family === "line_yahoo_tag" && /^snippet_?id$/.test(k)) field = "snippetId";
      else if (family === "yahoo_display_legacy" && name === "retargeting" &&
          k === (wire ? "pt" : "yahoo_retargeting_page_type")) field = "pageType";
      else if (family === "yahoo_search" && k === (wire ? "y_ssa_mid" : "yahoo_ssa_merchant_id")) field = "merchantId";
      else continue;
      if (Object.hasOwn(result, field) ||
          (typeof value !== "string" && !Number.isSafeInteger(value)) ||
          /^\[|[\x00-\x1f]/.test(String(value))) return null;
      result[field] = String(value);
    }
  }
  for (const k of ["transactionId", "eventId"]) {
    if (event[k] && event[k] !== result[k]) return null;
  }
  const products = productEvidence(family, wire, product);
  if (products === null) return null;
  if (products) result.itemIds = products;
  return { ids: result, amounts, test };
}

export function placeBeforeHits(events, positions, batches) {
  const candidates = [];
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
    // Bare gtag events can target any stream, but only rival a GA4 event
    // with the same name. Keep the full veto for Ads and Floodlight,
    // whose wire name need not identify the original command.
    if (d.family === "google" && d.action === "send" && d.blocked && !d.id && !d.name) {
      const [op, name, options] = e.context.pageInputCall.arguments;
      if (op === "event" && name === e.eventName && /^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(name) &&
          !e.context.captureTruncation?.truncated && (options === undefined ||
            (options && typeof options === "object" && !Array.isArray(options) &&
              !["send_to", "event_name", "event", "en"].some(k => Object.hasOwn(options, k))))) {
        scope.bareGoogleSend = true;
        scope.rows.set(key("send", name, ""), null);
        continue;
      }
    }
    const row = { d, e, order, scope };
    const k = key(d.action, d.name || "", d.id || "");
    scope.rows.set(k, scope.rows.has(k) ? null : row);
    if (d.id) scope.ids.add(d.id);
    if (d.action === "init" && (!d.id || d.blocked)) scope.unsafeInit = true;
    if (d.action === "send" && !d.blocked && d.name && (liveInput(e) ||
        (topInput(e) && queue.has(e) && ["recovery-bound", "queue-order"].includes(positions.get(e)?.kind)))) sends.push(row);
  }

  const proposals = new Map();
  for (const send of sends) {
    const { d, e, scope } = send;
    if (documents.get(e.capturePageId)?.size !== 1) continue;
    const soleInit = !d.id && d.useSoleInit && !scope.unsafeInit && scope.ids.size === 1;
    const id = d.id || (soleInit ? scope.ids.values().next().value : "");
    if (scope.bareGoogleSend && !id.startsWith("G-")) continue;
    if (!id || only(scope, "send", d.name, id)?.e !== e) continue;
    const hit = only(scope, "hit", d.name, id);
    if (!hit || hit.d.blocked || hit.d.id !== id || hit.d.name !== d.name ||
        (d.discriminator || "") !== (hit.d.discriminator || "") ||
        differentDocument(e, hit.e, d.family) || !lineYahooDetailsMatch(e, hit.e, d) ||
        hit.e.context?.isTopFrame === false ||
        (hit.e.context?.frameId != null && hit.e.context.frameId !== 0)) continue;
    const input = evidence(e, d), sent = evidence(hit.e, hit.d, e);
    if (!input || !sent || input.test !== sent.test ||
        Object.keys(input.ids).length !== Object.keys(sent.ids).length ||
        Object.keys(input.ids).some(k => input.ids[k] !== sent.ids[k]) ||
        Object.keys(input.amounts).some(k => sent.amounts[k] != null &&
          input.amounts[k] !== sent.amounts[k])) continue;
    const init = only(scope, "init", "", id);
    const initQueue = init && queue.get(init.e), sendQueue = queue.get(e);
    const earlierInit = sendQueue && initQueue && init.d.id === id && !init.d.blocked && topInput(init.e) &&
      positions.get(init.e)?.kind === "recovery-bound" &&
      initQueue.batch === sendQueue.batch && initQueue.index < sendQueue.index;
    const live = liveInput(e);
    if (soleInit && !(live ? priorInit(init, send) : earlierInit)) continue;
    const wire = hit.e;
    // Snapshot time is an upper bound, not the call time. Do not use an
    // arbitrarily old queue or hit as the other's only possible partner.
    const delta = wire.timestamp - e.timestamp;
    if (Math.abs(delta) > MAX_PAIR_DISTANCE_MS || (live && delta < 0) ||
        !Number.isSafeInteger(e.capturePageId) || e.capturePageId < 0 ||
        wire.context?.captureTruncation?.truncated || wire.context?.simulated || wire.context?.pendingHar ||
        ["preflight", "metadata"].includes(wire.context?.transportRole) ||
        (wire.context?.documentSessionId && wire.context.documentSessionId !== e.context.documentSessionId)) continue;
    // A later gtm.start in the same queue may already place the command
    // before its hit. Keep that anchor and don't move the queue prefix.
    const anchored = positions.get(e)?.kind === "queue-order";
    if (anchored && (positions.get(e).at > wire.timestamp ||
        wire.timestamp - positions.get(e).at > MAX_PAIR_DISTANCE_MS)) continue;
    candidates.push({ input: e, wire, soleInit, discriminator: !!d.discriminator || Object.keys(input.ids).length > 0 });
    if (live || anchored) continue;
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
  return candidates.filter(({ input }) => !input.context.historical || ["before-hit", "queue-order"].includes(positions.get(input)?.kind))
    .map(({ input, wire, soleInit, discriminator }) => ({
      pageEventId: input.id, networkEventId: wire.id, soleInit, discriminator
    }));
}
