import { isAdobeEdgeTransportUrl } from "./platforms.js";

const DEFAULT_MAX_DELAY_MS = 5000;
const scalarLeafCache = new WeakMap();

const NON_EVENT_CATEGORIES = new Set([
  "configuration",
  "consent",
  "transport"
]);

function canonicalEventName(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

function pageInputOptions(event) {
  const details = event?.payload?.details || event?.payload || {};
  return details.options && typeof details.options === "object"
    ? details.options
    : {};
}

function pageInputCommand(event) {
  const call = event?.context?.pageInputCall;
  return {
    callee: call?.callee,
    command: String(call?.arguments?.[0] || "").toLowerCase()
  };
}

function semanticEventName(event) {
  if (event?.stage === "page") {
    return canonicalEventName(pageInputOptions(event).xdm?.eventType);
  }
  return canonicalEventName(
    event?.payload?.event?.xdm?.eventType ||
    event?.eventName
  );
}

function walkScalars(root, visit) {
  const stack = [{
    value: root,
    path: []
  }];
  const seen = new WeakSet();

  while (stack.length > 0) {
    const current = stack.pop();
    const value = current.value;
    if (value == null || typeof value !== "object") {
      visit(value, current.path);
      continue;
    }
    if (seen.has(value)) {
      continue;
    }
    seen.add(value);
    if (Array.isArray(value)) {
      // A scalar-only walk otherwise loses [] and array length entirely.
      visit(value, current.path);
      for (let index = value.length - 1; index >= 0; index -= 1) {
        stack.push({
          value: value[index],
          path: [...current.path, index]
        });
      }
      continue;
    }
    // An empty object still constrains the type and presence of its path.
    // Record all object paths so {} may be a subset of an enriched object,
    // but not of a missing field, an array, a scalar or null.
    visit(value, current.path);
    const entries = Object.entries(value);
    for (let index = entries.length - 1; index >= 0; index -= 1) {
      const [key, child] = entries[index];
      stack.push({
        value: child,
        path: [...current.path, key]
      });
    }
  }
}

function scalarToken(value) {
  if (Array.isArray(value)) return "array:" + value.length;
  if (value !== null && typeof value === "object") return "object";
  // IDs may be zero-padded or exceed JS number precision. Never coerce
  // strings, and do not rely on a number the JSON parser may have rounded.
  if (typeof value === "number" && Number.isFinite(value)) {
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) return "";
    return `number:${value}`;
  }
  if (value === null) return "null";
  if (typeof value === "boolean") {
    return `boolean:${value}`;
  }
  if (typeof value === "string") {
    return `string:${value}`;
  }
  return "";
}

function scalarLeaves(root) {
  if (root && typeof root === "object" && scalarLeafCache.has(root)) {
    return scalarLeafCache.get(root);
  }
  const leaves = new Map();
  let comparable = true;
  walkScalars(root, (value, path) => {
    const token = scalarToken(value);
    if (!token) comparable = false;
    else leaves.set(JSON.stringify(path), token);
  });
  const result = comparable ? leaves : null;
  if (root && typeof root === "object") {
    scalarLeafCache.set(root, result);
  }
  return result;
}

function matchingPersonalizationList(options, payload, key) {
  const inputs = [options[key], options.personalization?.[key]]
    .filter(scopes => scopes !== undefined);
  if (!inputs.length) return true;
  const sent = [payload.event.query?.personalization?.[key],
    payload.requestContext?.query?.personalization?.[key]].filter(scopes => scopes !== undefined);
  const valid = scopes => Array.isArray(scopes) && scopes.every(scope => typeof scope === "string" && scope.trim());
  if (!sent.length || !inputs.every(valid) || !sent.every(valid)) return false;
  // The SDK can enrich the wire scopes. Do not let one declaration hide a
  // conflicting one in the other command or request location.
  const sameSet = (a, b) => a.every(scope => b.includes(scope)) && b.every(scope => a.includes(scope));
  if (inputs.length > 1 && !sameSet(...inputs)) return false;
  return sent.every(scopes => inputs[0].length
    ? inputs[0].every(scope => scopes.includes(scope))
    : !scopes.length);
}

function adobePayloadSubset(pageEvent, networkEvent) {
  const options = pageInputOptions(pageEvent);
  const requestEvent = networkEvent?.payload?.event;
  if (!requestEvent || typeof requestEvent !== "object") {
    return null;
  }
  if (options.type != null && options.type !== requestEvent.xdm?.eventType) return null;
  if (pageEvent.destinationId && pageEvent.destinationId !== networkEvent.destinationId) return null;
  const observedUrl = pageEvent.context?.frameUrl || pageEvent.context?.pageUrl;
  const wireUrl = requestEvent.xdm?.web?.webPageDetails?.URL;
  // The SDK may supply the URL *after* an SPA navigation. A mismatch
  // prevents a positive link, but cannot rule out the command as a rival.
  // A URL explicitly supplied in XDM still has to pass the subset check.
  let locationVeto = false;
  if (wireUrl != null && observedUrl) {
    try {
      locationVeto = typeof wireUrl !== "string" || new URL(wireUrl).href !== new URL(observedUrl).href;
    } catch { locationVeto = true; }
  }
  if (!matchingPersonalizationList(options, networkEvent.payload, "decisionScopes") ||
      !matchingPersonalizationList(options, networkEvent.payload, "surfaces")) return null;

  let inputLeafCount = 0;
  const matchedSections = [];
  for (const key of ["xdm", "data"]) {
    if (options[key] == null) continue;
    const pageLeaves = scalarLeaves(options[key]);
    if (!pageLeaves) return null;
    if (pageLeaves.size === 0) {
      continue;
    }
    const networkLeaves = scalarLeaves(requestEvent[key]);
    if (!networkLeaves) return null;
    for (const [path, token] of pageLeaves) {
      if (networkLeaves.get(path) !== token) {
        return null;
      }
      if (token !== "object" && token !== "null" && token !== "string:" && !token.startsWith("array:")) inputLeafCount++;
    }
    matchedSections.push(key.toUpperCase());
  }

  return {
    locationVeto,
    inputLeafCount,
    sections: matchedSections
  };
}

function liveSdkCommand(event) {
  return (
    event?.stage === "page" &&
    event.platform === "adobe_web_sdk" &&
    event.context?.historical !== true &&
    event.context?.pageInputCall?.historical !== true &&
    Boolean(event.context?.pageInputCall?.callee)
  );
}

// onBeforeCommand reports an attempted configuration, not proof the SDK
// applied it. A contradiction can veto a link, never establish one.
function configuredDestinations(events) {
  const byInstance = new Map();
  const destinations = new Map();
  // Coarse clocks can put configure and sendEvent on the same millisecond.
  // Apply any veto at that instant regardless of the order packets arrived.
  const isConfig = event => pageInputCommand(event).command === "configure";
  for (const event of events.filter(liveSdkCommand).sort((a, b) =>
    a.timestamp - b.timestamp || Number(isConfig(b)) - Number(isConfig(a)))) {
    const { callee, command } = pageInputCommand(event);
    const ctx = event.context;
    const key = JSON.stringify([event.capturePageId, ctx.documentSessionId, ctx.frameId ?? 0, callee]);
    if (command === "configure") {
      if (!event.destinationId && !incomplete(event)) continue;
      const conflict = incomplete(event) ||
        (byInstance.has(key) && byInstance.get(key) !== event.destinationId);
      byInstance.set(key, conflict ? null : event.destinationId);
    } else if (command === "sendevent" && byInstance.has(key)) {
      destinations.set(event, byInstance.get(key));
    }
  }
  return destinations;
}

function incomplete(event) {
  const ctx = event.context;
  return ctx?.pendingHar || ctx?.unpairedHar || ctx?.requestBodyIncomplete ||
    ctx?.destinationConflict || ctx?.captureTruncation?.truncated;
}

// A missing body does not hide the Edge URL's route. Only an explicit
// sendEvent destination can rule out a retry; configure alone is not proof.
// Require plain IDs on both sides before using a difference as evidence.
const plainRouteId = id => typeof id === "string" && /^[A-Za-z0-9_.-]{1,256}$/.test(id);
function unrelatedMissingBody(page, hit) {
  return hit.context?.requestBodyIncomplete && !hit.context.destinationConflict &&
    !hit.context.captureTruncation?.truncated && !incomplete(page) &&
    page.destinationId !== hit.destinationId && plainRouteId(page.destinationId) && plainRouteId(hit.destinationId);
}

function eligibleNetworkEvent(event) {
  return (
    event?.stage === "network" &&
    event.platform === "adobe_web_sdk" &&
    event.request?.method === "POST" &&
    isAdobeEdgeTransportUrl(event.request.url) &&
    !event.context?.simulated &&
    (incomplete(event) || (event.payload?.event && typeof event.payload.event === "object")) &&
    !NON_EVENT_CATEGORIES.has(event.category) &&
    event.context?.transportRole !== "preflight" &&
    event.context?.transportRole !== "metadata"
  );
}

function topFrame(event) {
  return event.context?.isTopFrame !== false && (event.context?.frameId ?? 0) === 0;
}

// A new document may begin emitting before DevTools reports its navigation.
// A HAR event normally has no document ID of its own, so in a mixed scope
// neither time nor identical XDM can tell us which document sent the hit.
function ambiguousPageScopes(events) {
  const documents = new Map();
  const ambiguous = new Set();
  for (const event of events) {
    if (event?.stage !== "page" || !topFrame(event)) continue;
    const document = event.context?.documentSessionId;
    if (!document) continue;
    const scope = event.capturePageId;
    if (documents.has(scope) && documents.get(scope) !== document) ambiguous.add(scope);
    else documents.set(scope, document);
  }
  return ambiguous;
}

function samePage(input, hit, ambiguous) {
  const scope = input.capturePageId;
  // Zero is the initial page. Only legacy pairs with both scope IDs absent
  // may match without a numeric ID; provisional previous-document IDs cannot.
  if (scope !== hit.capturePageId ||
      (scope !== undefined && (!Number.isSafeInteger(scope) || scope < 0))) return false;
  if (!topFrame(input) || !topFrame(hit)) return false;
  if (scope !== undefined && !input.context?.documentSessionId) return false;
  const document = hit.context?.documentSessionId;
  return document ? document === input.context?.documentSessionId : !ambiguous.has(scope);
}

function createCandidate(pageEvent, networkEvent, subset) {
  const deltaMs = Number(networkEvent.timestamp) - Number(pageEvent.timestamp);

  const evidence = [{
    code: "adobe-payload-subset",
    label: "Payload一致",
    detail:
      `入力の${subset.sections.join("・")} ` +
      `${subset.inputLeafCount}項目がRequest内で一致`
  }];
  const pageName = semanticEventName(pageEvent);
  const networkName = semanticEventName(networkEvent);
  const nameMatch = Boolean(
    pageName &&
    networkName &&
    pageName === networkName
  );
  if (nameMatch) {
    evidence.push({
      code: "event-name",
      label: "イベント名一致",
      detail: "XDM eventTypeが一致"
    });
  }

  return {
    id: `page-network-${pageEvent.id}-${networkEvent.id}`,
    pageEventId: pageEvent.id,
    networkEventId: networkEvent.id,
    requestGroupId: networkEvent.context?.requestGroupId || "",
    confidence: "direct",
    confidenceLabel: "高確度",
    deltaMs,
    evidence
  };
}

function lowerTimestampBound(events, timestamp) {
  let low = 0;
  let high = events.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (Number(events[middle].timestamp) < timestamp) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return low;
}

function networkEventsInWindow(pageEvent, networkEvents, maxDelayMs) {
  const pageTimestamp = Number(pageEvent.timestamp);
  if (!Number.isFinite(pageTimestamp)) {
    return [];
  }
  const start = lowerTimestampBound(networkEvents, pageTimestamp);
  const latestTimestamp = pageTimestamp + maxDelayMs;
  const result = [];
  for (let index = start; index < networkEvents.length; index += 1) {
    const event = networkEvents[index];
    if (Number(event.timestamp) > latestTimestamp) {
      break;
    }
    result.push(event);
  }
  return result;
}

function candidateComponents(candidates) {
  const byPage = new Map();
  const byNetwork = new Map();
  for (const candidate of candidates) {
    if (!byPage.has(candidate.pageEventId)) {
      byPage.set(candidate.pageEventId, []);
    }
    if (!byNetwork.has(candidate.networkEventId)) {
      byNetwork.set(candidate.networkEventId, []);
    }
    byPage.get(candidate.pageEventId).push(candidate);
    byNetwork.get(candidate.networkEventId).push(candidate);
  }

  const components = [];
  const visitedPages = new Set();
  const visitedNetworks = new Set();
  for (const startPageId of byPage.keys()) {
    if (visitedPages.has(startPageId)) {
      continue;
    }
    const pageIds = new Set();
    const networkIds = new Set();
    const componentCandidates = new Set();
    const queue = [{
      kind: "page",
      id: startPageId
    }];
    while (queue.length > 0) {
      const current = queue.pop();
      if (current.kind === "page") {
        if (visitedPages.has(current.id)) {
          continue;
        }
        visitedPages.add(current.id);
        pageIds.add(current.id);
        for (const edge of byPage.get(current.id) || []) {
          componentCandidates.add(edge);
          if (!visitedNetworks.has(edge.networkEventId)) {
            queue.push({
              kind: "network",
              id: edge.networkEventId
            });
          }
        }
      } else {
        if (visitedNetworks.has(current.id)) {
          continue;
        }
        visitedNetworks.add(current.id);
        networkIds.add(current.id);
        for (const edge of byNetwork.get(current.id) || []) {
          componentCandidates.add(edge);
          if (!visitedPages.has(edge.pageEventId)) {
            queue.push({
              kind: "page",
              id: edge.pageEventId
            });
          }
        }
      }
    }
    components.push({
      pageIds: [...pageIds],
      networkIds: [...networkIds],
      candidates: [...componentCandidates]
    });
  }
  return components;
}

// Only accept a component with one complete one-to-one mapping. A command
// with one remaining candidate must use it. Removing that hit may in turn
// distinguish a less specific XDM subset from another command in a batch.
// Leftover cycles, colliding forced choices and unmatched rows are ambiguous;
// neither time proximity nor the number of matching leaves resolves them.
function uniqueRelations({ pageIds, networkIds, candidates }, blocked) {
  if (pageIds.length !== networkIds.length ||
      pageIds.some(id => blocked.has(id)) || networkIds.some(id => blocked.has(id))) return [];
  if (candidates.length === 1) return candidates;

  const byPage = new Map(pageIds.map(id => [id, new Set()]));
  const byNetwork = new Map(networkIds.map(id => [id, []]));
  for (const edge of candidates) {
    byPage.get(edge.pageEventId).add(edge);
    byNetwork.get(edge.networkEventId).push(edge);
  }
  const forced = [...byPage.values()].filter(edges => edges.size === 1);
  const matches = [];
  while (forced.length) {
    const choices = forced.pop();
    if (!choices.size) return [];
    const [match] = choices;
    matches.push(match);
    for (const edge of byNetwork.get(match.networkEventId)) {
      if (edge === match) continue;
      const other = byPage.get(edge.pageEventId);
      other.delete(edge);
      if (!other.size) return [];
      if (other.size === 1) forced.push(other);
    }
  }
  return matches.length === pageIds.length ? matches : [];
}

export function correlatePageInputsToNetwork(events, {
  maxDelayMs = DEFAULT_MAX_DELAY_MS
} = {}) {
  const pageEvents = events.filter(event => liveSdkCommand(event) &&
    !NON_EVENT_CATEGORIES.has(event.category) && pageInputCommand(event).command === "sendevent");
  if (!pageEvents.length) return [];
  const destinations = configuredDestinations(events);
  const ambiguous = ambiguousPageScopes(events);
  const networkEvents = events
    .filter(eligibleNetworkEvent)
    .filter((event) => Number.isFinite(Number(event.timestamp)))
    .sort((left, right) =>
      Number(left.timestamp) - Number(right.timestamp) ||
      left.id.localeCompare(right.id)
    );
  const candidates = [];
  const blocked = new Set();

  for (const pageEvent of pageEvents) {
    for (
      const networkEvent of networkEventsInWindow(
        pageEvent,
        networkEvents,
        maxDelayMs
      )
    ) {
      // HAR normally omits the sender's frame. Ignoring matching iframe
      // calls would turn the top-frame call into a false unique match.
      // A competing call is a veto, never a positive frame attribution.
      if (!topFrame(pageEvent) && networkEvent.capturePageId === pageEvent.capturePageId &&
          networkEvent.context?.frameId == null && networkEvent.context?.isTopFrame == null &&
          !networkEvent.context?.documentSessionId &&
          (incomplete(pageEvent) || adobePayloadSubset(pageEvent, networkEvent))) {
        blocked.add(networkEvent.id);
      }
      if (!samePage(pageEvent, networkEvent, ambiguous)) continue;
      // Omitting the incomplete row alone could make a competing pair
      // appear unique. Exclude both sides of the affected window instead.
      if (incomplete(pageEvent) || incomplete(networkEvent)) {
        if (unrelatedMissingBody(pageEvent, networkEvent)) continue;
        blocked.add(pageEvent.id);
        blocked.add(networkEvent.id);
        continue;
      }
      const subset = adobePayloadSubset(pageEvent, networkEvent);
      if (!subset) continue;
      // Even a type-only sendEvent can explain this hit. It cannot establish
      // a link, nor can we ignore it to make a stronger command look unique.
      if (subset.inputLeafCount < 2) {
        blocked.add(networkEvent.id);
        continue;
      }
      // The two unambiguousSide passes still see this alternative, even
      // outside the time window. Allow an earlier, already resolved pair
      // to stay resolved when its command also fits a later SPA hit.
      if (subset.locationVeto) continue;
      const configured = destinations.get(pageEvent);
      if (configured === null || (configured && configured !== networkEvent.destinationId)) {
        blocked.add(pageEvent.id);
        blocked.add(networkEvent.id);
      }
      candidates.push(createCandidate(pageEvent, networkEvent, subset));
    }
  }

  const provisional = candidateComponents(candidates)
    .flatMap(component => uniqueRelations(component, blocked));
  if (!provisional.length) return [];
  // The window admits candidates, never proves uniqueness. An unpaired
  // command can be delayed; an unpaired later hit can be a retry. Eliminate
  // dependent assignments in both directions without creating new links.
  const safe = unambiguousSide(provisional, pageEvents, networkEvents, ambiguous, false);
  const reverse = networkEvents.length > provisional.length
    ? unambiguousSide(provisional, pageEvents, networkEvents, ambiguous, true) : safe;
  return provisional.filter(link => safe.has(link) && reverse.has(link))
    .sort((left, right) =>
      left.deltaMs - right.deltaMs ||
      left.pageEventId.localeCompare(right.pageEventId) ||
      left.networkEventId.localeCompare(right.networkEventId)
    );
}

function unambiguousSide(links, inputs, hits, ambiguous, reverse) {
  // Forwards: which earlier command could explain each hit?
  // Backwards: which later hit could each command explain?
  const sourceId = reverse ? "networkEventId" : "pageEventId";
  const targetId = reverse ? "pageEventId" : "networkEventId";
  const time = row => reverse ? -row.timestamp : Number(row.timestamp);
  const pages = inputs.filter(row => Number.isFinite(Number(row.timestamp)))
    .sort((a, b) => time(a) - time(b));
  const sources = reverse ? hits.slice().reverse() : pages;
  const targets = reverse ? pages : hits;
  const planned = new Map(links.map(link => [link[targetId], link]));
  const pending = new Map();
  const waiting = new Map();
  const safe = new Set();
  let start = 0;
  for (const target of targets) {
    const link = planned.get(target.id);
    if (!link) continue;
    while (start < sources.length && time(sources[start]) <= time(target)) {
      const source = sources[start++];
      if (!pending.has(source.capturePageId)) pending.set(source.capturePageId, new Map());
      pending.get(source.capturePageId).set(source.id, source);
    }
    const active = pending.get(target.capturePageId);
    const ready = [{ link, target, alternatives: active.values() }];
    for (const check of ready) {
      let deferred = false;
      // Pause on the first competitor. Resume if its own pair becomes
      // certain. Cycles and unaccounted-for observations never unlock.
      for (const other of check.alternatives) {
        if (time(other) > time(check.target)) break;
        if (other.id === check.link[sourceId]) continue;
        const hit = reverse ? other : check.target;
        const page = reverse ? check.target : other;
        const ctx = hit.context;
        const frameVeto = !topFrame(page) && ctx?.frameId == null &&
          ctx?.isTopFrame == null && !ctx?.documentSessionId;
        if (!frameVeto && !samePage(page, hit, ambiguous)) continue;
        // Use the same route check for retries outside the link window.
        if (unrelatedMissingBody(page, hit)) continue;
        if (!incomplete(page) && !incomplete(hit) && !adobePayloadSubset(page, hit)) continue;
        if (!waiting.has(other.id)) waiting.set(other.id, []);
        waiting.get(other.id).push(check);
        deferred = true;
        break;
      }
      if (deferred) continue;
      safe.add(check.link);
      const id = check.link[sourceId];
      active.delete(id);
      for (const next of waiting.get(id) || []) ready.push(next);
      waiting.delete(id);
    }
  }
  return safe;
}
