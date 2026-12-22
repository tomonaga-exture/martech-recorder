import { inspectJsonBody } from "./utils.js";
import { isAdobeEdgeTransportUrl } from "./platforms.js";

function isRecord(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function identifier(value) {
  return typeof value === "string" && value.length > 0 && value === value.trim() &&
    !/^\[(?:REDACTED|MASKED|PRESENT)(?::|\])/i.test(value) && !value.includes("\uFFFD");
}

function parsedResponseBody(response) {
  if (response?.availability !== "available") {
    return null;
  }
  const body = response.body;
  if (isRecord(body) || Array.isArray(body)) {
    return body;
  }
  if (typeof body !== "string" || !body.trim()) {
    return null;
  }
  const parsed = inspectJsonBody(body);
  // A known ambiguity is different from having no Response. In particular,
  // never let JSON.parse choose the last of two requestId keys.
  if (parsed?.incomplete) return { requestId: null };
  return parsed?.body ?? null;
}

export function adobeEdgeRequestIdsFromResponse(response, { keepInvalid = false } = {}) {
  const retainedForCorrelation = Array.isArray(
    response?.correlationRequestIds
  )
    ? response.correlationRequestIds
    : [];
  const values = new Set(retainedForCorrelation.filter(identifier));
  const parsed = parsedResponseBody(response);
  if (!parsed) {
    return [...values];
  }
  const candidates = Array.isArray(parsed) ? parsed : [parsed];
  for (const candidate of candidates) {
    if (!isRecord(candidate) || !Object.hasOwn(candidate, "requestId")) continue;
    if (!identifier(candidate.requestId)) return keepInvalid ? [null] : [];
    values.add(candidate.requestId);
  }
  return [...values];
}

function isAdobeEdgeRequest(request) {
  const wire = request?.request;
  // Legacy preclassified observations may omit the wire record altogether.
  // When present, its URL and method take priority over the family label.
  if (!wire) return request?.family?.platform === "adobe_web_sdk";
  return isAdobeEdgeTransportUrl(wire?.url) &&
    (!Object.hasOwn(wire, "method") || wire.method === "POST");
}

function adobeXdmEventIdsFromRequest(request) {
  const values = new Set();
  const events = Array.isArray(request?.rawBody?.events)
    ? request.rawBody.events
    : [];
  for (const event of events) {
    const value = event?.xdm?._id;
    if (identifier(value)) values.add(value);
  }
  return values;
}

function compatibleDestination(request, transaction) {
  if (transaction.invalidDatastreamId) return false;
  const streams = transaction.datastreamIds ?? [];
  if (!Array.isArray(streams) || streams.length > 1 || !streams.every(identifier)) return false;
  const url = request.request?.url;
  if (!url) return true;
  try {
    const query = new URL(url).searchParams;
    const ids = ["configId", "datastreamId", "edgeConfigId"].flatMap(key => query.getAll(key));
    return ids.length === 0 ||
      (ids.length === 1 && identifier(ids[0]) && (!streams.length || streams[0] === ids[0]));
  } catch {
    return false;
  }
}

export function correlateAssuranceToBrowser({
  transactions = [],
  capturedRequests = []
} = {}) {
  const requestsByEdgeId = new Map();
  const requestsByXdmEventId = new Map();
  const idsByRequest = new Map();
  for (const request of capturedRequests) {
    if (!isAdobeEdgeRequest(request)) {
      continue;
    }
    const edgeIds = adobeEdgeRequestIdsFromResponse(request.response);
    const xdmIds = adobeXdmEventIdsFromRequest(request);
    idsByRequest.set(request, { edgeIds, xdmIds });
    for (const requestId of edgeIds) {
      if (!requestsByEdgeId.has(requestId)) {
        requestsByEdgeId.set(requestId, []);
      }
      requestsByEdgeId.get(requestId).push(request);
    }
    for (const eventId of xdmIds) {
      if (!requestsByXdmEventId.has(eventId)) {
        requestsByXdmEventId.set(eventId, []);
      }
      requestsByXdmEventId.get(eventId).push(request);
    }
  }

  const links = [];
  const claims = new Map();
  for (const transaction of transactions) {
    if (!identifier(transaction?.requestId)) {
      continue;
    }
    const requestIdMatches = requestsByEdgeId.get(transaction.requestId) || [];
    const xdmMatches = new Set();
    const xdmIds = Array.isArray(transaction.xdmEventIds) ? transaction.xdmEventIds.filter(identifier) : [];
    for (const eventId of xdmIds) {
      for (const request of requestsByXdmEventId.get(eventId) || []) {
        xdmMatches.add(request);
      }
    }
    const matchingRequests = requestIdMatches.length > 0
      ? requestIdMatches
      : [...xdmMatches].filter(request => !idsByRequest.get(request).edgeIds.length);
    // Count the reverse candidates before skipping ambiguous forward matches.
    // A known response ID takes precedence over an XDM fallback.
    for (const request of matchingRequests) {
      claims.set(request.id, (claims.get(request.id) || 0) + 1);
    }
    if (matchingRequests.length !== 1) {
      continue;
    }
    const request = matchingRequests[0];
    const parsed = parsedResponseBody(request.response);
    if ((Array.isArray(parsed) ? parsed : [parsed]).some(item => isRecord(item) &&
        Object.hasOwn(item, "requestId") && !identifier(item.requestId))) continue;
    const retained = request.response?.correlationRequestIds;
    if (retained != null && (!Array.isArray(retained) || !retained.every(identifier))) continue;
    if (request.response?.truncated && !retained?.length) continue;
    if (request.pendingHar || request.unpairedHar || request.requestBodyIncomplete || request.parseFailed) continue;
    if (!compatibleDestination(request, transaction)) continue;
    const { edgeIds, xdmIds: wireIds } = idsByRequest.get(request);
    if (xdmIds.length && wireIds.size && !xdmIds.every(id => wireIds.has(id))) continue;
    if (xdmMatches.size > 0 && !xdmMatches.has(request)) continue;
    const matchedByRequestId = requestIdMatches.length === 1;
    // A first preview has no result yet. A retained [] means the private
    // read already found no ID, so revalidate XDM even during a preview
    // retry. The panel admits only existing links while any read is pending.
    if (!matchedByRequestId && request.response?.availability === "loading" && retained == null) continue;
    if (matchedByRequestId && edgeIds.length !== 1) continue;
    const deltaMs = Number(transaction.timestamp) - Number(request.timestamp);
    links.push({
      id: `browser-trace-${request.id}-${transaction.id}`,
      requestGroupId: request.id,
      transactionId: transaction.id,
      sourceId: transaction.sourceId,
      relationType: matchedByRequestId
        ? "edge-response-request-id"
        : "xdm-event-id",
      confidence: "direct",
      confidenceLabel: "高確度",
      deltaMs: Number.isFinite(deltaMs) ? deltaMs : null,
      evidence: [{
        code: matchedByRequestId
          ? "adobe-edge-request-id"
          : "adobe-xdm-event-id",
        label: matchedByRequestId
          ? "Edge requestId一致"
          : "XDM _id一致",
        detail: matchedByRequestId
          ? "ブラウザのEdge ResponseとAssurance Downstream取引のrequestIdが一致"
          : "ブラウザのEdge RequestとAssurance Analytics mappingのXDM _idが一致"
      }]
    });
  }
  return links.filter(link => claims.get(link.requestGroupId) === 1).sort((left, right) =>
    String(left.requestGroupId).localeCompare(String(right.requestGroupId)) ||
    String(left.transactionId).localeCompare(String(right.transactionId))
  );
}
