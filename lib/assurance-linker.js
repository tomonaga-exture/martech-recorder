function isRecord(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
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
  try {
    return JSON.parse(body);
  } catch {
    return null;
  }
}

export function adobeEdgeRequestIdsFromResponse(response) {
  const retainedForCorrelation = Array.isArray(
    response?.correlationRequestIds
  )
    ? response.correlationRequestIds
    : [];
  const values = new Set(
    retainedForCorrelation
      .map((value) => String(value || ""))
      .filter(Boolean)
  );
  const parsed = parsedResponseBody(response);
  if (!parsed) {
    return [...values];
  }
  const candidates = Array.isArray(parsed) ? parsed : [parsed];
  for (const candidate of candidates) {
    if (isRecord(candidate) && candidate.requestId != null) {
      const value = String(candidate.requestId);
      if (value) {
        values.add(value);
      }
    }
  }
  return [...values];
}

function isAdobeEdgeRequest(request) {
  return (
    request?.family?.platform === "adobe_web_sdk" ||
    /\/(?:ee|edge)\/v\d+\/(?:interact|collect)/i.test(
      String(request?.request?.url || "")
    )
  );
}

function adobeXdmEventIdsFromRequest(request) {
  const values = new Set();
  const events = Array.isArray(request?.rawBody?.events)
    ? request.rawBody.events
    : [];
  for (const event of events) {
    const value = event?.xdm?._id;
    if (value != null && String(value)) {
      values.add(String(value));
    }
  }
  return [...values];
}

export function correlateAssuranceToBrowser({
  transactions = [],
  capturedRequests = []
} = {}) {
  const requestsByEdgeId = new Map();
  const requestsByXdmEventId = new Map();
  for (const request of capturedRequests) {
    if (!isAdobeEdgeRequest(request)) {
      continue;
    }
    for (const requestId of adobeEdgeRequestIdsFromResponse(request.response)) {
      if (!requestsByEdgeId.has(requestId)) {
        requestsByEdgeId.set(requestId, []);
      }
      requestsByEdgeId.get(requestId).push(request);
    }
    for (const eventId of adobeXdmEventIdsFromRequest(request)) {
      if (!requestsByXdmEventId.has(eventId)) {
        requestsByXdmEventId.set(eventId, []);
      }
      requestsByXdmEventId.get(eventId).push(request);
    }
  }

  const links = [];
  for (const transaction of transactions) {
    if (!transaction?.requestId) {
      continue;
    }
    const requestIdMatches = requestsByEdgeId.get(transaction.requestId) || [];
    const xdmMatches = new Map();
    for (const eventId of transaction.xdmEventIds || []) {
      for (const request of requestsByXdmEventId.get(eventId) || []) {
        xdmMatches.set(request.id, request);
      }
    }
    const matchingRequests = requestIdMatches.length > 0
      ? requestIdMatches
      : [...xdmMatches.values()];
    if (matchingRequests.length !== 1) {
      continue;
    }
    const request = matchingRequests[0];
    const matchedByRequestId = requestIdMatches.length === 1;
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
  return links.sort((left, right) =>
    String(left.requestGroupId).localeCompare(String(right.requestGroupId)) ||
    String(left.transactionId).localeCompare(String(right.transactionId))
  );
}
