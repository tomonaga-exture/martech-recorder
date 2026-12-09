function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function usableId(value) {
  return typeof value === "string" && value.trim() !== "" &&
    !/^\[(?:REDACTED|PRESENT|MASKED)(?::[^\]]*)?\]$/i.test(value);
}

function unavailable(state, requestGroupId = "") {
  return {
    available: false, state, requestGroupId,
    request: { method: "", url: "", status: null, duration: null },
    query: {}, body: null, bodyState: ""
  };
}

function finiteNumber(value) {
  if (value == null || value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

// Resolve exact structural relations before visibility controls are applied.
// The caller masks this entire model, including Query and Body together.
export function buildAdobeIngress(transaction, options = {}) {
  const { browserLinks = [], capturedRequests = [] } = record(options) ? options : {};
  if (!usableId(transaction?.id)) return unavailable("unlinked");
  const links = (Array.isArray(browserLinks) ? browserLinks : [])
    .filter((link) => record(link) && link.transactionId === transaction.id);
  if (!links.length) return unavailable("unlinked");
  if (links.length !== 1) return unavailable("ambiguous");

  const requestGroupId = links[0].requestGroupId;
  if (!usableId(requestGroupId)) return unavailable("missing-request");
  const requests = (Array.isArray(capturedRequests) ? capturedRequests : [])
    .filter((request) => record(request) && request.id === requestGroupId);
  if (requests.length > 1) return unavailable("ambiguous", requestGroupId);
  if (requests.length !== 1 || !record(requests[0].request)) {
    return unavailable("missing-request", requestGroupId);
  }

  const captured = requests[0];
  const request = captured.request;
  let url;
  try {
    if (typeof request.url !== "string") return unavailable("missing-request", requestGroupId);
    url = new URL(request.url);
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      return unavailable("missing-request", requestGroupId);
    }
  } catch {
    return unavailable("missing-request", requestGroupId);
  }

  const query = {};
  for (const [key, value] of url.searchParams) {
    if (Object.hasOwn(query, key)) {
      query[key] = Array.isArray(query[key]) ? [...query[key], value] : [query[key], value];
    } else {
      Object.defineProperty(query, key, {
        value, enumerable: true, writable: true, configurable: true
      });
    }
  }
  // Never reconstruct a physical request from derived events or Assurance XDM.
  const body = Object.hasOwn(captured, "rawBody") ? captured.rawBody
    : Object.hasOwn(captured, "body") ? captured.body : null;
  const bodyState = typeof captured.requestBodyState === "string"
    ? captured.requestBodyState
    : typeof request.bodyState === "string" ? request.bodyState : "";
  return {
    available: true, state: "linked", requestGroupId,
    request: {
      method: typeof request.method === "string" ? request.method.toUpperCase() : "",
      url: request.url,
      status: finiteNumber(request.status),
      duration: finiteNumber(request.duration)
    },
    query, body: body ?? null, bodyState
  };
}
