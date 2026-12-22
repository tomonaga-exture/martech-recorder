import { inspectJsonBody, inspectRequestBody, SGTM_CREDENTIAL_KEY } from "./utils.js";

function isRecord(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function firstHeaderValue(headers, names) {
  const entries = Object.entries(isRecord(headers) ? headers : {});
  for (const expectedName of names) {
    for (const [name, rawValue] of entries) {
      if (String(name).toLowerCase() !== expectedName.toLowerCase()) {
        continue;
      }
      for (const value of Array.isArray(rawValue) ? rawValue : [rawValue]) {
        if (value != null && String(value).trim()) {
          return String(value).trim();
        }
      }
    }
  }
  return "";
}

function forwardedParameter(headers, parameter) {
  const forwarded = firstHeaderValue(headers, ["forwarded"]);
  if (!forwarded) {
    return "";
  }
  const firstEntry = forwarded.split(",", 1)[0];
  const expression = new RegExp(
    `(?:^|;)\\s*${parameter}\\s*=\\s*(?:"((?:\\\\.|[^"])*)"|([^;,\\s]+))`,
    "i"
  );
  const match = firstEntry.match(expression);
  return String(match?.[1] || match?.[2] || "")
    .replace(/\\([\\"])/g, "$1")
    .trim();
}

function firstForwardedValue(value) {
  return String(value || "").split(",", 1)[0].trim();
}

function originFromHeaders(headers) {
  const host = firstForwardedValue(
    firstHeaderValue(headers, ["x-forwarded-host"]) ||
      forwardedParameter(headers, "host") ||
      firstHeaderValue(headers, ["host", ":authority"])
  ).replace(/^"|"$/g, "");
  if (!host || /[\u0000-\u0020\\/@?#]/.test(host)) {
    return "";
  }

  const forwardedProto = firstForwardedValue(
    firstHeaderValue(headers, [
      "x-forwarded-proto",
      "x-forwarded-protocol",
      "x-url-scheme"
    ]) || forwardedParameter(headers, "proto")
  ).replace(/:$/, "").toLowerCase();
  if (forwardedProto && forwardedProto !== "http" && forwardedProto !== "https") {
    return "";
  }
  const protocol = forwardedProto || "https";

  try {
    const parsed = new URL(`${protocol}://${host}`);
    if (
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash
    ) {
      return "";
    }
    return parsed.origin;
  } catch {
    return "";
  }
}

// URLSearchParams silently replaces distinct malformed bytes with U+FFFD.
// Never use that many-to-one conversion as evidence of equality.
function decodesCleanly(text) {
  try {
    return !decodeURIComponent(text).includes("\uFFFD");
  } catch {
    return false;
  }
}

function canonicalUrl(value, { headers, method } = {}) {
  const raw = String(value || "");
  let url;
  try {
    url = new URL(raw);
  } catch {
    const origin = originFromHeaders(headers);
    if (!origin || !raw.startsWith("/") || raw.startsWith("//")) {
      return "";
    }
    try {
      url = new URL(raw, `${origin}/`);
      if (url.origin !== origin) {
        return "";
      }
    } catch {
      return "";
    }
  }
  if (!decodesCleanly(url.search) || !decodesCleanly(url.pathname)) return "";
  if (url.username || url.password || hasOpaqueRedaction(url.pathname)) return null;
  // The preview credential itself can change between the browser and
  // Tag Assistant. Ignore only that one query value on a named GA4 GET.
  // Other secret/masked fields cannot establish equality across imports.
  const preview = method === "GET" && /\/g\/collect\/?$/i.test(url.pathname) &&
    url.searchParams.getAll("gtm_auth").length === 1 &&
    url.searchParams.getAll("en").length === 1 && url.searchParams.get("en").trim();
  const pairs = [];
  for (const [key, item] of url.searchParams) {
    if (preview && key === "gtm_auth" && item.trim()) {
      pairs.push([key, "__preview__"]);
    } else {
      if (SGTM_CREDENTIAL_KEY.test(key.trim()) || hasOpaqueRedaction(key) || hasOpaqueRedaction(item)) return null;
      pairs.push([key, item]);
    }
  }
  // Ignore parameter order, but preserve the order of a repeated key.
  pairs.sort(([leftKey], [rightKey]) => leftKey.localeCompare(rightKey));
  const query = pairs.length > 0
    ? `?${pairs.map(([key, item]) =>
        `${encodeURIComponent(key)}=${encodeURIComponent(item)}`
      ).join("&")}`
    : "";
  const port =
    url.port && !(
      url.protocol === "https:" && url.port === "443" ||
      url.protocol === "http:" && url.port === "80"
    )
      ? `:${url.port}`
      : "";
  return `${url.protocol.toLowerCase()}//${url.hostname.toLowerCase()}${port}${url.pathname}${query}`;
}

function canonicalObject(value, key = "") {
  if (SGTM_CREDENTIAL_KEY.test(key.trim())) throw new RangeError("Cannot compare masked fields");
  if (typeof value === "number" && (!Number.isFinite(value) ||
      (Number.isInteger(value) && !Number.isSafeInteger(value)))) {
    throw new RangeError("Cannot compare a rounded integer");
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalObject(item));
  }
  if (isRecord(value)) {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((childKey) => [
          childKey,
          canonicalObject(value[childKey], childKey)
        ])
    );
  }
  return value;
}

function formBody(value) {
  if (
    typeof value !== "string" ||
    !/^[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)*$/.test(value.trim())
  ) {
    return null;
  }
  try {
    const body = Object.create(null);
    for (const [key, item] of new URLSearchParams(value)) {
      if (!Object.hasOwn(body, key)) {
        body[key] = item;
      } else if (Array.isArray(body[key])) {
        body[key].push(item);
      } else {
        body[key] = [body[key], item];
      }
    }
    return body;
  } catch {
    return null;
  }
}

// JSON and form data can parse into identical objects. Keep the wire format
// when the text is available, without retaining another copy of the body.
export function sgtmBodyFormat(text) {
  if (typeof text !== "string" || !text.trim()) return "";
  if (/^\s*[\[{"\d-]|^\s*(?:true|false)\s*$/.test(text) && inspectJsonBody(text)) return "json";
  return /^[^=&\s]+=/.test(text.trim()) ? "form" : "raw";
}

function bodyFormat(body, knownFormat) {
  if (knownFormat) return knownFormat;
  // Older Recorder data only retained parsed objects. Do not guess whether
  // those were JSON or form data. The _raw wrapper still carries wire text.
  return sgtmBodyFormat(isRecord(body) && Object.keys(body).length === 1 ? body._raw : body);
}

function canonicalBody(value, { url = "" } = {}) {
  if (value == null || value === "") {
    return "";
  }
  let normalized = isRecord(value) &&
    Object.keys(value).length === 1 &&
    typeof value._raw === "string"
      ? value._raw
      : value;
  if (typeof normalized === "string") {
    const trimmed = normalized.trim();
    if (!trimmed) {
      return "";
    }
    const json = inspectJsonBody(trimmed);
    if (json?.incomplete) return "";
    if (json) {
      normalized = json.body;
    } else if (!decodesCleanly(normalized)) {
      return "";
    } else if (/[\r\n]/.test(normalized) && /\/g\/collect\/?$/i.test(url.split(/[?#]/, 1)[0])) {
      const observed = inspectRequestBody({ url, postData: { text: normalized } });
      if (observed.incomplete) return "";
      normalized = observed.body;
    } else {
      // Whitespace in form keys and values is data, not JSON trivia.
      const form = formBody(normalized);
      if (form) {
        normalized = form;
      } else {
        return hasOpaqueRedaction(normalized) ? "" : normalized;
      }
    }
  }
  try {
    const encoded = JSON.stringify(canonicalObject(normalized));
    return encoded?.includes("\uFFFD") || hasOpaqueRedaction(encoded) ? "" : encoded;
  } catch {
    return "";
  }
}

function eventForTransaction(transaction, eventsById) {
  for (const eventId of transaction?.eventIds || []) {
    const event = eventsById.get(eventId);
    if (event) {
      return event;
    }
  }
  return null;
}

function requestBody(request) {
  return request?.rawBody !== undefined
    ? request.rawBody
    : request?.body;
}

function requestMethod(method) {
  return typeof method === "string" ? method.toUpperCase() : "";
}

function bodyUnavailable(method, body, canonical, state) {
  if (state && state !== "BODY_INCLUDED_FULL" && state !== "NO_BODY") return true;
  if (canonical) return state === "NO_BODY";
  if (body != null && body !== "") return true;
  if (state) return state !== "NO_BODY";
  return method !== "GET" && method !== "HEAD";
}

function canonicalEndpoint(value) {
  try {
    const url = new URL(value);
    return `${url.origin}${url.pathname}`;
  } catch {
    return "";
  }
}

function queryValues(value) {
  const result = Object.create(null);
  try {
    const url = new URL(value);
    for (const [key, item] of url.searchParams) {
      if (!Object.hasOwn(result, key)) {
        result[key] = [item];
      } else {
        result[key].push(item);
      }
    }
    for (const items of Object.values(result)) {
      items.sort();
    }
  } catch {
    return Object.create(null);
  }
  return result;
}

function queryDifference(leftUrl, rightUrl) {
  const left = queryValues(leftUrl);
  const right = queryValues(rightUrl);
  const leftKeys = Object.keys(left);
  const rightKeys = new Set(Object.keys(right));
  return {
    missing: leftKeys.filter((key) => !rightKeys.has(key)).sort(),
    extra: [...rightKeys].filter((key) => !Object.hasOwn(left, key)).sort(),
    different: leftKeys.filter((key) =>
      rightKeys.has(key) &&
      JSON.stringify(left[key]) !== JSON.stringify(right[key])
    ).sort()
  };
}

function differenceScore(difference) {
  return difference.missing.length +
    difference.extra.length +
    difference.different.length;
}

function summarizedKeys(keys) {
  const visible = keys.slice(0, 8);
  const suffix = keys.length > visible.length
    ? `、ほか${keys.length - visible.length}件`
    : "";
  return `${visible.join("、")}${suffix}`;
}

function queryDifferenceDetail(inboundUrl, candidates) {
  const closest = candidates.map((candidate) => ({
    difference: queryDifference(inboundUrl, candidate.url)
  })).sort((left, right) =>
    differenceScore(left.difference) - differenceScore(right.difference)
  )[0]?.difference;
  if (!closest) {
    return "";
  }
  const parts = [];
  if (closest.missing.length > 0) {
    parts.push(`ブラウザ側に不足: ${summarizedKeys(closest.missing)}`);
  }
  if (closest.extra.length > 0) {
    parts.push(`ブラウザ側に追加: ${summarizedKeys(closest.extra)}`);
  }
  if (closest.different.length > 0) {
    parts.push(`値が異なるkey: ${summarizedKeys(closest.different)}`);
  }
  return parts.join("／");
}

function candidateCapturePhase(candidate) {
  // Only old exports need the provisional/complete replay fallback. Live
  // records already passed through the recorder's per-observation matcher.
  if (Object.hasOwn(candidate.request, "pendingHar") || candidate.incomplete) return "unknown";
  const request = candidate?.request?.request;
  if (!request || !Object.hasOwn(request, "status")) {
    return "unknown";
  }
  if (Number(request.status) > 0 || Number(request.duration) > 0) {
    return "completed";
  }
  return "provisional";
}

function hasOpaqueRedaction(value) {
  return /(?:\[|%5B)(?:REDACTED|MASKED|PRESENT)(?::|%3A|\]|%5D)/i
    .test(String(value || ""));
}

function collapseExactProvisionalGroup(group) {
  const completed = group.filter((candidate) =>
    candidateCapturePhase(candidate) === "completed"
  );
  const provisional = group.filter((candidate) =>
    candidateCapturePhase(candidate) === "provisional"
  );
  if (completed.length > 0 && provisional.length > 0) {
    return completed;
  }
  return group;
}

function collapseProvisionalCandidates(candidates) {
  const groups = new Map();
  for (const candidate of candidates) {
    const key = [
      candidate.method,
      candidate.rawUrl,
      Number(candidate.request?.timestamp) || 0
    ].join("\n");
    if (!groups.has(key)) {
      groups.set(key, []);
    }
    groups.get(key).push(candidate);
  }
  return [...groups.values()].flatMap((group) => {
    if (group.some((candidate) => candidate.rawRedacted || candidate.incomplete || candidate.request.destinationConflict ||
        candidate.request?.request?.networkError)) {
      return group;
    }
    if (group.length === 2) {
      const provisionalWithoutBody = group.find((candidate) =>
        candidate.method !== "GET" &&
        candidate.method !== "HEAD" &&
        candidate.body === "" &&
        candidateCapturePhase(candidate) === "provisional"
      );
      const completedWithBody = group.find((candidate) =>
        candidate.body !== "" &&
        candidateCapturePhase(candidate) === "completed"
      );
      if (provisionalWithoutBody && completedWithBody) {
        return [completedWithBody];
      }
    }
    const bodyGroups = new Map();
    for (const candidate of group) {
      const key = candidate.format + ":" + candidate.body;
      if (!bodyGroups.has(key)) {
        bodyGroups.set(key, []);
      }
      bodyGroups.get(key).push(candidate);
    }
    return [...bodyGroups.values()].flatMap(collapseExactProvisionalGroup);
  });
}

function diagnosticFor(transaction, code, label, detail, candidateCount = 0) {
  return {
    transactionId: transaction.id,
    sourceId: transaction.sourceId,
    code,
    label,
    detail,
    candidateCount
  };
}

export function correlateSgtmToBrowserWithDiagnostics({
  transactions = [],
  capturedRequests = [],
  events = []
} = {}) {
  const eventsById = new Map(
    events.map((event) => [event?.id, event])
  );
  const requestCandidates = collapseProvisionalCandidates(
    capturedRequests.flatMap((request) => {
      const rawUrl = String(request?.request?.url || "");
      const method = requestMethod(request?.request?.method);
      const url = canonicalUrl(rawUrl, { method });
      if (!url) {
        return [];
      }
      const body = canonicalBody(requestBody(request), { url });
      const format = bodyFormat(requestBody(request),
        request.requestBodyFormat || sgtmBodyFormat(request.request?.postData?.text));
      return [{
        request,
        method,
        url,
        endpoint: canonicalEndpoint(url),
        body,
        format,
        incomplete: request.pendingHar || request.unpairedHar || request.requestBodyIncomplete || request.parseFailed ||
          (!body && requestBody(request) != null && requestBody(request) !== ""),
        rawUrl,
        rawRedacted: hasOpaqueRedaction(rawUrl)
      }];
    })
  );
  const links = [];
  const diagnostics = [];
  const byRequest = new Map();
  const uncertain = new Map();
  const blockRequest = id => uncertain.set(id, (uncertain.get(id) || 0) + 1);

  for (const transaction of transactions) {
    if (transaction?.kind !== "sgtm-preview") {
      continue;
    }
    const event = eventForTransaction(transaction, eventsById);
    const inbound = transaction?.inboundRequest ||
      event?.payload?.inboundRequest;
    const method = requestMethod(inbound?.method);
    const url = canonicalUrl(inbound?.url, {
      headers: inbound?.headers, method
    });
    if (transaction.inboundConflict) {
      for (const candidate of requestCandidates) {
        if (candidate.url === url) blockRequest(candidate.request.id);
      }
      diagnostics.push(diagnosticFor(transaction, "conflicting-inbound-requests", "受信記録が矛盾",
        "同じgroup内に異なる受信Requestが記録されているため、ブラウザRequestとリンクしません。"));
      continue;
    }
    if (url === null) {
      diagnostics.push(diagnosticFor(transaction, "query-unavailable", "照合情報不足",
        "受信URLに認証情報またはマスクされた項目があり、通信の一致を確認できません。"));
      continue;
    }
    if (!url) {
      diagnostics.push(diagnosticFor(
        transaction,
        "invalid-inbound-url",
        "受信URLを復元できません",
        "sGTM Previewの受信URLの文字コード、または相対URLのHost／protocol情報を確認できません。"
      ));
      continue;
    }
    const endpoint = canonicalEndpoint(url);
    const endpointCandidates = requestCandidates.filter((candidate) =>
      candidate.endpoint === endpoint
    );
    if (!method || endpointCandidates.some(candidate => candidate.url === url && !candidate.method)) {
      for (const candidate of endpointCandidates) {
        if (candidate.url === url) blockRequest(candidate.request.id);
      }
      diagnostics.push(diagnosticFor(transaction, "method-unavailable", "HTTP method未取得",
        "送受信のmethodを確認できないため、URLだけではリンクしません。"));
      continue;
    }
    const methodCandidates = endpointCandidates.filter((candidate) =>
      candidate.method === method
    );
    let matches = methodCandidates.filter((candidate) =>
      candidate.method === method && candidate.url === url
    );
    if (matches.length === 0) {
      if (methodCandidates.length > 0) {
        const differenceDetail = queryDifferenceDetail(url, methodCandidates);
        diagnostics.push(diagnosticFor(
          transaction,
          "query-mismatch",
          "Query不一致",
          `同じmethod／Host／PathのブラウザRequestが${methodCandidates.length}件ありますが、Queryが完全一致しません。${differenceDetail ? ` ${differenceDetail}` : ""}`,
          methodCandidates.length
        ));
      } else if (endpointCandidates.length > 0) {
        diagnostics.push(diagnosticFor(
          transaction,
          "method-mismatch",
          "HTTP method不一致",
          `同じHost／PathのブラウザRequestが${endpointCandidates.length}件ありますが、HTTP methodが一致しません。`,
          endpointCandidates.length
        ));
      } else {
        diagnostics.push(diagnosticFor(
          transaction,
          "browser-request-not-captured",
          "ブラウザRequest未取得",
          "同じHost／PathのブラウザRequestがこのRecorderセッションにありません。",
          0
        ));
      }
      continue;
    }
    if (matches.some(candidate => candidate.request.destinationConflict)) {
      for (const candidate of matches) blockRequest(candidate.request.id);
      diagnostics.push(diagnosticFor(transaction, "destination-conflict", "送信先IDを特定できません",
        "ブラウザRequestの送信先IDが重複・不正または不一致のため、照合を保留します。",
        matches.length));
      continue;
    }
    const inboundBody = canonicalBody(inbound?.body, { url });
    const bodyCompared = inboundBody !== "";
    // A missing body is not a wildcard. It also cannot be dropped from a
    // competing set to make the other candidate appear unique.
    if (bodyUnavailable(method, inbound.body, inboundBody, inbound.bodyState) ||
        matches.some(candidate => candidate.incomplete || bodyUnavailable(method,
          requestBody(candidate.request), candidate.body,
          candidate.request.requestBodyState ?? candidate.request.request?.bodyState))) {
      for (const candidate of matches) blockRequest(candidate.request.id);
      diagnostics.push(diagnosticFor(transaction, "body-unavailable", "照合情報不足",
        "通信が未確定、または送受信の本文を確認できないため、methodとURLだけではリンクしません。",
        matches.length));
      continue;
    }
    const candidateCount = matches.length;
    const format = bodyFormat(inbound.body, inbound.bodyFormat);
    matches = matches.filter(candidate => candidate.body === inboundBody &&
      (!format || !candidate.format || candidate.format === format));
    if (matches.length === 0) {
      diagnostics.push(diagnosticFor(
        transaction,
        "body-mismatch",
        "Request body不一致",
        `method／URLが一致するブラウザRequestはありますが、bodyの内容または形式が一致しません。候補: ${candidateCount}件。`,
        candidateCount
      ));
      continue;
    }
    if (matches.length > 1) {
      diagnostics.push(diagnosticFor(
        transaction,
        "ambiguous-browser-candidates",
        "一致候補が複数",
        `method／URL${bodyCompared ? "／body" : ""}が完全一致するブラウザRequestが${matches.length}件あるため、安全側でリンクしていません。`,
        matches.length
      ));
      continue;
    }
    const request = matches[0].request;
    if (!byRequest.has(request.id)) byRequest.set(request.id, []);
    byRequest.get(request.id).push({ transaction, index: diagnostics.length });
    const deltaMs = Number(transaction.timestamp) - Number(request.timestamp);
    links.push({
      id: `browser-trace-${request.id}-${transaction.id}`,
      requestGroupId: request.id,
      transactionId: transaction.id,
      sourceId: transaction.sourceId,
      relationType: "sgtm-inbound-http",
      confidence: "direct",
      confidenceLabel: "高確度",
      deltaMs: Number.isFinite(deltaMs) ? deltaMs : null,
      evidence: [{
        code: "sgtm-inbound-http",
        label: bodyCompared
          ? "受信HTTP method／URL／body一致"
          : "受信HTTP method／URL一致",
        detail: bodyCompared
          ? "ブラウザRequestとsGTM Previewの受信Requestでmethod、URL、bodyが一意に一致"
          : "ブラウザRequestとsGTM Previewの受信RequestでmethodとURLが一意に一致"
      }]
    });
    diagnostics.push(diagnosticFor(
      transaction,
      "linked",
      "ブラウザRequestとリンク済み",
      bodyCompared
        ? "受信HTTPのmethod／URL／bodyが一意に一致しました。"
        : "受信HTTPのmethod／URLが一意に一致しました。",
      1
    ));
  }

  // The browser side must also be unique. Multiple inbound groups are
  // not separate logical events within one sGTM transaction.
  for (const [requestId, claims] of byRequest) {
    const unknownCount = uncertain.get(requestId) || 0;
    const candidateCount = claims.length + unknownCount;
    if (candidateCount < 2) continue;
    const detail = unknownCount
      ? "別のsGTM取引でmethodまたは本文が未確定のため、受信先を特定できません。"
      : "同じブラウザRequestに複数のsGTM取引が一致するため、リンクしていません。";
    for (const { transaction, index } of claims) {
      diagnostics[index] = diagnosticFor(transaction, "ambiguous-inbound-candidates", "受信候補が複数", detail, candidateCount);
    }
  }
  return {
    links: links.filter(link => !uncertain.has(link.requestGroupId) && byRequest.get(link.requestGroupId).length === 1).sort((left, right) =>
      String(left.requestGroupId).localeCompare(String(right.requestGroupId)) ||
      String(left.transactionId).localeCompare(String(right.transactionId))
    ),
    diagnostics
  };
}

export function correlateSgtmToBrowser(options = {}) {
  return correlateSgtmToBrowserWithDiagnostics(options).links;
}
