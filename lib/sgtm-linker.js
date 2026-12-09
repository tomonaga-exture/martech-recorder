const SECRET_QUERY_KEY = /^(?:gtm_auth|access_token|appsecret_proof|api_key|authorization)$/i;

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

function canonicalUrl(value, { headers } = {}) {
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
  const pairs = [...url.searchParams.entries()]
    .map(([key, item]) => [
      key,
      SECRET_QUERY_KEY.test(key) ? "__secret__" : item
    ])
    .sort(([leftKey, leftValue], [rightKey, rightValue]) =>
      leftKey.localeCompare(rightKey) || leftValue.localeCompare(rightValue)
    );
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

function canonicalObject(value, key = "", { maskSecrets = true } = {}) {
  if (maskSecrets && SECRET_QUERY_KEY.test(key)) {
    return "__secret__";
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalObject(item, "", { maskSecrets }));
  }
  if (isRecord(value)) {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((childKey) => [
          childKey,
          canonicalObject(value[childKey], childKey, { maskSecrets })
        ])
    );
  }
  return value;
}

function formBody(value, { maskSecrets = true } = {}) {
  if (
    typeof value !== "string" ||
    !/^[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)*$/.test(value.trim())
  ) {
    return null;
  }
  try {
    const body = Object.create(null);
    for (const [key, item] of new URLSearchParams(value)) {
      const normalizedItem = maskSecrets && SECRET_QUERY_KEY.test(key)
        ? "__secret__"
        : item;
      if (!Object.hasOwn(body, key)) {
        body[key] = normalizedItem;
      } else if (Array.isArray(body[key])) {
        body[key].push(normalizedItem);
      } else {
        body[key] = [body[key], normalizedItem];
      }
    }
    return body;
  } catch {
    return null;
  }
}

function canonicalBody(value, { maskSecrets = true } = {}) {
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
    try {
      normalized = JSON.parse(trimmed);
    } catch {
      const form = formBody(trimmed, { maskSecrets });
      if (form) {
        normalized = form;
      } else {
        return trimmed;
      }
    }
  }
  try {
    return JSON.stringify(canonicalObject(normalized, "", { maskSecrets }));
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
    if (group.some((candidate) => candidate.rawRedacted)) {
      return group;
    }
    if (group.length === 2) {
      const provisionalWithoutBody = group.find((candidate) =>
        candidate.method !== "GET" &&
        candidate.method !== "HEAD" &&
        candidate.rawBody === "" &&
        candidateCapturePhase(candidate) === "provisional"
      );
      const completedWithBody = group.find((candidate) =>
        candidate.rawBody !== "" &&
        candidateCapturePhase(candidate) === "completed"
      );
      if (provisionalWithoutBody && completedWithBody) {
        return [completedWithBody];
      }
    }
    const bodyGroups = new Map();
    for (const candidate of group) {
      if (!bodyGroups.has(candidate.rawBody)) {
        bodyGroups.set(candidate.rawBody, []);
      }
      bodyGroups.get(candidate.rawBody).push(candidate);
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
      const rawBody = canonicalBody(requestBody(request), {
        maskSecrets: false
      });
      const url = canonicalUrl(rawUrl);
      if (!url) {
        return [];
      }
      return [{
        request,
        method: String(request?.request?.method || "GET").toUpperCase(),
        url,
        endpoint: canonicalEndpoint(url),
        body: canonicalBody(requestBody(request)),
        rawUrl,
        rawBody,
        rawRedacted: hasOpaqueRedaction(rawUrl) || hasOpaqueRedaction(rawBody)
      }];
    })
  );
  const links = [];
  const diagnostics = [];

  for (const transaction of transactions) {
    if (transaction?.kind !== "sgtm-preview") {
      continue;
    }
    const event = eventForTransaction(transaction, eventsById);
    const inbound = transaction?.inboundRequest ||
      event?.payload?.inboundRequest;
    const method = String(inbound?.method || "GET").toUpperCase();
    const url = canonicalUrl(inbound?.url, {
      headers: inbound?.headers
    });
    if (!url) {
      diagnostics.push(diagnosticFor(
        transaction,
        "invalid-inbound-url",
        "受信URLを復元できません",
        "sGTM Previewの受信URLが相対形式で、信頼できるHost／protocol情報もないため比較できません。"
      ));
      continue;
    }
    const endpoint = canonicalEndpoint(url);
    const endpointCandidates = requestCandidates.filter((candidate) =>
      candidate.endpoint === endpoint
    );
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
    let bodyCompared = false;
    const inboundBody = canonicalBody(inbound?.body);
    const candidatesWithBody = matches.filter((candidate) => candidate.body !== "");
    if (inboundBody !== "" && candidatesWithBody.length > 0) {
      bodyCompared = true;
      matches = candidatesWithBody.filter(
        (candidate) => candidate.body === inboundBody
      );
    }
    if (matches.length === 0) {
      diagnostics.push(diagnosticFor(
        transaction,
        "body-mismatch",
        "Request body不一致",
        `method／URLが一致するブラウザRequestはありますが、bodyが一致しません。body付き候補: ${candidatesWithBody.length}件。`,
        candidatesWithBody.length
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

  return {
    links: links.sort((left, right) =>
      String(left.requestGroupId).localeCompare(String(right.requestGroupId)) ||
      String(left.transactionId).localeCompare(String(right.transactionId))
    ),
    diagnostics
  };
}

export function correlateSgtmToBrowser(options = {}) {
  return correlateSgtmToBrowserWithDiagnostics(options).links;
}
