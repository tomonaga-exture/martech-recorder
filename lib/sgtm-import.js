import { createFiringOriginResolver, fallbackOutboundKey, isExecutedTag } from "./sgtm-firing-origin.js";

const DEFAULT_MAX_MESSAGES = 20_000;
const DEFAULT_MAX_OUTBOUND = 50_000;
const MASKED_SECRET = "[REDACTED:secret]";
const DESTINATION_REJECTION_REASON = "Event was rejected by the destination configuration.";
const MAX_EXECUTION_LOGS = 2000;
const MAX_DIAGNOSTIC_PATHS = 8;

const SECRET_KEY_PATTERN = /^(?:authorization|proxy-authorization|access[-_]?token|appsecret[-_]?proof|api[-_]?(?:key|secret)|client[-_]?secret|test[-_]?event[-_]?code|gtm_auth|x-line-tagaccesstoken|x-tagaccesstoken|x-appengine-api-ticket)$/i;

const PLATFORM_DEFINITIONS = {
  ga4: {
    platform: "ga4",
    label: "GA4",
    channel: "measurement-protocol",
    category: "analytics",
    kind: "ga4",
    successRule: "HTTP 200-299"
  },
  googleAdsConversion: {
    platform: "google_ads",
    label: "Google Ads",
    channel: "conversion",
    category: "advertising",
    kind: "google-ads-conversion",
    successRule: "HTTP 200-299"
  },
  googleConversionLinker: {
    platform: "google_ads",
    label: "Google計測補助通信",
    channel: "conversion-linker",
    category: "advertising",
    kind: "google-conversion-linker",
    successRule: "HTTP 200-299"
  },
  meta: {
    platform: "meta",
    label: "Meta Conversion API",
    channel: "conversion-api",
    category: "advertising",
    kind: "meta-capi",
    successRule: "HTTP 200-299"
  },
  tiktok: {
    platform: "tiktok",
    label: "TikTok Events API",
    channel: "events-api",
    category: "advertising",
    kind: "tiktok-events-api",
    successRule: "HTTP 200-399"
  },
  lineYahooNew: {
    platform: "line_yahoo_tag",
    label: "LINEヤフー（新）ディスプレイ",
    channel: "conversion-api",
    category: "advertising",
    kind: "line-yahoo-new-capi",
    successRule: "HTTP 202"
  },
  lineLegacy: {
    platform: "line_legacy",
    label: "LINE（旧）Conversion API",
    channel: "conversion-api",
    category: "advertising",
    kind: "line-legacy-capi",
    successRule: "HTTP 200-299"
  },
  yahooSearch: {
    platform: "yahoo_search",
    label: "Yahoo!検索広告 Conversion API",
    channel: "conversion-api",
    category: "advertising",
    kind: "yahoo-search-capi",
    successRule: "HTTP 200-299"
  },
  yahooDisplayLegacy: {
    platform: "yahoo_display_legacy",
    label: "YDA（旧）Conversion API",
    channel: "conversion-api",
    category: "advertising",
    kind: "yda-legacy-capi",
    successRule: "HTTP 201"
  },
  generic: {
    platform: "generic",
    label: "外部HTTP Request",
    channel: "server-http",
    category: "other",
    kind: "generic",
    successRule: "HTTP 200-299"
  }
};

function isRecord(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function cloneJsonValue(value) {
  if (value == null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(cloneJsonValue);
  }
  const result = {};
  for (const [key, child] of Object.entries(value)) {
    result[key] = cloneJsonValue(child);
  }
  return result;
}

function stableHash(value) {
  let hashA = 0x811c9dc5;
  let hashB = 0x9e3779b9;
  const text = String(value ?? "");
  for (let index = 0; index < text.length; index += 1) {
    const character = text.charCodeAt(index);
    hashA = Math.imul(hashA ^ character, 0x01000193);
    hashB = Math.imul(hashB ^ character, 0x85ebca6b);
  }
  return (
    (hashA >>> 0).toString(16).padStart(8, "0") +
    (hashB >>> 0).toString(16).padStart(8, "0")
  );
}

function leafFileName(value) {
  return String(value || "Tag Assistant export.json")
    .split(/[\\/]/)
    .at(-1) || "Tag Assistant export.json";
}

function normalizeTimestamp(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 0 && value < 100_000_000_000
      ? Math.round(value * 1000)
      : Math.round(value);
  }
  if (typeof value === "string") {
    const numeric = Number(value);
    if (value.trim() && Number.isFinite(numeric)) {
      return normalizeTimestamp(numeric);
    }
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

function normalizeLimit(value, fallback) {
  const numeric = Number(value);
  return Number.isFinite(numeric) && numeric >= 0
    ? Math.floor(numeric)
    : fallback;
}

function isSecretKey(key) {
  return SECRET_KEY_PATTERN.test(String(key || "").trim());
}

function maskSecretsInText(value) {
  return String(value ?? "")
    .replace(
      /([?&](?:gtm_auth|access[-_]?token|appsecret[-_]?proof|api[-_]?(?:key|secret)|test[-_]?event[-_]?code)=)[^&#\s]*/gi,
      `$1${MASKED_SECRET}`
    )
    .replace(
      /((?:"|')?(?:access[-_]?token|appsecret[-_]?proof|api[-_]?(?:key|secret)|test[-_]?event[-_]?code|gtm_auth)(?:"|')?\s*[:=]\s*(?:"|'))[^"']*/gi,
      `$1${MASKED_SECRET}`
    );
}

function sanitizeJsonValue(value, key = "") {
  if (isSecretKey(key) && value != null && value !== "") {
    return MASKED_SECRET;
  }
  if (Array.isArray(value)) {
    return value.map((child) => sanitizeJsonValue(child));
  }
  if (isRecord(value)) {
    const result = {};
    for (const [childKey, child] of Object.entries(value)) {
      result[childKey] = sanitizeJsonValue(child, childKey);
    }
    return result;
  }
  return typeof value === "string" ? maskSecretsInText(value) : value;
}

function sanitizeUrl(value) {
  const raw = String(value || "");
  if (!raw) {
    return "";
  }
  try {
    const isAbsolute = /^[a-z][a-z\d+.-]*:\/\//i.test(raw);
    const parsed = new URL(raw, "https://sgtm.invalid");
    for (const key of [...parsed.searchParams.keys()]) {
      if (isSecretKey(key)) {
        parsed.searchParams.set(key, MASKED_SECRET);
      }
    }
    if (parsed.username) {
      parsed.username = MASKED_SECRET;
    }
    if (parsed.password) {
      parsed.password = MASKED_SECRET;
    }
    return isAbsolute
      ? parsed.toString()
      : `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return maskSecretsInText(raw);
  }
}

function queryObjectFromUrl(value) {
  const result = {};
  try {
    const parsed = new URL(String(value || ""), "https://sgtm.invalid");
    for (const [key, rawValue] of parsed.searchParams) {
      const safeValue = isSecretKey(key) ? MASKED_SECRET : rawValue;
      appendObjectValue(result, key, safeValue);
    }
  } catch {
    return {};
  }
  return result;
}

function parseMaybeJsonBody(value) {
  if (typeof value !== "string") {
    return sanitizeJsonValue(cloneJsonValue(value));
  }
  const trimmed = value.trim();
  if (trimmed && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
    try {
      return sanitizeJsonValue(JSON.parse(trimmed));
    } catch {
      // Keep malformed JSON as captured; only irreversible secret masking runs.
    }
  }
  return maskSecretsInText(value);
}

function yahooUserAgentValue(value) {
  const text = String(value ?? "");
  return /^\s*Yahoo\s+AppID\s*:/i.test(text)
    ? `Yahoo AppID: ${MASKED_SECRET}`
    : text;
}

function appendObjectValue(target, key, value) {
  if (!Object.hasOwn(target, key)) {
    Object.defineProperty(target, key, {
      value,
      writable: true,
      enumerable: true,
      configurable: true
    });
  } else if (Array.isArray(target[key])) {
    target[key].push(value);
  } else {
    target[key] = [target[key], value];
  }
}

function normalizeHeaders(value) {
  const entries = Array.isArray(value)
    ? value.map((entry) => [entry?.key ?? entry?.name, entry?.value])
    : isRecord(value)
      ? Object.entries(value)
      : [];
  const result = {};
  for (const [name, rawValue] of entries) {
    if (name == null || !String(name)) {
      continue;
    }
    const normalizedName = String(name);
    let normalizedValue = isSecretKey(normalizedName)
      ? MASKED_SECRET
      : sanitizeJsonValue(cloneJsonValue(rawValue));
    if (/^user-agent$/i.test(normalizedName)) {
      normalizedValue = yahooUserAgentValue(normalizedValue);
    }
    appendObjectValue(result, normalizedName, normalizedValue);
  }
  return result;
}

function normalizeRequest(value) {
  const request = isRecord(value) ? value : {};
  const url = sanitizeUrl(request.url);
  return {
    method: String(request.method || "GET").toUpperCase(),
    url,
    query: queryObjectFromUrl(url),
    headers: normalizeHeaders(request.headers),
    body: parseMaybeJsonBody(request.body),
    bodyState: String(request.bodyState || "")
  };
}

function normalizeResponse(value) {
  const response = isRecord(value) ? value : {};
  const numericStatus = Number(response.statusCode);
  return {
    statusCode: Number.isFinite(numericStatus) ? numericStatus : null,
    headers: normalizeHeaders(response.headers),
    body: parseMaybeJsonBody(response.body),
    bodyState: String(response.bodyState || "")
  };
}

function tagIdentity(value) {
  const tag = isRecord(value) ? value : {};
  const numericIndex = Number(tag.index);
  return {
    name: String(tag.name || ""),
    displayName: String(tag.displayName || ""),
    type: String(tag.type || ""),
    publicId: String(tag.publicId || ""),
    index: tag.index != null && tag.index !== "" && Number.isSafeInteger(numericIndex) && numericIndex >= 0 ? numericIndex : null
  };
}

function executeStatus(value) {
  const status = value == null ? "" : String(value);
  const normalized = status.toLowerCase();
  const success = normalized === "execute_succeeded" || normalized === "succeeded"
    ? true
    : normalized === "execute_failed" || normalized === "failed"
      ? false
      : null;
  return {
    status,
    success,
    label: success === true
      ? "Tag実行成功"
      : success === false
        ? "Tag実行失敗"
        : "Tag実行状態不明"
  };
}

function normalizeExecutedTags(value) {
  return (Array.isArray(value) ? value : [])
    .filter(isExecutedTag)
    .map((tag) => ({
      ...tagIdentity(tag),
      ...executeStatus(tag.execute)
    }));
}

function executionLogEventId(value) {
  if (typeof value === "number") return Number.isSafeInteger(value) && value >= 0 ? String(value) : "";
  if (typeof value !== "string" || !value || value.length > 1024 ||
      /^\[(?:REDACTED|MASKED|PRESENT)(?::|\])/i.test(value)) return "";
  return value;
}

// Import only recognized execution facts, never arbitrary tag/client/macro
// log text. Associate them in the original event tree before display masking.
// A successful template callback and a destination rejection are independent.
function attachExecutionDiagnostics(context, eventEntries) {
  const entriesById = new Map();
  for (const entry of eventEntries) {
    const id = executionLogEventId(entry.message.eventId);
    if (!id) continue;
    const matches = entriesById.get(id) || [];
    matches.push(entry);
    entriesById.set(id, matches);
  }
  const attach = (log, entry, path) => {
    if (!isRecord(log) || log.entityType !== "TAG" ||
        typeof log.source !== "string" || !log.source || log.source.length > 2000) return;
    if (Object.hasOwn(log, "groupId") && log.groupId !== context.groupId) return;
    const fields = [
      ["messageString", log.messageString],
      ["message.text", isRecord(log.message) ? log.message.text : null]
    ].filter(([, value]) => typeof value === "string" && value.length <= 512 &&
      value.trim() === DESTINATION_REJECTION_REASON);
    if (!fields.length) return;
    const tags = entry.event.payload.tags;
    const matches = tags.filter((tag) => tag.name === log.source || tag.displayName === log.source);
    // Names alone do not disambiguate two executed tags in the same event.
    if (matches.length !== 1) return;
    const tag = matches[0];
    tag.destinationRejected = true;
    tag.executionDiagnostics ||= [];
    let diagnostic = tag.executionDiagnostics.find((item) => item.destinationRejected === true);
    if (!diagnostic) {
      diagnostic = {
        destinationRejected: true,
        kind: "destination-rejected",
        reason: DESTINATION_REJECTION_REASON,
        evidencePaths: []
      };
      tag.executionDiagnostics.push(diagnostic);
    }
    for (const [field] of fields) {
      const evidencePath = `${path}.${field}`;
      if (diagnostic.evidencePaths.length < MAX_DIAGNOSTIC_PATHS &&
          !diagnostic.evidencePaths.includes(evidencePath)) diagnostic.evidencePaths.push(evidencePath);
    }
  };
  for (const entry of eventEntries) {
    const logs = Array.isArray(entry.message.logInfo) ? entry.message.logInfo : [];
    for (let index = 0; index < Math.min(logs.length, MAX_EXECUTION_LOGS); index += 1) {
      const log = logs[index];
      if (!isRecord(log)) continue;
      // A message-local log is structurally scoped. When it supplies an ID,
      // that ID must still identify this one message in the current group.
      if (Object.hasOwn(log, "eventId")) {
        const id = executionLogEventId(log.eventId);
        const matches = id && entriesById.get(id);
        if (!matches || matches.length !== 1 || matches[0] !== entry) continue;
      }
      attach(log, entry, `message.logInfo[${index}]`);
    }
  }
  const groupLogs = Array.isArray(context.groupRecord?.logInfo) ? context.groupRecord.logInfo : [];
  for (let index = 0; index < Math.min(groupLogs.length, MAX_EXECUTION_LOGS); index += 1) {
    const log = groupLogs[index];
    const id = executionLogEventId(log?.eventId);
    const matches = id && entriesById.get(id);
    if (matches?.length === 1) attach(log, matches[0], `group.logInfo[${index}]`);
  }
  for (const entry of eventEntries) {
    entry.destinationRejectedTagCount = entry.event.payload.tags.filter((tag) => tag.destinationRejected === true).length;
    if (entry.destinationRejectedTagCount > 0) {
      entry.event.payload.destinationRejectedTagCount = entry.destinationRejectedTagCount;
    }
  }
}

function normalizeTransformations(value, tagInfo) {
  const tagsByIndex = new Map();
  for (const tag of Array.isArray(tagInfo) ? tagInfo : []) {
    const index = Number(tag?.index);
    if (Number.isFinite(index)) {
      tagsByIndex.set(index, tagIdentity(tag));
    }
  }
  return (Array.isArray(value) ? value : [])
    .filter(isRecord)
    .map((transformation) => ({
      name: String(transformation.name || ""),
      type: String(transformation.type || ""),
      publicId: String(transformation.publicId || ""),
      affectedTags: (Array.isArray(transformation.affectedTags)
        ? transformation.affectedTags
        : [])
        .map((rawIndex) => Number(rawIndex))
        .filter(Number.isFinite)
        .map((index) => tagsByIndex.get(index) || {
          name: "",
          displayName: "",
          type: "",
          publicId: "",
          index
        }),
      originalEventData: sanitizeJsonValue(
        cloneJsonValue(transformation.originalEventData)
      ),
      eventData: sanitizeJsonValue(cloneJsonValue(transformation.eventData))
    }));
}

function configuredParams(value) {
  const params = [];
  const seen = new Set();
  for (const param of Array.isArray(value) ? value : []) {
    const key = String(param?.key || "");
    const name = String(param?.name || key);
    const identity = `${key}\u0000${name}`;
    if ((key || name) && !seen.has(identity)) {
      seen.add(identity);
      params.push({ key, name });
    }
  }
  return params;
}

function normalizeClient(value) {
  const client = isRecord(value) ? value : {};
  const params = configuredParams(client.params);
  return {
    name: String(client.name || ""),
    type: String(client.type || ""),
    claimed: client.claimed === true
      ? true
      : client.claimed === false
        ? false
        : null,
    configuredParamNames: params.map((param) => param.key || param.name),
    configuredParamLabels: params.map((param) => param.name || param.key),
    configuredParams: params
  };
}

function firstParameter(query, names) {
  for (const name of names) {
    if (!Object.hasOwn(query || {}, name)) {
      continue;
    }
    const value = query[name];
    return Array.isArray(value) ? value[0] : value;
  }
  return undefined;
}

function formParametersFromRawBody(value) {
  if (typeof value !== "string" || !value.includes("=")) {
    return {};
  }
  const result = {};
  try {
    for (const [key, rawValue] of new URLSearchParams(value)) {
      const safeValue = isSecretKey(key) ? MASKED_SECRET : rawValue;
      appendObjectValue(result, key, safeValue);
    }
  } catch {
    return {};
  }
  return result;
}

function requestParameters(request) {
  return {
    ...(request?.query || {}),
    ...formParametersFromRawBody(request?.body)
  };
}

function classifierForRequest(request, parentTag) {
  let host = "";
  let path = "";
  try {
    const parsed = new URL(String(request?.url || ""), "https://sgtm.invalid");
    host = parsed.hostname.toLowerCase();
    path = parsed.pathname.toLowerCase();
  } catch {
    // The tag identity fallback below still works for malformed URLs.
  }
  const params = requestParameters(request);
  const tid = String(firstParameter(params, ["tid", "id", "measurement_id"]) || "");
  const tagText = [
    parentTag?.name,
    parentTag?.displayName,
    parentTag?.type,
    parentTag?.publicId
  ].join(" ").toLowerCase();

  if (
    host === "graph.facebook.com" &&
    /\/v\d+(?:\.\d+)?\/[^/]+\/events\/?$/i.test(path)
  ) {
    return { ...PLATFORM_DEFINITIONS.meta };
  }
  if (
    host === "business-api.tiktok.com" &&
    /\/open_api\/v\d+(?:\.\d+)?\/event\/track\/?$/i.test(path)
  ) {
    return { ...PLATFORM_DEFINITIONS.tiktok };
  }
  if (host === "conversion-api.yahooapis.jp") {
    return { ...PLATFORM_DEFINITIONS.lineYahooNew };
  }
  if (host === "conversion-api.tr.line.me") {
    return { ...PLATFORM_DEFINITIONS.lineLegacy };
  }
  if (host === "search-ads-cv.yahooapis.jp") {
    return { ...PLATFORM_DEFINITIONS.yahooSearch };
  }
  if (host === "ads-cv.yahooapis.jp") {
    return { ...PLATFORM_DEFINITIONS.yahooDisplayLegacy };
  }
  if (/\/ccm\/(?:s\/)?collect\/?$/i.test(path)) {
    return { ...PLATFORM_DEFINITIONS.googleConversionLinker };
  }
  if (
    /^AW-/i.test(tid) ||
    /\/(?:pagead\/)?(?:1p-)?(?:viewthrough)?conversion\//i.test(path)
  ) {
    return { ...PLATFORM_DEFINITIONS.googleAdsConversion };
  }
  if (
    /\/(?:g|mp)\/collect\/?$/i.test(path) ||
    /(?:^|\.)google-analytics\.com$/i.test(host) && /\/collect\/?$/i.test(path)
  ) {
    return /^AW-/i.test(tid)
      ? { ...PLATFORM_DEFINITIONS.googleAdsConversion }
      : { ...PLATFORM_DEFINITIONS.ga4 };
  }

  if (/facebook|meta.+conversion/.test(tagText)) {
    return { ...PLATFORM_DEFINITIONS.meta };
  }
  if (/tiktok/.test(tagText)) {
    return { ...PLATFORM_DEFINITIONS.tiktok };
  }
  if (/search.+ads.+conversion|検索広告.+conversion/.test(tagText)) {
    return { ...PLATFORM_DEFINITIONS.yahooSearch };
  }
  return { ...PLATFORM_DEFINITIONS.generic };
}

function numberOrOriginal(value) {
  if (value == null || value === "") {
    return "";
  }
  const numeric = Number(value);
  return Number.isFinite(numeric) ? numeric : value;
}

function stringValue(value) {
  return value == null ? "" : String(value);
}

function currencyValue(value) {
  return value == null || value === "" ? "" : String(value).toUpperCase();
}

function arrayValue(value) {
  if (Array.isArray(value)) {
    return cloneJsonValue(value);
  }
  return value == null || value === "" ? [] : [cloneJsonValue(value)];
}

function googleItems(parameters) {
  return Object.entries(parameters || {})
    .filter(([key, value]) => /^pr\d+$/i.test(key) && value != null && value !== "")
    .sort(([left], [right]) => {
      const leftNumber = Number(left.match(/\d+/)?.[0] || 0);
      const rightNumber = Number(right.match(/\d+/)?.[0] || 0);
      return leftNumber - rightNumber;
    })
    .flatMap(([, value]) => Array.isArray(value) ? value : [value]);
}

function destinationAndLabelFromSendTo(value) {
  const text = stringValue(value);
  const separator = text.indexOf("/");
  return separator < 0
    ? { destinationId: text, conversionLabel: "" }
    : {
        destinationId: text.slice(0, separator),
        conversionLabel: text.slice(separator + 1)
      };
}

function destinationFromPath(kind, rawUrl) {
  let path = "";
  try {
    path = new URL(String(rawUrl || ""), "https://sgtm.invalid").pathname;
  } catch {
    return "";
  }
  if (kind === "meta-capi") {
    return path.match(/\/v\d+(?:\.\d+)?\/([^/]+)\/events\/?$/i)?.[1] || "";
  }
  if (kind === "line-legacy-capi") {
    return path.match(/\/v1\/([^/]+)\/events\/?$/i)?.[1] || "";
  }
  if (kind === "google-ads-conversion") {
    return path.match(
      /\/(?:conversion|1p-conversion|viewthroughconversion)\/([^/]+)/i
    )?.[1] || "";
  }
  return "";
}

function baseLogicalHit(classifier, values = {}) {
  const conversionLabel = stringValue(values.conversionLabel);
  return {
    platform: classifier.platform,
    label: classifier.label,
    channel: classifier.channel,
    eventName: stringValue(values.eventName),
    destinationId: stringValue(values.destinationId),
    eventId: stringValue(values.eventId),
    eventSnippetId: stringValue(values.eventSnippetId),
    transactionId: stringValue(values.transactionId),
    value: numberOrOriginal(values.value),
    currency: currencyValue(values.currency),
    items: arrayValue(values.items),
    conversionLabel
  };
}

function googleLogicalHit(classifier, request, parameters) {
  const sendTo = destinationAndLabelFromSendTo(
    firstParameter(parameters, ["send_to"])
  );
  const destinationId = stringValue(
    firstParameter(parameters, ["tid", "measurement_id", "id"])
  ) || sendTo.destinationId || destinationFromPath(classifier.kind, request.url);
  return baseLogicalHit(classifier, {
    eventName: firstParameter(parameters, ["en", "event_name", "event"]) ||
      (classifier.kind === "google-conversion-linker"
        ? "conversion-linker"
        : "conversion"),
    destinationId,
    eventId: firstParameter(parameters, [
      "ep.event_id",
      "event_id",
      "eventId",
      "eid"
    ]),
    transactionId: firstParameter(parameters, [
      "ep.transaction_id",
      "transaction_id",
      "transactionId",
      "order_id",
      "oid"
    ]),
    value: firstParameter(parameters, [
      "epn.value",
      "ep.value",
      "value",
      "conversion_value"
    ]),
    currency: firstParameter(parameters, [
      "cu",
      "ep.currency",
      "currency",
      "currency_code"
    ]),
    items: googleItems(parameters),
    conversionLabel: firstParameter(parameters, ["label"]) ||
      sendTo.conversionLabel
  });
}

function ga4LogicalHits(classifier, request) {
  const { body, query } = request;
  const path = request.url.split(/[?#]/, 1)[0];
  if (/\/mp\/collect\/?$/i.test(path) && Array.isArray(body?.events)) {
    const destinationId = firstParameter(query, ["measurement_id", "firebase_app_id", "tid"]);
    return body.events.filter(event => typeof event?.name === "string" && event.name.trim()).map(event => {
      const params = isRecord(event.params) ? event.params : {};
      return baseLogicalHit(classifier, {
        eventName: event.name, destinationId, eventId: params.event_id,
        transactionId: params.transaction_id, value: params.value,
        currency: params.currency, items: params.items
      });
    });
  }
  // Web collect puts shared fields in the URL and one form-encoded event per
  // physical body line. Split before percent decoding: %0A is part of a value.
  if (typeof body === "string" && /[\r\n]/.test(body) && body.trim()) {
    const hits = [];
    for (const [line] of body.matchAll(/[^\r\n]+/g)) {
      const raw = line.trim();
      if (!/^[?&]*[^\s?&=]+=/u.test(raw)) continue;
      const parameters = { ...query, ...formParametersFromRawBody(raw) };
      if (firstParameter(parameters, ["en", "event_name", "event"])) {
        hits.push(googleLogicalHit(classifier, request, parameters));
      }
    }
    return hits;
  }
  const parameters = requestParameters(request);
  return firstParameter(parameters, ["en", "event_name", "event"])
    ? [googleLogicalHit(classifier, request, parameters)]
    : [];
}

function metaLogicalHits(classifier, request) {
  const body = request.body;
  const events = Array.isArray(body?.data) ? body.data : [];
  const destinationId = destinationFromPath(classifier.kind, request.url);
  return events.map((event) => baseLogicalHit(classifier, {
    eventName: event?.event_name,
    destinationId,
    eventId: event?.event_id,
    transactionId: event?.custom_data?.order_id ??
      event?.custom_data?.transaction_id,
    value: event?.custom_data?.value,
    currency: event?.custom_data?.currency,
    items: event?.custom_data?.contents,
    conversionLabel: event?.custom_data?.label
  }));
}

function tiktokLogicalHits(classifier, request) {
  const body = request.body;
  const events = Array.isArray(body?.data) ? body.data : [];
  return events.map((event) => baseLogicalHit(classifier, {
    eventName: event?.event,
    destinationId: body?.event_source_id,
    eventId: event?.event_id,
    transactionId: event?.properties?.order_id ??
      event?.properties?.transaction_id,
    value: event?.properties?.value,
    currency: event?.properties?.currency,
    items: event?.properties?.contents,
    conversionLabel: event?.properties?.label
  }));
}

function lineYahooNewLogicalHits(classifier, request) {
  const body = request.body;
  const events = Array.isArray(body?.data) ? body.data : [];
  return events.map((entry) => baseLogicalHit(classifier, {
    eventName: entry?.event?.event_type,
    destinationId: body?.tag_id,
    eventId: entry?.event?.transaction_id,
    eventSnippetId: entry?.event?.event_snippet_id,
    transactionId: entry?.event?.transaction_id,
    value: entry?.custom?.value,
    currency: entry?.custom?.currency,
    items: entry?.custom?.items,
    conversionLabel: entry?.custom?.label
  }));
}

function lineLegacyLogicalHits(classifier, request) {
  const body = request.body;
  const events = Array.isArray(body) ? body : isRecord(body) ? [body] : [];
  const destinationId = destinationFromPath(classifier.kind, request.url);
  return events.map((entry) => baseLogicalHit(classifier, {
    eventName: entry?.event?.event_name || entry?.event?.event_type,
    destinationId,
    eventId: entry?.event?.deduplication_key,
    transactionId: entry?.custom?.transaction_id ?? entry?.event?.transaction_id,
    value: entry?.custom?.value,
    currency: entry?.custom?.currency,
    items: entry?.custom?.items,
    conversionLabel: entry?.event?.event_name
  }));
}

function yahooSearchLogicalHits(classifier, request) {
  const bodies = Array.isArray(request.body)
    ? request.body.filter(isRecord)
    : isRecord(request.body)
      ? [request.body]
      : [];
  return bodies.map((body) => baseLogicalHit(classifier, {
    eventName: "conversion",
    destinationId: body.yahoo_conversion_id,
    transactionId: body.transaction_id,
    value: body.yahoo_conversion_value,
    currency: body.currency,
    items: body.items,
    conversionLabel: body.yahoo_conversion_label
  }));
}

function yahooDisplayLegacyLogicalHits(classifier, request) {
  const bodies = Array.isArray(request.body)
    ? request.body.filter(isRecord)
    : isRecord(request.body)
      ? [request.body]
      : [];
  return bodies.map((body) => baseLogicalHit(classifier, {
    eventName: "conversion",
    destinationId: body.yahoo_ydn_conv_io,
    eventId: body.event_id,
    transactionId: body.yahoo_ydn_conv_transaction_id,
    value: body.yahoo_ydn_conv_value,
    currency: body.currency,
    items: body.items,
    conversionLabel: body.yahoo_ydn_conv_label
  }));
}

function genericLogicalHits(classifier, request) {
  const body = isRecord(request.body) ? request.body : {};
  const query = requestParameters(request);
  return [baseLogicalHit(classifier, {
    eventName: body.event_name ?? body.event ??
      firstParameter(query, ["event_name", "event", "en"]) ?? "request",
    destinationId: body.destination_id ?? body.destinationId ??
      firstParameter(query, ["destination_id", "id", "tid"]),
    eventId: body.event_id ?? body.eventId ??
      firstParameter(query, ["event_id", "eventId"]),
    transactionId: body.transaction_id ?? body.transactionId ?? body.order_id ??
      firstParameter(query, ["transaction_id", "order_id"]),
    value: body.value ?? firstParameter(query, ["value"]),
    currency: body.currency ?? firstParameter(query, ["currency", "cu"]),
    items: body.items,
    conversionLabel: body.label ?? firstParameter(query, ["label"])
  })];
}

function logicalHitsForRequest(classifier, request) {
  switch (classifier.kind) {
    case "ga4":
      return ga4LogicalHits(classifier, request);
    case "google-ads-conversion":
    case "google-conversion-linker":
      return [googleLogicalHit(classifier, request, requestParameters(request))];
    case "meta-capi":
      return metaLogicalHits(classifier, request);
    case "tiktok-events-api":
      return tiktokLogicalHits(classifier, request);
    case "line-yahoo-new-capi":
      return lineYahooNewLogicalHits(classifier, request);
    case "line-legacy-capi":
      return lineLegacyLogicalHits(classifier, request);
    case "yahoo-search-capi":
      return yahooSearchLogicalHits(classifier, request);
    case "yda-legacy-capi":
      return yahooDisplayLegacyLogicalHits(classifier, request);
    default:
      return genericLogicalHits(classifier, request);
  }
}

function expectedStatusMatchedFor(classifier, statusCode) {
  if (!Number.isFinite(statusCode)) {
    return null;
  }
  switch (classifier.kind) {
    case "line-yahoo-new-capi":
      return statusCode === 202;
    case "yda-legacy-capi":
      return statusCode === 201;
    case "tiktok-events-api":
      return statusCode >= 200 && statusCode < 400;
    default:
      return statusCode >= 200 && statusCode < 300;
  }
}

function normalizeOutbound(value, {
  sourceId,
  physicalKey,
  index,
  association = "group",
  attributedEventId = "",
  attributedEventName = ""
}) {
  const outbound = isRecord(value) ? value : {};
  const request = normalizeRequest(outbound.request);
  const response = normalizeResponse(outbound.response);
  const parentTag = tagIdentity(outbound.parentInfo);
  const parentExecution = executeStatus(outbound.parentInfo?.execute);
  const classifier = classifierForRequest(request, parentTag);
  const statusCode = response.statusCode;
  const httpSuccess = Number.isFinite(statusCode)
    ? statusCode >= 200 && statusCode < 300
    : null;
  const expectedStatusMatched = expectedStatusMatchedFor(
    classifier,
    statusCode
  );
  return {
    id: `${sourceId}:outbound:${stableHash(`${physicalKey}:${index}`)}`,
    index,
    association,
    scope: association === "event-id" ? "event" : "group",
    attributedEventId,
    attributedEventName,
    isBatched: outbound.isBatched === true,
    request,
    response,
    parentTag,
    tagStatus: parentExecution.status,
    tagSuccess: parentExecution.success,
    classifier,
    httpSuccess,
    httpStatus: httpSuccess === true
      ? "succeeded"
      : httpSuccess === false
        ? "failed"
        : "unknown",
    expectedStatusMatched,
    expectedStatus: expectedStatusMatched === true
      ? "matched"
      : expectedStatusMatched === false
        ? "mismatched"
        : "unknown",
    // Backward-compatible aliases. transport now means the actual HTTP 2xx axis.
    transportSuccess: httpSuccess,
    transportStatus: httpSuccess === true
      ? "succeeded"
      : httpSuccess === false
        ? "failed"
        : "unknown",
    logicalHits: logicalHitsForRequest(classifier, request)
  };
}

function earliestTimestampByGroup(container) {
  const byGroup = new Map();
  for (const info of Array.isArray(container?.summaryLogInfos)
    ? container.summaryLogInfos
    : []) {
    const groupId = info?.groupId == null ? "" : String(info.groupId);
    const timestamp = normalizeTimestamp(info?.timestamp);
    if (!groupId || !timestamp) {
      continue;
    }
    const current = byGroup.get(groupId);
    if (!current || timestamp < current) {
      byGroup.set(groupId, timestamp);
    }
  }
  return byGroup;
}

function emptyCompatibilityArrays() {
  return {
    reportSuites: [],
    datastreamIds: [],
    datasetIds: [],
    flowIds: [],
    schemaRefs: [],
    xdmEventIds: []
  };
}

function rawIdentifier(value) {
  return value == null || value === "" ? "" : String(value);
}

function deduplicateMessageOutbounds(messageEntries) {
  const representatives = new Map();
  const maximumCounts = new Map();
  const orderedIdentities = [];
  for (const entry of messageEntries) {
    const counts = new Map();
    for (const outbound of Array.isArray(entry.message?.serverSideHttpMessages)
      ? entry.message.serverSideHttpMessages
      : []) {
      const identity = fallbackOutboundKey(outbound);
      if (!representatives.has(identity)) {
        representatives.set(identity, outbound);
        orderedIdentities.push(identity);
      }
      counts.set(identity, (counts.get(identity) || 0) + 1);
    }
    for (const [identity, count] of counts) {
      maximumCounts.set(
        identity,
        Math.max(maximumCounts.get(identity) || 0, count)
      );
    }
  }
  return orderedIdentities.flatMap((identity) =>
    Array.from(
      { length: maximumCounts.get(identity) || 0 },
      () => representatives.get(identity)
    )
  );
}

function containerGroupContexts(container, containerIndex) {
  const groupRecords = new Map();
  for (const group of Array.isArray(container?.groups) ? container.groups : []) {
    const groupId = rawIdentifier(group?.groupId);
    if (groupId && isRecord(group) && !groupRecords.has(groupId)) {
      groupRecords.set(groupId, group);
    }
  }

  const contexts = [];
  const contextsByKey = new Map();
  const messages = Array.isArray(container?.messages) ? container.messages : [];
  messages.forEach((message, messageIndex) => {
    if (!isRecord(message)) {
      return;
    }
    const groupId = rawIdentifier(message.groupId);
    const groupKey = groupId || `message-${messageIndex}`;
    const lookupKey = groupId ? `group:${groupId}` : `message:${messageIndex}`;
    let context = contextsByKey.get(lookupKey);
    if (!context) {
      context = {
        containerIndex,
        groupId,
        groupKey,
        groupRecord: groupId ? groupRecords.get(groupId) || null : null,
        messageEntries: []
      };
      contextsByKey.set(lookupKey, context);
      contexts.push(context);
    }
    context.messageEntries.push({ message, messageIndex });
  });

  return contexts.map((context) => {
    const representativeMessage = context.messageEntries[0]?.message || {};
    const groupRecord = context.groupRecord;
    const rawOutbounds = Array.isArray(groupRecord?.serverSideHttpMessages)
      ? groupRecord.serverSideHttpMessages
      : deduplicateMessageOutbounds(context.messageEntries);
    const soleMessageKey = context.messageEntries.length === 1
      ? `${containerIndex}:${context.groupKey}:${context.messageEntries[0].messageIndex}`
      : "";
    return {
      ...context,
      inboundRequest: isRecord(groupRecord?.request)
        ? groupRecord.request
        : representativeMessage.request,
      inboundResponse: isRecord(groupRecord?.response)
        ? groupRecord.response
        : representativeMessage.response,
      rawOutbounds,
      physicalKey: soleMessageKey || `${containerIndex}:${context.groupKey}:group`
    };
  });
}

function normalizeMessageEvent(message, {
  containerIndex,
  messageIndex,
  groupKey,
  sourceId,
  timestamp,
  inboundRequest,
  inboundResponse
}) {
  const messageKey = `${containerIndex}:${groupKey}:${messageIndex}`;
  const client = normalizeClient(message.clientInfo);
  const tags = normalizeExecutedTags(message.tagInfo);
  const notFiredTagCount = Math.max(
    0,
    (Array.isArray(message.tagInfo) ? message.tagInfo.length : 0) - tags.length
  );
  const eventName = String(message.eventName || message.eventData?.event_name || message.title || "event");
  const eventId = `${sourceId}:event:${stableHash(messageKey)}`;
  const tagSuccessCount = tags.filter((tag) => tag.success === true).length;
  const tagFailureCount = tags.filter((tag) => tag.success === false).length;
  const event = {
    id: eventId,
    sourceId,
    timestamp,
    observedTimestamp: timestamp,
    eventNumber: Number.isFinite(Number(message.index))
      ? Number(message.index)
      : null,
    vendor: "google.tagmanager.server",
    type: "sgtm-preview-event",
    name: eventName,
    eventName,
    service: "sgtm",
    observationKind: "server-container-transaction",
    stageLabel: "sGTM処理",
    stageDescription: "sGTM Clientが受信RequestをEvent Dataへ変換し、TransformationとTagを実行して媒体送信を評価したイベントです。",
    stageOrder: 10,
    logLevel: tagFailureCount > 0 ? "error" : "",
    requestId: "",
    ...emptyCompatibilityArrays(),
    payload: {
      inboundRequest,
      inboundResponse,
      client,
      eventData: sanitizeJsonValue(cloneJsonValue(message.eventData)),
      transformations: normalizeTransformations(
        message.transformationInfo,
        message.tagInfo
      ),
      tags,
      groupOutboundRequestIds: [],
      // Single-message groups keep this compatibility view. Multi-message
      // groups receive only eventId-attributed requests here.
      outboundRequests: []
    }
  };
  return {
    event,
    message,
    messageIndex,
    messageKey,
    rawEventId: executionLogEventId(message.eventId),
    client,
    tagSuccessCount,
    tagFailureCount,
    notFiredTagCount
  };
}

function normalizeGroupContext(context, {
  sourceId,
  sourceCreatedAt,
  timestampsByGroup,
  outboundOffset,
  warnings
}) {
  const timestamp = timestampsByGroup.get(context.groupId) ||
    sourceCreatedAt || 0;
  const inboundRequest = normalizeRequest(context.inboundRequest);
  const inboundResponse = normalizeResponse(context.inboundResponse);
  const eventEntries = context.messageEntries.map(({ message, messageIndex }) =>
    normalizeMessageEvent(message, {
      containerIndex: context.containerIndex,
      messageIndex,
      groupKey: context.groupKey,
      sourceId,
      timestamp,
      inboundRequest,
      inboundResponse
    })
  );
  attachExecutionDiagnostics(context, eventEntries);
  const eventsByRawId = new Map();
  for (const entry of eventEntries) {
    if (!entry.rawEventId) {
      continue;
    }
    const matches = eventsByRawId.get(entry.rawEventId) || [];
    matches.push(entry);
    eventsByRawId.set(entry.rawEventId, matches);
  }

  const orderedEventEntries = [...eventEntries].sort((left, right) => {
    const leftNumber = left.event.eventNumber;
    const rightNumber = right.event.eventNumber;
    if (leftNumber != null && rightNumber != null && leftNumber !== rightNumber) {
      return leftNumber - rightNumber;
    }
    if (leftNumber != null && rightNumber == null) return -1;
    if (leftNumber == null && rightNumber != null) return 1;
    return left.messageIndex - right.messageIndex;
  });
  const resolveOrigin = createFiringOriginResolver(context.groupId, orderedEventEntries, context.rawOutbounds, executionLogEventId);
  const eventOutbounds = new Map(
    eventEntries.map((entry) => [entry.event.id, []])
  );
  const groupOutboundRequests = [];
  let unmatchedEventOutboundCount = 0;
  const outboundRequests = context.rawOutbounds.map((rawOutbound, localIndex) => {
    const rawEventId = executionLogEventId(rawOutbound?.eventId);
    const matches = rawEventId ? eventsByRawId.get(rawEventId) || [] : [];
    const matchedEntry = matches.length === 1 ? matches[0] : null;
    const association = matchedEntry
      ? "event-id"
      : rawEventId
        ? "unmatched-event-id"
        : "group";
    const normalized = normalizeOutbound(rawOutbound, {
      sourceId,
      physicalKey: context.physicalKey,
      index: outboundOffset + localIndex,
      association,
      attributedEventId: matchedEntry?.event.id || "",
      attributedEventName: matchedEntry?.event.eventName || ""
    });
    // UI provenance is supplementary; diagnostics and legacy associations
    // still use the original explicit event-ID links, never weaker inference.
    normalized.firingOrigin = resolveOrigin(rawOutbound);
    if (matchedEntry) {
      eventOutbounds.get(matchedEntry.event.id).push(normalized);
    } else {
      groupOutboundRequests.push(normalized);
      if (rawEventId) {
        unmatchedEventOutboundCount += 1;
      }
    }
    return normalized;
  });

  if (unmatchedEventOutboundCount > 0) {
    warnings.push({
      code: "unmatched-sgtm-outbound-event",
      detail: `${unmatchedEventOutboundCount}件のoutbound eventIdを同じgroup内のmessageへ一意に対応できなかったため、group-levelとして保持しました。`
    });
  }

  const isSingleMessageGroup = eventEntries.length === 1;
  const groupOutboundRequestIds = groupOutboundRequests.map(
    (outbound) => outbound.id
  );
  for (const entry of eventEntries) {
    const attributed = eventOutbounds.get(entry.event.id) || [];
    entry.event.payload.groupOutboundRequestIds = groupOutboundRequestIds;
    entry.event.payload.outboundRequests = isSingleMessageGroup
      ? [...attributed, ...groupOutboundRequests].sort(
          (left, right) => left.index - right.index
        )
      : attributed;
    const visibleOutbounds = entry.event.payload.outboundRequests;
    const hasOutboundError = visibleOutbounds.some((outbound) =>
      outbound.httpSuccess === false ||
      outbound.expectedStatusMatched === false
    );
    if (entry.tagFailureCount > 0 || hasOutboundError) {
      entry.event.logLevel = "error";
    }
  }

  const inboundEventName = firstParameter(
    requestParameters(inboundRequest),
    ["en", "event_name", "event"]
  );
  const primaryEntry = orderedEventEntries.find((entry) =>
    inboundEventName && entry.event.eventName === String(inboundEventName)
  ) || orderedEventEntries[0];
  const eventName = String(
    inboundEventName || primaryEntry?.event.eventName || "event"
  );
  const tagSuccessCount = eventEntries.reduce(
    (sum, entry) => sum + entry.tagSuccessCount,
    0
  );
  const tagFailureCount = eventEntries.reduce(
    (sum, entry) => sum + entry.tagFailureCount,
    0
  );
  const destinationRejectedTagCount = eventEntries.reduce(
    (sum, entry) => sum + entry.destinationRejectedTagCount,
    0
  );
  const notFiredTagCount = eventEntries.reduce(
    (sum, entry) => sum + entry.notFiredTagCount,
    0
  );
  const httpSuccessCount = outboundRequests.filter((outbound) =>
    outbound.httpSuccess === true
  ).length;
  const httpFailureCount = outboundRequests.filter((outbound) =>
    outbound.httpSuccess === false
  ).length;
  const expectedStatusMatchCount = outboundRequests.filter((outbound) =>
    outbound.expectedStatusMatched === true
  ).length;
  const expectedStatusMismatchCount = outboundRequests.filter((outbound) =>
    outbound.expectedStatusMatched === false
  ).length;
  const outboundPlatforms = [...new Set(
    outboundRequests.map((outbound) => outbound.classifier.platform)
  )];
  const outboundPlatformLabels = [...new Set(
    outboundRequests.map((outbound) => outbound.classifier.label)
  )];
  const transactionKey = isSingleMessageGroup
    ? eventEntries[0].messageKey
    : `${context.containerIndex}:${context.groupKey}:group`;
  const transaction = {
    id: `${sourceId}:transaction:${stableHash(transactionKey)}`,
    sourceId,
    kind: "sgtm-preview",
    requestId: "",
    requestKey: `sgtm-${stableHash(transactionKey)}`,
    timestamp,
    eventIds: orderedEventEntries.map((entry) => entry.event.id),
    primaryEventId: primaryEntry?.event.id || "",
    eventCount: eventEntries.length,
    eventName,
    eventNames: orderedEventEntries.map((entry) => entry.event.eventName),
    clientName: primaryEntry?.client.name || "",
    clientType: primaryEntry?.client.type || "",
    clientClaimed: eventEntries.some((entry) => entry.client.claimed === true)
      ? true
      : eventEntries.every((entry) => entry.client.claimed === false)
        ? false
        : null,
    clientNames: [...new Set(eventEntries.map((entry) => entry.client.name)
      .filter(Boolean))],
    outboundRequests,
    groupOutboundRequestIds,
    groupOutboundCount: groupOutboundRequests.length,
    eventOutboundCount: outboundRequests.length - groupOutboundRequests.length,
    unmatchedEventOutboundCount,
    eventOutboundAssignments: orderedEventEntries.map((entry) => ({
      eventId: entry.event.id,
      outboundRequestIds: (eventOutbounds.get(entry.event.id) || []).map(
        (outbound) => outbound.id
      )
    })),
    inboundRequest,
    inboundResponse,
    outboundPlatforms,
    outboundPlatformLabels,
    outboundCount: outboundRequests.length,
    httpSuccessCount,
    httpFailureCount,
    expectedStatusMatchCount,
    expectedStatusMismatchCount,
    tagSuccessCount,
    tagFailureCount,
    ...(destinationRejectedTagCount > 0 ? { destinationRejectedTagCount } : {}),
    notFiredTagCount,
    hasError: tagFailureCount > 0 || httpFailureCount > 0 ||
      expectedStatusMismatchCount > 0,
    ...emptyCompatibilityArrays()
  };
  return {
    events: eventEntries.map((entry) => entry.event),
    transaction,
    outboundCount: outboundRequests.length
  };
}

export function normalizeSgtmPreviewDocument(document, {
  fileName = "Tag Assistant export.json",
  importedAt = Date.now(),
  maxMessages = DEFAULT_MAX_MESSAGES,
  maxOutbound = DEFAULT_MAX_OUTBOUND
} = {}) {
  if (!isRecord(document) || Number(document.version) !== 2) {
    throw new Error("Tag Assistant export v2のJSONではありません。");
  }
  const containers = document?.data?.containers;
  if (!Array.isArray(containers)) {
    throw new Error("Tag Assistant JSONにdata.containers配列がありません。");
  }

  const messageLimit = normalizeLimit(maxMessages, DEFAULT_MAX_MESSAGES);
  const outboundLimit = normalizeLimit(maxOutbound, DEFAULT_MAX_OUTBOUND);
  const messageCount = containers.reduce(
    (sum, container) => sum + (Array.isArray(container?.messages)
      ? container.messages.length
      : 0),
    0
  );
  if (messageCount > messageLimit) {
    throw new Error(
      `sGTM messageが上限${messageLimit.toLocaleString()}件を超えています。`
    );
  }
  const groupContextsByContainer = containers.map(
    (container, containerIndex) =>
      containerGroupContexts(container, containerIndex)
  );
  const outboundCount = groupContextsByContainer.reduce(
    (sum, contexts) => sum + contexts.reduce(
      (contextSum, context) => contextSum + context.rawOutbounds.length,
      0
    ),
    0
  );
  if (outboundCount > outboundLimit) {
    throw new Error(
      `sGTM outbound requestが上限${outboundLimit.toLocaleString()}件を超えています。`
    );
  }

  const safeFileName = leafFileName(fileName);
  const sourceCreatedAt = normalizeTimestamp(document.timestamp);
  const groupSignature = containers.flatMap((container, containerIndex) =>
    (Array.isArray(container?.messages) ? container.messages : []).map(
      (message, messageIndex) => stableHash(
        `${containerIndex}:${message?.groupId ?? ""}:${messageIndex}`
      )
    )
  ).join("|");
  const sourceId = `sgtm-preview-${stableHash(
    `${safeFileName}:${sourceCreatedAt}:${document.name || ""}:${groupSignature}`
  )}`;
  const warnings = [];
  const events = [];
  const transactions = [];
  let outboundOffset = 0;

  containers.forEach((container, containerIndex) => {
    const timestampsByGroup = earliestTimestampByGroup(container);
    const messages = Array.isArray(container?.messages)
      ? container.messages
      : [];
    messages.forEach((message, messageIndex) => {
      if (!isRecord(message)) {
        warnings.push({
          code: "invalid-message",
          detail: `${messageIndex + 1}件目のmessageはobjectではないため除外しました。`
        });
      }
    });
    for (const context of groupContextsByContainer[containerIndex]) {
      const normalized = normalizeGroupContext(context, {
        sourceId,
        sourceCreatedAt,
        timestampsByGroup,
        outboundOffset,
        warnings
      });
      events.push(...normalized.events);
      transactions.push(normalized.transaction);
      outboundOffset += normalized.outboundCount;
    }
  });

  events.sort((left, right) =>
    left.timestamp - right.timestamp || left.id.localeCompare(right.id)
  );
  transactions.sort((left, right) =>
    left.timestamp - right.timestamp || left.id.localeCompare(right.id)
  );
  if (transactions.length === 0) {
    warnings.push({
      code: "no-sgtm-messages",
      detail: "読み込み対象のsGTM messageがありません。"
    });
  }

  return {
    source: {
      id: sourceId,
      kind: "sgtm-preview",
      fileName: safeFileName,
      importedAt: normalizeTimestamp(importedAt) || Date.now(),
      createdAt: sourceCreatedAt,
      eventCount: events.length,
      transactionCount: transactions.length,
      outboundCount: outboundOffset,
      unlinkedEventCount: 0,
      warnings
    },
    events,
    transactions,
    warnings
  };
}

export function sgtmEventsForTransaction(transaction, events) {
  const eventsById = new Map(
    (events || []).map((event) => [event.id, event])
  );
  return (transaction?.eventIds || [])
    .map((eventId) => eventsById.get(eventId))
    .filter(Boolean);
}
