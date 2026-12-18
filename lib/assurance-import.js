import { analyticsDropReasonForEvent } from "./analytics-disposition.js";
import { stableStringify } from "./utils.js";
import { analyticsHitIdentity, analyticsSuiteCorrelationKey, assuranceStableHash as stableHash } from "./analytics-identity.js";

const DEFAULT_MAX_EVENTS = 20_000;
const MAX_ANALYTICS_RESPONSE_MESSAGE_CHARS = 4 * 1024 * 1024;
const MAX_ANALYTICS_RESPONSE_TRACES = 1_000;
const MAX_TARGET_REPORTING_EXCHANGES = 1_000;
const ANALYTICS_PROCESSING_KINDS = new Set([
  "upstream-mapping", "upstream-hit", "post-processed-hit"
]);
const ANALYTICS_TRACE_NAMES = new Set([
  "analytics.mapping", "analytics.hit", "analytics.postprocesseddata"
]);

const TRACE_KIND_BY_NAME = new Map([
  ["hitReceived", {
    service: "edge",
    observationKind: "edge-ingress",
    stageLabel: "Edgeで受信",
    stageDescription: "ブラウザから届いたWeb SDKリクエストを、AEP Edge Networkが受信した地点です。",
    stageOrder: 10
  }],
  ["datastream", {
    service: "edge",
    observationKind: "routing",
    stageLabel: "Datastream判定",
    stageDescription: "Datastream設定を評価し、Analytics・Target・AEP Datasetなどの転送先を決めた結果です。",
    stageOrder: 20
  }],
  ["analytics.mapping", {
    service: "analytics",
    observationKind: "upstream-mapping",
    stageLabel: "AA形式へマッピング",
    stageDescription: "XDM／dataをAnalytics送信用パラメータへ変換した結果です。c11はprop11、v75はeVar75のように読みます。",
    stageOrder: 30
  }],
  ["analytics.hit", {
    service: "analytics",
    observationKind: "upstream-hit",
    stageLabel: "AA hit処理",
    stageDescription: "マッピング済みhitをAdobe Analyticsが受信した地点です。droppedHitで破棄有無を確認できます。",
    stageOrder: 40
  }],
  ["com.adobe.target.trace", {
    service: "target",
    observationKind: "decisioning-trace",
    stageLabel: "Target処理trace",
    stageDescription: "Targetの判定過程を示す診断ログです。リクエスト、適合アクティビティ、プロファイル等を確認できます。",
    stageOrder: 40
  }],
  ["com.adobe.analytics/response", {
    service: "analytics",
    observationKind: "destination-response",
    stageLabel: "AA処理応答",
    stageDescription: "Adobe AnalyticsからEdgeへ返った処理応答です。Analyticsレポート反映完了そのものではありません。",
    stageOrder: 50
  }],
  ["com.adobe.target/response", {
    service: "target",
    observationKind: "destination-response",
    stageLabel: "Target処理応答",
    stageDescription: "TargetがEdgeへ返した結果です。decision payload、A4T用のAnalytics交換データ、error等を確認できます。",
    stageOrder: 50
  }],
  ["com.adobe.target/not-enabled", {
    service: "target",
    observationKind: "service-not-enabled",
    stageLabel: "この取引ではTarget未実行",
    stageDescription: "このEdge取引ではTarget処理が実行対象でなかったことを示します。",
    stageOrder: 50
  }],
  ["hitProcessed", {
    service: "edge",
    observationKind: "edge-processed",
    stageLabel: "Edge処理完了",
    stageDescription: "Edge側でこのリクエストの処理を終えた地点です。Analytics後処理やDataset保存完了までは意味しません。",
    stageOrder: 60
  }],
  ["streaming.validation", {
    service: "aep",
    observationKind: "dataset-validation",
    stageLabel: "AEP Dataset検証",
    stageDescription: "AEP Dataset向けにルーティングされたXDMのスキーマ検証観測です。保存完了やCJA反映までは示しません。",
    stageOrder: 70
  }],
  ["analytics.postprocesseddata", {
    service: "analytics",
    observationKind: "post-processed-hit",
    stageLabel: "AA処理済みデータ",
    stageDescription: "Adobe Analytics処理後のhit最終観測形です。prop・eVar・eventsや処理ルール適用後の値を確認できます。",
    stageOrder: 70
  }],
  ["Alloy Request", {
    service: "client",
    observationKind: "client-request-observation",
    stageLabel: "Alloy Requestログ",
    stageDescription: "Web SDK（Alloy）がEdgeへ送ったXDM・data・personalization要求を記録したクライアント側ログです。",
    stageOrder: 0
  }],
  ["Alloy Response Handle", {
    service: "client",
    observationKind: "client-response-observation",
    stageLabel: "Alloy Responseログ",
    stageDescription: "Edgeから返ったIDやTarget提案等をWeb SDK（Alloy）が受け取り処理したクライアント側ログです。",
    stageOrder: 80
  }]
]);

function isRecord(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function cloneJsonValue(value) {
  try {
    return structuredClone(value);
  } catch {
    return value;
  }
}

function parseMaybeJson(value) {
  if (typeof value !== "string") {
    return cloneJsonValue(value);
  }
  const trimmed = value.trim();
  if (!trimmed || !["{", "["].includes(trimmed[0])) {
    return value;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

function normalizeTimestamp(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    if (value > 0 && value < 100_000_000_000) {
      return Math.round(value * 1000);
    }
    return Math.round(value);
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

function leafFileName(value) {
  return String(value || "Assurance export.json")
    .split(/[\\/]/)
    .at(-1) || "Assurance export.json";
}

function eventRoot(document) {
  if (Array.isArray(document)) {
    return document;
  }
  if (Array.isArray(document?.events)) {
    return document.events;
  }
  if (Array.isArray(document?.data?.events)) {
    return document.data.events;
  }
  return null;
}

function eventName(rawEvent, payload) {
  if (rawEvent?.vendor === "com.adobe.streaming.validation") {
    return "streaming.validation";
  }
  return String(
    payload?.name ||
    payload?.ACPExtensionEventName ||
    rawEvent?.type ||
    "unknown"
  );
}

function validIdentifier(value) {
  return typeof value === "string" && value.length > 0 && value === value.trim() &&
    !isMaskedIdentifier(value) && !value.includes("\uFFFD");
}

function requestIdFromPayload(payload, vendor) {
  const ids = [];
  for (const source of [payload?.attributes, payload?.ACPExtensionEventData]) {
    if (Object.hasOwn(source ?? {}, "requestId")) ids.push(source.requestId);
  }
  if (vendor === "com.adobe.streaming.validation" && Object.hasOwn(payload?.header ?? {}, "xactionId")) {
    ids.push(payload.header.xactionId);
  }
  if (!ids.length) return "";
  // Neither a second identifier nor XDM fallback can resolve a conflict.
  return validIdentifier(ids[0]) && ids.every(id => id === ids[0]) ? ids[0] : null;
}

function schemaReferenceId(value) {
  const id = isRecord(value) ? value.id : value;
  return validIdentifier(id) ? id : "";
}

function destinationKey({ datasetId, flowId, schemaRef }) {
  const tuple = [datasetId, flowId, schemaRef];
  return tuple.every(validIdentifier) ? JSON.stringify(tuple) : "";
}

function aepRoutingSummaryForEvent(name, payload) {
  if (name !== "datastream") {
    return null;
  }
  const destinations = [];
  let enabled = null;
  for (const message of Array.isArray(payload?.messages) ? payload.messages : []) {
    const parsed = parseMaybeJson(message);
    const platform = parsed?.com_adobe_experience_platform;
    if (!isRecord(platform)) {
      continue;
    }
    const parsedEnabled = booleanFlag(platform.enabled);
    if (parsedEnabled != null) {
      enabled = parsedEnabled;
    }
    for (const destination of Array.isArray(platform?.datasets?.event)
      ? platform.datasets.event
      : []) {
      if (!isRecord(destination)) {
        continue;
      }
      destinations.push({
        datasetId: validIdentifier(destination.datasetId) ? destination.datasetId : "",
        flowId: validIdentifier(destination.flowId) ? destination.flowId : "",
        schemaRef: schemaReferenceId(destination.xdmSchema),
        primary: booleanFlag(destination.primary)
      });
    }
  }
  const uniqueDestinations = [...new Map(
    destinations.map((destination) => [
      JSON.stringify(destination),
      destination
    ])
  ).values()];
  return enabled == null && uniqueDestinations.length === 0
    ? null
    : {
        enabled,
        eventDatasetCount: uniqueDestinations.length,
        destinations: uniqueDestinations
      };
}

function aepValidationSummaryForEvent(vendor, payload) {
  if (vendor !== "com.adobe.streaming.validation") {
    return null;
  }
  const header = payload?.header;
  const body = payload?.body;
  const schemas = [header?.schemaRef, body?.xdmMeta?.schemaRef]
    .filter(value => value !== undefined).map(schemaReferenceId);
  const errorCount = [
    ...(Array.isArray(payload?.errors) ? payload.errors : []),
    ...(Array.isArray(header?.errors) ? header.errors : []),
    ...(Array.isArray(body?.errors) ? body.errors : [])
  ].length;
  return {
    messageType: header?.msgType == null ? "" : String(header.msgType),
    datasetId: validIdentifier(header?.datasetId) ? header.datasetId : "",
    flowId: validIdentifier(header?.flowId) ? header.flowId : "",
    schemaRef: schemas.length && schemas.every(id => id === schemas[0]) ? schemas[0] : "",
    strictValidation: booleanFlag(header?.strictValidation),
    errorCount
  };
}

function eventDestinationIds(aepRouting, aepValidation, key) {
  const values = new Set();
  for (const destination of aepRouting?.destinations || []) {
    if (destination?.[key]) {
      values.add(String(destination[key]));
    }
  }
  if (aepValidation?.[key]) {
    values.add(String(aepValidation[key]));
  }
  return [...values].sort();
}

function timestampForEvent(rawEvent, payload, vendor) {
  if (vendor === "com.adobe.streaming.validation") {
    const processingTimestamp = normalizeTimestamp(
      payload?.header?._dcvsMeta?.processingTimestamp
    );
    if (processingTimestamp) {
      return processingTimestamp;
    }
  }
  return normalizeTimestamp(payload?.timestampMs ?? rawEvent?.timestamp);
}

function reportSuitesForEvent(payload) {
  const suites = new Set();
  const attributes = payload?.attributes;
  const context = payload?.context;
  for (const value of [
    attributes?.reportSuiteId,
    payload?.reportSuite
  ]) {
    if (value != null && String(value)) {
      suites.add(String(value));
    }
  }
  for (const value of Array.isArray(context?.reportSuiteIds)
    ? context.reportSuiteIds
    : []) {
    if (value != null && String(value)) {
      suites.add(String(value));
    }
  }
  if (isRecord(context?.mappedQueryParams)) {
    for (const value of Object.keys(context.mappedQueryParams)) {
      if (value) {
        suites.add(value);
      }
    }
  }
  return [...suites].sort();
}

function datastreamIdsForEvent(payload) {
  const value = payload?.context?.datastreamId;
  return typeof value === "string" && value.trim() ? [value] : [];
}

function xdmEventIdsForEvent(payload) {
  const values = new Set();
  const mappedQueryParams = payload?.context?.mappedQueryParams;
  if (isRecord(mappedQueryParams)) {
    for (const suitePayload of Object.values(mappedQueryParams)) {
      const value = suitePayload?.["c.a.x._id"];
      if (typeof value === "string" && value && value === value.trim() && !isMaskedIdentifier(value)) {
        values.add(value);
      }
    }
  }
  return [...values];
}

function isMaskedIdentifier(value) {
  return /^\[(?:REDACTED|PRESENT|MASKED)(?::|\])/i.test(String(value || ""));
}

function analyticsResponseEvidence(event) {
  if (event.name !== "com.adobe.analytics/response" ||
      !event.requestId || isMaskedIdentifier(event.requestId)) {
    return [];
  }
  const observations = [];
  const messages = Array.isArray(event.payload?.messages)
    ? event.payload.messages : [];
  let traceCount = 0;
  for (const [messageIndex, message] of messages.entries()) {
    if (typeof message === "string" && message.length > MAX_ANALYTICS_RESPONSE_MESSAGE_CHARS) {
      continue;
    }
    const parsed = parseMaybeJson(message);
    const traces = parsed?.body?.traces;
    if (!Array.isArray(traces)) continue;
    for (const [traceIndex, trace] of traces.entries()) {
      if (traceCount >= MAX_ANALYTICS_RESPONSE_TRACES) return observations;
      traceCount += 1;
      if (!isRecord(trace) || !ANALYTICS_TRACE_NAMES.has(trace.name)) continue;
      const attributes = isRecord(trace.attributes) ? trace.attributes : {};
      if (attributes.serviceName != null && attributes.serviceName !== "com.adobe.analytics") {
        continue;
      }
      const traceRequestId = requestIdFromPayload(trace, "com.adobe.analytics");
      if (traceRequestId !== "" && traceRequestId !== event.requestId) {
        continue;
      }
      const path = `messages[${messageIndex}].body.traces[${traceIndex}]`;
      const observation = normalizeEvent({
        uuid: `${event.id}:${path}`,
        vendor: "com.adobe.analytics",
        type: "service",
        timestamp: event.observedTimestamp || event.timestamp,
        payload: {
          ...trace,
          timestampMs: normalizeTimestamp(trace.timestampMs) || event.timestamp,
          attributes: { ...attributes, requestId: event.requestId }
        }
      }, { sourceId: event.sourceId, index: path });
      observation.evidenceSource = "analytics-response-trace";
      observation.isAnalyticsResponseEvidence = true;
      observation.parentObservationKey = event.id;
      observation.evidencePath = path;
      observations.push(observation);
    }
  }
  return observations;
}

// Keep classification independent of display labels. A value copied from
// user_id can mask even observationKind. Never write it back to the event.
export function analyticsObservationKind(event) {
  if (event?.analyticsStage?.hit === true) return "upstream-hit";
  if (event?.analyticsStage?.mapping === true) return "upstream-mapping";
  if (event?.analyticsStage?.postprocessed === true) return "post-processed-hit";
  return event?.observationKind;
}

function analyticsMirrorSignature(event, suiteKeysOverride = null) {
  const requestId = String(event.requestId || "");
  const scope = event.analyticsScopeKey ||
    (requestId && !isMaskedIdentifier(requestId) ? stableHash(requestId) : "");
  if (!scope) return "";
  if (event.analyticsIdentityUnsafe) return "";
  const keys = Array.isArray(event.analyticsCorrelationKeys)
    ? event.analyticsCorrelationKeys : analyticsHitIdentity(event.payload, event.name).keys;
  // A matching hitId cannot override a different primaryHitId, or vice versa.
  const identity = keys.filter((key) => /^(?:hit|primary)(?:-parts|-u64)?:/.test(key)).sort();
  if (identity.length === 0) return "";
  const suites = Array.isArray(suiteKeysOverride)
    ? [...suiteKeysOverride].sort()
    : Array.isArray(event.analyticsSuiteKeys)
      ? [...event.analyticsSuiteKeys].sort()
    : (event.reportSuites || []).some(isMaskedIdentifier)
      ? null
      : (event.reportSuites || []).map(analyticsSuiteCorrelationKey).filter(Boolean).sort();
  if (!suites) return "";
  return JSON.stringify([
    scope, analyticsObservationKind(event), event.name, suites, identity,
    event.timestamp,
    booleanFlag(event.payload?.attributes?.droppedHit),
    booleanFlag(event.payload?.attributes?.droppedContext)
  ]);
}

function isResponseAnalyticsObservation(parent, observation) {
  return Boolean(
    ((ANALYTICS_PROCESSING_KINDS.has(observation?.observationKind) &&
      observation.evidenceSource === "analytics-response-trace") ||
      observation?.isAnalyticsResponseEvidence === true) &&
    (!parent.analyticsScopeKey || observation.analyticsScopeKey === parent.analyticsScopeKey) &&
    (isMaskedIdentifier(observation.parentObservationKey) ||
      isMaskedIdentifier(parent.id) || observation.parentObservationKey === parent.id) &&
    (isMaskedIdentifier(observation.requestId) ||
      isMaskedIdentifier(parent.requestId) || observation.requestId === parent.requestId)
  );
}

function targetReportingStatusKind(status) {
  const normalized = typeof status === "string" ? status.trim().toLowerCase() : "";
  if (normalized === "success") return "success";
  if (["failure", "failed", "error"].includes(normalized)) return "failure";
  return "unknown";
}

// These fields are Edge -> Analytics reporting exchange observations, not
// Target decisions, activities, or a physical Target HTTP response. Only the
// known AA mapping container and its exact exchange fields are interpreted.
function targetReportingExchangesForMapping(event) {
  if (event.name !== "analytics.mapping" || event.service !== "analytics" ||
      event.vendor !== "com.adobe.analytics") return [];
  const mappings = [];
  const addMapping = (value, path) => {
    const parsed = typeof value === "string" &&
      value.length <= MAX_ANALYTICS_RESPONSE_MESSAGE_CHARS
      ? parseMaybeJson(value) : value;
    if (isRecord(parsed)) mappings.push({ value: parsed, path });
  };
  addMapping(event.payload?.context?.mappedQueryParams, "context.mappedQueryParams");
  const messages = Array.isArray(event.payload?.messages) ? event.payload.messages : [];
  for (const [index, message] of messages.slice(0, MAX_ANALYTICS_RESPONSE_TRACES).entries()) {
    if (typeof message === "string" && message.length > MAX_ANALYTICS_RESPONSE_MESSAGE_CHARS) continue;
    const parsed = parseMaybeJson(message);
    addMapping(parsed?.mappedQueryParams, `messages[${index}].mappedQueryParams`);
    addMapping(parsed?.context?.mappedQueryParams, `messages[${index}].context.mappedQueryParams`);
  }
  const exchanges = new Map();
  for (const { value, path } of mappings) {
    for (const [suiteIndex, [reportSuite, query]] of Object.entries(value).entries()) {
      if (!isRecord(query)) continue;
      const byIndex = new Map();
      for (const [key, value] of Object.entries(query)) {
        const match = key.match(/^c\.a\.e\.\[(0|[1-9]\d*)\]\.(id\.name|status|id\.tags\.\[(?:0|[1-9]\d*)\])$/);
        if (!match || Number(match[1]) >= MAX_TARGET_REPORTING_EXCHANGES) continue;
        const index = Number(match[1]);
        const exchange = byIndex.get(index) || { exchangeIndex: index, tags: [] };
        if (match[2] === "id.name") exchange.name = value;
        else if (match[2] === "status") exchange.status = typeof value === "string" ? value : null;
        else exchange.tags.push(value);
        byIndex.set(index, exchange);
      }
      for (const exchange of byIndex.values()) {
        if (exchange.name !== "target.adobe.com/analytics" ||
            !exchange.tags.includes("reporting")) continue;
        const status = exchange.status ?? null;
        const key = JSON.stringify([reportSuite, exchange.exchangeIndex, status]);
        const mirrorSignature = reportSuite && !isMaskedIdentifier(reportSuite)
          ? analyticsMirrorSignature(event, [analyticsSuiteCorrelationKey(reportSuite)]) : "";
        // Never interpolate a suite/user value into a free-text path: the
        // named reportSuite field participates in the existing mask context.
        const evidencePath = `${path}[${suiteIndex}].c.a.e.[${exchange.exchangeIndex}]`;
        if (exchanges.has(key)) {
          const existing = exchanges.get(key);
          if (!existing.evidencePaths.includes(evidencePath)) existing.evidencePaths.push(evidencePath);
          continue;
        }
        if (exchanges.size >= MAX_TARGET_REPORTING_EXCHANGES) return [...exchanges.values()];
        exchanges.set(key, {
          isTargetReportingExchange: true,
          name: exchange.name,
          tags: ["reporting"],
          exchangeIndex: exchange.exchangeIndex,
          reportSuite,
          status,
          statusKind: targetReportingStatusKind(status),
          statusKnownSuccess: targetReportingStatusKind(status) === "success",
          statusKnownFailure: targetReportingStatusKind(status) === "failure",
          evidencePaths: [evidencePath],
          targetReportingExchangeKey: mirrorSignature
            ? stableHash(JSON.stringify([mirrorSignature, key])) : ""
        });
      }
    }
  }
  return [...exchanges.values()];
}

// Interpret the original normalized observations, including response-contained
// mappings. This separate view does not let a sparse standalone mirror erase
// reporting evidence that only occurs in the response copy.
export function targetReportingExchangesForEvents(events = []) {
  const source = Array.isArray(events) ? events : [];
  const rows = [];
  const seen = new Map();
  const add = (event, embedded) => {
    if (event?.hasTargetReportingExchangeEvidence !== true) return;
    for (const exchange of Array.isArray(event.targetReportingExchanges) ? event.targetReportingExchanges : []) {
      // Identity aliases can legitimately redact these display names, tags,
      // status text and source labels. Keep the pre-mask structural verdict;
      // never restore an aliased value to make an exact-string check pass.
      if (exchange?.isTargetReportingExchange !== true) continue;
      const observation = {
        source: embedded ? "analytics-response-trace" : "analytics-mapping",
        sourceEventName: event.name,
        parentEvidencePath: embedded ? String(event.evidencePath || "") : "",
        evidencePaths: [...(exchange.evidencePaths || [])]
      };
      const key = String(exchange.targetReportingExchangeKey || "");
      const existing = key && embedded ? seen.get(key) : null;
      if (existing) {
        existing.observations.push(observation);
        continue;
      }
      const row = {
        ...exchange,
        statusKind: exchange.statusKnownSuccess === true ? "success"
          : exchange.statusKnownFailure === true ? "failure" : "unknown",
        observations: [observation]
      };
      delete row.targetReportingExchangeKey;
      rows.push(row);
      if (key && !seen.has(key)) seen.set(key, row);
    }
  };
  for (const event of source) add(event, false);
  for (const parent of source) {
    if (parent?.isAnalyticsResponseObservation !== true) continue;
    for (const observation of Array.isArray(parent.analyticsEvidence) ? parent.analyticsEvidence : []) {
      if (isResponseAnalyticsObservation(parent, observation)) add(observation, true);
    }
  }
  return rows;
}

function analyticsMirrorValues(row) {
  const payload = row.payload || {};
  const suites = payload.context?.mappedQueryParams;
  let fields = payload;
  if (row.observationKind === "upstream-hit") fields = payload.context?.fields;
  if (row.observationKind === "upstream-mapping" && isRecord(suites)) {
    // Target exchange fields have their own provenance and deduplication.
    // Their presence only in the embedded copy does not add an AA hit.
    fields = Object.fromEntries(Object.entries(suites).map(([suite, query]) => [
      suite, isRecord(query) ? Object.fromEntries(Object.entries(query)
        .filter(([key]) => !/^c\.a\.e\.\[\d+\]\./.test(key))) : query
    ]));
  }
  return stableStringify([fields, row.analyticsDropReason]);
}

// Derived response-contained observations stay attached to their parent. This
// view is used for AA interpretation only; it never changes raw event counts.
export function analyticsProcessingEvents(events = []) {
  return collectAnalyticsProcessingEvents(events);
}

function collectAnalyticsProcessingEvents(events, { assignMirrorGroups = false } = {}) {
  const source = Array.isArray(events) ? events : [];
  const direct = source.filter((event) =>
    event && ANALYTICS_PROCESSING_KINDS.has(analyticsObservationKind(event))
  );
  // Equal IDs, flags and times alone don't prove a mirrored trace. Two
  // records can still disagree on eVars or the reason AA rejected a hit.
  // Compare the evidence only on identity collisions, not for every hit.
  const seen = new Map();
  const mirrorValue = row => Number.isInteger(row.analyticsMirrorGroup)
    ? row.analyticsMirrorGroup : analyticsMirrorValues(row);
  const register = event => {
    const signature = analyticsMirrorSignature(event);
    if (!signature) return false;
    if (!seen.has(signature)) {
      seen.set(signature, { first: event });
      return false;
    }
    const entry = seen.get(signature);
    // Only normalization can annotate the freshly created records. Keep a
    // signature-local ordinal, never a raw value or a hash of sensitive data.
    // Masking two distinct eVars to the same text must not merge their hits.
    if (!entry.values) {
      entry.values = new Map([[mirrorValue(entry.first), 0]]);
      if (assignMirrorGroups) entry.first.analyticsMirrorGroup = 0;
    }
    const value = mirrorValue(event);
    const duplicate = entry.values.has(value);
    if (!duplicate) entry.values.set(value, entry.values.size);
    if (assignMirrorGroups) event.analyticsMirrorGroup = entry.values.get(value);
    return duplicate;
  };
  direct.forEach(register);
  const combined = [...direct];
  for (const parent of source) {
    if (!parent?.isAnalyticsResponseObservation && parent?.name !== "com.adobe.analytics/response") continue;
    for (const observation of Array.isArray(parent.analyticsEvidence) ? parent.analyticsEvidence : []) {
      if (!isResponseAnalyticsObservation(parent, observation)) continue;
      if (register(observation)) continue;
      combined.push(observation);
    }
  }
  return combined;
}

function booleanFlag(value) {
  if (value === true || value === false) {
    return value;
  }
  const normalized = String(value ?? "").trim().toLowerCase();
  if (normalized === "true" || normalized === "1") {
    return true;
  }
  if (normalized === "false" || normalized === "0") {
    return false;
  }
  return null;
}

function propositionEvidenceForEvent(payload, kind) {
  const types = new Set();
  const targetTypes = new Set();
  let hasTargetDecisionProvider = false;
  const isTarget = provider => typeof provider === "string" && provider.toUpperCase() === "TGT";

  // Inspect each XDM event or flattened AA suite independently. A provider
  // in a sibling event, a fetch, or a separate response proves no attribution.
  const visit = value => {
    if (!isRecord(value)) return;
    const decisioning = value._experience?.decisioning;
    const providers = [];
    const localTypes = new Set();
    const addType = type => {
      const name = type.toLowerCase();
      if (name !== "fetch" && /^[a-z][a-z0-9_-]*$/.test(name)) localTypes.add(name);
    };
    for (const source of [value, decisioning]) {
      if (!isRecord(source)) continue;
      if (Array.isArray(source.propositions)) {
        for (const item of source.propositions) {
          if (Object.hasOwn(item?.scopeDetails ?? {}, "decisionProvider")) {
            providers.push(item.scopeDetails.decisionProvider);
            if (Object.hasOwn(item, "decisionProvider")) providers.push(item.decisionProvider);
          } else {
            providers.push(item?.decisionProvider);
          }
        }
      }
      // As in nested XDM, a proposition without a provider cannot borrow
      // TGT from another index. A single proposition may span many keys.
      const flatPropositions = new Map();
      for (const [key, child] of Object.entries(source)) {
        const lowerKey = key.toLowerCase();
        const proposition = lowerKey.match(/^(?:c\.a\.x\.)?(?:_experience\.decisioning\.)?propositions\.?\[(\d+)\](?:\.(.*))?$/);
        if (proposition) {
          const [, index, field] = proposition;
          if (!flatPropositions.has(index)) flatPropositions.set(index, false);
          if (field === "decisionprovider" || field === "scopedetails.decisionprovider") {
            flatPropositions.set(index, true);
            providers.push(child);
          }
        } else if (/^(?:c\.a\.x\.)?(?:_experience\.decisioning\.)?decisionprovider$/.test(lowerKey)) {
          providers.push(child);
        }
        const flag = lowerKey.match(/^(?:c\.a\.x\.)?(?:_experience\.decisioning\.)?propositioneventtype\.([a-z][a-z0-9_-]*)$/);
        if (flag && booleanFlag(child) === true) addType(flag[1]);
        if (lowerKey === "propositioneventtype" && isRecord(child)) {
          for (const [type, enabled] of Object.entries(child)) {
            if (booleanFlag(enabled) === true) addType(type);
          }
        }
        if ((lowerKey === "eventtype" || lowerKey === "c.a.x.eventtype") && typeof child === "string") {
          const match = child.match(/^decisioning\.proposition(.+)$/i);
          if (match) addType(match[1]);
        }
      }
      if ([...flatPropositions.values()].includes(false)) providers.push(undefined);
    }
    if (providers.some(isTarget)) hasTargetDecisionProvider = true;
    const attributed = providers.length > 0 && providers.every(isTarget);
    for (const type of localTypes) {
      types.add(type);
      if (attributed) targetTypes.add(type);
    }
  };
  // Only inspect event/suite boundaries. JSON embedded in user data (eVars,
  // product data etc.) and unrelated response traces are not notifications.
  if (kind === "upstream-mapping") {
    const suites = payload.context?.mappedQueryParams;
    if (isRecord(suites)) Object.values(suites).forEach(visit);
    visit(payload.context?.xdm);
  } else if (kind === "upstream-hit") {
    visit(payload.context?.fields);
    visit(payload.context?.xdm);
  } else if (["edge-ingress", "client-request-observation", "dataset-validation"].includes(kind)) {
    for (const source of [payload, payload.context, payload.body, payload.request?.body,
      payload.ACPExtensionEventData, payload.ACPExtensionEventData?.request?.body]) {
      const envelope = typeof source === "string" ? parseMaybeJson(source) : source;
      if (!isRecord(envelope)) continue;
      visit(envelope.xdm);
      if (Array.isArray(envelope.events)) {
        for (const entry of envelope.events) visit(entry?.xdm);
      }
    }
  }
  return {
    propositionEventTypes: [...types].sort(),
    targetNotificationTypes: [...targetTypes].sort(),
    hasTargetDecisionProvider
  };
}

function targetDecisionFlags(handle) {
  if (!["decisions", "personalization:decisions"].includes(String(handle?.type || "").toLowerCase()) ||
      !Array.isArray(handle?.payloads)) return [];
  return handle.payloads.map(payload => isRecord(payload) && Object.keys(payload).length > 0 &&
    [payload, payload.scopeDetails].every(source => !Object.hasOwn(source ?? {}, "decisionProvider") ||
      (typeof source.decisionProvider === "string" && source.decisionProvider.toUpperCase() === "TGT")));
}

export function targetDecisionPayloads(handle, flags = targetDecisionFlags(handle)) {
  return Array.isArray(handle?.payloads)
    ? handle.payloads.filter((payload, index) => flags[index] === true && isRecord(payload)) : [];
}

function targetResponseSummaryForEvent(name, payload) {
  if (name !== "com.adobe.target/response") {
    return null;
  }
  let handlePayloadCount = 0;
  let exchangeDataCount = 0;
  let a4tDataCount = 0;
  let errorCount = 0;
  let traceCount = 0;
  // Only retain positional verdicts; scopes and handle names for display
  // must still come from the masked message, including JSON string messages.
  const decisionFlags = [];
  const messages = Array.isArray(payload?.messages) ? payload.messages : [];
  for (const [index, message] of messages.entries()) {
    const parsed = parseMaybeJson(message);
    if (!isRecord(parsed?.body)) {
      continue;
    }
    const body = parsed.body;
    errorCount += Array.isArray(body.errors) ? body.errors.length : 0;
    if (Array.isArray(body.traces)) {
      traceCount += body.traces.filter(trace =>
        trace?.name === "com.adobe.target.trace" || isRecord(trace?.context?.targetTrace)
      ).length;
    }
    const handles = Array.isArray(body.handle) ? body.handle : [];
    decisionFlags[index] = handles.map(targetDecisionFlags);
    for (const flags of decisionFlags[index]) {
      handlePayloadCount += flags.filter(Boolean).length;
    }
    for (const exchange of Array.isArray(body.exchange) ? body.exchange : []) {
      for (const data of Array.isArray(exchange?.data) ? exchange.data : []) {
        exchangeDataCount += 1;
        if (
          isRecord(data) &&
          (
            Object.hasOwn(data, "tnta") ||
            String(data.pe || "").toLowerCase() === "tnt"
          )
        ) {
          a4tDataCount += 1;
        }
      }
    }
  }
  return {
    interactionKind: handlePayloadCount > 0
      ? "decision"
      : a4tDataCount > 0
        ? "a4t"
        : exchangeDataCount > 0
          ? "exchange"
        : "response",
    handlePayloadCount,
    decisionFlags,
    exchangeDataCount,
    a4tDataCount,
    errorCount,
    traceCount
  };
}

function classifyEvent(name, vendor) {
  const known = TRACE_KIND_BY_NAME.get(name);
  if (known) {
    return known;
  }
  if (vendor === "com.adobe.analytics.hitdebugger") {
    return {
      service: "analytics",
      observationKind: "post-processed-hit",
      stageLabel: "AA処理済みデータ",
      stageDescription: "Adobe Analytics処理後のhitを示す観測データです。",
      stageOrder: 70
    };
  }
  if (vendor === "com.adobe.analytics") {
    return {
      service: "analytics",
      observationKind: "unknown",
      stageLabel: "Analyticsログ",
      stageDescription: "Adobe AnalyticsサービスのAssurance観測ログです。",
      stageOrder: 45
    };
  }
  if (vendor === "com.adobe.target") {
    return {
      service: "target",
      observationKind: "unknown",
      stageLabel: "Targetログ",
      stageDescription: "Adobe TargetサービスのAssurance観測ログです。",
      stageOrder: 45
    };
  }
  if (vendor === "com.adobe.edge.konductor") {
    return {
      service: "edge",
      observationKind: "unknown",
      stageLabel: "Edgeログ",
      stageDescription: "AEP Edge NetworkのAssurance観測ログです。",
      stageOrder: 35
    };
  }
  if (vendor === "com.adobe.griffon.web") {
    return {
      service: "client",
      observationKind: "client-observation",
      stageLabel: "Clientログ",
      stageDescription: "Web SDKクライアント側のAssurance観測ログです。",
      stageOrder: 0
    };
  }
  return {
    service: "unknown",
    observationKind: "unknown",
    stageLabel: "外部トレース",
    stageDescription: "Assuranceに記録された外部トレースeventです。",
    stageOrder: 45
  };
}

function normalizeAnnotations(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map((annotation) => {
    if (!isRecord(annotation)) {
      return parseMaybeJson(annotation);
    }
    return {
      ...cloneJsonValue(annotation),
      payload: parseMaybeJson(annotation.payload)
    };
  });
}

function normalizeEvent(rawEvent, {
  sourceId,
  index
}) {
  const payload = parseMaybeJson(rawEvent?.payload);
  const normalizedPayload = isRecord(payload) || Array.isArray(payload)
    ? payload
    : { value: payload };
  const vendor = String(rawEvent?.vendor || "unknown");
  const name = eventName(rawEvent, normalizedPayload);
  const classification = classifyEvent(name, vendor);
  const identity = analyticsHitIdentity(normalizedPayload, name);
  const aepRouting = aepRoutingSummaryForEvent(name, normalizedPayload);
  const aepValidation = aepValidationSummaryForEvent(
    vendor,
    normalizedPayload
  );
  const sourceEventKey = String(rawEvent?.uuid || `${index}`);
  const requestId = requestIdFromPayload(normalizedPayload, vendor);
  const normalized = {
    id: `${sourceId}:event:${stableHash(`${sourceEventKey}:${index}`)}`,
    sourceId,
    timestamp: timestampForEvent(rawEvent, normalizedPayload, vendor),
    observedTimestamp: normalizeTimestamp(rawEvent?.timestamp),
    eventNumber: Number.isFinite(Number(rawEvent?.eventNumber))
      ? Number(rawEvent.eventNumber)
      : null,
    vendor,
    type: String(rawEvent?.type || "unknown"),
    name,
    service: classification.service,
    observationKind: classification.observationKind,
    stageLabel: classification.stageLabel,
    stageDescription: classification.stageDescription,
    stageOrder: classification.stageOrder,
    logLevel: String(normalizedPayload?.logLevel || ""),
    requestId: requestId ?? "",
    ...(requestId === null ? { invalidRequestId: true } : {}),
    requestEventId: normalizedPayload?.ACPExtensionEventData?.requestEventId == null
      ? ""
      : String(normalizedPayload.ACPExtensionEventData.requestEventId),
    reportSuites: reportSuitesForEvent(normalizedPayload),
    datastreamIds: datastreamIdsForEvent(normalizedPayload),
    datasetIds: eventDestinationIds(
      aepRouting,
      aepValidation,
      "datasetId"
    ),
    flowIds: eventDestinationIds(aepRouting, aepValidation, "flowId"),
    schemaRefs: eventDestinationIds(
      aepRouting,
      aepValidation,
      "schemaRef"
    ),
    xdmEventIds: classification.observationKind === "upstream-mapping"
      ? xdmEventIdsForEvent(normalizedPayload)
      : [],
    analyticsCorrelationKeys: identity.keys,
    ...(identity.unsafe ? { analyticsIdentityUnsafe: true } : {}),
    aepRouting,
    aepValidation,
    ...propositionEvidenceForEvent(normalizedPayload, classification.observationKind),
    targetResponse: targetResponseSummaryForEvent(name, normalizedPayload),
    payload: normalizedPayload,
    annotations: normalizeAnnotations(rawEvent?.annotations)
  };
  if (classification.service === "analytics" && requestId && !isMaskedIdentifier(requestId)) {
    normalized.analyticsScopeKey = stableHash(requestId);
  }
  if (classification.service === "analytics") {
    normalized.analyticsSuiteKeys = normalized.reportSuites
      .map(analyticsSuiteCorrelationKey).filter(Boolean).sort();
  }
  if (ANALYTICS_PROCESSING_KINDS.has(classification.observationKind)) {
    normalized.analyticsStage = {
      hit: classification.observationKind === "upstream-hit",
      mapping: classification.observationKind === "upstream-mapping",
      postprocessed: classification.observationKind === "post-processed-hit"
    };
  }
  if (name === "analytics.mapping") {
    normalized.targetReportingExchanges = targetReportingExchangesForMapping(normalized);
    normalized.hasTargetReportingExchangeEvidence = normalized.targetReportingExchanges.length > 0;
  }
  const dropReason = analyticsDropReasonForEvent(normalized);
  if (dropReason) normalized.analyticsDropReason = dropReason;
  if (name === "com.adobe.analytics/response") {
    normalized.isAnalyticsResponseObservation = true;
    normalized.analyticsEvidence = analyticsResponseEvidence(normalized);
    // Keep the response card in sync with the accepted, request-scoped AA
    // traces. Never re-scan the unfiltered response envelope for providers.
    for (const key of ["propositionEventTypes", "targetNotificationTypes"]) {
      normalized[key] = [...new Set(normalized.analyticsEvidence.flatMap(trace => trace[key]))].sort();
    }
    normalized.hasTargetDecisionProvider = normalized.analyticsEvidence.some(trace => trace.hasTargetDecisionProvider);
  }
  return normalized;
}

function hasDownstreamEvidence(event) {
  return (
    event.service === "edge" ||
    event.service === "analytics" ||
    event.service === "target" ||
    event.service === "aep"
  );
}

function transactionSummary(events) {
  const analyticsEvents = collectAnalyticsProcessingEvents(events, { assignMirrorGroups: true });
  const targetReportingExchanges = targetReportingExchangesForEvents(events);
  const targetReportingExchangeStatusCounts = { success: 0, failure: 0, unknown: 0 };
  for (const exchange of targetReportingExchanges) {
    targetReportingExchangeStatusCounts[exchange.statusKind] += 1;
  }
  const reportSuites = new Set();
  const datastreamIds = new Set();
  let invalidDatastreamId = false;
  const datasetIds = new Set();
  const flowIds = new Set();
  const schemaRefs = new Set();
  const xdmEventIds = new Set();
  for (const event of [...events, ...analyticsEvents]) {
    for (const value of event.reportSuites) {
      reportSuites.add(value);
    }
    for (const value of event.datastreamIds) {
      datastreamIds.add(value);
    }
    // Do not turn a present but malformed ID into an absent routing hint.
    if (Object.hasOwn(event.payload?.context ?? {}, "datastreamId") && !event.datastreamIds.length) {
      invalidDatastreamId = true;
    }
    for (const value of event.datasetIds) {
      datasetIds.add(value);
    }
    for (const value of event.flowIds) {
      flowIds.add(value);
    }
    for (const value of event.schemaRefs) {
      schemaRefs.add(value);
    }
    for (const value of event.xdmEventIds) {
      xdmEventIds.add(value);
    }
  }
  const analyticsHitEvents = analyticsEvents.filter((event) =>
    event.observationKind === "upstream-hit"
  );
  const analyticsHitDropStates = analyticsHitEvents.map((event) =>
    booleanFlag(event.payload?.attributes?.droppedHit)
  );
  const analyticsMappingDropStates = analyticsEvents
    .filter((event) => event.observationKind === "upstream-mapping")
    .map((event) => booleanFlag(event.payload?.attributes?.droppedContext));
  const targetResponses = events
    .map((event) => event.targetResponse)
    .filter(Boolean);
  const targetResponseErrorCount = targetResponses.reduce(
    (sum, response) => sum + response.errorCount,
    0
  );
  const propositionEventTypes = [...new Set(
    events.flatMap((event) => event.propositionEventTypes || [])
  )].sort();
  const hasTargetTrace =
    events.some((event) => event.observationKind === "decisioning-trace") ||
    targetResponses.some((response) => response.traceCount > 0);
  const targetNotificationTypes = [...new Set(
    events.flatMap(event => event.targetNotificationTypes || [])
  )].sort();
  const aepRoutingEvents = events.filter((event) => event.aepRouting);
  const aepValidationEvents = events.filter((event) => event.aepValidation);
  const aepValidationErrorCount = aepValidationEvents.reduce(
    (sum, event) => sum + event.aepValidation.errorCount,
    0
  );
  // The badge names all three fields. Each validation must match one complete
  // destination, never a synthetic combination of multiple destinations.
  const routedDestinations = new Set(aepRoutingEvents.flatMap(event =>
    event.aepRouting.destinations.map(destinationKey)
  ).filter(Boolean));
  const hasAepRoutingValidationMatch =
    aepValidationEvents.length > 0 &&
    aepValidationEvents.every(event => routedDestinations.has(destinationKey(event.aepValidation)));
  return {
    reportSuites: [...reportSuites].sort(),
    datastreamIds: [...datastreamIds].sort(),
    ...(invalidDatastreamId ? { invalidDatastreamId: true } : {}),
    datasetIds: [...datasetIds].sort(),
    flowIds: [...flowIds].sort(),
    schemaRefs: [...schemaRefs].sort(),
    xdmEventIds: [...xdmEventIds].sort(),
    hasAepDatasetRouting: aepRoutingEvents.some((event) =>
      event.aepRouting.destinations.length > 0
    ),
    hasAepDatasetValidation: aepValidationEvents.length > 0,
    hasAepRoutingValidationMatch,
    aepValidationErrorCount,
    hasAnalyticsResponse: events.some((event) =>
      event.name === "com.adobe.analytics/response"
    ),
    hasAnalyticsMapping: analyticsEvents.some((event) =>
      event.observationKind === "upstream-mapping"
    ),
    hasAnalyticsHit: analyticsHitEvents.length > 0,
    hasAnalyticsAcceptedHit: analyticsHitDropStates.includes(false),
    hasAnalyticsDroppedHit: analyticsHitDropStates.includes(true),
    hasAnalyticsUnknownHit: analyticsHitDropStates.includes(null),
    hasAnalyticsDroppedContext: analyticsMappingDropStates.includes(true),
    hasAnalyticsPostProcessed: analyticsEvents.some((event) =>
      event.observationKind === "post-processed-hit"
    ),
    analyticsDropReasons: [...new Set(
      analyticsEvents.map(analyticsDropReasonForEvent).filter(Boolean)
    )],
    hasTargetTrace,
    hasTargetReportingExchange: targetReportingExchanges.length > 0,
    targetReportingExchangeStatusCounts,
    hasTargetResponse: targetResponses.length > 0,
    hasTargetDecision: targetResponses.some((response) =>
      response.interactionKind === "decision"
    ),
    targetNotificationTypes,
    hasTargetNotification: targetNotificationTypes.length > 0,
    propositionEventTypes,
    hasPropositionEvent: propositionEventTypes.length > 0,
    hasTargetExchange: targetResponses.some((response) =>
      response.exchangeDataCount > 0
    ),
    hasTargetA4tPayload: targetResponses.some((response) =>
      response.a4tDataCount > 0
    ),
    targetResponseErrorCount,
    targetNotEnabled: events.some((event) =>
      event.observationKind === "service-not-enabled"
    ),
    hasError:
      targetResponseErrorCount > 0 ||
      aepValidationErrorCount > 0 ||
      events.some((event) => /error|fatal/i.test(event.logLevel))
  };
}

function buildTransactions(events, sourceId) {
  const byRequestId = new Map();
  for (const event of events) {
    if (!event.requestId) {
      continue;
    }
    if (!byRequestId.has(event.requestId)) {
      byRequestId.set(event.requestId, []);
    }
    byRequestId.get(event.requestId).push(event);
  }

  const transactions = [];
  const attachedEventIds = new Set();
  for (const [requestId, groupedEvents] of byRequestId) {
    if (!groupedEvents.some(hasDownstreamEvidence)) {
      continue;
    }
    const sortedEvents = [...groupedEvents].sort((left, right) =>
      left.stageOrder - right.stageOrder ||
      left.timestamp - right.timestamp ||
      left.id.localeCompare(right.id)
    );
    for (const event of sortedEvents) {
      attachedEventIds.add(event.id);
    }
    const receivedTimestamp = sortedEvents.find((event) =>
      event.observationKind === "edge-ingress"
    )?.timestamp;
    const timestamp = receivedTimestamp || Math.min(
      ...sortedEvents.map((event) => event.timestamp || Number.MAX_SAFE_INTEGER)
    );
    const requestKey = `edge-${stableHash(requestId)}`;
    transactions.push({
      id: `${sourceId}:transaction:${stableHash(requestId)}`,
      sourceId,
      requestId,
      requestKey,
      timestamp: timestamp === Number.MAX_SAFE_INTEGER ? 0 : timestamp,
      eventIds: sortedEvents.map((event) => event.id),
      ...transactionSummary(sortedEvents)
    });
  }

  transactions.sort((left, right) =>
    left.timestamp - right.timestamp || left.id.localeCompare(right.id)
  );
  return {
    transactions,
    attachedEventIds
  };
}

export function normalizeAssuranceDocument(document, {
  fileName = "Assurance export.json",
  importedAt = Date.now(),
  maxEvents = DEFAULT_MAX_EVENTS
} = {}) {
  const rawEvents = eventRoot(document);
  if (!rawEvents) {
    throw new Error("Assurance JSONにevents配列がありません。");
  }
  if (rawEvents.length > maxEvents) {
    throw new Error(
      `Assurance eventが上限${maxEvents.toLocaleString()}件を超えています。`
    );
  }

  const safeFileName = leafFileName(fileName);
  const sessionKey = String(
    document?.uuid ||
    rawEvents.find((event) => event?.sessionUuid)?.sessionUuid ||
    `${safeFileName}:${document?.createdTs || ""}:${rawEvents.length}`
  );
  const eventSetSignature = rawEvents
    .map((event, index) => String(
      event?.uuid ||
      `${index}:${event?.vendor || ""}:${event?.type || ""}:${event?.timestamp || ""}`
    ))
    .sort()
    .join("|");
  const sourceId = `assurance-${stableHash(
    `${sessionKey}:${safeFileName}:${stableHash(eventSetSignature)}`
  )}`;
  const warnings = [];
  const seenSourceEventIds = new Set();
  const events = [];

  rawEvents.forEach((rawEvent, index) => {
    if (!isRecord(rawEvent)) {
      warnings.push({
        code: "invalid-event",
        detail: `${index + 1}件目はobjectではないため除外しました。`
      });
      return;
    }
    const sourceEventId = String(rawEvent.uuid || "");
    if (sourceEventId && seenSourceEventIds.has(sourceEventId)) {
      warnings.push({
        code: "duplicate-event",
        detail: "同じevent UUIDの重複を1件除外しました。"
      });
      return;
    }
    if (sourceEventId) {
      seenSourceEventIds.add(sourceEventId);
    }
    events.push(normalizeEvent(rawEvent, { sourceId, index }));
  });

  const { transactions, attachedEventIds } = buildTransactions(
    events,
    sourceId
  );
  const unlinkedEventCount = events.filter((event) =>
    !attachedEventIds.has(event.id)
  ).length;
  const invalidRequestCount = events.filter(event => event.invalidRequestId).length;
  if (invalidRequestCount) {
    warnings.push({
      code: "invalid-request-id",
      detail: `requestIdが不正または一致しないため、${invalidRequestCount}件を取引に紐付けませんでした。`
    });
  }
  if (transactions.length === 0) {
    warnings.push({
      code: "no-downstream-transactions",
      detail: "requestIdで束ねられるEdge以降の取引がありません。"
    });
  }

  return {
    source: {
      id: sourceId,
      kind: "adobe-assurance",
      fileName: safeFileName,
      importedAt: normalizeTimestamp(importedAt) || Date.now(),
      createdAt: normalizeTimestamp(document?.createdTs),
      eventCount: events.length,
      transactionCount: transactions.length,
      unlinkedEventCount,
      warnings
    },
    events,
    transactions,
    warnings
  };
}

export function traceEventsForTransaction(transaction, traceEvents) {
  const eventIds = new Set(transaction?.eventIds || []);
  return (traceEvents || [])
    .filter((event) => eventIds.has(event.id))
    .sort((left, right) =>
      left.stageOrder - right.stageOrder ||
      left.timestamp - right.timestamp ||
      left.id.localeCompare(right.id)
    );
}

export function traceEventsForOutput(traceEvents) {
  const stripAnalyticsInternals = (event) => {
    if (!isRecord(event)) return;
    delete event.analyticsCorrelationKeys;
    delete event.analyticsIdentityUnsafe;
    delete event.analyticsScopeKey;
    delete event.analyticsSuiteKeys;
    delete event.analyticsMirrorGroup;
    delete event.analyticsStage;
    if (isRecord(event.targetResponse)) delete event.targetResponse.decisionFlags;
    for (const exchange of Array.isArray(event.targetReportingExchanges) ? event.targetReportingExchanges : []) {
      delete exchange.targetReportingExchangeKey;
    }
    for (const observation of Array.isArray(event.analyticsEvidence) ? event.analyticsEvidence : []) {
      stripAnalyticsInternals(observation);
    }
  };
  return (traceEvents || []).map((event) => {
    const output = cloneJsonValue(event);
    stripAnalyticsInternals(output);
    return output;
  });
}
