import { parentMatches } from "./sgtm-firing-origin.js";

// Resolve associations in original records, and read display content from the
// corresponding fully sanitized trees. Mask before extracting/truncating text.
const MAX_MESSAGE_CHARS = 800;
const MAX_REASON_CHARS = 2600;
const MAX_RESPONSE_ERRORS = 3;

function text(value, max = MAX_MESSAGE_CHARS) {
  if (typeof value !== "string" && typeof value !== "number") return "";
  const result = String(value).trim();
  return result.length > max ? `${result.slice(0, max)}…` : result;
}

function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function statusOf(tag = {}) {
  return text(tag?.execute || tag?.status, 100);
}

function failedTag(tag) {
  const status = statusOf(tag).toLowerCase();
  if (String(tag?.publicId || "").toLowerCase() === "paused" || status === "paused" || status === "execute_paused") return false;
  return tag?.success === false || status === "execute_failed" || status === "failed";
}

function tagIndex(tag) {
  const value = tag?.index;
  if ((typeof value !== "string" && typeof value !== "number") || (typeof value === "string" && !value.trim())) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) && number >= 0 ? number : null;
}

function httpStatus(outbound) {
  const number = Number(outbound?.response?.statusCode ?? outbound?.response?.status);
  return Number.isFinite(number) && number >= 100 && number <= 599 ? number : null;
}

function httpFailed(outbound) {
  const status = httpStatus(outbound);
  return outbound?.httpSuccess === false || outbound?.transportSuccess === false ||
    (outbound?.httpSuccess == null && status != null && (status < 200 || status >= 300));
}

function expectedMismatch(outbound) {
  return outbound?.expectedStatusMatched === false || outbound?.expectedStatus === "mismatched";
}

function responseBody(outbound) {
  const value = outbound?.response?.parsedBody ?? outbound?.response?.body;
  if (record(value)) return value;
  if (typeof value === "string" && value.length <= 1024 * 1024 && /^\s*\{/.test(value)) {
    try { return JSON.parse(value); } catch { /* An unparsed response supplies no structured error. */ }
  }
  return null;
}

function errorCode(value) {
  if (!record(value)) return text(value, 200);
  return Object.entries(value).slice(0, 3)
    .map(([key, code]) => `${text(key, 80)}=${text(code, 160)}`)
    .filter((part) => !part.endsWith("="))
    .join(", ");
}

export function hasSgtmPartialFailure(outbound) {
  const partial = responseBody(outbound)?.partialFailureError;
  if (!record(partial)) return false;
  const code = errorCode(partial.errorCode ?? partial.code);
  return Boolean((code ? code !== "0" : text(partial.message)) ||
    (Array.isArray(partial.details) && partial.details.some(detail =>
      Array.isArray(detail?.errors) && detail.errors.some(record))));
}

function responseErrors(outbound, displayedOutbound) {
  const body = responseBody(displayedOutbound);
  if (!record(body)) return [];
  const result = [];
  const append = (value, kind, path) => {
    if (!record(value) || result.length >= MAX_RESPONSE_ERRORS) return;
    const message = text(value.message);
    const code = errorCode(value.errorCode ?? value.code);
    if (!message && !code) return;
    result.push({ outboundId: String(outbound?.id || ""), kind, message, code, path });
  };
  if (hasSgtmPartialFailure(outbound) && record(body.partialFailureError)) {
    const partial = body.partialFailureError;
    append(partial, "partial-failure", "response.body.partialFailureError");
    for (const [detailIndex, detail] of (Array.isArray(partial.details) ? partial.details : []).entries()) {
      for (const [errorIndex, error] of (Array.isArray(detail?.errors) ? detail.errors : []).entries()) {
        append(error, "partial-failure", `response.body.partialFailureError.details[${detailIndex}].errors[${errorIndex}]`);
        if (result.length >= MAX_RESPONSE_ERRORS) return result;
      }
    }
  }
  if (record(body.error)) append(body.error, "error", "response.body.error");
  return result;
}

function explicitTagReason(tag) {
  for (const [path, value] of [
    ["tag.errorMessage", tag.errorMessage],
    ["tag.error.message", tag.error?.message],
    ["tag.error", tag.error],
    ["tag.failureReason", tag.failureReason]
  ]) {
    const message = text(value);
    if (message) return { reason: message, reasonSource: "tag", reasonPaths: [path] };
  }
  return null;
}

function responseReason(errors) {
  if (!errors.length) return null;
  const partial = errors.some((error) => error.kind === "partial-failure");
  const messages = errors.map((error) => [error.code, error.message].filter(Boolean).join(" — "));
  const knownConversionError = errors.some((error) => /(?:^|=)NO_CONVERSION_ACTION_FOUND(?:$|,)/.test(error.code));
  const prefix = partial ? "対応するHTTP応答に媒体側の部分失敗が記録されています。" : "対応するHTTP応答にエラーが記録されています。";
  const explanation = knownConversionError ? "コンバージョンアクションが見つかりません（NO_CONVERSION_ACTION_FOUND）。" : "";
  return {
    reason: text([prefix, explanation, ...messages].filter(Boolean).join(" "), MAX_REASON_CHARS),
    reasonSource: partial ? "response.partialFailureError" : "response.error",
    reasonPaths: errors.map((error) => error.path)
  };
}

function statusCodes(outbounds) {
  return [...new Set(outbounds.map(httpStatus).filter((status) => status != null))];
}

export function buildSgtmFailureSummary(transaction = {}, events = [], {
  displayTransaction = transaction, displayEvents = events
} = {}) {
  transaction = record(transaction) ? transaction : {};
  const selectedIds = new Set(Array.isArray(transaction.eventIds) ? transaction.eventIds : []);
  const selectedEntries = (Array.isArray(events) ? events : [])
    .map((event, eventPosition) => ({ event, eventPosition })).filter(({ event }) =>
    record(event) && transaction.eventCount !== 0 && (!selectedIds.size || selectedIds.has(event.id))
  );
  const selectedEvents = selectedEntries.map(({ event }) => event);
  const eventPositions = new Map(selectedEntries.map(({ event, eventPosition }) => [event, eventPosition]));
  const eventCounts = new Map();
  for (const event of selectedEvents) eventCounts.set(event.id, (eventCounts.get(event.id) || 0) + 1);
  const eventById = new Map(selectedEvents.filter((event) => eventCounts.get(event.id) === 1).map((event) => [event.id, event]));
  const outbounds = Array.isArray(transaction.outboundRequests) ? transaction.outboundRequests : [];
  const displayedOutbounds = Array.isArray(displayTransaction?.outboundRequests) ? displayTransaction.outboundRequests : [];
  const outboundPositions = new Map(outbounds.map((outbound, position) => [outbound, position]));
  const outboundsByEventAndTag = new Map();
  const eventForOutbound = (outbound) => {
    if (!record(outbound)) return null;
    if (outbound.firingOrigin?.kind === "conflict" || outbound.firingOrigin?.kind === "ambiguous") return null;
    if (outbound.association === "unmatched-event-id") return null;
    if (outbound.attributedEventId) return eventById.get(outbound.attributedEventId) || null;
    return selectedEvents.length === 1 && selectedIds.size <= 1 ? selectedEvents[0] : null;
  };
  const groupObservation = (outbound) => {
    const origin = outbound.firingOrigin;
    if (origin?.kind === "conflict") return "発火元を示す記録が一致しないため、イベントを特定できません。";
    // A resolved firing origin explains the exit without assigning this
    // group HTTP (or its error) to an individual event or failed tag.
    if (outbound.association === "group" && !outbound.attributedEventId && origin?.kind === "event" &&
        origin.eventId && eventById.has(origin.eventId) && Number.isInteger(origin.eventPosition) &&
        transaction.eventIds?.[origin.eventPosition] === origin.eventId && selectedIds.size === transaction.eventIds.length) {
      const displayed = displayEvents?.[eventPositions.get(eventById.get(origin.eventId))];
      const name = text(displayed?.eventName || displayed?.name, 200);
      return `このHTTPにはイベントIDがないため、取引全体の通信として扱います。タグの発火元は論理イベント ${origin.eventPosition + 1}${name ? `「${name}」` : ""}です。`;
    }
    return "Request group共通、またはイベントへの対応が未特定のHTTPです。";
  };
  for (const outbound of outbounds) {
    const event = eventForOutbound(outbound);
    const index = tagIndex(outbound?.parentTag || outbound?.tag);
    if (!event || index == null) continue;
    if (!outboundsByEventAndTag.has(event.id)) outboundsByEventAndTag.set(event.id, new Map());
    const byTag = outboundsByEventAndTag.get(event.id);
    if (!byTag.has(index)) byTag.set(index, []);
    byTag.get(index).push(outbound);
  }

  const items = [];
  const coveredOutbounds = new Set();
  let observedTagFailures = 0;
  selectedEntries.forEach(({ event, eventPosition }) => {
    const displayedEvent = displayEvents?.[eventPosition];
    const tags = Array.isArray(event.payload?.tags) ? event.payload.tags : [];
    const counts = new Map();
    for (const tag of tags) {
      const index = tagIndex(tag);
      if (index != null) counts.set(index, (counts.get(index) || 0) + 1);
    }
    tags.forEach((tag, tagPosition) => {
      if (!failedTag(tag)) return;
      observedTagFailures++;
      const index = tagIndex(tag);
      const linked = index != null && counts.get(index) === 1 && eventCounts.get(event.id) === 1
        ? (outboundsByEventAndTag.get(event.id)?.get(index) || []).filter(outbound =>
            parentMatches(outbound.parentTag || outbound.tag, tag))
        : [];
      linked.forEach((outbound) => coveredOutbounds.add(outbound));
      const errors = [];
      for (const outbound of linked) {
        errors.push(...responseErrors(outbound, displayedOutbounds[outboundPositions.get(outbound)]).slice(0, MAX_RESPONSE_ERRORS - errors.length));
        if (errors.length >= MAX_RESPONSE_ERRORS) break;
      }
      const displayedTag = displayedEvent?.payload?.tags?.[tagPosition] || {};
      const reason = explicitTagReason(displayedTag) || responseReason(errors) || {
        reason: "Previewに失敗理由のメッセージは記録されていません。",
        reasonSource: "unavailable", reasonPaths: []
      };
      const codes = statusCodes(linked);
      const unknownStatusCount = linked.filter((outbound) => httpStatus(outbound) == null).length;
      const observation = linked.length
        ? unknownStatusCount === 0 && codes.length && codes.every((status) => status >= 200 && status < 300)
          ? "対応するHTTPは2xxですが、Tag実行結果とは別の観測です。"
          : "対応するHTTPの観測結果を併記しています。Tag失敗の根本原因と断定するものではありません。"
        : "このTagへ一意に対応付けられるHTTP Requestはありません。未送信だったとは断定できません。";
      items.push({
        id: `sgtm-failure:tag:${String(event.id || "event")}:${eventPosition}:${tagPosition}`,
        kind: "tag", title: "Tag実行失敗", eventId: String(event.id || ""),
        eventPosition,
        eventName: text(displayedEvent?.eventName || displayedEvent?.name, 200), tagName: text(displayedTag.name || displayedTag.displayName, 300) || "タグ名未取得",
        tagPosition, tagStatus: statusOf(displayedTag), ...reason,
        observation, responseErrors: errors,
        outboundIds: linked.map((outbound) => String(outbound.id || "")).filter(Boolean), statusCodes: codes,
        outboundPositions: linked.map((outbound) => outboundPositions.get(outbound)),
        unknownStatusCount,
        httpFailure: linked.some(httpFailed), expectedStatusMismatch: linked.some(expectedMismatch)
      });
    });
  });

  const reportedTagFailures = Number(transaction.tagFailureCount);
  const unresolvedTagFailureCount = Number.isFinite(reportedTagFailures)
    ? Math.max(0, Math.floor(reportedTagFailures) - observedTagFailures) : 0;
  if (unresolvedTagFailureCount > 0) {
    items.push({
      id: "sgtm-failure:tag:missing-records", kind: "tag", title: `Tag失敗の内訳未取得 ${unresolvedTagFailureCount}件`,
      eventId: "", eventPosition: null, eventName: "", tagName: "実行記録未取得", tagPosition: null, tagStatus: "",
      reason: "失敗件数は記録されていますが、対応Tagの実行記録がありません。",
      reasonSource: "unavailable", reasonPaths: [], observation: "", responseErrors: [], outboundIds: [], statusCodes: [],
      httpFailure: false, expectedStatusMismatch: false
    });
  }

  outbounds.forEach((outbound, index) => {
    const httpFailure = httpFailed(outbound);
    const expectedStatusMismatch = expectedMismatch(outbound);
    if (coveredOutbounds.has(outbound)) return;
    const partialFailure = hasSgtmPartialFailure(outbound);
    if (!httpFailure && !expectedStatusMismatch && !partialFailure) return;
    const event = eventForOutbound(outbound);
    const displayedEvent = event ? displayEvents?.[eventPositions.get(event)] : null;
    const displayedOutbound = displayedOutbounds[index];
    const code = httpStatus(outbound);
    const errors = responseErrors(outbound, displayedOutbound);
    const structuredReason = responseReason(errors);
    const statusText = code ? `HTTP ${code}` : "HTTP成功応答未確認";
    items.push({
      id: `sgtm-failure:outbound:${index}`,
      kind: httpFailure ? "http" : expectedStatusMismatch ? "expected-status" : "partial-failure",
      title: httpFailure ? code ? `${statusText} — 非2xx` : statusText :
        expectedStatusMismatch ? `${statusText} — 媒体期待status外` : `${statusText} — API部分失敗`,
      eventId: String(event?.id || ""), eventPosition: event ? eventPositions.get(event) : null,
      eventName: text(displayedEvent?.eventName || displayedEvent?.name, 200),
      tagName: text(displayedOutbound?.parentTag?.name || displayedOutbound?.parentTag?.displayName, 300) || "タグ名未取得",
      tagPosition: null, tagStatus: text(displayedOutbound?.tagStatus, 100),
      ...(structuredReason || (partialFailure ? {
        reason: "応答本文に部分失敗が記録されています。詳細メッセージは未取得です。",
        reasonSource: "response.partialFailureError", reasonPaths: ["response.body.partialFailureError"]
      } : {
        reason: httpFailure
          ? `${statusText}が記録されています。Tagの実行結果とは別の観測です。`
          : `媒体テンプレートが期待するstatusと一致しません。${text(displayedOutbound?.classifier?.successRule, 200)}`,
        reasonSource: httpFailure ? "http-status" : "expected-status", reasonPaths: []
      })),
      observation: event ? "" : groupObservation(outbound),
      responseErrors: errors, outboundIds: outbound.id ? [String(outbound.id)] : [], statusCodes: code ? [code] : [],
      outboundPositions: [index],
      httpFailure, expectedStatusMismatch
    });
  });
  return {
    items,
    tagFailureCount: observedTagFailures + unresolvedTagFailureCount,
    httpFailureCount: outbounds.filter(httpFailed).length,
    partialFailureCount: outbounds.filter(hasSgtmPartialFailure).length,
    expectedStatusMismatchCount: outbounds.filter(expectedMismatch).length,
    unresolvedTagFailureCount
  };
}
