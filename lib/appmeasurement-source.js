import { appMeasurementHitFields } from "./detection-rules.js";

const PLATFORM = "adobe_analytics_appmeasurement";
const HIT_PATH = /^\/b\/ss\/[^/]+\/(?:5\.)?(?:1|10)\/JS-[^/]+\/s\d{10,}$/;
const MASKED = /(?:\[|%(?:25)*5B)(?:REDACTED|MASKED|PRESENT)(?::|\]|%(?:25)*(?:3A|5D))/i;
const FIELDS = ["g", "-g", "r"];

function beaconUrl(event) {
  if (event?.stage !== "network" || event.platform !== PLATFORM ||
      !["GET", "POST"].includes(event.request?.method) ||
      typeof event.request.url !== "string") return null;
  try {
    const url = new URL(event.request.url);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password ||
        !HIT_PATH.test(url.pathname) || MASKED.test(url.pathname)) return null;
    return url;
  } catch {
    return null;
  }
}

// Never split a possible pair at navigation, even when retries prevent
// selecting a unique Beacon. Take one snapshot before moving any commands.
export function appMeasurementBeaconKeys(events, scope) {
  const keys = new Set();
  for (const event of events) {
    if (event.capturePageId !== scope) continue;
    const url = beaconUrl(event);
    if (url) keys.add(url.origin + url.pathname);
  }
  return keys;
}

function usable(value) {
  return typeof value === "string" && value.trim() !== "" && !MASKED.test(value);
}

// AppMeasurement also permits arbitrary field names within c.&...&.c blocks.
// Never use a nested g/r, or guess after repeated form keys lost their order.
function collectFields(record, fields, rawQuery) {
  if (!record || typeof record !== "object" || Array.isArray(record) ||
      Object.hasOwn(record, "_raw")) return false;
  const entries = rawQuery || Object.entries(record);
  if (!rawQuery && entries.some(([key, value]) =>
    (key.startsWith(".") || key.endsWith(".")) && value !== "")) return false;
  const top = appMeasurementHitFields(entries);
  if (!top) return false;
  for (const key of FIELDS) {
    const values = top.get(key);
    if (!values && !Object.hasOwn(record, key)) continue;
    if (values?.length !== 1 || !usable(values[0]) || values[0] !== record[key] ||
        Object.hasOwn(fields, key)) return false;
    fields[key] = values[0];
  }
  return true;
}

// Rejoin g/-g before display masking. Compare and display the same fields
// from the actual Query/Body, not the URL observed inside the SDK.
function appMeasurementWireValues(event, url) {
  if (!url) return null;
  const { query, body } = event.payload || {};
  const fields = {};
  if (!collectFields(query, fields, url.searchParams) ||
      (body != null && !collectFields(body, fields))) return null;
  const { g, "-g": rest, r } = fields;
  if ((!g && !r) || (rest && g?.length !== 255)) return null;
  const pageURL = g && g + (rest || "");
  return pageURL && !usable(pageURL) ? null : { pageURL, referrer: r };
}

// Reasons may be shown with masking enabled. Never echo SDK or HTTP values.
function unmatched(reason) {
  return { pair: null, reason };
}

function commandIssue(context) {
  if (context?.historical !== false || context.pageInputCall?.historical === true)
    return "呼び出しをその場で観測できた命令だけを照合します。";
  if (context.isTopFrame !== true || (context.frameId ?? 0) !== 0)
    return "メインページでの命令と確認できません。";
  if (context.captureTruncation?.truncated)
    return "命令の記録が一部省略されています。";
  switch (context.appMeasurementPreparation) {
    case "queued": return "SDKの処理待ちを確認しましたが、送信準備の結果はまだ観測できていません。";
    case "multiple": return "この命令に対してSDKの送信準備通知が複数ありました。";
    case "invalid": return "SDKの送信準備URLから照合に必要な情報を読み取れません。";
    case "conflict": return "SDKの処理中に別の命令や非同期処理が重なり、対応を一つに絞れません。";
    case "uncertain-track": return "変数や引数にリンク計測の情報があり、ページビューとリンク計測のどちらかを特定できません。";
    case "reentered": return "SDK内で送信準備の確認が複数回あり、どの命令の送信か特定できません。";
    case "no-hit": return "SDKの処理中に送信準備通知を観測できませんでした。";
    case "unsupported": return "SDKの送信準備をこの命令に結び付ける根拠がありません。";
  }
  return context.appMeasurementHitKey ? "" : "この命令の送信先・ヒットIDを観測できていません。";
}

// Both directions use the entire recording. A duplicate or retry is ambiguous
// even if one candidate happens to be hidden by the current display filters.
export function appMeasurementMatch(event, events) {
  const isInput = event?.stage === "page" && event.source === "appmeasurement";
  const url = isInput ? null : beaconUrl(event);
  const key = isInput ? event.context?.appMeasurementHitKey : url && url.origin + url.pathname;
  const scope = event?.capturePageId;
  if (!key) return unmatched(isInput ? commandIssue(event.context) : "Beaconの送信先・ヒットIDを確認できません。");
  if (!Array.isArray(events) || !Number.isSafeInteger(scope) || scope < 0)
    return unmatched("同じページの記録か確認できません。");
  let page = null;
  let beacon = null;
  let matchedUrl;
  for (const item of events) {
    if (item?.platform !== PLATFORM || item.capturePageId !== scope) continue;
    if (item.stage === "page" && item.context?.appMeasurementHitKey === key) {
      if (page) return unmatched("同じ送信先・ヒットIDを持つ命令が複数あります。");
      page = item;
    } else if (item.stage === "network") {
      const other = item === event ? url : beaconUrl(item);
      if (!other || other.origin + other.pathname !== key) continue;
      if (beacon) return unmatched("同じ送信先・ヒットIDを持つBeaconが複数あります。");
      beacon = item;
      matchedUrl = other;
    }
  }
  if ((isInput ? page : beacon) !== event)
    return unmatched("選択した項目が現在の記録にありません。");
  if (!page) return unmatched("同じページに送信先・ヒットIDが一致する命令の記録がありません。");
  const issue = commandIssue(page.context);
  if (issue) return unmatched(issue);
  if (!beacon) return unmatched("同じページに送信先・ヒットIDが一致するBeaconの記録がありません。");
  if (beacon.context?.isTopFrame === false || (beacon.context?.frameId ?? 0) !== 0 ||
      (beacon.context?.documentSessionId && beacon.context.documentSessionId !== page.context.documentSessionId))
    return unmatched("命令とBeaconの文書またはフレームが一致しません。");
  if (beacon.context?.requestBodyIncomplete && beacon.payload?.body == null)
    return unmatched("Beaconの本文が未取得のため、送信値を確認できません。");
  if (beacon.context?.unpairedHar || beacon.context?.requestBodyIncomplete)
    return unmatched("Beaconの通信履歴または本文を確認できないため照合を保留します。");
  if (beacon.context?.pendingHar)
    return unmatched("Beaconの通信が完了するまで照合を保留します。");
  if (beacon.timestamp < page.timestamp)
    return unmatched("Beaconの開始が命令の観測よりも前です。");
  if (beacon.context?.captureTruncation?.truncated)
    return unmatched("Beaconの記録が一部省略されています。");
  if (beacon.context?.detection?.appMeasurementBodyUnavailable)
    return unmatched(beacon.payload?.body == null
      ? "Beaconの本文が未取得のため、送信値を確認できません。"
      : "Beaconの本文を解析できないため、送信値を確認できません。");
  const prepared = page.payload?.prepared;
  if (!prepared || typeof prepared !== "object" || Array.isArray(prepared))
    return unmatched("SDKの送信準備時の値を確認できません。");
  const wire = appMeasurementWireValues(beacon, matchedUrl);
  if (!wire) return unmatched("BeaconのページURL・参照元を照合できる形で読み取れません。");
  if (prepared.pageURL !== wire.pageURL)
    return unmatched("SDKの送信準備時とBeaconでページURLが一致しません。");
  if (prepared.referrer !== wire.referrer)
    return unmatched("SDKの送信準備時とBeaconで参照元が一致しません。");
  const command = page.context.detection?.ruleId;
  const kind = beacon.context?.detection?.ruleId;
  if ((command === "page.appmeasurement.page-view" && kind === "adobe.appmeasurement-link") ||
      (command === "page.appmeasurement.link" && kind === "adobe.appmeasurement-page-view"))
    return unmatched("命令とBeaconでページビュー・リンク計測の種別が一致しません。");
  return { pair: { page, beacon, wire }, reason: "" };
}

export function appMeasurementPair(event, events) {
  return appMeasurementMatch(event, events).pair;
}

export function appMeasurementSourceForBeacon(event, events) {
  return event?.stage === "network" ? appMeasurementPair(event, events)?.page ?? null : null;
}
