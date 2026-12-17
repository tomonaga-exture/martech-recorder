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
  if (event.context?.detection?.appMeasurementBodyUnavailable ||
      !collectFields(query, fields, url.searchParams) ||
      (body != null && !collectFields(body, fields))) return null;
  const { g, "-g": rest, r } = fields;
  if ((!g && !r) || (rest && g?.length !== 255)) return null;
  const pageURL = g && g + (rest || "");
  return pageURL && !usable(pageURL) ? null : { pageURL, referrer: r };
}

// Both directions use the entire recording. A duplicate or retry is ambiguous
// even if one candidate happens to be hidden by the current display filters.
export function appMeasurementPair(event, events) {
  const isInput = event?.stage === "page" && event.source === "appmeasurement";
  const url = isInput ? null : beaconUrl(event);
  const key = isInput ? event.context?.appMeasurementHitKey : url && url.origin + url.pathname;
  const scope = event?.capturePageId;
  if (!key || !Array.isArray(events) ||
      !(Number.isSafeInteger(scope) || usable(scope))) return null;
  let page = null;
  let beacon = null;
  let matchedUrl;
  for (const item of events) {
    if (item?.platform !== PLATFORM || item.capturePageId !== scope) continue;
    if (item.stage === "page" && item.context?.appMeasurementHitKey === key) {
      if (page) return null;
      page = item;
    } else if (item.stage === "network") {
      const other = item === event ? url : beaconUrl(item);
      if (!other || other.origin + other.pathname !== key) continue;
      if (beacon) return null;
      beacon = item;
      matchedUrl = other;
    }
  }
  if (!page || !beacon || (isInput ? page : beacon) !== event) return null;
  const ctx = page.context;
  if (ctx.historical !== false || ctx.pageInputCall?.historical === true ||
      ctx.isTopFrame !== true || (ctx.frameId ?? 0) !== 0 ||
      ctx.captureTruncation?.truncated || beacon.context?.captureTruncation?.truncated) return null;
  const prepared = page.payload?.prepared;
  if (!prepared || typeof prepared !== "object" || Array.isArray(prepared)) return null;
  const wire = appMeasurementWireValues(beacon, matchedUrl);
  return wire && prepared.pageURL === wire.pageURL && prepared.referrer === wire.referrer
    ? { page, beacon, wire } : null;
}

export function appMeasurementSourceForBeacon(event, events) {
  return event?.stage === "network" ? appMeasurementPair(event, events)?.page ?? null : null;
}
