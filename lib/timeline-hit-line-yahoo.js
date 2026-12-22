import { wireData } from "./timeline-hit-products.js";

// Evidence for display ordering only. Reuse the parser's endpoint rules; a
// library/ID sync, a preflight, or a noscript pixel is not a Javascript send.
const tagId = value => (typeof value === "string" || Number.isSafeInteger(value)) &&
  /^[A-Za-z0-9_.-]{1,256}$/.test(String(value)) ? String(value) : "";
const textField = value => value == null || value === "" ? "" :
  (typeof value === "string" || Number.isSafeInteger(value)) &&
  String(value).length <= 256 && !/[\x00-\x1f\[\]]/.test(String(value)) ? String(value) : null;

// lt.js keeps zero and false, then stringifies ev dimensions for Query.
// Do not stringify objects, non-finite numbers or potentially rounded IDs.
function eventDimension(value) {
  if (typeof value === "boolean" ||
      (Number.isFinite(value) && (!Number.isInteger(value) || Number.isSafeInteger(value)))) return String(value);
  return value;
}

function descriptor(e, action, name, id, discriminator = "", blocked = false) {
  return { family: e.platform, action, name, id: tagId(id),
    ...(discriminator ? { discriminator } : {}),
    ...(blocked || discriminator === null ? { blocked: true } : {}) };
}

const yahooTypes = new Map([
  // command type, [canonical kind, client ID field, client label field]
  ["yss_conversion", ["conversion", "yahoo_conversion_id", "yahoo_conversion_label"]],
  ["yss_call_conversion", ["conversion", "yahoo_conversion_id", "yahoo_conversion_label"]],
  ["yss_retargeting", ["retargeting", "yahoo_ss_retargeting_id", "yahoo_conversion_label"]],
  ["yss_ssa_conversion", ["ssa-conversion", "yahoo_conversion_id", "yahoo_conversion_label"]],
  ["yss_ssa_call_conversion", ["ssa-call-conversion", "yahoo_conversion_id", "yahoo_conversion_label"]],
  ["yjad_conversion", ["conversion", "yahoo_ydn_conv_io", "yahoo_ydn_conv_label"]],
  ["yjad_retargeting", ["retargeting", "yahoo_retargeting_id", "yahoo_retargeting_label"]]
]);

function pageEvidence(e) {
  const p = e.payload || {};
  if (e.platform === "line_legacy" && (e.source === "_ltq" || e.source === "_lt")) {
    if (p.command === "init") return descriptor(e, "init", "", p.config?.tagId);
    const type = p.eventType;
    if (p.command !== "send" || !["pv", "cv", "ev", "pageview", "conversion", "event"].includes(type)) return null;
    const name = ({ pageview: "pv", conversion: "cv", event: "ev" })[type] || type;
    const id = Array.isArray(p.tagIds) && p.tagIds.length === 1 ? p.tagIds[0] : "";
    const detail = name === "cv" ? p.eventData?.type : name === "ev" ? eventDimension(p.eventData?.dimension0) : "";
    // The captured SDK's event table is keyed by pv/cv/ev, not their display aliases.
    return descriptor(e, "send", name, id, textField(detail), type !== name);
  }
  if (e.platform === "line_yahoo_tag" && e.source === "lyDataLayer") {
    if (p.type === "init") return descriptor(e, "init", "", p.tagId);
    if (p.type !== "event") return null;
    const name = textField(p.eventType);
    return name ? descriptor(e, "send", name, p.tagId, textField(p.config?.label)) : null;
  }
  if (e.source !== "yjDataLayer" ||
      !["yahoo_search", "yahoo_display_legacy"].includes(e.platform)) return null;
  const spec = yahooTypes.get(p.type);
  if (!spec) return null;
  const [name, idKey, labelKey] = spec;
  const config = p.config || p;
  // The legacy YDA runtime sends at most 100 UTF-16 code units of its
  // retargeting label (oldyahoo.js); use that wire value for comparison only.
  const label = config[labelKey];
  const wireLabel = p.type === "yjad_retargeting" && typeof label === "string" ? label.slice(0, 100) : label;
  // Non-SSA phone and regular search conversions can share a wire endpoint.
  return descriptor(e, "send", name, config[idKey], textField(wireLabel), p.type === "yss_call_conversion");
}

const pathTagKeys = ["tagId", "tag_id", "t_id", "tid"];
const commonBodyShadows = ["d0", "cvt", "yahoo_ydn_conv_io", "yahoo_ydn_conv_label", "p"];
const legacyBodyShadows = [...commonBodyShadows, ...pathTagKeys, "eventType", "label", "e"];

function hitEvidence(e) {
  const rule = e.context?.detection?.ruleId;
  const q = e.payload?.query || {};
  if (!["GET", "POST"].includes(e.request?.method) || Object.hasOwn(q, "noscript") || q.script === "0") return null;
  const id = e.destinationId;
  // These tags address sends through Path/Query. Never prefer one of two
  // competing destinations, event names or labels when a Body shadows them.
  const body = e.payload?.body;
  const pathEvent = rule === "line-yahoo.event" && e.eventName?.startsWith("event-hit:");
  const bodyShadows = pathEvent ? commonBodyShadows : legacyBodyShadows;
  if (body && bodyShadows.some(key => Object.hasOwn(body, key))) {
    return descriptor(e, "hit", "", "", "", true);
  }
  if (rule === "line-legacy.event") {
    if (Array.isArray(q.e)) return descriptor(e, "hit", "", "", "", true);
    if (!["pv", "cv", "ev"].includes(q.e)) return null;
    const repeatedId = Object.hasOwn(q, "t_id") && Object.hasOwn(q, "tid");
    return descriptor(e, "hit", q.e, repeatedId ? "" : q.t_id ?? q.tid,
      q.e !== "pv" ? textField(q.d0) : "");
  }
  if (pathEvent) {
    // Only a parsed field map lets us exclude a competing destination.
    if (body != null && (typeof body !== "object" || Array.isArray(body) || Object.hasOwn(body, "_raw"))) {
      return descriptor(e, "hit", "", "", "", true);
    }
    // An ambiguous path ID competes with every tag. An ambiguous event
    // alone competes only with sends to the same validated destination.
    const shadow = key => Object.hasOwn(q, key) || (body != null && Object.hasOwn(body, key));
    if (pathTagKeys.some(shadow)) return descriptor(e, "hit", "", "", "", true);
    if (["eventType", "event_type", "event", "event_name", "eventName", "en", "e"].some(shadow) ||
        (body != null && Object.hasOwn(body, "label"))) return descriptor(e, "hit", "", id, "", true);
    const name = textField(e.eventName.slice("event-hit:".length));
    return name ? descriptor(e, "hit", name, id, textField(q.label)) : null;
  }
  switch (rule) {
    case "yahoo-search.conversion":
      return descriptor(e, "hit", "conversion", id, textField(q.label));
    case "yahoo-search.retargeting":
      return descriptor(e, "hit", "retargeting", id, textField(q.label));
    case "yahoo-search.ssa-conversion":
      // A regular SSA command can emit both wcv_cpc and wcv_cpa. Keep both
      // in the same bucket so a pair of hits cannot yield a unique match.
      if (!["wcv_cpc", "wcv_cpa", "ccv_cpc"].includes(q.cvt)) return null;
      return descriptor(e, "hit", q.cvt === "ccv_cpc" ? "ssa-call-conversion" : "ssa-conversion", id, textField(q.label));
    case "yda-legacy.conversion":
      return descriptor(e, "hit", "conversion", q.yahoo_ydn_conv_io, textField(q.yahoo_ydn_conv_label));
    case "yda-legacy.retargeting":
      return descriptor(e, "hit", "retargeting", q.p, textField(q.label));
    default:
      return null;
  }
}

export function lineYahooHitDescriptor(e) {
  if (!["line_legacy", "line_yahoo_tag", "yahoo_search", "yahoo_display_legacy"].includes(e?.platform)) return null;
  if (e.stage === "page") return pageEvidence(e);
  return e.stage === "network" ? hitEvidence(e) : null;
}

// The same d1 means item IDs on cv but dimension1 on ev. d0 and the
// remaining cv commerce fields are compared by the descriptor and evidence.
const lineDetails = {
  ev: Array.from({ length: 9 }, (_, i) => ["dimension" + (i + 1), "d" + (i + 1)]),
  cv: [["category", "d2"], ["keywords", "d3"], ["startDate", "d8"], ["endDate", "d9"]]
};

// ytag sends JSON.stringify(yahoo_ssa_items) verbatim. Preserve all fields,
// types and item order; do not guess a schema or use lossy numbers.
function ssaItemsMatch(items, raw) {
  if (items === undefined) return raw === undefined;
  if (typeof raw !== "string" || !Array.isArray(items) || !items.length) return false;
  for (const row of items) {
    if (!row || typeof row !== "object" || Array.isArray(row) || !Object.keys(row).length) return false;
    for (const value of Object.values(row)) {
      if (typeof value === "string") continue;
      if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) return false;
    }
  }
  return raw === JSON.stringify(items) && wireData(raw) != null;
}

// These fields only veto a proposed pair. They cannot break ties or identify
// a send. The captured tags put them in Query; a Body shadow is ambiguous.
export function lineYahooDetailsMatch(input, hit, { family, name }) {
  const { query = {}, body } = hit.payload || {};
  const shadow = key => body != null && Object.hasOwn(body, key);
  const config = input.payload?.config;
  if (family === "line_legacy") {
    for (const [field, key] of lineDetails[name] || []) {
      const raw = input.payload?.eventData?.[field];
      const value = name === "ev" ? eventDimension(raw) : raw;
      if (shadow(key)) return false;
      if (value == null || value === "") {
        if (Object.hasOwn(query, key)) return false;
      } else if ((typeof value !== "string" && !Number.isSafeInteger(value)) ||
          String(value).length > 300 || query[key] !== String(value)) return false;
    }
  }
  if (family === "line_yahoo_tag") {
    if (shadow("is_ext_tx")) return false;
    const flag = config?.isExternalTransmission;
    // lytag defaults is_ext_tx to 1 for both page_view and general events.
    if (flag === undefined) return query.is_ext_tx === undefined || query.is_ext_tx === "1";
    return typeof flag === "boolean" && query.is_ext_tx === (flag ? "1" : "0");
  }
  if (family === "yahoo_search" && (name === "ssa-conversion" || name === "ssa-call-conversion")) {
    const params = config || input.payload;
    if (shadow("y_ssa_items") || shadow("y_ssa_exclude_cpa")) return false;
    // The tag appends exclude_cpa only for a truthy value.
    const exclude = params?.yahoo_sstag_custom_params?.exclude_cpa;
    if (exclude && typeof exclude !== "boolean" && typeof exclude !== "string" && !Number.isSafeInteger(exclude)) return false;
    return query.y_ssa_exclude_cpa === (exclude ? String(exclude) : undefined) &&
      ssaItemsMatch(params?.yahoo_ssa_items, query.y_ssa_items);
  }
  return true;
}
