// Presentation only: callers supply values already processed by visibility controls.
export function flattenRequestFields(value, { maxRows = 1000, maxDepth = 20 } = {}) {
  const rows = [];
  const seen = new WeakSet();
  let truncated = false;
  function walk(current, path, depth) {
    if (rows.length >= maxRows) {
      truncated = true;
      return;
    }
    if (current !== null && typeof current === "object" && depth < maxDepth) {
      if (seen.has(current)) {
        rows.push({ path: path || "value", value: "[Circular]" });
        return;
      }
      const entries = Object.entries(current);
      if (entries.length) {
        seen.add(current);
        for (const [key, child] of entries) {
          const childPath = Array.isArray(current)
            ? `${path}[${key}]`
            : path ? `${path}.${key}` : key;
          walk(child, childPath, depth + 1);
          if (truncated) break;
        }
        seen.delete(current);
        return;
      }
    }
    rows.push({ path: path || "value", value: current });
  }
  if (value !== undefined) walk(value, "", 0);
  return { rows, truncated };
}

const AA_LABELS = {
  pageName: "Page Name", g: "Page URL", server: "Server", ch: "Channel",
  cc: "Currency", campaign: "Campaign", v0: "Campaign", purchaseID: "Purchase ID",
  transactionID: "Transaction ID", r: "Referrer", pe: "Link Type",
  pev1: "Link URL", pev2: "Link Name", events: "Events", products: "Products"
};
const GA_LABELS = {
  en: "Event Name", tid: "Measurement ID", cid: "Client ID", uid: "User ID",
  sid: "Session ID", dl: "Page URL", dt: "Page Title", dr: "Referrer"
};
const META_LABELS = { id: "Pixel ID", ev: "Event Name", eid: "Event ID", dl: "Page URL" };

function fieldMeaning(platform, path) {
  const key = path.split(".").at(-1);
  const aaPrefix = /(?:^|\.)__adobe\.analytics\./.test(path);
  if (platform === "adobe_analytics_appmeasurement" || aaPrefix) {
    if (key === "pageURL" || key === "referrer") {
      return { group: "基本項目", label: key === "pageURL" ? "Page URL" : "Referrer" };
    }
    if (Object.hasOwn(AA_LABELS, key) && key !== "events" && key !== "products") {
      return { group: "基本項目", label: AA_LABELS[key] };
    }
    const prop = key.match(/^(?:c|prop)(\d+)$/);
    const eVar = key.match(/^(?:v|eVar)(\d+)$/);
    if (prop) return { group: "Props", label: `prop${prop[1]}` };
    if (eVar) return { group: "eVars", label: `eVar${eVar[1]}` };
    if (key === "events" || key === "products") {
      return { group: "Events／Products", label: AA_LABELS[key] };
    }
    if (/(?:^|\.)c\./.test(path)) return { group: "Context Data", label: path };
  }
  if (platform === "ga4") {
    path = path.replace(/^\[\d+\]\./, "");
    if (/^(?:ep|epn)\./.test(path)) return { group: "イベントパラメータ", label: path.replace(/^(?:ep|epn)\./, "") };
    if (/^(?:up|upn)\./.test(path)) return { group: "ユーザープロパティ", label: path.replace(/^(?:up|upn)\./, "") };
    if (/^pr\d+/.test(path) || /(?:^|\.)items(?:\[|\.)/.test(path)) return { group: "商品", label: path };
    if (Object.hasOwn(GA_LABELS, path)) return { group: "基本項目", label: GA_LABELS[path] };
    if (/^events\[\d+\]\.name$/.test(path)) return { group: "基本項目", label: "Event Name" };
    if (/(?:^|\.)params\./.test(path)) return { group: "イベントパラメータ", label: path };
  }
  if (platform === "meta") {
    if (/^(?:cd|ud)(?:\[|\.)/.test(path) || /(?:^|\.)(?:custom_data|user_data)\./.test(path)) {
      return { group: /^(?:ud)(?:\[|\.)/.test(path) || /(?:^|\.)user_data\./.test(path) ? "ユーザーデータ" : "Custom Data", label: path };
    }
    if (Object.hasOwn(META_LABELS, path)) return { group: "基本項目", label: META_LABELS[path] };
  }
  if (platform === "adobe_web_sdk") {
    if (/(?:^|\.)xdm(?:\.|$)/.test(path)) return { group: "XDM", label: path };
    if (aaPrefix) return { group: "AA形式データ", label: path };
    if (/(?:^|\.)__adobe\.target(?:\.|$)/.test(path)) return { group: "Target用データ", label: path };
    if (/(?:^|\.)(?:personalization|identity)(?:\.|$)/.test(path)) return { group: "照会", label: path };
    if (/(?:^|\.)data(?:\.|$)/.test(path)) return { group: "Data", label: path };
  }
  if (/^adobe_target/.test(platform)) {
    if (/(?:^|\.)(?:parameters|profileParameters)(?:\.|$)/.test(path) || /^profile\./.test(path)) return { group: "Targetパラメータ", label: path };
    if (/(?:^|\.)(?:execute|prefetch|notifications)(?:\.|\[)/.test(path)) return { group: "パーソナライズ要求", label: path };
  }
  if (platform === "karte" && /(?:^|\.)values\./.test(path)) return { group: "イベント値", label: path };
  if (platform === "tiktok") {
    if (/(?:^|\.)(?:properties|contents)(?:\.|\[)/.test(path)) return { group: "イベントパラメータ", label: path };
    if (/(?:^|\.)(?:user|context)(?:\.|\[)/.test(path)) return { group: "ユーザー／Context", label: path };
  }
  if (/^(?:event|event_name|eventName|event_id|eventID|pixel_code|pixel_id|sdkid|api_key|app_key|visitor_id|tid|id|value|currency|transaction_id)$/.test(key)) {
    return { group: "基本項目", label: path };
  }
  return { group: "その他の送信項目", label: path };
}

function buildFieldGroups(sources, platform) {
  const groups = new Map();
  let truncated = false;
  for (const { source, value, prefix = "" } of sources) {
    if (value == null || source.startsWith("Query") && !Object.keys(value).length) continue;
    const flattened = flattenRequestFields(value);
    truncated ||= flattened.truncated;
    for (const row of flattened.rows) {
      const path = prefix
        ? row.path === "value" && (typeof value !== "object" || !Object.keys(value).length)
          ? prefix
          : `${prefix}${row.path.startsWith("[") ? "" : "."}${row.path}`
        : row.path;
      const meaning = fieldMeaning(platform, path);
      if (!groups.has(meaning.group)) groups.set(meaning.group, []);
      groups.get(meaning.group).push({ ...row, path, source, label: meaning.label });
    }
  }
  const order = ["基本項目", "Props", "eVars", "Events／Products", "Context Data", "イベントパラメータ", "ユーザープロパティ", "商品", "Custom Data", "ユーザーデータ", "イベント値", "XDM", "AA形式データ", "Target用データ", "照会", "Data", "Targetパラメータ", "パーソナライズ要求", "ユーザー／Context", "その他の送信項目"];
  return {
    groups: [...groups].sort(([a], [b]) => order.indexOf(a) - order.indexOf(b)).map(([label, rows]) => ({
      label,
      rows: rows.sort((a, b) => a.label.localeCompare(b.label, "en", { numeric: true }))
    })),
    truncated
  };
}

export function buildRequestFieldGroups({ query = {}, body = null, platform = "" } = {}) {
  return buildFieldGroups([
    { source: "Query", value: query },
    { source: "Body", value: body }
  ], platform);
}

function requestUrlQuery(event) {
  try {
    const query = {};
    for (const [key, value] of new URL(event.request?.url).searchParams) {
      // Keep repeated URL parameters just as the network parser does.
      if (Object.hasOwn(query, key)) {
        query[key] = Array.isArray(query[key]) ? [...query[key], value] : [query[key], value];
      } else {
        Object.defineProperty(query, key, { value, enumerable: true, configurable: true, writable: true });
      }
    }
    return query;
  } catch {
    return {};
  }
}

// A timeline item may be only one logical event from a physical request.
// Use the parser's known envelopes, never infer wire provenance from field names.
export function buildTimelineFieldGroups(event = {}) {
  const platform = event.platform || "";
  const payload = event.payload;
  if (event.stage === "page") {
    const call = event.context?.pageInputCall;
    const aa = platform === "adobe_analytics_appmeasurement" && call;
    const sources = [];
    if (aa && payload?.variables && Object.keys(payload.variables).length) {
      sources.push({ source: "呼出時", value: payload.variables, prefix: "s" });
    }
    if (!Array.isArray(call?.arguments)) {
      sources.push({ source: "入力", value: payload });
    } else if (!aa || call.arguments.length) {
      sources.push({ source: aa ? "引数" : "入力", value: call.arguments, prefix: "arguments" });
    }
    const grouped = buildFieldGroups(sources, platform);
    return {
      ...grouped,
      groups: grouped.groups.map((group) => ({
        ...group,
        label: group.label === "その他の送信項目" ? "その他の入力項目" : group.label
      }))
    };
  }

  if (event.stage === "network" && payload && typeof payload === "object") {
    const edgeIndex = event.context?.adobeEventIndex;
    const requestIndex = event.context?.requestEventIndex;
    const isEdgeChild = platform === "adobe_web_sdk" && Number.isInteger(edgeIndex) && edgeIndex >= 0;
    const isBatchChild = ["karte", "ga4"].includes(platform) && Number.isInteger(requestIndex) && requestIndex >= 0;
    if ((isEdgeChild || isBatchChild) && Object.hasOwn(payload, "event")) {
      const context = payload.requestContext || {};
      const sources = [{
        source: "Body",
        value: payload.event,
        prefix: `events[${isEdgeChild ? edgeIndex : requestIndex}]`
      }];
      if (isEdgeChild) {
        sources.push({ source: "Query・通信共通", value: requestUrlQuery(event) });
        // Web SDK's query/meta envelope is shared request BODY data.
        const commonBody = {};
        for (const key of ["query", "meta"]) {
          if (Object.hasOwn(context, key)) commonBody[key] = context[key];
        }
        if (Object.keys(commonBody).length) {
          sources.push({ source: "Body・通信共通", value: commonBody });
        }
      } else if (platform === "ga4") {
        sources.push({ source: "Query・通信共通", value: context.query });
        if (context.body && Object.keys(context.body).length) {
          sources.push({ source: "Body・通信共通", value: context.body });
        }
      } else {
        // KARTE's parser places URL query beside the non-event body fields.
        const { query, events: _siblings, ...commonBody } = context;
        sources.push({ source: "Query・通信共通", value: query });
        if (Object.keys(commonBody).length) {
          sources.push({ source: "Body・通信共通", value: commonBody });
        }
      }
      return buildFieldGroups(sources, platform);
    }
    if (
      Object.keys(payload).length > 0 &&
      Object.keys(payload).every((key) => key === "query" || key === "body")
    ) {
      return buildRequestFieldGroups({ platform, query: payload.query || {}, body: payload.body });
    }
  }
  return buildFieldGroups([{ source: "解析値", value: payload }], platform);
}
