const GA4_WIRE_TO_EVENT_DATA = new Map([
  ["v", "x-ga-protocol_version"],
  ["tid", "x-ga-measurement_id"],
  ["gtm", "x-ga-gtm_version"],
  ["_p", "x-ga-page_id"],
  ["gcd", "x-ga-gcd"],
  ["npa", "x-ga-npa"],
  ["dma", "x-ga-dma"],
  ["cid", "client_id"],
  ["sid", "ga_session_id"],
  ["sct", "ga_session_number"],
  ["en", "event_name"],
  ["dl", "page_location"],
  ["dt", "page_title"],
  ["dr", "page_referrer"],
  ["sr", "screen_resolution"],
  ["ul", "language"],
  ["uid", "user_id"],
  ["_uip", "ip_override"],
  ["cu", "currency"]
]);

function isRecord(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function scalarValue(value) {
  return value == null || typeof value !== "object";
}

function comparable(value) {
  if (value === undefined) {
    return "__undefined__";
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function pushFlattened(rows, value, path, depth, limits) {
  if (rows.length >= limits.maxRows) {
    return;
  }
  if (scalarValue(value) || depth >= limits.maxDepth) {
    rows.push({
      name: path || "value",
      value
    });
    return;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      rows.push({ name: path || "value", value: [] });
      return;
    }
    value.slice(0, limits.maxArrayItems).forEach((item, index) => {
      pushFlattened(
        rows,
        item,
        path ? `${path}[${index}]` : `[${index}]`,
        depth + 1,
        limits
      );
    });
    if (value.length > limits.maxArrayItems && rows.length < limits.maxRows) {
      rows.push({
        name: path ? `${path}[…]` : "[…]",
        value: `${value.length - limits.maxArrayItems}件を省略`
      });
    }
    return;
  }
  const entries = Object.entries(value);
  if (entries.length === 0) {
    rows.push({ name: path || "value", value: {} });
    return;
  }
  for (const [key, child] of entries) {
    if (rows.length >= limits.maxRows) {
      break;
    }
    pushFlattened(
      rows,
      child,
      path ? `${path}.${key}` : key,
      depth + 1,
      limits
    );
  }
}

export function flattenSgtmFields(value, {
  maxRows = 250,
  maxDepth = 8,
  maxArrayItems = 50
} = {}) {
  const rows = [];
  pushFlattened(rows, value, "", 0, {
    maxRows,
    maxDepth,
    maxArrayItems
  });
  if (rows.length >= maxRows) {
    rows.push({
      name: "…",
      value: `表示上限${maxRows}項目に到達`
    });
  }
  return rows;
}

function ga4TargetKey(sourceKey) {
  if (GA4_WIRE_TO_EVENT_DATA.has(sourceKey)) {
    return GA4_WIRE_TO_EVENT_DATA.get(sourceKey);
  }
  if (/^epn?\./.test(sourceKey)) {
    return sourceKey.replace(/^epn?\./, "");
  }
  if (/^up\./.test(sourceKey)) {
    return `user_properties.${sourceKey.slice(3)}`;
  }
  if (/^pr\d+$/i.test(sourceKey)) {
    return "items";
  }
  return "";
}

function getPath(root, path) {
  if (!path) {
    return undefined;
  }
  if (Object.prototype.hasOwnProperty.call(root || {}, path)) {
    return root[path];
  }
  return path.split(".").reduce((value, segment) => {
    if (value == null) {
      return undefined;
    }
    return value[segment];
  }, root);
}

export function buildSgtmClientMapping({
  inboundRequest,
  eventData
} = {}) {
  const query = isRecord(inboundRequest?.query)
    ? inboundRequest.query
    : {};
  const body = isRecord(inboundRequest?.parsedBody)
    ? inboundRequest.parsedBody
    : isRecord(inboundRequest?.body)
      ? inboundRequest.body
      : {};
  const wire = {
    ...body,
    ...query
  };
  const rows = [];
  const matchedEventDataKeys = new Set();

  for (const [sourceName, sourceValue] of Object.entries(wire)) {
    const targetName = ga4TargetKey(sourceName);
    if (!targetName) {
      continue;
    }
    const targetValue = getPath(eventData, targetName);
    if (targetValue === undefined) {
      continue;
    }
    matchedEventDataKeys.add(targetName.split(".")[0]);
    rows.push({
      sourceName,
      sourceValue,
      targetName,
      targetValue,
      relation: comparable(sourceValue) === comparable(targetValue)
        ? "same"
        : "transformed"
    });
  }

  return {
    rows,
    wireFieldCount: Object.keys(wire).length,
    eventDataFieldCount: isRecord(eventData)
      ? Object.keys(eventData).length
      : 0,
    matchedEventDataKeys: [...matchedEventDataKeys]
  };
}

export function buildSgtmTransformationDiff(transformation = {}) {
  const beforeRows = flattenSgtmFields(
    transformation.originalEventData || {},
    { maxRows: 500 }
  );
  const afterRows = flattenSgtmFields(
    transformation.eventData || {},
    { maxRows: 500 }
  );
  const before = new Map(beforeRows.map((row) => [row.name, row.value]));
  const after = new Map(afterRows.map((row) => [row.name, row.value]));
  const keys = [...new Set([...before.keys(), ...after.keys()])].sort();
  return keys.flatMap((name) => {
    const hasBefore = before.has(name);
    const hasAfter = after.has(name);
    const beforeValue = before.get(name);
    const afterValue = after.get(name);
    if (hasBefore && hasAfter && comparable(beforeValue) === comparable(afterValue)) {
      return [];
    }
    return [{
      name,
      change: !hasBefore ? "added" : !hasAfter ? "removed" : "changed",
      before: beforeValue,
      after: afterValue
    }];
  });
}
