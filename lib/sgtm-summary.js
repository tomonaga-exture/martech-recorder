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

// Compare the complete Preview snapshots before irreversible import masking.
// Keep only positions, never original values, field names or hashes. The row
// budget is for *changes*, not the fields visited on the way to a change.
export function compareSgtmTransformation(transformation = {}) {
  const { originalEventData: before, eventData: after } = transformation;
  const result = {
    missingBefore: !isRecord(before), missingAfter: !isRecord(after),
    changes: [], omittedCount: 0
  };
  if (result.missingBefore || result.missingAfter) return result;
  const left = [], right = [];
  function note(change, path) {
    if (result.changes.length < 500) result.changes.push({ change, path: [...path] });
    else result.omittedCount++;
  }
  function compare(a, b) {
    if (a === b) return;
    if (Array.isArray(a) && Array.isArray(b)) {
      for (let i = 0; i < Math.max(a.length, b.length); i++) {
        left.push(i);
        right.push(i);
        if (i >= a.length) note("added", right);
        else if (i >= b.length) note("removed", left);
        else compare(a[i], b[i]);
        left.pop();
        right.pop();
      }
    } else if (isRecord(a) && isRecord(b)) {
      const keys = Object.keys(a);
      const positions = new Map(keys.map((key, i) => [key, i]));
      for (const [index, key] of Object.keys(b).entries()) {
        right.push(index);
        if (positions.has(key)) {
          left.push(positions.get(key));
          compare(a[key], b[key]);
          left.pop();
        } else note("added", right);
        right.pop();
      }
      for (const [index, key] of keys.entries()) {
        if (!Object.hasOwn(b, key)) note("removed", [...left, index]);
      }
    } else note("changed", right);
  }
  compare(before, after);
  return result;
}

// Resolve positions in the corresponding displayed tree only. Across the two
// snapshots always follow keys, since properties may have been reordered.
export function buildSgtmTransformationDiff(transformation = {}) {
  const comparison = transformation.comparison || compareSgtmTransformation(transformation);
  const keys = new WeakMap();
  const rows = new Map();
  for (const { change, path } of comparison.changes) {
    let before = transformation.originalEventData, after = transformation.eventData;
    let name = "";
    for (const index of path) {
      const side = change === "removed" ? before : after;
      // A masked object is now a scalar. Do not reconstruct hidden child
      // names or descend through the replacement string.
      if (scalarValue(side) || scalarValue(before) || scalarValue(after)) break;
      let key = index;
      if (Array.isArray(side)) name += `[${index}]`;
      else {
        if (!keys.has(side)) keys.set(side, Object.keys(side));
        key = keys.get(side)[index];
        if (key === undefined) break;
        name += !key || /[.\[\]"]/.test(key)
          ? `[${JSON.stringify(key)}]` : (name ? "." : "") + key;
      }
      before = Object.hasOwn(before, key) ? before[key] : undefined;
      after = Object.hasOwn(after, key) ? after[key] : undefined;
    }
    if (name) rows.set(name, {
      name, change: before === undefined ? "added" : after === undefined ? "removed" : "changed",
      before, after
    });
  }
  return [...rows.values()].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
}
