const DEFAULT_MAX_DELAY_MS = 5000;
const MATCH_CARDINALITY_BONUS = 10_000_000_000;
const DISALLOWED_ASSIGNMENT_COST = 100_000_000_000_000;
const EXACT_AMBIGUITY_CHECK_LIMIT = 16;
const scalarLeafCache = new WeakMap();

const NON_EVENT_CATEGORIES = new Set([
  "configuration",
  "consent",
  "transport"
]);

function canonicalEventName(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

function pageInputOptions(event) {
  const details = event?.payload?.details || event?.payload || {};
  return details.options && typeof details.options === "object"
    ? details.options
    : {};
}

function pageInputCommand(event) {
  const call = event?.context?.pageInputCall;
  return {
    callee: String(call?.callee || "").toLowerCase(),
    command: String(call?.arguments?.[0] || "").toLowerCase()
  };
}

function semanticEventName(event) {
  if (event?.stage === "page") {
    return canonicalEventName(pageInputOptions(event).xdm?.eventType);
  }
  return canonicalEventName(
    event?.payload?.event?.xdm?.eventType ||
    event?.eventName
  );
}

function walkScalars(root, visit) {
  const stack = [{
    value: root,
    path: []
  }];
  const seen = new WeakSet();

  while (stack.length > 0) {
    const current = stack.pop();
    const value = current.value;
    if (value == null || typeof value !== "object") {
      visit(value, current.path);
      continue;
    }
    if (seen.has(value)) {
      continue;
    }
    seen.add(value);
    if (Array.isArray(value)) {
      for (let index = value.length - 1; index >= 0; index -= 1) {
        stack.push({
          value: value[index],
          path: [...current.path, index]
        });
      }
      continue;
    }
    const entries = Object.entries(value);
    for (let index = entries.length - 1; index >= 0; index -= 1) {
      const [key, child] = entries[index];
      stack.push({
        value: child,
        path: [...current.path, key]
      });
    }
  }
}

function scalarToken(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return `number:${value}`;
  }
  if (
    typeof value === "string" &&
    value.trim() !== "" &&
    Number.isFinite(Number(value))
  ) {
    return `number:${Number(value)}`;
  }
  if (typeof value === "boolean") {
    return `boolean:${value}`;
  }
  if (typeof value === "string") {
    return `string:${value}`;
  }
  return "";
}

function scalarLeaves(root) {
  if (root && typeof root === "object" && scalarLeafCache.has(root)) {
    return scalarLeafCache.get(root);
  }
  const leaves = new Map();
  walkScalars(root, (value, path) => {
    const token = scalarToken(value);
    if (token) {
      leaves.set(path.join("\u001f"), token);
    }
  });
  if (root && typeof root === "object") {
    scalarLeafCache.set(root, leaves);
  }
  return leaves;
}

function adobePayloadSubset(pageEvent, networkEvent) {
  const options = pageInputOptions(pageEvent);
  const requestEvent = networkEvent?.payload?.event;
  if (!requestEvent || typeof requestEvent !== "object") {
    return null;
  }

  let inputLeafCount = 0;
  const matchedSections = [];
  for (const key of ["xdm", "data"]) {
    const pageLeaves = scalarLeaves(options[key]);
    if (pageLeaves.size === 0) {
      continue;
    }
    const networkLeaves = scalarLeaves(requestEvent[key]);
    for (const [path, token] of pageLeaves) {
      if (networkLeaves.get(path) !== token) {
        return null;
      }
    }
    inputLeafCount += pageLeaves.size;
    matchedSections.push(key.toUpperCase());
  }

  if (inputLeafCount < 2) {
    return null;
  }
  return {
    inputLeafCount,
    sections: matchedSections
  };
}

function eligiblePageEvent(event) {
  const call = pageInputCommand(event);
  return (
    event?.stage === "page" &&
    event.platform === "adobe_web_sdk" &&
    !NON_EVENT_CATEGORIES.has(event.category) &&
    event.context?.historical !== true &&
    event.context?.pageInputCall?.historical !== true &&
    call.callee === "alloy" &&
    call.command === "sendevent"
  );
}

function eligibleNetworkEvent(event) {
  return (
    event?.stage === "network" &&
    event.platform === "adobe_web_sdk" &&
    event.request &&
    event.payload?.event &&
    typeof event.payload.event === "object" &&
    !NON_EVENT_CATEGORIES.has(event.category) &&
    event.context?.transportRole !== "preflight" &&
    event.context?.transportRole !== "metadata"
  );
}

function createCandidate(pageEvent, networkEvent, maxDelayMs) {
  const deltaMs = Number(networkEvent.timestamp) - Number(pageEvent.timestamp);
  if (
    !Number.isFinite(deltaMs) ||
    deltaMs < 0 ||
    deltaMs > maxDelayMs
  ) {
    return null;
  }
  const subset = adobePayloadSubset(pageEvent, networkEvent);
  if (!subset) {
    return null;
  }

  const evidence = [{
    code: "adobe-payload-subset",
    label: "Payload一致",
    detail:
      `入力の${subset.sections.join("・")} ` +
      `${subset.inputLeafCount}項目がRequest内で一致`
  }];
  const pageName = semanticEventName(pageEvent);
  const networkName = semanticEventName(networkEvent);
  const nameMatch = Boolean(
    pageName &&
    networkName &&
    pageName === networkName
  );
  if (nameMatch) {
    evidence.push({
      code: "event-name",
      label: "イベント名一致",
      detail: "XDM eventTypeが一致"
    });
  }

  const qualityWeight =
    Math.min(subset.inputLeafCount, 9999) * 10_000 +
    (nameMatch ? 100 : 0);
  return {
    id: `page-network-${pageEvent.id}-${networkEvent.id}`,
    pageEventId: pageEvent.id,
    networkEventId: networkEvent.id,
    requestGroupId: networkEvent.context?.requestGroupId || "",
    confidence: "direct",
    confidenceLabel: "高確度",
    deltaMs,
    evidence,
    qualityWeight,
    weight:
      MATCH_CARDINALITY_BONUS +
      qualityWeight +
      Math.max(0, Math.round(maxDelayMs - deltaMs))
  };
}

function lowerTimestampBound(events, timestamp) {
  let low = 0;
  let high = events.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (Number(events[middle].timestamp) < timestamp) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return low;
}

function networkEventsInWindow(pageEvent, networkEvents, maxDelayMs) {
  const pageTimestamp = Number(pageEvent.timestamp);
  if (!Number.isFinite(pageTimestamp)) {
    return [];
  }
  const start = lowerTimestampBound(networkEvents, pageTimestamp);
  const latestTimestamp = pageTimestamp + maxDelayMs;
  const result = [];
  for (let index = start; index < networkEvents.length; index += 1) {
    const event = networkEvents[index];
    if (Number(event.timestamp) > latestTimestamp) {
      break;
    }
    result.push(event);
  }
  return result;
}

function candidateComponents(candidates) {
  const byPage = new Map();
  const byNetwork = new Map();
  for (const candidate of candidates) {
    if (!byPage.has(candidate.pageEventId)) {
      byPage.set(candidate.pageEventId, []);
    }
    if (!byNetwork.has(candidate.networkEventId)) {
      byNetwork.set(candidate.networkEventId, []);
    }
    byPage.get(candidate.pageEventId).push(candidate);
    byNetwork.get(candidate.networkEventId).push(candidate);
  }

  const components = [];
  const visitedPages = new Set();
  const visitedNetworks = new Set();
  for (const startPageId of byPage.keys()) {
    if (visitedPages.has(startPageId)) {
      continue;
    }
    const pageIds = new Set();
    const networkIds = new Set();
    const componentCandidates = new Set();
    const queue = [{
      kind: "page",
      id: startPageId
    }];
    while (queue.length > 0) {
      const current = queue.pop();
      if (current.kind === "page") {
        if (visitedPages.has(current.id)) {
          continue;
        }
        visitedPages.add(current.id);
        pageIds.add(current.id);
        for (const edge of byPage.get(current.id) || []) {
          componentCandidates.add(edge);
          if (!visitedNetworks.has(edge.networkEventId)) {
            queue.push({
              kind: "network",
              id: edge.networkEventId
            });
          }
        }
      } else {
        if (visitedNetworks.has(current.id)) {
          continue;
        }
        visitedNetworks.add(current.id);
        networkIds.add(current.id);
        for (const edge of byNetwork.get(current.id) || []) {
          componentCandidates.add(edge);
          if (!visitedPages.has(edge.pageEventId)) {
            queue.push({
              kind: "page",
              id: edge.pageEventId
            });
          }
        }
      }
    }
    components.push({
      pageIds: [...pageIds],
      networkIds: [...networkIds],
      candidates: [...componentCandidates]
    });
  }
  return components;
}

function solveAssignment(component, excludedEdgeId = "") {
  const pages = component.pageIds;
  const networks = component.networkIds;
  const pageIndex = new Map(pages.map((id, index) => [id, index]));
  const networkIndex = new Map(
    networks.map((id, index) => [id, index])
  );
  const candidatesByCell = new Map();
  for (const candidate of component.candidates) {
    if (candidate.id === excludedEdgeId) {
      continue;
    }
    candidatesByCell.set(
      `${pageIndex.get(candidate.pageEventId)}:${
        networkIndex.get(candidate.networkEventId)
      }`,
      candidate
    );
  }

  const rowCount = pages.length;
  const columnCount = networks.length + rowCount;
  const costs = Array.from({ length: rowCount }, (_unused, row) =>
    Array.from({ length: columnCount }, (_unusedColumn, column) => {
      if (column >= networks.length) {
        return 0;
      }
      const candidate = candidatesByCell.get(`${row}:${column}`);
      return candidate
        ? -candidate.weight
        : DISALLOWED_ASSIGNMENT_COST;
    })
  );

  const u = new Array(rowCount + 1).fill(0);
  const v = new Array(columnCount + 1).fill(0);
  const p = new Array(columnCount + 1).fill(0);
  const way = new Array(columnCount + 1).fill(0);

  for (let row = 1; row <= rowCount; row += 1) {
    p[0] = row;
    let column0 = 0;
    const minValue = new Array(columnCount + 1).fill(Infinity);
    const used = new Array(columnCount + 1).fill(false);
    do {
      used[column0] = true;
      const row0 = p[column0];
      let delta = Infinity;
      let column1 = 0;
      for (let column = 1; column <= columnCount; column += 1) {
        if (used[column]) {
          continue;
        }
        const current =
          costs[row0 - 1][column - 1] -
          u[row0] -
          v[column];
        if (current < minValue[column]) {
          minValue[column] = current;
          way[column] = column0;
        }
        if (minValue[column] < delta) {
          delta = minValue[column];
          column1 = column;
        }
      }
      for (let column = 0; column <= columnCount; column += 1) {
        if (used[column]) {
          u[p[column]] += delta;
          v[column] -= delta;
        } else {
          minValue[column] -= delta;
        }
      }
      column0 = column1;
    } while (p[column0] !== 0);

    do {
      const column1 = way[column0];
      p[column0] = p[column1];
      column0 = column1;
    } while (column0 !== 0);
  }

  const selected = [];
  for (let column = 1; column <= networks.length; column += 1) {
    const row = p[column] - 1;
    if (row < 0) {
      continue;
    }
    const candidate = candidatesByCell.get(
      `${row}:${column - 1}`
    );
    if (candidate) {
      selected.push(candidate);
    }
  }
  return {
    selected,
    objective: selected.reduce(
      (sum, candidate) => sum + candidate.weight,
      0
    )
  };
}

function uniqueOptimalRelations(component) {
  if (
    component.pageIds.length > EXACT_AMBIGUITY_CHECK_LIMIT ||
    component.networkIds.length > EXACT_AMBIGUITY_CHECK_LIMIT
  ) {
    const pageQualityCounts = new Map();
    const networkQualityCounts = new Map();
    for (const candidate of component.candidates) {
      const pageKey =
        `${candidate.pageEventId}\u0000${candidate.qualityWeight}`;
      const networkKey =
        `${candidate.networkEventId}\u0000${candidate.qualityWeight}`;
      pageQualityCounts.set(
        pageKey,
        (pageQualityCounts.get(pageKey) || 0) + 1
      );
      networkQualityCounts.set(
        networkKey,
        (networkQualityCounts.get(networkKey) || 0) + 1
      );
    }
    const uniqueQualityCandidates = component.candidates.filter(
      (candidate) =>
        pageQualityCounts.get(
          `${candidate.pageEventId}\u0000${candidate.qualityWeight}`
        ) === 1 &&
        networkQualityCounts.get(
          `${candidate.networkEventId}\u0000${candidate.qualityWeight}`
        ) === 1
    );
    return candidateComponents(uniqueQualityCandidates)
      .flatMap((uniqueComponent) => {
        if (
          uniqueComponent.pageIds.length <= EXACT_AMBIGUITY_CHECK_LIMIT &&
          uniqueComponent.networkIds.length <= EXACT_AMBIGUITY_CHECK_LIMIT
        ) {
          return uniqueOptimalRelations(uniqueComponent);
        }
        return [];
      });
  }

  const solution = solveAssignment(component);
  if (solution.selected.length === 0) {
    return [];
  }
  return solution.selected.filter((candidate) => {
    const alternative = solveAssignment(component, candidate.id);
    return alternative.objective !== solution.objective;
  });
}

function publicRelation(candidate) {
  const {
    weight: _weight,
    qualityWeight: _qualityWeight,
    ...relation
  } = candidate;
  return relation;
}

export function correlatePageInputsToNetwork(events, {
  maxDelayMs = DEFAULT_MAX_DELAY_MS
} = {}) {
  const pageEvents = events.filter(eligiblePageEvent);
  const networkEvents = events
    .filter(eligibleNetworkEvent)
    .filter((event) => Number.isFinite(Number(event.timestamp)))
    .sort((left, right) =>
      Number(left.timestamp) - Number(right.timestamp) ||
      left.id.localeCompare(right.id)
    );
  const candidates = [];

  for (const pageEvent of pageEvents) {
    for (
      const networkEvent of networkEventsInWindow(
        pageEvent,
        networkEvents,
        maxDelayMs
      )
    ) {
      const candidate = createCandidate(
        pageEvent,
        networkEvent,
        maxDelayMs
      );
      if (candidate) {
        candidates.push(candidate);
      }
    }
  }

  return candidateComponents(candidates)
    .flatMap(uniqueOptimalRelations)
    .sort((left, right) =>
      left.deltaMs - right.deltaMs ||
      left.pageEventId.localeCompare(right.pageEventId) ||
      left.networkEventId.localeCompare(right.networkEventId)
    )
    .map(publicRelation);
}
