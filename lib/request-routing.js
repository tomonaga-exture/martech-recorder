// Presentation evidence for browser -> collection-server requests.
// Route labels do not change the request's media classification.
const OFFICIAL_GOOGLE_HOSTS = [
  "google-analytics.com", "googletagmanager.com", "googleadservices.com",
  "doubleclick.net", "googlesyndication.com", "google.com"
];
const ROUTING_KEYS = ["server_container_url", "transport_url"];
const MEASUREMENT_ID = /^(?:G|GT|AW|DC)-[a-z0-9_-]+$/i;
const GA4_ID = /^(?:G|GT)-/i;
const COLLECTION_PATH = /\/(?:g\/|mp\/)?collect\/?$/i;

function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function googleHost(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  return OFFICIAL_GOOGLE_HOSTS.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

function httpUrl(value) {
  try {
    const url = new URL(value);
    return ["https:", "http:"].includes(url.protocol) && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
}

function endpointBase(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const url = httpUrl(value.trim());
  if (!url || googleHost(url.hostname) || url.search || url.hash) return null;
  return { origin: url.origin, path: url.pathname.replace(/\/+$/, "") };
}

function matchesBase(url, base) {
  return Boolean(base && url.origin === base.origin && (
    !base.path || url.pathname === base.path || url.pathname.startsWith(`${base.path}/`)
  ));
}

function captureScope(value) {
  // Unknown legacy captures can match each other, never a newer known page.
  return value === undefined ? "legacy" : `${typeof value}:${String(value)}`;
}

function topFrame(value) {
  return [value, value?.context, value?.request].every(item =>
    item?.isTopFrame !== false && (item?.frameId ?? 0) === 0);
}

function documentId(value) {
  return value?.documentSessionId || value?.context?.documentSessionId || value?.request?.documentSessionId || "";
}

function parsedBody(value) {
  if (record(value) && typeof value._raw === "string") return parsedBody(value._raw);
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value);
  } catch {
    if (/[\r\n]/.test(value)) return value.split(/\r\n?|\n/).filter(line => line.trim()).map(parsedBody);
    const fields = Object.create(null);
    for (const [key, child] of new URLSearchParams(value)) {
      fields[key] = Object.hasOwn(fields, key) ? [...[].concat(fields[key]), child] : child;
    }
    return fields;
  }
}

function collectionInfo(request, url) {
  if (!COLLECTION_PATH.test(url.pathname)) return null;
  const ids = new Set();
  let conflict = false;
  const add = (value) => {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (typeof item === "string" && MEASUREMENT_ID.test(item)) ids.add(item);
      else if (item !== undefined) conflict = true;
    }
  };
  for (const key of ["tid", "measurement_id"]) {
    url.searchParams.getAll(key).forEach(add);
  }
  const body = parsedBody(request.rawBody ?? request.body);
  const rows = Array.isArray(body) ? body : [body];
  for (const row of rows) {
    for (const part of [row, row?.request, row?.query]) {
      if (record(part)) {
        add(part.tid);
        add(part.measurement_id);
      }
    }
  }
  const events = Array.isArray(request.events) ? request.events : [];
  events.forEach((event) => add(event.destinationId));
  const platforms = new Set([request.family?.platform, request.platform, ...events.map((event) => event.platform)].filter(Boolean));
  const isGa4 = platforms.has("ga4") || (
    !platforms.size && ids.size > 0 && [...ids].every((id) => GA4_ID.test(id))
  );
  if (!isGa4 && !ids.size && !["google_ads", "floodlight"].some((platform) => platforms.has(platform))) return null;
  // A global setting cannot resolve contradictory row and Query IDs.
  if (ids.size > 1 && (rows.length > 1 || rows.some(row =>
    [row, row?.request, row?.query].some(part => part?.tid !== undefined || part?.measurement_id !== undefined)))) conflict = true;
  return { ids: [...ids], isGa4, conflict };
}

function routingCommand(event) {
  if (event?.stage !== "page" || event.context?.historical || event.context?.pageInputCall?.historical) return null;
  const call = event.context?.pageInputCall;
  const args = call?.callee === "gtag" && Array.isArray(call.arguments) ? call.arguments : null;
  let destination = "";
  let parameters;
  if (args?.[0] === "config") {
    destination = typeof args[1] === "string" ? args[1] : "";
    parameters = args[2];
    if (!MEASUREMENT_ID.test(destination)) return null;
  } else if (args?.[0] === "set") {
    parameters = record(args[1]) ? args[1] : typeof args[1] === "string" ? { [args[1]]: args[2] } : null;
  } else if (event.payload?.command === "config" && ["ga4", "google_ads", "floodlight", "gtm"].includes(event.platform)) {
    destination = event.payload.destination_id;
    parameters = event.payload.parameters;
    if (typeof destination !== "string" || !MEASUREMENT_ID.test(destination)) return null;
  }
  if (!record(parameters)) return null;
  // A truncated replacement can invalidate an earlier URL, not prove a new one.
  const changes = Object.fromEntries(ROUTING_KEYS.filter((key) => Object.hasOwn(parameters, key))
    .map((key) => [key, event.context?.captureTruncation?.truncated ? null : endpointBase(parameters[key])]));
  const timestamp = Number(event.timestamp);
  if (!Object.keys(changes).length || !Number.isFinite(timestamp)) return null;
  return { destination, changes, timestamp };
}

function matchingSetting(state, info, url, key) {
  // A destination-specific empty value overrides the global setting too.
  const applicable = info.ids.length ? info.ids : [""];
  return applicable.every((id) => {
    const own = state.destinations.get(id);
    const base = own && Object.hasOwn(own, key) ? own[key] : state.global[key];
    return matchesBase(url, base);
  });
}

export function buildRequestRoutes({ capturedRequests = [], pageEvents = [], browserTraceLinks = [], runtimeSettings = [] } = {}) {
  const routes = new Map();
  // HAR usually omits the initiating document. Never promote a route
  // using a subframe or one of several possible top-level documents.
  const documents = new Map();
  const observeDocument = value => {
    const scope = captureScope(value.capturePageId);
    if (!documents.has(scope)) documents.set(scope, new Set());
    documents.get(scope).add(documentId(value));
  };
  const runtimeByRequest = new Map();
  for (const setting of runtimeSettings) {
    if (!topFrame(setting)) continue;
    if (documentId(setting)) observeDocument(setting);
    for (const id of setting.requestGroupIds || []) {
      if (!runtimeByRequest.has(id)) runtimeByRequest.set(id, []);
      runtimeByRequest.get(id).push(setting);
    }
  }
  const confirmed = new Set(browserTraceLinks.filter((link) => link.relationType === "sgtm-inbound-http").map((link) => link.requestGroupId));
  const commandsByScope = new Map();
  for (const event of pageEvents) {
    if (event?.stage !== "page" || !topFrame(event)) continue;
    const command = routingCommand(event);
    if (documentId(event) || command) observeDocument(event);
    if (!command) continue;
    const scope = captureScope(event.capturePageId);
    if (!commandsByScope.has(scope)) commandsByScope.set(scope, []);
    commandsByScope.get(scope).push(command);
  }
  const requestsByScope = new Map();
  for (const request of capturedRequests) {
    if (!request?.id || request.stage === "page") continue;
    const scope = captureScope(request.capturePageId);
    if (!requestsByScope.has(scope)) requestsByScope.set(scope, []);
    requestsByScope.get(scope).push(request);
  }
  for (const [scope, requests] of requestsByScope) {
    const commands = (commandsByScope.get(scope) || []).sort((left, right) => left.timestamp - right.timestamp);
    const state = { global: {}, destinations: new Map() };
    const lastCommandAt = new Map();
    let commandIndex = 0;
    for (const request of [...requests].sort((left, right) => (Number(left.timestamp) || 0) - (Number(right.timestamp) || 0))) {
      const timestamp = Number.isFinite(request.timestamp) ? request.timestamp : NaN;
      if (Number.isFinite(timestamp)) {
        while (commandIndex < commands.length && commands[commandIndex].timestamp <= timestamp) {
          const command = commands[commandIndex++];
          lastCommandAt.set(command.destination, command.timestamp);
          if (command.destination) {
            state.destinations.set(command.destination, { ...state.destinations.get(command.destination), ...command.changes });
          } else {
            Object.assign(state.global, command.changes);
          }
        }
      }
      const url = httpUrl(request.request?.url);
      if (!url || googleHost(url.hostname) || !["GET", "POST"].includes(request.request?.method)) continue;
      if (confirmed.has(request.id) && !request.destinationConflict) {
        routes.set(request.id, { label: "sGTM", confidence: "confirmed", evidence: "sGTM Previewの受信HTTPと、このブラウザRequestが一意に一致しています。" });
        continue;
      }
      const info = collectionInfo(request, url);
      if (!info) continue;
      const docs = documents.get(scope);
      const knownDoc = documentId(request);
      const settings = (runtimeByRequest.get(request.id) || []).filter(setting =>
        captureScope(setting.capturePageId) === scope && (!knownDoc || knownDoc === documentId(setting)));
      const runtimeMatches = setting => info.ids.length === 1 && info.ids[0] === setting.destinationId &&
        matchesBase(url, endpointBase(setting.settings?.server_container_url));
      const priorServerSetting = Object.hasOwn(state.global, "server_container_url") ||
        info.ids.some(id => Object.hasOwn(state.destinations.get(id) || {}, "server_container_url"));
      // A same-millisecond configuration might have followed this request.
      const simultaneous = lastCommandAt.get("") === timestamp || info.ids.some(id => lastCommandAt.get(id) === timestamp);
      const safe = !simultaneous && topFrame(request) && (!docs || docs.size === 1 && (!knownDoc || docs.has(knownDoc))) &&
        !settings.some(setting => Object.hasOwn(setting.settings || {}, "server_container_url") && !runtimeMatches(setting)) &&
        (request.capturePageId === undefined || Number.isSafeInteger(request.capturePageId) && request.capturePageId >= 0) &&
        !info.conflict && !request.destinationConflict && !request.pendingHar && !request.unpairedHar &&
        !request.requestBodyIncomplete && !request.parseFailed;
      if (safe && Number.isFinite(timestamp) && matchingSetting(state, info, url, "server_container_url")) {
        routes.set(request.id, { label: "sGTM", confidence: "configured", evidence: "同じページで先に観測したserver_container_urlの設定先と一致しています。サーバーでの受理は未確認です。" });
      } else if (safe && !priorServerSetting && settings.length && settings.every(runtimeMatches) && Number.isFinite(timestamp)) {
        // The panel shares probe results across requests. An association
        // alone says nothing about when the tag supplied the value.
        if (settings.some(setting => Number.isFinite(setting.observedAt) && setting.observedAt > timestamp)) {
          routes.set(request.id, { label: "sGTM", confidence: "configured", evidence: "通信開始後にGoogleタグから取得した実行時設定server_container_urlと通信先が一致しています。送信時の設定やサーバーでの受理は未確認です。" });
        } else if (info.isGa4) {
          const reason = settings.every(setting => Number.isFinite(setting.observedAt) && setting.observedAt < timestamp)
            ? "通信開始前に取得したキャッシュ値です" : "通信開始と設定取得の前後関係は不明です";
          routes.set(request.id, { label: "sGTM候補", confidence: "candidate", evidence: `Googleタグの実行時設定server_container_urlと通信先が一致しています。${reason}。送信時の設定は未確認です。` });
        }
      } else if (safe && Number.isFinite(timestamp) && matchingSetting(state, info, url, "transport_url")) {
        routes.set(request.id, { label: "sGTM候補", confidence: "candidate", evidence: "同じページで観測したtransport_urlの設定先と一致しています。sGTM以外の転送先である可能性もあります。" });
      } else if (info.isGa4) {
        routes.set(request.id, { label: "sGTM候補", confidence: "candidate", evidence: "Google以外の送信先へGA4形式で送っています。sGTMのほか、独自proxy等の場合もあります。" });
      }
    }
  }
  return routes;
}
