// Placement evidence only. A gtag event must actually address a destination.
// Generic dataLayer objects, gtag.js/init and configuration are not sends.
const ga = /^G-[A-Z0-9]+$/;
const ads = /^AW-\d+(?:\/[A-Za-z0-9_-]+)?$/;
const floodlight = /^(DC-\d+\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+)\+(?:standard|unique|per_session|transactions|items_sold)$/;
const row = (action, name, id, blocked = false) => ({
  family: "google", action, name, id, ...(blocked ? { blocked: true } : {})
});

function gtagCommand(event) {
  const call = event.context?.pageInputCall;
  if (event.source !== "dataLayer" || call?.callee !== "gtag" || !Array.isArray(call.arguments)) return null;
  const [op, name, options] = call.arguments;
  if (op === "config" && typeof name === "string" && ga.test(name) && options?.send_page_view !== false) {
    // An automatic page_view is possible: the same hit cannot be attributed
    // uniquely to a separate explicit gtag('event', 'page_view', …).
    return row("send", "page_view", name, true);
  }
  if (op !== "event" || typeof name !== "string" || !name) return null;
  const target = Array.isArray(options?.send_to) && options.send_to.length === 1
    ? options.send_to[0] : options?.send_to;
  if (typeof target === "string") {
    if (ga.test(target) || ads.test(target)) return row("send", name, target);
    // Floodlight HTTP does not carry the gtag event name. Compare the whole
    // advertiser/group/activity tuple, not an advertiser or counting mode alone.
    const activity = floodlight.exec(target);
    if (activity) return row("send", "floodlight-activity", activity[1]);
  }
  // A bare event or a destination group might also address Floodlight, whose
  // HTTP event name is not comparable to the command name. Such an event must
  // veto the inferred activity too. A known GA/AW-only multicast need only
  // veto its own event name.
  const targets = (Array.isArray(target) ? target : [target])
    .flatMap(t => typeof t === "string" ? t.split(",").map(v => v.trim()) : [""]);
  const gaOrAdsOnly = targets.length > 0 && targets.every(t => ga.test(t) || ads.test(t));
  return row("send", gaOrAdsOnly ? name : "", "", true);
}

// Read the original path: context.path is lowercase, but activity and
// order IDs are case-sensitive. Split before decoding escaped semicolons.
function activityFields(event) {
  try {
    const params = new URLSearchParams();
    for (const field of new URL(event.request.url).pathname.split(";").slice(1)) {
      const split = field.indexOf("=");
      if (split === -1) continue;
      const key = decodeURIComponent(field.slice(0, split));
      if (!["src", "type", "cat", "ord", "cost", "qty"].includes(key)) continue;
      if (params.has(key)) return null;
      params.set(key, decodeURIComponent(field.slice(split + 1)));
    }
    return Object.fromEntries(params);
  } catch { return null; }
}

export function activitySalesFields(input, hit) {
  const target = input.context.pageInputCall.arguments[2]?.send_to;
  const path = activityFields(hit);
  if (!path) return null;
  // ord is not a transaction ID on a standard counter.
  const sale = /\+(?:transactions|items_sold)$/.test(Array.isArray(target) ? target[0] : target);
  return {
    ...(sale ? { transaction_id: path.ord } : {}),
    value: path.cost,
    quantity: path.qty
  };
}

function googleHttp(event) {
  const rule = event.context?.detection?.ruleId;
  const { query = {}, body } = event.payload || {};
  if (!["GET", "POST"].includes(event.request?.method) || event.context?.simulated) return null;
  if (rule === "google.floodlight-activity") {
    const unknown = () => row("hit", "floodlight-activity", "", true);
    if ([query, body].some(obj => obj && ["src", "type", "cat", "ord", "cost", "qty"].some(key => Object.hasOwn(obj, key)))) return unknown();
    const { src: id, type: group, cat: activity } = activityFields(event) || {};
    if (!id || !group || !activity) return unknown();
    return /^\d+$/.test(id) && /^[A-Za-z0-9_-]+$/.test(group) && /^[A-Za-z0-9_-]+$/.test(activity)
      ? row("hit", "floodlight-activity", `DC-${id}/${group}/${activity}`) : unknown();
  }
  if (!["google.ga4-collect", "google.ads-ga4-collect", "google.ads-pagead-conversion"].includes(rule)) return null;
  // Parsed Measurement Protocol events keep their query in the envelope,
  // not the individual event. Never link an MP POST to a gtag command.
  // A verified measurement_id can limit its veto to the affected stream.
  if (/\/mp\/collect\/?$/i.test(event.context.path)) {
    const measurementId = event.payload?.requestContext?.query?.measurement_id ?? query.measurement_id;
    const scoped = rule === "google.ga4-collect" && !event.context.destinationConflict &&
      !event.context.captureTruncation?.truncated && typeof measurementId === "string" &&
      ga.test(measurementId) && measurementId === event.destinationId;
    // Also block malformed/empty MP bodies and GETs with an en parameter.
    return row("hit", "", scoped ? measurementId : "", true);
  }
  // Do not pick just one name out of an unparsed batch, an array, or an
  // unspecified body format. Do not use normalization's fallback event names.
  const knownGa = rule === "google.ga4-collect" && typeof query.tid === "string" && ga.test(query.tid) ? query.tid : "";
  const unknownHit = (name = "") => row("hit", name, knownGa, true);
  // Parsing a multi-event body does not establish a per-command match.
  if (event.context?.requestEventCount > 1) return unknownHit();
  if (body != null && (typeof body !== "object" || Array.isArray(body) ||
      Object.hasOwn(body, "_raw") || Object.values(body).some(v => typeof v !== "string" || /[\r\n]/.test(v)))) return unknownHit();
  const read = (...keys) => {
    const values = [query, body].flatMap(obj => keys.flatMap(k => obj && Object.hasOwn(obj, k) ? [obj[k]] : []));
    return values.length === 1 && typeof values[0] === "string" && !/[\r\n]/.test(values[0]) ? values[0] : "";
  };
  const name = rule === "google.ads-pagead-conversion" ? read("en", "event", "event_name") : read("en", "event_name");
  if (rule === "google.ads-pagead-conversion") {
    const id = /^\/pagead\/(?:1p-)?conversion\/(\d+)\/?$/.exec(event.context?.path || "")?.[1];
    if (!id) return null; // view-through (not the explicit conversion send)
    if ([query, body].some(obj => obj && (Object.hasOwn(obj, "tid") || Object.hasOwn(obj, "measurement_id"))) &&
        read("tid", "measurement_id") !== `AW-${id}`) return unknownHit(name);
    const label = read("label");
    if (!/^[A-Za-z0-9_-]+$/.test(label)) return unknownHit(name);
    if (!name || name !== event.eventName) return row("hit", "", `AW-${id}/${label}`, true);
    return row("hit", name, `AW-${id}/${label}`);
  }
  const id = read("tid", "measurement_id");
  if (id !== event.destinationId || !id) return row("hit", name, "", true);
  if (!name || name !== event.eventName) return unknownHit();
  if (rule === "google.ga4-collect" && ga.test(id)) return row("hit", name, id);
  if (rule === "google.ads-ga4-collect" && /^AW-\d+$/.test(id)) {
    const label = read("label");
    if ([query, body].some(obj => obj && Object.hasOwn(obj, "label")) && !/^[A-Za-z0-9_-]+$/.test(label)) return unknownHit(name);
    return row("hit", name, label ? `${id}/${label}` : id);
  }
  return unknownHit(name);
}

export function googleAdobeHitDescriptor(event) {
  // Web SDK sendEvent is observed live via onBeforeCommand, not recovered
  // from a historical SDK queue. Preserve its timestamp and explicit links;
  // an adobeDataLayer.push is not a substitute for a sendEvent observation.
  if (event.stage === "page") return gtagCommand(event);
  if (event.stage === "network") return googleHttp(event);
  return null;
}
