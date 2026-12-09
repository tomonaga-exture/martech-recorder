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

function googleHttp(event) {
  const rule = event.context?.detection?.ruleId;
  const { query = {}, body } = event.payload || {};
  if (!["GET", "POST"].includes(event.request?.method) || event.context?.simulated) return null;
  if (rule === "google.floodlight-activity") {
    const unknown = () => row("hit", "floodlight-activity", "", true);
    // Read raw semicolon-delimited path from the verified activity URL:
    // context.path is lowercase and the group/activity are case-sensitive.
    let params;
    try {
      const fields = new URL(event.request.url).pathname.split(";").slice(1);
      params = new URLSearchParams(fields.map(field => {
        const split = field.indexOf("=");
        return split === -1 ? [field, ""] : [field.slice(0, split), field.slice(split + 1)];
      }));
    } catch { return unknown(); }
    if (!["src", "type", "cat"].every(key => params.getAll(key).length === 1)) return unknown();
    const [id, group, activity] = ["src", "type", "cat"].map(key => params.get(key));
    return /^\d+$/.test(id) && /^[A-Za-z0-9_-]+$/.test(group) && /^[A-Za-z0-9_-]+$/.test(activity)
      ? row("hit", "floodlight-activity", `DC-${id}/${group}/${activity}`) : unknown();
  }
  if (!["google.ga4-collect", "google.ads-ga4-collect", "google.ads-pagead-conversion"].includes(rule)) return null;
  // Do not pick just one name out of an unparsed batch, an array, or an
  // unspecified body format. Do not use normalization's fallback event names.
  const knownGa = rule === "google.ga4-collect" && typeof query.tid === "string" && ga.test(query.tid) ? query.tid : "";
  const unknownHit = (name = "") => row("hit", name, knownGa, true);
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
