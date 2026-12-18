// Presentation evidence only. A useSoleInit command does NOT carry a Pixel ID:
// the caller must verify one earlier init in the very same queue, as well as
// rejecting competing destinations/commands/hits across the unfiltered page.
const eventName = value => typeof value === "string" && value.length <= 256 &&
  value.trim() && !value.startsWith("[") ? value : "";
const pixelId = value => (typeof value === "string" || Number.isSafeInteger(value)) &&
  /^[A-Za-z0-9_-]{1,128}$/.test(String(value)) ? String(value) : "";
const tokName = value => value === "Pageview" ? "PageView" : eventName(value);

// Do not turn repeated, malformed or conflicting wire values into single IDs
// or event names. Empty optional fields are common (notably TikTok event_id).
function single(values, normalize) {
  const valuesSeen = values.filter(value => value != null && value !== "").map(normalize);
  if (valuesSeen.includes("") || new Set(valuesSeen).size > 1) return null;
  return valuesSeen[0] || "";
}
const literal = value => typeof value === "string" && value.length <= 512 &&
  !value.startsWith("[") ? value : "";
const wireValues = (q, b, keys) => keys.flatMap(key => [q?.[key], b?.[key]]);
const desc = (family, action, name, id, extras = {}) => ({ family, action, name, id, ...extras });

function input(e) {
  const family = e.platform, call = e.context?.pageInputCall, args = call?.arguments;
  if (!Array.isArray(args)) return null;
  let id, name, eid, broadcast;
  if (family === "meta" && call.callee === "fbq") {
    const [cmd, arg] = args;
    if (cmd === "init") return desc(family, "init", "", pixelId(arg), pixelId(arg) ? {} : { blocked: true });
    broadcast = cmd === "track" || cmd === "trackCustom";
    if (!broadcast && cmd !== "trackSingle" && cmd !== "trackSingleCustom") return null;
    id = broadcast ? "" : pixelId(arg);
    name = eventName(broadcast ? arg : args[2]);
    eid = single([args[broadcast ? 3 : 4]?.eventID], literal);
  } else if (family === "tiktok" && call.callee?.startsWith("ttq.")) {
    if (call.callee === "ttq.load") return desc(family, "init", "", pixelId(args[0]), pixelId(args[0]) ? {} : { blocked: true });
    if (call.callee !== "ttq.track" && call.callee !== "ttq.page") return null;
    const isPage = call.callee === "ttq.page";
    broadcast = !Object.hasOwn(call, "pixelId");
    id = pixelId(call.pixelId);
    name = isPage ? "PageView" : tokName(args[0]);
    const props = args[isPage ? 0 : 1], opts = args[isPage ? 1 : 2];
    eid = single([opts?.event_id, opts?.eventID, props?.event_id, props?.eventID], literal);
  } else return null;
  if (!name || (!broadcast && !id) || eid === null) return desc(family, "send", name, id, { blocked: true });
  return desc(family, "send", name, id, {
    ...(broadcast ? { useSoleInit: true } : {}), ...(eid ? { discriminator: eid } : {})
  });
}

export function socialHitDescriptor(e) {
  const family = e?.platform;
  if (family !== "meta" && family !== "tiktok") return null;
  if (e.stage === "page") return input(e);
  if (e.stage !== "network" || e.context?.detection?.ruleId !== family + ".event" ||
      !["GET", "POST"].includes(e.request?.method)) return null;
  const q = e.payload?.query, b = e.payload?.body, meta = family === "meta";
  // An explicit no-JS image is not a command candidate. Likewise identifiable
  // automatically-generated events should not be placed as explicit commands.
  if ([q, b].some(part => part?.noscript === "1" || part?.noscript === 1) ||
      (meta && e.eventName === "SubscribedButtonClick") ||
      (!meta && (e.eventName === "LandingPageView" || e.eventName === "EngagedSession" ||
        b?.properties?.trigger_source === "pixel_self"))) return null;
  if (Array.isArray(b) || (b != null && typeof b !== "object") ||
      [q, b].some(part => part && ["events", "data", "batch"].some(k => Array.isArray(part[k])))) {
    return desc(family, "hit", "", "", { blocked: true });
  }
  const name = single(wireValues(q, b, meta ? ["ev"] : ["event"]), meta ? eventName : tokName);
  // TikTok can put only the first ID in code and the full list in codes.
  // A pipe-separated list is not a single pixelId, even when code matches.
  const id = single(meta ? wireValues(q, b, ["id", "pixel_id"]) :
    [...wireValues(q, b, ["pixel_code", "pixel_id", "pixelCode"]), b?.pixel?.code, b?.pixel?.codes,
      b?.context?.pixel?.code, b?.context?.pixel?.codes], pixelId);
  const eid = single(wireValues(q, b, meta ? ["eid"] : ["event_id", "eventID"]), literal);
  if (!name || !id || eid === null || id !== e.destinationId ||
      name !== (meta ? eventName(e.eventName) : tokName(e.eventName))) {
    return desc(family, "hit", name || "", id || "", { blocked: true });
  }
  return desc(family, "hit", name, id, eid ? { discriminator: eid } : {});
}
