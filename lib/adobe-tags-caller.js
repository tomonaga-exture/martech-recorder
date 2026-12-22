// Frame evidence crosses from the page to the extension. Accept only public
// CDN distribution identifiers, never an arbitrary URL, query, stack or label.
// Keep the pathname contract identical to the standalone MAIN-world hook.
const origin = "https://assets.adobedtm.com";
const publicPath = /^\/(?:[0-9a-f]{12,64}\/){1,4}(?:launch-[a-f0-9]{8,64}(?:-(?:staging|development))?|satelliteLib-[a-f0-9]{16,64}(?:-(?:staging|development))?|RC[a-f0-9]{32}-source)(?:\.min)?\.js$/;
const isKey = key => typeof key === "string" && key.length <= 384 && publicPath.test(key);

export function adobeCallerAssetKeyFromUrl(url) {
  if (typeof url !== "string" || !url.startsWith(origin + "/")) return "";
  const key = url.slice(origin.length);
  return isKey(key) ? key : "";
}

export function normalizeAdobeCallerKeys(keys) {
  if (!Array.isArray(keys) || keys.length > 8) return [];
  return [...new Set(keys.filter(isKey))];
}

// Separate from the general asset classification. E.g., merely recognizing
// the URL as a Tags/DTM candidate is not enough to corroborate a caller.
export function verifiedAdobeCallerAssetKey(url, source, provenance) {
  if (provenance !== "adobe-tags-container" && provenance !== "adobe-tags-rule-custom-code") return "";
  const key = adobeCallerAssetKeyFromUrl(url);
  if (!key || typeof source !== "string" || !source || /^\s*</.test(source)) return "";
  const name = key.slice(key.lastIndexOf("/") + 1);
  if (provenance === "adobe-tags-container") {
    if (name.startsWith("RC")) return "";
    return /(?:\bwindow\.)?_satellite\.container\s*=|\bturbineVersion["']?\s*:\s*["']\d+\.\d+/.test(source) ? key : "";
  }
  if (!name.startsWith("RC")) return "";
  // A matching registration is evidence for *this* component, not just any
  // reference to a different RC in the same file.
  for (const match of source.matchAll(/\b_satellite\.__registerScript\s*\(\s*(["'])([^"'\s]{1,512})\1\s*,/g)) {
    if (match[2] === name || match[2] === key || match[2] === url) return key;
  }
  return "";
}

const usablePage = id => Number.isSafeInteger(id) && id >= 0;
const frameOrUnknown = event => Number.isSafeInteger(event.context?.frameId) && event.context.frameId >= 0
  ? event.context.frameId : null;

// One pass per recorder recalculation. A frame's stack identifies a script
// URL, *not* a particular GET. Use HTTP only to authenticate the type/content
// of that URL; if a copy has unknown contents, fail closed. No time joins.
export function buildAdobeCallerIndex(events) {
  const index = new Map();
  for (const e of events || []) {
    if (e?.stage !== "network" || !usablePage(e.capturePageId) || e.request?.method !== "GET") continue;
    // Only successful, complete GETs are evidence of a script body. In
    // particular a 304 has no new representation; never count it as proof.
    const status = e.request.status;
    if (!(status >= 200 && status < 300) || [204, 205, 206].includes(status)) continue;
    const key = adobeCallerAssetKeyFromUrl(e.request.url);
    if (!key) continue;
    const verified = !e.request.networkError && e.platform === "adobe_data_collection" &&
      e.context?.adobeCallerAssetKey === key &&
      !/^(?:text\/html|application\/(?:json|xhtml\+xml)|(?:image|audio|video)\/)/i.test(e.request.mimeType || "");
    const page = index.get(e.capturePageId) || new Map();
    index.set(e.capturePageId, page);
    const frames = page.get(key) || new Map();
    page.set(key, frames);
    const frame = frameOrUnknown(e);
    frames.set(frame, (frames.get(frame) || 0) | (verified ? 1 : 2));
  }
  return index;
}

export function resolveAdobeCaller(event, index) {
  if (event?.stage !== "page" || event.context?.historical === true || !usablePage(event.capturePageId)) return [];
  return resolveAdobeCallerKeys(event.context?.adobeCallerKeys, event.capturePageId, index, frameOrUnknown(event));
}

// Shared verification for a page-input stack and a physical HTTP initiator
// stack. The latter generally has no frame identity in the DevTools HAR.
export function resolveAdobeCallerKeys(keys, capturePageId, index, frame = null) {
  if (!usablePage(capturePageId)) return [];
  const page = index?.get(capturePageId);
  if (!page) return [];
  const found = [];
  for (const key of normalizeAdobeCallerKeys(keys)) {
    let evidence = 0;
    for (const [resourceFrame, flags] of page.get(key) || []) {
      if (resourceFrame === null || frame === null || resourceFrame === frame) evidence |= flags;
    }
    if (evidence !== 1) continue;
    const componentId = /\/(RC[a-f0-9]{32})-source/.exec(key)?.[1];
    if (found.some(item => item.componentId === componentId)) continue;
    found.push(componentId ? { kind: "rule", componentId } : { kind: "container" });
  }
  return found;
}
