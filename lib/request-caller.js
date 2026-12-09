import { adobeCallerAssetKeyFromUrl, resolveAdobeCallerKeys } from "./adobe-tags-caller.js";
import { normalizeGtmCallerIds } from "./gtm-caller.js";

const googleFile = /^https:\/\/(?:www\.)?googletagmanager\.com\/gtm\.js\?([^#\s\\]+)$/;

// This is the initiated request's own Chrome HAR extension, not the HTTP
// URL, a page command, or a list of scripts installed on the same page.
// Include async parents only if Chrome supplied their actual stack frames.
// Neither a top frame nor an ancestor is proof of GTM tag/rule ownership.
export function extractRequestCallerEvidence(entry) {
  try {
    const initiator = entry?._initiator;
    if (initiator?.type !== "script" || !initiator.stack) return null;
    const ids = new Set(), keys = new Set(), visited = new Set();
    let framesRead = 0;
    for (let stack = initiator.stack; stack; stack = stack.parent) {
      if (visited.has(stack) || visited.size >= 8 || !Array.isArray(stack.callFrames)) return null;
      visited.add(stack);
      framesRead += stack.callFrames.length;
      if (framesRead > 128) return null;
      for (const frame of stack.callFrames) {
        const url = frame?.url;
        if (typeof url !== "string" || url.length > 4096) continue;
        const query = googleFile.exec(url)?.[1];
        if (query && query.length <= 2048) {
          const values = new URLSearchParams(query).getAll("id");
          if (values.length === 1 && /^GTM-[A-Z0-9]{1,32}$/.test(values[0])) ids.add(values[0]);
        } else {
          const key = adobeCallerAssetKeyFromUrl(url);
          if (key) keys.add(key);
        }
      }
    }
    const gtmIds = ids.size <= 8 ? [...ids] : [];
    const adobeKeys = keys.size <= 8 ? [...keys] : [];
    return gtmIds.length || adobeKeys.length ? { gtmIds, adobeKeys } : null;
  } catch {
    // Optional DevTools metadata must never interrupt ordinary HTTP capture.
    return null;
  }
}

// On replay, absence of metadata adds no evidence. If two nonempty records
// disagree, keep only common evidence, never a union of possible sources.
export function reconcileRequestCaller(previous, observed) {
  if (!previous || !observed) return previous || observed || null;
  const gtmIds = previous.gtmIds.filter(id => observed.gtmIds.includes(id));
  const adobeKeys = previous.adobeKeys.filter(key => observed.adobeKeys.includes(key));
  return gtmIds.length === previous.gtmIds.length && adobeKeys.length === previous.adobeKeys.length
    ? previous : { gtmIds, adobeKeys };
}

// Never pass raw stack frames, URLs, or unverified CDN paths to the view.
export function resolveRequestCallerEvidence(evidence, capturePageId, adobeIndex) {
  return {
    gtmIds: normalizeGtmCallerIds(evidence?.gtmIds),
    adobeSources: resolveAdobeCallerKeys(evidence?.adobeKeys, capturePageId, adobeIndex)
  };
}
