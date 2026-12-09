// In-memory correlation only. Never put the keys (or raw hit IDs) into a card.
export function assuranceStableHash(value) {
  let hashA = 0x811c9dc5;
  let hashB = 0x9e3779b9;
  const text = String(value || "");
  for (let index = 0; index < text.length; index += 1) {
    const character = text.charCodeAt(index);
    hashA = Math.imul(hashA ^ character, 0x01000193);
    hashB = Math.imul(hashB ^ character, 0x85ebca6b);
  }
  return (
    (hashA >>> 0).toString(16).padStart(8, "0") +
    (hashB >>> 0).toString(16).padStart(8, "0")
  );
}

const TRACE_STAGES = new Set(["analytics.mapping", "analytics.hit", "mapping", "hit", "upstream-mapping", "upstream-hit"]);
const POST_STAGES = new Set(["analytics.postprocesseddata", "postprocessed", "post-processed-hit"]);
const MAX_U64 = (1n << 64n) - 1n;
const MASK = /\[(?:REDACTED|PRESENT|MASKED)(?::|\])/i;
export function analyticsSuiteCorrelationKey(suite) {
  return typeof suite === "string" && suite && !MASK.test(suite)
    ? assuranceStableHash(`suite:${suite}`) : "";
}

const IDS = [
  ["primary", ["primaryHitId", "primary_hitid"], ["primaryHitIdHigh", "primary_hitid_high"], ["primaryHitIdLow", "primary_hitid_low"]],
  ["hit", ["hitId", "hitid"], ["hitIdHigh", "hitid_high"], ["hitIdLow", "hitid_low"]]
];

function decimalPart(value) {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) return null;
    value = String(value);
  }
  if (typeof value !== "string" || value.length > 20 || value.trim() !== value || !/^\d{1,20}$/.test(value)) return null;
  const n = BigInt(value);
  return n <= MAX_U64 ? n : null;
}

const supplied = (value) => value != null && value !== "";

export function analyticsHitIdentity(payload, stage) {
  const trace = TRACE_STAGES.has(stage);
  const post = POST_STAGES.has(stage);
  const keys = new Set();
  let unsafe = false;
  const add = (kind, text) => keys.add(`${kind}:${assuranceStableHash(`${kind}:${text}`)}`);
  for (const [kind, joinedNames, highNames, lowNames] of IDS) {
    const values = new Set();
    const opaque = new Set();
    for (const [path, source] of [["attributes", payload?.attributes], ["fields", payload?.context?.fields], ["root", payload]]) {
      if (!source || typeof source !== "object") continue;
      for (const key of joinedNames) {
        const value = source[key];
        if (!supplied(value)) continue;
        if (typeof value !== "string" || value.length > 512 || value.trim() !== value || MASK.test(value)) { unsafe = true; continue; }
        // Select the radix by the *provenance*, never by the presence of A–F.
        // A 16-digit all-numeric trace half is still hexadecimal.
        if (trace && path === "attributes" && /^[\da-f]{16}-[\da-f]{16}$/i.test(value)) {
          const [hi, lo] = value.split("-").map((half) => BigInt("0x" + half));
          values.add(`${hi}:${lo}`);
        } else if (post && path === "root" && /^\d{1,20}-\d{1,20}$/.test(value)) {
          const [hi, lo] = value.split("-").map(decimalPart);
          if (hi === null || lo === null) unsafe = true;
          else values.add(`${hi}:${lo}`);
        } else if (/^(?:0x)?[\da-f]+-(?:0x)?[\da-f]+$/i.test(value) ||
            // One complete-looking word plus a missing or damaged word.
            /^[\da-f]{16,}-|-[\da-f]{16,}$/i.test(value) || /^[\d-]+$/.test(value) ||
            !/^[a-z\d_][a-z\d_.:-]*$/i.test(value)) {
          // Pair-like but malformed or in an unknown field/representation.
          unsafe = true;
        } else {
          // Legacy opaque strings (such as a UUID) can only match verbatim.
          opaque.add(value);
        }
      }
      const highs = highNames.map((key) => source[key]).filter(supplied);
      const lows = lowNames.map((key) => source[key]).filter(supplied);
      if (highs.length || lows.length) {
        if (!((trace && path === "fields") || (post && path === "root")) ||
            !highs.length || !lows.length) { unsafe = true; continue; }
        for (const high of highs) for (const low of lows) {
          const hi = decimalPart(high), lo = decimalPart(low);
          if (hi === null || lo === null) unsafe = true;
          else values.add(`${hi}:${lo}`);
        }
      }
    }
    if (values.size + opaque.size > 1) unsafe = true;
    for (const value of values) add(`${kind}-u64`, value);
    for (const value of opaque) add(kind, value);
  }
  if (unsafe) return { keys: [], unsafe: true };
  const queries = payload?.context?.mappedQueryParams;
  if (queries && typeof queries === "object") {
    for (const query of Object.values(queries)) {
      const id = query?.["c.a.x._id"];
      if (typeof id === "string" && id && id.length <= 512 && !MASK.test(id)) add("xdm", id);
    }
  }
  return { keys: [...keys].sort(), unsafe: false };
}
