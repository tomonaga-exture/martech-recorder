const PII_KEY_PATTERN = /(?:^|[^a-z])(?:e-?mail|phone|tel|first_?name|last_?name|full_?name|address|postal|zip|external_?id|customer_?id|user_?id)(?:$|[^a-z])/i;
const VISITOR_ID_KEY_PATTERN = /(?:^|[^a-z0-9_])visitor(?:-|_)?id(?:$|[^a-z0-9_])/i;
const ATTRIBUTION_KEY_PATTERN = /^(?:gclid|dclid|gbraid|wbraid|fbclid|_?fbc|_?fbp|ttclid|ttp|yclid|ldtag_cl|_?ly_[cr]|_?yjr_yjad|sa_(?:p|t|ra|cc)|click_?id|msclkid|_gl|_gcl_[a-z0-9_]+)$/i;
const PERSONAL_IDENTIFIER_KEY_PATTERN = /^(?:transaction_?id|order_?id|purchase_?id|event_?id|eid)$/i;
const NESTED_PERSONAL_IDENTIFIER_KEY_PATTERN = /(?:^|[.[\]])(?:transaction_?id|order_?id|purchase_?id|event_?id|eid)(?:$|[\].])/i;
const OBSERVATION_PII_KEY_PATTERN = /^(?:ip|ip_override|uip|auid|(?:client_?)?ip_?address|ip_?v[46]|username|(?:client_?)?user_?agent|client_?id|cid|identity_?map|profile|edge_?profile|(?:before|after)_execution_profile_snapshot|profile_(?:attributes|location)|geo|geo_?(?:city|country|dma|zip)|ecid|mid|mbox_mcgvid|marketing_cloud_visitor_?id|mcvis_?id(?:_?(?:high|low))?|vis_?id(?:_?(?:high|low))?|device_?id|browser_?id|fpid|member_?id|line_?uid|_?ly_su|_?yjsu_yjad|ifa|madid|anon_?id|occupation|since_?last_?visit(?:_?.*)?|disease(?:_?cat)?|tnt_?id|third_?party_?id|session_?id|session_?uuid|targetsessionid|request_?id|request_?event_?id|xaction_?id|xdm_?event_?ids?|forwarded|x_forwarded_for|x_appengine_(?:user_ip|city|citylatlong|country|region|request_log_id)|x_cloud_trace_context|x_tt_(?:logid|trace_host|trace_id|trace_tag)|traceparent|trace_?state|tracestate|uber_?trace_?id|acp_extension_event_unique_identifier|cookies?|set_?cookie|persistent_cookie|c_a_x_id|(?:primary_?)?hit_?id(?:_?(?:high|low))?|(?:sdid|aamid)(?:_?(?:high|low))?)$/i;
const OBSERVATION_PII_PATH_PATTERN = /(?:^|_)(?:(?:x_)?request_?id|request_?event_?id|session_?id|ecid(?:_\d+)?_id|(?:real|cluster_client)_ip|unique_identifier|correlation_?id|tracestate|cookies?|phone_?number|e_?mail_?address|ga_?client_?id|user_?pseudo_?id)$/i;
// Test the raw cookie name: canonicalKeyName would also match the public label "ga".
const GA_COOKIE_KEY_PATTERN = /^(?:(?:epn?|upn?)\.)?_(?:ga(?:_[a-z0-9]{8,12})?|gid)$/i;
const SERVER_USER_PII_KEYS = new Set([
  "em",
  "ph",
  "fn",
  "ln",
  "ct",
  "st",
  "zp",
  "country",
  "ge",
  "db",
  "external_id",
  "fb_login_id",
  "anon_id",
  "madid"
]);
// Try each possible token once, not every suffix of a long response.
// The first word character preserves the local part's word boundary.
const EMAIL_PATTERN = /(?<![A-Z0-9._%+-])[.%+-]*[A-Z0-9_][A-Z0-9._%+-]*@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;
// The preceding value can consume trailing spaces up to a line break.
// Match the last whitespace before a key, even when scanning resumes mid-run.
const EMBEDDED_ASSIGNMENT_PATTERN = /(^\s*|[/?&#,{;]\s*|\s(?=\S))(["']?)([a-z0-9_.-]+)\2(\s*[:=]\s*)/gi;
// Non-letter characters before the first scheme letter are surrounding
// text. Keep them verbatim while passing just the URL to sanitizeUrl.
const EMBEDDED_URL_PATTERN = /(?:(?<![a-z0-9+.-])([0-9+.-]*)[a-z][a-z0-9+.-]*:[\t\r\n ]*[\\/]{0,3}|[\\/]{2})[^\s"'<>]+/gi;
const MAX_REDACTION_FINDINGS = 200;
const MAX_STRUCTURED_SCAN_LENGTH = 1_000_000;
const MAX_URL_NESTING_DEPTH = 32;
// Credentials discarded on Preview import must also be ineligible as HTTP
// matching evidence. Other captured values keep the regular Secret toggle.
export const SGTM_CREDENTIAL_KEY = /^(?:authorization|proxy-authorization|(?:x-)?access[-_]?token|appsecret[-_]?proof|(?:x-)?api[-_]?(?:key|secret)|client[-_]?secret|test[-_]?event[-_]?code|gtm_auth|x[-_]?gtm[-_]?(?:server[-_]?)?preview|x-line-tagaccesstoken|x-tagaccesstoken|x-appengine-api-ticket)$/i;
const SECRET_KEY_EXACT = new Set([
  "authorization",
  "proxy_authorization",
  "authorization_header",
  "proxy_authorization_header",
  "authorization_code",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "id_token_hint",
  "auth_token",
  "bearer_token",
  "session_token",
  "security_token",
  "csrf_token",
  "xsrf_token",
  "jwt_token",
  "oauth_token",
  "subject_token",
  "actor_token",
  "registration_access_token",
  "client_secret",
  "client_assertion",
  "password",
  "passwd",
  "current_password",
  "new_password",
  "old_password",
  "password_confirmation",
  "api_key",
  "api_secret",
  "x_api_key",
  "apikey",
  "write_key",
  "private_key",
  "secret_key",
  "client_key",
  "signing_key",
  "encryption_key",
  "aws_secret_access_key",
  "shared_secret",
  "webhook_secret",
  "code_verifier",
  "app_secret",
  "appsecret_proof",
  "test_event_code",
  "gtm_auth",
  "x_gtm_server_preview",
  "x_gtm_preview",
  "x_appengine_api_ticket",
  "subscription_key",
  "x_functions_key",
  "state_store"
]);
const NON_SECRET_KEY_EXACT = new Set([
  "token_type",
  "token_type_hint",
  "client_assertion_type",
  "client_id",
  "redirect_uri",
  "response_type",
  "grant_type",
  "scope",
  "code_challenge",
  "code_challenge_method",
  "authorization_status",
  "authorization_details",
  "authorization_endpoint",
  "authorization_url",
  "token_balance",
  "token_symbol",
  "token_decimals",
  "input_tokens",
  "output_tokens",
  "total_tokens",
  "max_tokens",
  "password_strength",
  "password_policy",
  "public_key",
  "key_id",
  "design_token",
  "design_tokens",
  "design_token_value",
  "color_token",
  "color_tokens",
  "color_token_value"
]);
const SECRET_KEY_COMPACT = new Set(
  [...SECRET_KEY_EXACT].map((key) => key.replaceAll("_", ""))
);
const NON_SECRET_KEY_COMPACT = new Set(
  [...NON_SECRET_KEY_EXACT].map((key) => key.replaceAll("_", ""))
);
const SECRET_METADATA_SUFFIXES = new Set([
  "status",
  "state",
  "balance",
  "symbol",
  "decimals",
  "price",
  "supply",
  "count",
  "type",
  "kind",
  "name",
  "label",
  "strength",
  "policy",
  "rule",
  "rules",
  "length",
  "required",
  "enabled",
  "supported",
  "endpoint",
  "url",
  "uri",
  "path",
  "file",
  "id",
  "method",
  "algorithm",
  "version",
  "expires",
  "expiry",
  "ttl",
  "hint"
]);

function looksLikePhone(value) {
  const text = String(value || "").trim();
  const digits = text.replace(/\D/g, "");
  if (digits.length < 10 || digits.length > 15) {
    return false;
  }

  if (/^\+\d{10,15}$/.test(text.replace(/[ ()-]/g, ""))) {
    return true;
  }

  return (
    /[ ()-]/.test(text) &&
    /^\+?\d[\d ()-]+\d$/.test(text)
  );
}

function isPersonalIdentifierKey(key) {
  const text = String(key || "");
  const canonical = canonicalKeyName(text);
  const wireKey = text.replace(/^(?:epn?|upn?)\./i, "");
  return (
    /^(?:uid|sid|oid|txid|d7|y_ssa_oid|yahoo_ssa_order_id|yahoo_ydn_conv_transaction_id)$/i.test(wireKey) ||
    (wireKey !== text && (ATTRIBUTION_KEY_PATTERN.test(wireKey) || OBSERVATION_PII_KEY_PATTERN.test(wireKey))) ||
    /^(?:ud|user_data)(?:\[|\.)(?:em|ph|fn|ln|db|ge|ct|st|zp|country|external_id)(?:$|\.|\])/i.test(wireKey) ||
    PERSONAL_IDENTIFIER_KEY_PATTERN.test(text) ||
    PERSONAL_IDENTIFIER_KEY_PATTERN.test(canonical) ||
    NESTED_PERSONAL_IDENTIFIER_KEY_PATTERN.test(text) ||
    /(?:^|_)(?:transaction|order|purchase|event)_id$/.test(canonical)
  );
}

function isPiiKey(key) {
  const rawKey = String(key || "");
  const canonical = canonicalKeyName(rawKey);
  return (
    /^msgId$/i.test(rawKey) ||
    PII_KEY_PATTERN.test(rawKey) ||
    VISITOR_ID_KEY_PATTERN.test(rawKey) ||
    GA_COOKIE_KEY_PATTERN.test(rawKey) ||
    OBSERVATION_PII_KEY_PATTERN.test(canonical) ||
    OBSERVATION_PII_PATH_PATTERN.test(canonical)
  );
}

function isContextualPiiPath(path) {
  const segments = Array.isArray(path)
    ? path.map((segment) => canonicalKeyName(segment)).filter(Boolean)
    : [];
  const inServerUserObject = segments.slice(0, -1).some((segment) =>
    segment === "user_data" || segment === "user" || segment === "ud"
  );
  return (
    segments.at(-1) === "id" &&
    segments.at(-2) === "xdm"
  ) || (
    inServerUserObject && SERVER_USER_PII_KEYS.has(segments.at(-1))
  );
}

function decodeKeyEscapes(key) {
  return String(key || "")
    .replace(
      /\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi,
      (_, braced, fixed, hex) => {
        const codePoint = Number.parseInt(braced || fixed || hex, 16);
        try {
          return String.fromCodePoint(codePoint);
        } catch {
          return _;
        }
      }
    );
}

function canonicalKeyName(key) {
  return decodeKeyEscapes(key)
    .replace(/([A-Z])([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function isSecretKey(key) {
  let canonical = canonicalKeyName(key);
  if (!canonical) {
    return false;
  }
  if (/(?:^|_)event_?token$/.test(canonical)) {
    return true;
  }
  if (SECRET_KEY_EXACT.has(canonical)) {
    return true;
  }
  if (NON_SECRET_KEY_EXACT.has(canonical)) {
    return false;
  }

  const words = canonical.split("_");
  while (/^\d+$/.test(words.at(-1) || "")) {
    words.pop();
  }
  canonical = words.join("_");
  if (NON_SECRET_KEY_EXACT.has(canonical)) {
    return false;
  }
  if (SECRET_KEY_EXACT.has(canonical)) {
    return true;
  }
  const compact = canonical.replaceAll("_", "");
  if (NON_SECRET_KEY_COMPACT.has(compact)) {
    return false;
  }
  if (
    SECRET_KEY_COMPACT.has(compact) ||
    /(?:api|write|private|signing|encryption|client|secret)key(?:value|data|credential|pem|der|jwk)$/.test(compact) ||
    /secretaccesskey(?:value|data|credential)?$/.test(compact) ||
    /(?:password|secret)credential$/.test(compact) ||
    /(?:subscription|functions?)key(?:value|credential)?$/.test(compact) ||
    /apikey(?:prod|production|dev|development|test|stage|staging)$/.test(compact)
  ) {
    return true;
  }

  const last = words.at(-1);
  const previous = words.at(-2) || "";
  const beforePrevious = words.at(-3) || "";

  if (
    /^(?:has|is|requires|supports|allows|enables)_/.test(canonical)
  ) {
    return false;
  }
  if (
    /^(?:design|color|spacing|font|theme|semantic|typography)_tokens?(?:_value)?$/.test(canonical)
  ) {
    return false;
  }

  if (
    /(?:^|_)(?:access|refresh|id|auth|bearer|session|security|csrf|xsrf|jwt|oauth)_token_(?:value|data|credential|hint)$/.test(canonical) ||
    /(?:^|_)token_(?:value|data|credential|jwt|hash)$/.test(canonical) ||
    /(?:^|_)secret_(?:value|data|credential)$/.test(canonical) ||
    /(?:^|_)password_(?:hash|salt|confirmation|value|credential)$/.test(canonical) ||
    /(?:^|_)(?:proxy_)?authorization_(?:header|value|credential)$/.test(canonical) ||
    /(?:^|_)(?:api|write|private|signing|encryption|client|secret)_key_(?:value|data|credential|pem|der|jwk)$/.test(canonical) ||
    /(?:^|_)secret_access_key$/.test(canonical) ||
    /(?:^|_)(?:subscription|functions?)_key(?:_(?:value|credential))?$/.test(canonical) ||
    /(?:^|_)api_key_(?:prod|production|dev|development|test|stage|staging)$/.test(canonical)
  ) {
    return true;
  }

  if (
    SECRET_METADATA_SUFFIXES.has(last) ||
    (
      previous === "expires" &&
      (last === "at" || last === "in")
    ) ||
    (
      previous === "min" ||
      previous === "max"
    ) && last === "length"
  ) {
    return false;
  }

  if (
    ["token", "secret", "password", "passwd"].includes(last) ||
    last === "authorization"
  ) {
    return true;
  }
  if (
    last === "key" &&
    (
      ["api", "write", "private", "signing", "encryption", "secret", "client"].includes(previous) ||
      previous === "access" && beforePrevious === "secret"
    )
  ) {
    return true;
  }
  return false;
}

export function makeId(prefix = "event") {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

export function safeJsonParse(text) {
  if (typeof text !== "string" || text.trim() === "") {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export function toPlainObject(searchParams) {
  const object = {};
  for (const [key, value] of searchParams.entries()) {
    if (Object.prototype.hasOwnProperty.call(object, key)) {
      object[key] = Array.isArray(object[key])
        ? [...object[key], value]
        : [object[key], value];
    } else {
      Object.defineProperty(object, key, { value, enumerable: true, writable: true, configurable: true });
    }
  }
  return object;
}

// JSON.parse has already lost unsafe integers and earlier duplicate keys by
// the time a reviver runs in older Chrome versions. Inspect the validated
// source, never digits inside strings, and keep ambiguous objects as text.
export function inspectJsonBody(text) {
  const json = safeJsonParse(text);
  if (json == null) return null;
  const keys = [];
  let nesting = 0;
  let start = 0;
  let exact = "";
  for (let i = 0; i < text.length;) {
    const ch = text[i];
    if (ch === '"') {
      const end = quotedStringEnd(text, i, '"');
      if (text[skipJsonTrivia(text, end)] === ":") {
        const key = JSON.parse(text.slice(i, end));
        const seen = keys.at(-1);
        if (seen.has(key)) return { body: { _raw: text }, incomplete: true,
          note: "JSONに同名のキーが複数あります。値を上書きせず本文で表示し、自動照合を保留します。" };
        seen.add(key);
      }
      i = end;
    } else if (ch === "-" || (ch >= "0" && ch <= "9")) {
      let end = i + 1;
      while (end < text.length && /[0-9.eE+-]/.test(text[end])) end++;
      const token = text.slice(i, end);
      const value = Number(token);
      const digits = token.split(/[eE]/, 1)[0].replace(/[-.]/g, "").replace(/^0+|0+$/g, "");
      if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)) ||
          (value === 0 && digits) || (digits.length > 15 && String(value) !== token)) {
        exact += text.slice(start, i) + JSON.stringify(token);
        start = end;
      }
      i = end;
    } else {
      if ((ch === "{" || ch === "[") && ++nesting > 100) return {
        body: { _raw: text }, incomplete: true,
        note: "JSONの階層が深いため、本文をテキストで保持し、自動照合を保留します。"
      };
      if (ch === "}" || ch === "]") nesting--;
      if (ch === "{") keys.push(new Set());
      if (ch === "}") keys.pop();
      i++;
    }
  }
  return start ? { body: JSON.parse(exact + text.slice(start)), incomplete: true,
    note: "精度を保つため大きな数値を元の桁のまま文字列で保持し、自動照合を保留します。" }
    : { body: json };
}

export function inspectRequestBody(request) {
  const text = request?.postData?.text;
  const result = readRequestBody(request);
  if (typeof text === "string" && text && Number(request.bodySize) > text.length &&
      new TextEncoder().encode(text).length < Number(request.bodySize)) {
    return { ...result, incomplete: true,
      note: "取得した本文が記録上のバイト数より短いため、一部しか取得できていない可能性があります。自動照合を保留します。" };
  }
  return result;
}

function readRequestBody(request) {
  const postData = request?.postData;
  const text = postData?.text;
  if (typeof text !== "string" || !text) {
    const params = Array.isArray(postData?.params) ? postData.params : [];
    if (params.length) {
      const entries = params.filter(p => typeof p?.name === "string" && p.value != null);
      return {
        body: entries.length ? toPlainObject(new URLSearchParams(entries.map(p => [p.name, p.value]))) : null,
        incomplete: true, note: "本文の原文は未取得です。Chromeが記録した項目のみ表示し、自動照合を保留します。"
      };
    }
    // HAR can include postData.text="" even without a known bodySize.
    // Only a confirmed zero lets a query-only POST participate in linking.
    if (request?.bodySize > 0 || (request?.bodySize !== 0 &&
        (postData || /^(POST|PUT|PATCH)$/i.test(request?.method)))) {
      return { body: null, incomplete: true, note: "Request Bodyは未取得です。本文なしとは限りません。自動照合を保留します。" };
    }
    return { body: null };
  }
  const json = inspectJsonBody(text);
  if (json) return json;
  if (text.includes("%") && text.includes("=")) {
    try { decodeURIComponent(text); } catch {
      // URLSearchParams substitutes the same replacement character for
      // unrelated byte sequences. Keep the evidence, not that lossy result.
      return { body: { _raw: text }, incomplete: true,
        note: "本文のパーセント表記を復号できません。原文を保持し、自動照合を保留します。" };
    }
  }
  // /g/collect has a single physical POST but each non-empty line
  // carries its own event. Split before URL decoding (including %0A).
  if (/[\r\n]/.test(text) && /\/g\/collect\/?$/i.test(String(request.url || "").split(/[?#]/, 1)[0])) {
    const lines = text.split(/\r\n?|\n/).filter(line => line.trim());
    if (lines.length && lines.every(line => /^(?:[^=&\s]+=[^&]*)(?:&[^=&\s]+=[^&]*)*&?$/.test(line))) {
      const batch = lines.map(line => toPlainObject(new URLSearchParams(line)));
      if (batch.every(row => typeof row.en === "string" && row.en)) {
        return batch.length === 1 ? { body: batch[0] } : { body: batch, batch };
      }
    }
    return { body: { _raw: text }, incomplete: true, note: "複数行の本文をイベントごとに判別できません。原文を保持し、自動照合を保留します。" };
  }
  if (String(postData.mimeType || "").toLowerCase().includes("x-www-form-urlencoded") ||
      /^[^=&\s]+=[^=&]*(?:&[^=&\s]+=[^=&]*)*$/.test(text.trim())) {
    // URLSearchParams would silently fold a literal second line into
    // the previous key or value. %0A / %0D within one field remain valid.
    if (LATER_FORM_LINE.test(text)) {
      return { body: { _raw: text }, incomplete: true,
        note: "フォーム本文に改行と別の項目があります。原文を保持し、自動照合を保留します。" };
    }
    return { body: toPlainObject(new URLSearchParams(text)) };
  }
  return { body: { _raw: text } };
}

export function parsePostData(postData) {
  return inspectRequestBody({ postData }).body;
}

function normalizedKey(key) {
  return String(key).toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function findValue(root, candidates) {
  const normalizedCandidates = new Set(candidates.map(normalizedKey));
  const queue = [root];
  const visited = new WeakSet();

  while (queue.length > 0) {
    const current = queue.shift();
    if (current == null || typeof current !== "object") {
      continue;
    }
    if (visited.has(current)) {
      continue;
    }
    visited.add(current);

    for (const [key, value] of Object.entries(current)) {
      const normalizedProperty = normalizedKey(key);
      if (normalizedCandidates.has(normalizedProperty)) {
        return Array.isArray(value) ? value[0] : value;
      }
      if (value && typeof value === "object") {
        queue.push(value);
      }
    }
  }

  return undefined;
}

export function findAllKeys(root, predicate) {
  const results = [];
  const queue = [{ value: root, path: [] }];
  const visited = new WeakSet();

  while (queue.length > 0) {
    const current = queue.shift();
    if (current.value == null || typeof current.value !== "object") {
      continue;
    }
    if (visited.has(current.value)) {
      continue;
    }
    visited.add(current.value);

    for (const [key, value] of Object.entries(current.value)) {
      const path = [...current.path, key];
      if (predicate(key, value, path)) {
        results.push({ key, value, path });
      }
      if (value && typeof value === "object") {
        queue.push({ value, path });
      }
    }
  }

  return results;
}

export function inspectAttributionSignals(root) {
  const found = findAllKeys(root, (key, value) =>
    ATTRIBUTION_KEY_PATTERN.test(key) &&
    value != null &&
    String(value).length > 0
  );
  return [...new Set(found.map(({ key }) => key))];
}

function jsonStringEnd(source, start) {
  if (source[start] !== '"') {
    return -1;
  }
  for (let index = start + 1; index < source.length; index += 1) {
    if (source[index] === "\\") {
      index += 1;
      continue;
    }
    if (source[index] === '"') {
      return index + 1;
    }
  }
  return -1;
}

function jsonValueEnd(source, start) {
  const first = source[start];
  if (first === '"') {
    return jsonStringEnd(source, start);
  }
  if (first !== "{" && first !== "[") {
    let index = start;
    while (
      index < source.length &&
      !/[\s,\]}]/.test(source[index])
    ) {
      index += 1;
    }
    return index;
  }

  const stack = [first];
  for (let index = start + 1; index < source.length; index += 1) {
    const character = source[index];
    if (character === '"') {
      const stringEnd = jsonStringEnd(source, index);
      if (stringEnd < 0) {
        return -1;
      }
      index = stringEnd - 1;
      continue;
    }
    if (character === "{" || character === "[") {
      stack.push(character);
      continue;
    }
    if (character === "}" || character === "]") {
      const expected = character === "}" ? "{" : "[";
      if (stack.pop() !== expected) {
        return -1;
      }
      if (stack.length === 0) {
        return index + 1;
      }
    }
  }
  return -1;
}

function quotedStringEnd(source, start, quote) {
  for (let index = start + 1; index < source.length; index += 1) {
    if (source[index] === "\\") {
      index += 1;
      continue;
    }
    if (source[index] === quote) {
      return index + 1;
    }
  }
  return -1;
}

function skipJsonTrivia(source, start) {
  let index = start;
  while (index < source.length) {
    if (/\s/.test(source[index])) {
      index += 1;
      continue;
    }
    if (source.startsWith("/*", index)) {
      const commentEnd = source.indexOf("*/", index + 2);
      if (commentEnd < 0) {
        return source.length;
      }
      index = commentEnd + 2;
      continue;
    }
    if (source.startsWith("//", index)) {
      const relativeLineEnd = source
        .slice(index + 2)
        .search(/[\r\n\u2028\u2029]/);
      if (relativeLineEnd < 0) {
        return source.length;
      }
      index = index + 2 + relativeLineEnd + 1;
      continue;
    }
    break;
  }
  return index;
}

function isLineCommentStart(source, index) {
  return (
    source.startsWith("//", index) &&
    !/(?:https?|wss?|ftp):\s*$/i.test(
      source.slice(Math.max(0, index - 64), index)
    )
  );
}

function decodedQuotedValue(source, start, end, quote) {
  const token = source.slice(start, end);
  if (quote === '"') {
    try {
      return JSON.parse(token);
    } catch {
      return decodeKeyEscapes(token.slice(1, -1));
    }
  }
  return decodeKeyEscapes(
    token
      .slice(1, -1)
      .replace(/\\'/g, "'")
      .replace(/\\\\/g, "\\")
  );
}

function redactedMarkerPrefix(value) {
  const source = String(value || "");
  return (
    source.match(/^\[REDACTED(?::[^\]]+)?\]/i)?.[0] ||
    source.match(/^%5BREDACTED(?:(?!%5D).)*%5D/i)?.[0] ||
    ""
  );
}

function redactedMarkerCoversValue(value) {
  const source = String(value || "");
  const marker = redactedMarkerPrefix(source);
  return marker.length > 0 && marker.length === source.length;
}

function assignmentValueIsRedacted(source, start) {
  const valueStart = skipJsonTrivia(source, start);
  const quote = source[valueStart];
  if (quote === '"' || quote === "'") {
    const end = quotedStringEnd(source, valueStart, quote);
    if (end < 0) {
      return false;
    }
    return redactedMarkerCoversValue(
      decodedQuotedValue(source, valueStart, end, quote)
    );
  }
  const remaining = source.slice(valueStart);
  const marker = redactedMarkerPrefix(remaining);
  const next = remaining[marker.length];
  return marker.length > 0 && (
    next == null || /[\s&,;}\]"')#]/.test(next)
  );
}

function structuredTextHasSensitiveAssignment(source, {
  maskPersonalData = false,
  maskSecrets = true,
  depth = 0
} = {}) {
  let index = 0;
  while (index < source.length) {
    if (source.startsWith("/*", index)) {
      const commentEnd = source.indexOf("*/", index + 2);
      index = commentEnd < 0 ? source.length : commentEnd + 2;
      continue;
    }
    if (isLineCommentStart(source, index)) {
      const relativeLineEnd = source
        .slice(index + 2)
        .search(/[\r\n\u2028\u2029]/);
      index = relativeLineEnd < 0
        ? source.length
        : index + 2 + relativeLineEnd + 1;
      continue;
    }

    const character = source[index];
    if (character === '"' || character === "'") {
      const end = quotedStringEnd(source, index, character);
      if (end < 0) {
        return false;
      }
      const decoded = decodedQuotedValue(
        source,
        index,
        end,
        character
      );
      const after = skipJsonTrivia(source, end);
      if (
        (source[after] === ":" || source[after] === "=") &&
        !assignmentValueIsRedacted(source, after + 1) &&
        (
          maskSecrets && isSecretKey(decoded) ||
          maskPersonalData && (
            ATTRIBUTION_KEY_PATTERN.test(decoded) ||
            isPersonalIdentifierKey(decoded) ||
            isPiiKey(decoded)
          )
        )
      ) {
        return true;
      }
      if (
        maskSecrets &&
          redactEmbeddedSecretAssignments(decoded).labels.length > 0 ||
        maskSecrets &&
          redactBearerCredentials(decoded).changed ||
        (
          depth < 8 &&
          decoded !== source &&
          structuredTextHasSensitiveAssignment(decoded, {
            maskPersonalData,
            maskSecrets,
            depth: depth + 1
          })
        )
      ) {
        return true;
      }
      index = end;
      continue;
    }

    if (/[a-z_$\\]/i.test(character)) {
      let end = index + 1;
      while (
        end < source.length &&
        /[a-z0-9_$.\-\[\]\\{}]/i.test(source[end])
      ) {
        end += 1;
      }
      let rawKey = source.slice(index, end);
      let keyEnd = end;
      while (keyEnd < source.length) {
        const nextStart = skipJsonTrivia(source, keyEnd);
        if (
          nextStart === keyEnd ||
          !/[a-z_$\\]/i.test(source[nextStart])
        ) {
          break;
        }
        let nextEnd = nextStart + 1;
        while (
          nextEnd < source.length &&
          /[a-z0-9_$.\-\[\]\\{}]/i.test(source[nextEnd])
        ) {
          nextEnd += 1;
        }
        rawKey += ` ${source.slice(nextStart, nextEnd)}`;
        keyEnd = nextEnd;
      }
      const decoded = decodeKeyEscapes(rawKey);
      let after = skipJsonTrivia(source, keyEnd);
      while (source[after] === ")" || source[after] === "]") {
        after = skipJsonTrivia(source, after + 1);
      }
      if (
        (source[after] === ":" || source[after] === "=") &&
        !assignmentValueIsRedacted(source, after + 1) &&
        (
          maskSecrets && isSecretKey(decoded) ||
          maskPersonalData && (
            ATTRIBUTION_KEY_PATTERN.test(decoded) ||
            isPersonalIdentifierKey(decoded) ||
            isPiiKey(decoded)
          )
        )
      ) {
        return true;
      }
      index = keyEnd;
      continue;
    }
    index += 1;
  }
  return false;
}

function redactEmbeddedSecretAssignments(source, {
  maskSecrets = true
} = {}) {
  const pattern = new RegExp(
    EMBEDDED_ASSIGNMENT_PATTERN.source,
    EMBEDDED_ASSIGNMENT_PATTERN.flags
  );
  let output = "";
  let cursor = 0;
  const labels = [];

  for (let match = pattern.exec(source); match; match = pattern.exec(source)) {
    if (!isSecretKey(match[3])) {
      continue;
    }
    const valueStart = pattern.lastIndex;
    let valueEnd = valueStart;
    let replacement = "[REDACTED]";
    const first = source[valueStart];
    const existingMarker = redactedMarkerPrefix(
      source.slice(valueStart)
    );
    if (existingMarker) {
      let markerValueEnd = valueStart + existingMarker.length;
      while (
        markerValueEnd < source.length &&
        !/[&,;}\]"')\r\n]/.test(source[markerValueEnd])
      ) {
        markerValueEnd += 1;
      }
      if (
        source
          .slice(valueStart + existingMarker.length, markerValueEnd)
          .trim() === ""
      ) {
        pattern.lastIndex = markerValueEnd;
        continue;
      }
      valueEnd = markerValueEnd;
    }

    if (valueEnd > valueStart) {
      // A marker prefix followed by more data is not fully redacted.
    } else if (first === '"' || first === "'") {
      const quotedEnd = quotedStringEnd(source, valueStart, first);
      valueEnd = quotedEnd < 0 ? source.length : quotedEnd;
      const rawInner = source.slice(
        valueStart + 1,
        quotedEnd < 0 ? source.length : quotedEnd - 1
      );
      if (/^\[REDACTED(?::[^\]]+)?\]$/i.test(rawInner)) {
        pattern.lastIndex = valueEnd;
        continue;
      }
      replacement = `${first}[REDACTED]${quotedEnd < 0 ? "" : first}`;
    } else if (first === "{" || first === "[") {
      const structuredEnd = jsonValueEnd(source, valueStart);
      valueEnd = structuredEnd < 0 ? source.length : structuredEnd;
    } else {
      while (
        valueEnd < source.length &&
        !/[&,;}\]"')\r\n]/.test(source[valueEnd])
      ) {
        valueEnd += 1;
      }
      const rawValue = source.slice(valueStart, valueEnd).trim();
      if (/^\[REDACTED(?::[^\]]+)?\]$/i.test(rawValue)) {
        pattern.lastIndex = valueEnd;
        continue;
      }
    }

    output += source.slice(cursor, valueStart);
    output += replacement;
    cursor = valueEnd;
    labels.push(match[3]);
    pattern.lastIndex = valueEnd;
  }

  return {
    value: maskSecrets && labels.length > 0
      ? `${output}${source.slice(cursor)}`
      : source,
    labels
  };
}

function redactBearerCredentials(source, {
  maskSecrets = true
} = {}) {
  let detected = false;
  const value = source.replace(
    /\bBearer(\s+)(?!\[REDACTED(?::[^\]]+)?\])([^,;&\s]+)/gi,
    (match, whitespace, credential) => {
      if (
        /^(?:authentication|authorization|credentials?|scheme|tokens?)$/i.test(
          credential
        )
      ) {
        return match;
      }
      detected = true;
      return maskSecrets
        ? `Bearer${whitespace}[REDACTED]`
        : match;
    }
  );
  return {
    changed: maskSecrets && detected,
    detected,
    value
  };
}

// A URL in the first line of a text payload is not the whole payload.
// Keep actual HTTP URLs on their usual path, including escaped newlines.
const LATER_FORM_LINE = /[\r\n][^\r\n]*=/;

function sanitizeNestedUrlValue(value, {
  linkedValues,
  maskPersonalData,
  maskSecrets,
  urlDepth = 0
}) {
  const source = String(value);
  if ((!maskPersonalData && !maskSecrets) || LATER_FORM_LINE.test(source)) {
    return source;
  }
  const leadingWhitespace = source.match(/^\s*/)?.[0] || "";
  const candidate = source.slice(leadingWhitespace.length);
  const candidateProbe = candidate.replace(/[\t\r\n]/g, "");
  if (
    !/^(?:(?:https?|wss?|ftp):|[\\/]{2})/i.test(candidateProbe)
  ) {
    return source;
  }
  if (urlDepth >= MAX_URL_NESTING_DEPTH) {
    return `${leadingWhitespace}[REDACTED:deeply-nested-url]`;
  }
  const sanitized = sanitizeUrl(candidate, {
    linkedValues,
    maskPersonalData,
    maskSecrets,
    _urlDepth: urlDepth + 1
  });
  return sanitized === candidate
    ? source
    : `${leadingWhitespace}${sanitized}`;
}

function sanitizeEmbeddedUrlValues(value, {
  maskPersonalData,
  maskSecrets,
  urlDepth = 0
}) {
  if (!maskPersonalData && !maskSecrets) {
    return {
      changed: false,
      value: String(value)
    };
  }
  const pattern = new RegExp(
    EMBEDDED_URL_PATTERN.source,
    EMBEDDED_URL_PATTERN.flags
  );
  let changed = false;
  const output = String(value).replace(pattern, (match, prefix = "") => {
    const candidate = match.slice(prefix.length);
    if (urlDepth >= MAX_URL_NESTING_DEPTH) {
      changed = true;
      return prefix + "[REDACTED:deeply-nested-url]";
    }
    const sanitized = sanitizeUrl(candidate, {
      maskPersonalData,
      maskSecrets,
      _urlDepth: urlDepth + 1
    });
    if (sanitized !== candidate) {
      changed = true;
      return prefix + sanitized;
    }
    return match;
  });
  return {
    changed,
    value: changed ? output : String(value)
  };
}

function jsonTextHasSensitiveContent(source, {
  maskPersonalData,
  maskSecrets,
  urlDepth = 0
}) {
  for (let index = 0; index < source.length; index += 1) {
    if (source.startsWith("/*", index)) {
      const commentEnd = source.indexOf("*/", index + 2);
      index = commentEnd < 0 ? source.length : commentEnd + 1;
      continue;
    }
    if (isLineCommentStart(source, index)) {
      const relativeLineEnd = source
        .slice(index + 2)
        .search(/[\r\n\u2028\u2029]/);
      index = relativeLineEnd < 0
        ? source.length
        : index + 2 + relativeLineEnd;
      continue;
    }
    const quote = source[index];
    if (quote !== '"' && quote !== "'") {
      continue;
    }
    const end = quotedStringEnd(source, index, quote);
    if (end < 0) {
      break;
    }
    const decoded = decodedQuotedValue(
      source,
      index,
      end,
      quote
    );

    const after = skipJsonTrivia(source, end);
    if (source[after] === ":" || source[after] === "=") {
      if (
        maskSecrets && isSecretKey(decoded) ||
        maskPersonalData && (
          ATTRIBUTION_KEY_PATTERN.test(decoded) ||
          isPersonalIdentifierKey(decoded) ||
          isPiiKey(decoded)
        )
      ) {
        return true;
      }
    } else {
      const embedded = redactEmbeddedSecretAssignments(decoded);
      const bearer = redactBearerCredentials(decoded);
      const sanitizedUrlValue = sanitizeNestedUrlValue(decoded, {
        maskPersonalData,
        maskSecrets,
        urlDepth
      });
      const sanitizedEmbeddedUrls = sanitizeEmbeddedUrlValues(
        decoded,
        {
          maskPersonalData,
          maskSecrets,
          urlDepth
        }
      );
      if (
        maskSecrets && embedded.labels.length > 0 ||
        maskSecrets && bearer.detected ||
        sanitizedUrlValue !== decoded ||
        sanitizedEmbeddedUrls.changed ||
        structuredTextHasSensitiveAssignment(decoded, {
          maskPersonalData,
          maskSecrets
        }) ||
        maskPersonalData && (
          EMAIL_PATTERN.test(decoded) ||
          looksLikePhone(decoded)
        )
      ) {
        return true;
      }
    }
    index = end - 1;
  }
  return structuredTextHasSensitiveAssignment(source, {
    maskPersonalData,
    maskSecrets
  });
}

function redactJsonText(source, {
  findings,
  maskPersonalData,
  maskSecrets,
  personalAliases = new Set(),
  secretAliases = new Set(),
  path: rootPath,
  depth: rootDepth = 0,
  urlDepth = 0,
  maxDepth = 64,
  maxSourceLength = MAX_STRUCTURED_SCAN_LENGTH
}) {
  if (source.length > maxSourceLength) {
    if (
      (maskSecrets && secretAliases.size > 0) ||
      (maskPersonalData && personalAliases.size > 0)
    ) {
      return null;
    }
    return jsonTextHasSensitiveContent(source, {
      maskPersonalData,
      maskSecrets,
      urlDepth
    })
      ? null
      : source;
  }

  function skipWhitespace(index) {
    while (index < source.length && /\s/.test(source[index])) {
      index += 1;
    }
    return index;
  }

  function finding(type, path, label) {
    if (findings.length < MAX_REDACTION_FINDINGS) {
      findings.push({
        type,
        path: path.join("."),
        label
      });
    }
  }

  function keyReplacement(key, path) {
    if (isSecretKey(key)) {
      finding("secret", path, key);
      if (maskSecrets) {
        return `[REDACTED:${key}]`;
      }
    }
    if (ATTRIBUTION_KEY_PATTERN.test(key) && maskPersonalData) {
      return `[PRESENT:${key}]`;
    }
    if (isPersonalIdentifierKey(key) && maskPersonalData) {
      return `[REDACTED:${key}]`;
    }
    if (isPiiKey(key) || isContextualPiiPath(path)) {
      finding("pii-key", path, key);
      if (maskPersonalData) {
        return `[REDACTED:${key}]`;
      }
    }
    return null;
  }

  function scanString(start, key, path, depth) {
    const end = jsonStringEnd(source, start);
    if (end < 0) {
      return null;
    }
    const token = source.slice(start, end);
    let decoded;
    try {
      decoded = JSON.parse(token);
    } catch {
      return null;
    }

    if (maskSecrets && secretAliases.has(decoded)) {
      finding("secret", path, key || "linked-secret");
      return {
        end,
        output: JSON.stringify("[REDACTED:linked-secret]")
      };
    }
    if (maskPersonalData && personalAliases.has(decoded)) {
      finding("pii-redacted", path, key || "linked-identifier");
      return {
        end,
        output: JSON.stringify("[REDACTED:linked-identifier]")
      };
    }

    const nestedStructuredValue = safeJsonParse(decoded);
    if (
      nestedStructuredValue &&
      typeof nestedStructuredValue === "object"
    ) {
      let nestedJsonText = null;
      try {
        nestedJsonText = redactJsonText(decoded, {
          findings,
          maskPersonalData,
          maskSecrets,
          personalAliases,
          secretAliases,
          path,
          depth: depth + 1,
          urlDepth,
          maxDepth
        });
      } catch {
        nestedJsonText = null;
      }
      if (nestedJsonText == null) {
        if (!jsonTextHasSensitiveContent(decoded, {
          maskPersonalData,
          maskSecrets,
          urlDepth
        })) {
          return {
            end,
            output: token
          };
        }
        finding(
          "pii-redacted",
          path,
          key || "structured-data"
        );
        return {
          end,
          output: JSON.stringify("[REDACTED:structured-data]")
        };
      }
      return {
        end,
        output: nestedJsonText === decoded
          ? token
          : JSON.stringify(nestedJsonText)
      };
    }

    const formText = maskFormFields(decoded, key, { maskSecrets, maskPersonalData, personalAliases, secretAliases },
      (type, field) => finding(type, path, field));
    const sanitizedUrlValue = sanitizeNestedUrlValue(formText, {
      linkedValues: { personalAliases, secretAliases },
      maskPersonalData,
      maskSecrets,
      urlDepth
    });
    if (sanitizedUrlValue !== formText) {
      finding(
        maskPersonalData ? "pii-redacted" : "secret",
        path,
        key || "url-secret"
      );
      return {
        end,
        output: JSON.stringify(sanitizedUrlValue)
      };
    }

    const embeddedUrlCredentials = sanitizeEmbeddedUrlValues(
      formText,
      {
        maskPersonalData,
        maskSecrets,
        urlDepth
      }
    );
    if (embeddedUrlCredentials.changed) {
      finding(
        maskPersonalData ? "pii-redacted" : "secret",
        path,
        key || "embedded-url-secret"
      );
    }
    const embeddedSecrets = redactEmbeddedSecretAssignments(
      embeddedUrlCredentials.value,
      {
        maskSecrets
      }
    );
    for (const label of embeddedSecrets.labels) {
      finding("secret", path, label || key || "embedded-secret");
    }
    const bearerCredential = redactBearerCredentials(
      embeddedSecrets.value,
      {
        maskSecrets
      }
    );
    if (bearerCredential.detected) {
      finding("secret", path, key || "bearer-token");
    }
    const secretRedactedValue = bearerCredential.value;
    if (
      structuredTextHasSensitiveAssignment(secretRedactedValue, {
        maskPersonalData,
        maskSecrets
      })
    ) {
      finding("secret", path, key || "embedded-secret");
      return {
        end,
        output: JSON.stringify("[REDACTED:embedded-secret]")
      };
    }
    if (/^\[REDACTED:/i.test(secretRedactedValue)) {
      finding("pii-redacted", path, key || "value");
      return {
        end,
        output: secretRedactedValue === decoded
          ? token
          : JSON.stringify(secretRedactedValue)
      };
    }
    if (EMAIL_PATTERN.test(secretRedactedValue)) {
      finding("email", path, key || "value");
      if (maskPersonalData) {
        return {
          end,
          output: JSON.stringify("[REDACTED:email]")
        };
      }
    }
    if (looksLikePhone(secretRedactedValue)) {
      finding("phone", path, key || "value");
      if (maskPersonalData) {
        return {
          end,
          output: JSON.stringify("[REDACTED:phone]")
        };
      }
    }
    return {
      end,
      output: secretRedactedValue === decoded
        ? token
        : JSON.stringify(secretRedactedValue)
    };
  }

  function scanValue(start, key, path, depth) {
    const valueStart = skipWhitespace(start);
    const leadingWhitespace = source.slice(start, valueStart);
    const replacement = key
      ? keyReplacement(key, path)
      : null;
    if (replacement != null) {
      const end = jsonValueEnd(source, valueStart);
      return end < 0
        ? null
        : {
            end,
            output: `${leadingWhitespace}${JSON.stringify(replacement)}`
          };
    }
    if (depth > maxDepth) {
      return null;
    }

    const first = source[valueStart];
    if (first === '"') {
      const scanned = scanString(valueStart, key, path, depth);
      return scanned
        ? {
            end: scanned.end,
            output: `${leadingWhitespace}${scanned.output}`
          }
        : null;
    }

    if (first === "{") {
      let index = valueStart + 1;
      let output = `${leadingWhitespace}{`;
      while (index < source.length) {
        const keyStart = skipWhitespace(index);
        output += source.slice(index, keyStart);
        if (source[keyStart] === "}") {
          return {
            end: keyStart + 1,
            output: `${output}}`
          };
        }
        const keyEnd = jsonStringEnd(source, keyStart);
        if (keyEnd < 0) {
          return null;
        }
        const keyToken = source.slice(keyStart, keyEnd);
        let property;
        try {
          property = JSON.parse(keyToken);
        } catch {
          return null;
        }
        output += keyToken;
        index = skipWhitespace(keyEnd);
        output += source.slice(keyEnd, index);
        if (source[index] !== ":") {
          return null;
        }
        output += ":";
        index += 1;
        const childPath = [...path, property];
        const child = scanValue(index, property, childPath, depth + 1);
        if (!child) {
          return null;
        }
        output += child.output;
        index = skipWhitespace(child.end);
        output += source.slice(child.end, index);
        if (source[index] === ",") {
          output += ",";
          index += 1;
          continue;
        }
        if (source[index] === "}") {
          return {
            end: index + 1,
            output: `${output}}`
          };
        }
        return null;
      }
      return null;
    }

    if (first === "[") {
      let index = valueStart + 1;
      let itemIndex = 0;
      let output = `${leadingWhitespace}[`;
      while (index < source.length) {
        const itemStart = skipWhitespace(index);
        output += source.slice(index, itemStart);
        if (source[itemStart] === "]") {
          return {
            end: itemStart + 1,
            output: `${output}]`
          };
        }
        const child = scanValue(
          itemStart,
          "",
          [...path, String(itemIndex)],
          depth + 1
        );
        if (!child) {
          return null;
        }
        output += child.output;
        itemIndex += 1;
        index = skipWhitespace(child.end);
        output += source.slice(child.end, index);
        if (source[index] === ",") {
          output += ",";
          index += 1;
          continue;
        }
        if (source[index] === "]") {
          return {
            end: index + 1,
            output: `${output}]`
          };
        }
        return null;
      }
      return null;
    }

    const end = jsonValueEnd(source, valueStart);
    if (end < 0) return null;
    // Apply the same numeric alias protection as the object walker without
    // reserializing JSON, rounding large integers, or losing repeated keys.
    const literal = source.slice(valueStart, end);
    if (/^-?\d/.test(literal) && Math.abs(Number(literal)) >= 10_000_000) {
      const secret = maskSecrets && secretAliases.has(literal);
      if (secret || (maskPersonalData && personalAliases.has(literal))) {
        finding(secret ? "secret" : "pii-redacted", path, key || "linked-number");
        return { end, output: leadingWhitespace + JSON.stringify(secret
          ? "[REDACTED:linked-secret]" : "[REDACTED:linked-identifier]") };
      }
    }
    return { end, output: leadingWhitespace + literal };
  }

  const scanned = scanValue(0, "", rootPath, rootDepth);
  if (!scanned) {
    return null;
  }
  const trailingStart = skipWhitespace(scanned.end);
  if (trailingStart !== source.length) {
    return null;
  }
  return `${scanned.output}${source.slice(scanned.end)}`;
}

// Preview may keep a whole batch as form text. Parse field boundaries before
// decoding so an escaped newline or ampersand stays inside the original value.
function mapFormFields(text, key, visit) {
  if (!/^(?:body|rawBody|_raw|postData)$/i.test(key) && !/[\r\n]/.test(text)) return text;
  const startsWithField = /^[ \t\r\n]*[^&=?\s:/<>{}"[\]]+(?:\[[^\s=&[\]"]*\])*=/;
  const mapPairs = source => source.replace(/(^|[&\r\n])([^=&\r\n]+)=([^&\r\n]*)/g, (pair, prefix, rawKey, rawValue) => {
    const replacement = visit(decodeUrlComponentLenient(rawKey.trim()), decodeUrlComponentLenient(rawValue));
    return replacement == null ? pair : prefix + rawKey + "=" + replacement;
  });
  if (startsWithField.test(text) && !/[\r\n]/.test(text)) return mapPairs(text);
  // A plain-text header must not disable masking on later form lines.
  // Leave prose and actual line endings untouched; never split on %0A.
  return text.replace(/[^\r\n]+/g, line => {
    if (startsWithField.test(line)) return mapPairs(line);
    const query = /^[ \t]*\?/.exec(line);
    if (query) return query[0] + mapPairs(line.slice(query[0].length));
    // A label may precede the first &key=value. Do not feed an embedded
    // URL or structured text through this form parser.
    const amp = line.indexOf("&");
    if (amp < 0 || /[?/:<>{}"[\]]/.test(line.slice(0, amp).replace(/:\s+$/, ""))) return line;
    return line.slice(0, amp) + mapPairs(line.slice(amp));
  });
}

function maskFormFields(text, key, { maskSecrets, maskPersonalData, personalAliases, secretAliases }, report) {
  return mapFormFields(text, key, (field, item) => {
    const secret = maskSecrets && (isSecretKey(field) || secretAliases.has(item));
    const personal = maskPersonalData && (isPiiKey(field) || isPersonalIdentifierKey(field) ||
      ATTRIBUTION_KEY_PATTERN.test(field) || personalAliases.has(item));
    if (!secret && !personal) return;
    report(secret ? "secret" : "pii-redacted", field);
    return secret ? "[REDACTED]" : "[REDACTED:identifier]";
  });
}

export function collectLinkedSensitiveValues(root, {
  maskPersonalData,
  maskSecrets
}) {
  const personalAliases = new Set();
  const secretAliases = new Set();
  const seen = new WeakSet();
  const stack = [{ value: root, key: "", inheritedPersonal: false }];
  let visited = 0;

  function addAlias(target, value) {
    if (
      typeof value !== "string" ||
      value.length < (target === secretAliases ? 1 : 8) ||
      value.length > MAX_STRUCTURED_SCAN_LENGTH ||
      /^\[(?:REDACTED|PRESENT):/i.test(value) ||
      target.size >= 5000
    ) {
      return;
    }
    target.add(value);
  }

  while (stack.length > 0 && visited < 250_000) {
    const current = stack.pop();
    const value = current.value;
    const key = String(current.key || "");
    visited += 1;

    if (typeof value === "string" || Number.isFinite(value)) {
      if (typeof value === "number" && Math.abs(value) < 10_000_000) continue;
      const scalar = String(value);
      if (maskSecrets && isSecretKey(key)) {
        addAlias(secretAliases, scalar);
      } else if (
        maskPersonalData &&
        (
          current.inheritedPersonal ||
          ATTRIBUTION_KEY_PATTERN.test(key) ||
          isPersonalIdentifierKey(key) ||
          isPiiKey(key)
        )
      ) {
        addAlias(personalAliases, scalar);
      }

      if (typeof value !== "string") continue;
      mapFormFields(value, key, (field, item) => {
        if (maskSecrets && isSecretKey(field)) addAlias(secretAliases, item);
        if (maskPersonalData && (isPiiKey(field) || isPersonalIdentifierKey(field) || ATTRIBUTION_KEY_PATTERN.test(field))) {
          addAlias(personalAliases, item);
        }
      });
      const trimmed = value.trimStart();
      if (
        value.length <= MAX_STRUCTURED_SCAN_LENGTH &&
        (trimmed.startsWith("{") || trimmed.startsWith("["))
      ) {
        const parsed = safeJsonParse(value);
        if (parsed && typeof parsed === "object") {
          stack.push({
            value: parsed,
            key,
            inheritedPersonal: current.inheritedPersonal
          });
        }
      }
      continue;
    }

    if (!value || typeof value !== "object" || seen.has(value)) {
      continue;
    }
    seen.add(value);
    if (maskPersonalData && !Array.isArray(value)) {
      const namespaceCode = String(
        value?.namespace?.code ||
        value?.namespace?.name ||
        value?.namespace ||
        ""
      );
      if (/^ecid$/i.test(namespaceCode)) {
        addAlias(personalAliases, value.id);
      }
    }
    const canonical = canonicalKeyName(key);
    const inheritedPersonal = Boolean(
      current.inheritedPersonal ||
      maskPersonalData && /^(?:identity_?map|edge_?profile)$/.test(canonical)
    );
    if (Array.isArray(value)) {
      for (let index = value.length - 1; index >= 0; index -= 1) {
        stack.push({
          value: value[index],
          key,
          inheritedPersonal
        });
      }
      continue;
    }
    for (const [property, child] of Object.entries(value)) {
      stack.push({
        value: child,
        key: property,
        inheritedPersonal
      });
    }
  }

  for (const value of secretAliases) {
    personalAliases.delete(value);
  }
  return {
    personalAliases,
    secretAliases
  };
}

export function redactAndInspect(root, {
  _linkedValues,
  relatedValues,
  exportMode = false,
  maskPersonalData = true,
  maskSecrets = true,
  truncateStrings = true,
  truncateCollections = true,
  _urlDepth = 0
} = {}) {
  const findings = [];
  const seen = new WeakSet();
  const {
    personalAliases,
    secretAliases
  } = collectLinkedSensitiveValues(relatedValues == null ? root : [root, relatedValues], {
    maskPersonalData,
    maskSecrets
  });
  void exportMode;

  function recordFinding(finding) {
    if (findings.length < MAX_REDACTION_FINDINGS) {
      findings.push(finding);
    }
  }

  function walk(value, key = "", path = [], depth = 0) {
    const pathLabel = path.join(".");
    if (isSecretKey(key)) {
      recordFinding({
        type: "secret",
        path: pathLabel,
        label: key
      });
      if (maskSecrets) {
        return `[REDACTED:${key}]`;
      }
    }
    if (ATTRIBUTION_KEY_PATTERN.test(key) && maskPersonalData) {
      return `[PRESENT:${key}]`;
    }
    if (isPersonalIdentifierKey(key) && maskPersonalData) {
      return `[REDACTED:${key}]`;
    }
    if (isPiiKey(key) || isContextualPiiPath(path)) {
      recordFinding({
        type: "pii-key",
        path: pathLabel,
        label: key
      });
      if (maskPersonalData) {
        return `[REDACTED:${key}]`;
      }
    }

    if (Number.isFinite(value) && Math.abs(value) >= 10_000_000) {
      if (maskSecrets && secretAliases.has(String(value))) return "[REDACTED:linked-secret]";
      if (maskPersonalData && personalAliases.has(String(value))) return "[REDACTED:linked-identifier]";
    }
    if (value == null || typeof value === "boolean" || typeof value === "number") {
      return value;
    }

    if (typeof value === "string") {
      if (maskSecrets && secretAliases.has(value)) {
        recordFinding({
          type: "secret",
          path: pathLabel,
          label: key || "linked-secret"
        });
        return "[REDACTED:linked-secret]";
      }
      if (maskPersonalData && personalAliases.has(value)) {
        recordFinding({
          type: "pii-redacted",
          path: pathLabel,
          label: key || "linked-identifier"
        });
        return "[REDACTED:linked-identifier]";
      }
      value = maskFormFields(value, key, { maskSecrets, maskPersonalData, personalAliases, secretAliases },
        (type, field) => recordFinding({ type, path: pathLabel, label: field }));
      const sanitizedUrlValue = sanitizeNestedUrlValue(value, {
        linkedValues: _linkedValues ?? { personalAliases, secretAliases },
        maskPersonalData,
        maskSecrets,
        urlDepth: _urlDepth
      });
      if (sanitizedUrlValue !== value) {
        recordFinding({
          type: maskPersonalData ? "pii-redacted" : "secret",
          path: pathLabel,
          label: key || "url-secret"
        });
        return sanitizedUrlValue;
      }

      const trimmedValue = value.trimStart();
      const isStructuredCandidate =
        trimmedValue.startsWith("{") ||
        trimmedValue.startsWith("[") ||
        trimmedValue.startsWith('"');
      const structuredValue = isStructuredCandidate
        ? safeJsonParse(value)
        : null;
      if (structuredValue && typeof structuredValue === "object") {
        let sanitizedJsonText = null;
        try {
          sanitizedJsonText = redactJsonText(value, {
            findings,
            maskPersonalData,
            maskSecrets,
            personalAliases,
            secretAliases,
            path,
            urlDepth: _urlDepth
          });
        } catch {
          sanitizedJsonText = null;
        }
        if (sanitizedJsonText != null) {
          return sanitizedJsonText;
        }
        if (!jsonTextHasSensitiveContent(value, {
          maskPersonalData,
          maskSecrets,
          urlDepth: _urlDepth
        })) {
          return value;
        }
        recordFinding({
          type: "pii-redacted",
          path: pathLabel,
          label: key || "structured-data"
        });
        return "[REDACTED:structured-data]";
      }
      if (
        isStructuredCandidate &&
        jsonTextHasSensitiveContent(value, {
          maskPersonalData,
          maskSecrets,
          urlDepth: _urlDepth
        })
      ) {
        recordFinding({
          type: "pii-redacted",
          path: pathLabel,
          label: key || "structured-data"
        });
        return "[REDACTED:structured-data]";
      }
      if (isStructuredCandidate) {
        const malformedEmbeddedUrls = sanitizeEmbeddedUrlValues(
          value,
          {
            maskPersonalData,
            maskSecrets,
            urlDepth: _urlDepth
          }
        );
        if (malformedEmbeddedUrls.changed) {
          recordFinding({
            type: maskPersonalData ? "pii-redacted" : "secret",
            path: pathLabel,
            label: key || "embedded-url-secret"
          });
          return malformedEmbeddedUrls.value;
        }
        return value;
      }

      const embeddedUrlCredentials = sanitizeEmbeddedUrlValues(
        value,
        {
          maskPersonalData,
          maskSecrets,
          urlDepth: _urlDepth
        }
      );
      if (embeddedUrlCredentials.changed) {
        recordFinding({
          type: maskPersonalData ? "pii-redacted" : "secret",
          path: pathLabel,
          label: key || "embedded-url-secret"
        });
      }
      const embeddedSecrets = redactEmbeddedSecretAssignments(
        embeddedUrlCredentials.value,
        {
          maskSecrets
        }
      );
      for (const label of embeddedSecrets.labels) {
        recordFinding({
          type: "secret",
          path: pathLabel,
          label: label || key || "embedded-secret"
        });
      }
      const bearerCredential = redactBearerCredentials(
        embeddedSecrets.value,
        {
          maskSecrets
        }
      );
      if (bearerCredential.detected) {
        recordFinding({
          type: "secret",
          path: pathLabel,
          label: key || "bearer-token"
        });
      }
      const secretRedactedValue = bearerCredential.value;
      if (
        structuredTextHasSensitiveAssignment(secretRedactedValue, {
          maskPersonalData,
          maskSecrets
        })
      ) {
        recordFinding({
          type: "secret",
          path: pathLabel,
          label: key || "embedded-secret"
        });
        return "[REDACTED:embedded-secret]";
      }
      if (/^\[REDACTED:/i.test(secretRedactedValue)) {
        recordFinding({
          type: "pii-redacted",
          path: pathLabel,
          label: key || "value"
        });
        return secretRedactedValue;
      }
      if (EMAIL_PATTERN.test(secretRedactedValue)) {
        recordFinding({
          type: "email",
          path: pathLabel,
          label: key || "value"
        });
        if (maskPersonalData) {
          return "[REDACTED:email]";
        }
      }
      if (looksLikePhone(secretRedactedValue)) {
        recordFinding({
          type: "phone",
          path: pathLabel,
          label: key || "value"
        });
        if (maskPersonalData) {
          return "[REDACTED:phone]";
        }
      }
      return truncateStrings && secretRedactedValue.length > 12000
        ? `${secretRedactedValue.slice(0, 12000)}…`
        : secretRedactedValue;
    }

    if (typeof value === "bigint") {
      return String(value);
    }
    if (typeof value !== "object") {
      return String(value);
    }
    const maxObjectDepth = truncateCollections ? 10 : 128;
    if (depth > maxObjectDepth) {
      return truncateCollections
        ? "[Max depth]"
        : "[REDACTED:max-depth]";
    }
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);

    if (Array.isArray(value)) {
      const arrayItems = truncateCollections
        ? value.slice(0, 200)
        : value;
      const arrayOutput = arrayItems.map((item, index) =>
        walk(item, "", [...path, String(index)], depth + 1)
      );
      seen.delete(value);
      return arrayOutput;
    }

    const output = {};
    const entries = Object.entries(value);
    for (const [property, child] of (
      truncateCollections
        ? entries.slice(0, 250)
        : entries
    )) {
      Object.defineProperty(output, property, {
        value: walk(child, property, [...path, property], depth + 1),
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    seen.delete(value);
    return output;
  }

  return {
    value: walk(root),
    findings
  };
}

function decodeUrlComponentLenient(rawValue) {
  const source = String(rawValue || "").replaceAll("+", " ");
  try {
    return decodeURIComponent(source);
  } catch {
    return source.replace(/(?:%[0-9a-f]{2})+/gi, (encodedRun) => {
      try {
        return decodeURIComponent(encodedRun);
      } catch {
        return encodedRun.replace(
          /%([0-9a-f]{2})/gi,
          (_, hex) => String.fromCharCode(Number.parseInt(hex, 16))
        );
      }
    });
  }
}

function decodeUrlComponentFully(rawValue) {
  const original = String(rawValue || "");
  let value = original;
  const maxIterations = Math.min(256, original.length + 1);
  for (let iteration = 0; iteration < maxIterations; iteration += 1) {
    const decoded = decodeUrlComponentLenient(value);
    if (decoded === value) {
      return {
        exhausted: false,
        value
      };
    }
    value = decoded;
  }
  return {
    exhausted: /%[0-9a-f]{2}/i.test(value),
    value
  };
}

function sanitizeDecodedParameterValue(
  value,
  {
    linkedValues,
    maskPersonalData,
    maskSecrets,
    urlDepth = 0
  }
) {
  if (!maskPersonalData && !maskSecrets) {
    return {
      changed: false,
      value
    };
  }
  let current = value;
  let encodedLayers = 0;
  const maxIterations = Math.min(256, String(value).length + 1);
  for (let iteration = 0; iteration < maxIterations; iteration += 1) {
    const inspected = redactAndInspect(current, {
      _linkedValues: linkedValues,
      maskPersonalData,
      maskSecrets,
      truncateStrings: false,
      _urlDepth: urlDepth
    }).value;
    const output = typeof inspected === "string"
      ? inspected
      : String(inspected);
    if (output !== current) {
      let reencoded = output;
      for (let layer = 0; layer < encodedLayers; layer += 1) {
        reencoded = encodeURIComponent(reencoded);
      }
      return {
        changed: true,
        value: reencoded
      };
    }

    if (!/%[0-9a-f]{2}/i.test(current)) {
      return {
        changed: false,
        value
      };
    }
    const decoded = decodeUrlComponentLenient(current);
    if (decoded === current) {
      return {
        changed: false,
        value
      };
    }
    current = decoded;
    encodedLayers += 1;
  }
  return {
    changed: true,
    value: "[REDACTED:deeply-encoded-data]"
  };
}

function sanitizeParameterString(rawParameters, {
  linked,
  linkedValues,
  maskPersonalData,
  maskSecrets,
  urlDepth = 0
}) {
  let changed = false;
  const value = rawParameters
    .split("&")
    .map((segment) => {
      const separatorIndex = segment.indexOf("=");
      if (separatorIndex < 0) {
        const decodedSegment = decodeUrlComponentLenient(segment);
        const inspectedSegment = sanitizeDecodedParameterValue(
          decodedSegment,
          {
            linkedValues: linkedValues ?? linked,
            maskPersonalData,
            maskSecrets,
            urlDepth
          }
        );
        if (!inspectedSegment.changed) {
          return segment;
        }
        changed = true;
        return encodeURIComponent(inspectedSegment.value);
      }

      const rawKey = segment.slice(0, separatorIndex);
      const rawValue = segment.slice(separatorIndex + 1);
      const decodedKey = decodeUrlComponentFully(rawKey);
      const key = decodedKey.value;
      const containsSecret =
        decodedKey.exhausted ||
        isSecretKey(key);
      const containsPersonalData =
        ATTRIBUTION_KEY_PATTERN.test(key) ||
        isPersonalIdentifierKey(key) ||
        isPiiKey(key);
      if (
        maskSecrets && containsSecret ||
        maskPersonalData && containsPersonalData
      ) {
        changed = true;
        return `${rawKey}=${encodeURIComponent(`[REDACTED:${key || "value"}]`)}`;
      }

      const decodedValue = decodeUrlComponentLenient(rawValue);
      const linkedSecret = maskSecrets && (linked?.secretAliases.has(decodedValue) || linkedValues?.secretAliases.has(decodedValue));
      const linkedPersonal = maskPersonalData && (linked?.personalAliases.has(decodedValue) || linkedValues?.personalAliases.has(decodedValue));
      if (linkedSecret || linkedPersonal) {
        changed = true;
        const label = linkedSecret ? "linked-secret" : "linked-identifier";
        return rawKey + "=" + encodeURIComponent("[REDACTED:" + label + "]");
      }
      const sanitizedValue = sanitizeDecodedParameterValue(
        decodedValue,
        {
          linkedValues: linkedValues ?? linked,
          maskPersonalData,
          maskSecrets,
          urlDepth
        }
      );
      if (!sanitizedValue.changed) {
        return segment;
      }
      changed = true;
      return `${rawKey}=${encodeURIComponent(sanitizedValue.value)}`;
    })
    .join("&");

  return {
    changed,
    value
  };
}

function sanitizeRawUserInfo(source) {
  const schemeMatch = source.match(/^[a-z][a-z0-9+.-]*:\/\//i);
  if (!schemeMatch) {
    return {
      changed: false,
      value: source
    };
  }
  const authorityStart = schemeMatch[0].length;
  const authorityEndOffset = source
    .slice(authorityStart)
    .search(/[/?#]/);
  const authorityEnd = authorityEndOffset < 0
    ? source.length
    : authorityStart + authorityEndOffset;
  const authority = source.slice(authorityStart, authorityEnd);
  const atIndex = authority.lastIndexOf("@");
  if (atIndex < 0) {
    return {
      changed: false,
      value: source
    };
  }
  const redactedAuthority =
    `${encodeURIComponent("[REDACTED:userinfo]")}@${authority.slice(atIndex + 1)}`;
  return {
    changed: true,
    value:
      `${source.slice(0, authorityStart)}${redactedAuthority}${source.slice(authorityEnd)}`
  };
}

function sanitizeRawPathSecrets(source, hostname, {
  maskSecrets = true
} = {}) {
  if (!maskSecrets) {
    return {
      changed: false,
      value: source
    };
  }
  const schemeMatch = source.match(/^[a-z][a-z0-9+.-]*:\/\//i);
  if (!schemeMatch) {
    return {
      changed: false,
      value: source
    };
  }
  const authorityStart = schemeMatch[0].length;
  const pathStartOffset = source
    .slice(authorityStart)
    .search(/[/?#]/);
  if (pathStartOffset < 0) {
    return {
      changed: false,
      value: source
    };
  }
  const pathStart = authorityStart + pathStartOffset;
  if (source[pathStart] !== "/") {
    return {
      changed: false,
      value: source
    };
  }
  const pathEndOffset = source
    .slice(pathStart)
    .search(/[?#]/);
  const pathEnd = pathEndOffset < 0
    ? source.length
    : pathStart + pathEndOffset;
  const segments = source.slice(pathStart, pathEnd).split("/");
  const decodedSegments = segments.map(decodeUrlComponentFully);
  const firstValueIndex = decodedSegments.findIndex(
    ({ value }) => Boolean(value)
  );
  let changed = false;

  const sanitizedSegments = segments.map((segment, index) => {
    const decodedResult = decodedSegments[index];
    const decoded = decodedResult.value;
    if (decodedResult.exhausted) {
      changed = true;
      return encodeURIComponent("[REDACTED:deeply-encoded-path]");
    }
    const isKarteImplicitApiKey =
      index === firstValueIndex &&
      /(?:^|\.)karte(?:cdn)?\.(?:io|com|tech)$/i.test(hostname) &&
      /^[a-f0-9]{32}$/i.test(decoded);
    if (isKarteImplicitApiKey) {
      changed = true;
      return encodeURIComponent("[REDACTED:path-secret]");
    }

    const inspected = redactAndInspect(decoded, {
      maskPersonalData: false,
      maskSecrets,
      truncateStrings: false
    }).value;
    if (inspected === decoded) {
      return segment;
    }
    changed = true;
    return encodeURIComponent(String(inspected));
  });

  return changed
    ? {
        changed: true,
        value:
          `${source.slice(0, pathStart)}${sanitizedSegments.join("/")}${source.slice(pathEnd)}`
      }
    : {
        changed: false,
        value: source
  };
}

function sanitizeCanonicalKartePath(source, parsedUrl, {
  maskSecrets = true
} = {}) {
  if (!maskSecrets) {
    return {
      changed: false,
      value: source
    };
  }
  const hostname = parsedUrl.hostname.replace(/\.$/, "");
  if (!/(?:^|\.)karte(?:cdn)?\.(?:io|com|tech)$/i.test(hostname)) {
    return {
      changed: false,
      value: source
    };
  }
  const pathSegments = parsedUrl.pathname.split("/");
  const firstValueIndex = pathSegments.findIndex(Boolean);
  const firstValue = firstValueIndex >= 0
    ? decodeUrlComponentFully(pathSegments[firstValueIndex]).value
    : "";
  if (!/^[a-f0-9]{32}$/i.test(firstValue)) {
    return {
      changed: false,
      value: source
    };
  }

  try {
    const canonical = new URL(source);
    pathSegments[firstValueIndex] =
      encodeURIComponent("[REDACTED:path-secret]");
    canonical.pathname = pathSegments.join("/");
    return {
      changed: true,
      value: canonical.href
    };
  } catch {
    return {
      changed: true,
      value: "[REDACTED:karte-url]"
    };
  }
}

function sanitizeRawFragment(rawFragment, {
  maskPersonalData,
  maskSecrets,
  urlDepth = 0
}) {
  const queryLikeStart = rawFragment.indexOf("?");
  const rawPrefix = queryLikeStart >= 0
    ? rawFragment.slice(0, queryLikeStart)
    : "";
  const parameters = queryLikeStart >= 0
    ? rawFragment.slice(queryLikeStart + 1)
    : rawFragment;
  let prefix = queryLikeStart >= 0 ? `${rawPrefix}?` : "";
  let prefixChanged = false;
  if (rawPrefix) {
    const decodedPrefix = decodeUrlComponentLenient(rawPrefix);
    const sanitizedPrefix = sanitizeDecodedParameterValue(
      decodedPrefix,
      {
        maskPersonalData,
        maskSecrets,
        urlDepth
      }
    );
    if (sanitizedPrefix.changed) {
      prefix =
        `${encodeURIComponent(sanitizedPrefix.value)}?`;
      prefixChanged = true;
    }
  }
  const sanitized = sanitizeParameterString(parameters, {
    maskPersonalData,
    maskSecrets,
    urlDepth
  });
  const output = `${prefix}${sanitized.value}`;
  const decodedOutput = decodeUrlComponentLenient(output);
  const inspectedOutput = redactAndInspect(decodedOutput, {
    maskPersonalData,
    maskSecrets,
    truncateStrings: false,
    _urlDepth: urlDepth
  }).value;
  return inspectedOutput === decodedOutput
    ? {
        changed: prefixChanged || sanitized.changed,
        value: output
      }
    : {
        changed: true,
        value: encodeURIComponent(String(inspectedOutput))
      };
}

export function sanitizeUrl(rawUrl, {
  relatedBody,
  linkedValues,
  mixedText = false,
  maskPersonalData = true,
  maskSecrets = true,
  _urlDepth = 0
} = {}) {
  const original = String(rawUrl || "");
  if (mixedText && LATER_FORM_LINE.test(original)) {
    const end = original.search(/[\r\n]/);
    return sanitizeUrl(original.slice(0, end), {
      relatedBody, linkedValues, maskPersonalData, maskSecrets, _urlDepth
    }) + original.slice(end);
  }
  const protocolRelative = /^[\\/]{2}/.test(original);
  const workingOriginal = protocolRelative
    ? `https:${original}`
    : original;
  const rawUserInfo = maskSecrets
    ? sanitizeRawUserInfo(workingOriginal)
    : {
        changed: false,
        value: workingOriginal
      };
  let parsedUrl;
  try {
    parsedUrl = new URL(workingOriginal);
  } catch {
    if (rawUserInfo.changed) {
      return protocolRelative &&
        rawUserInfo.value.startsWith("https:")
        ? rawUserInfo.value.slice("https:".length)
        : rawUserInfo.value;
    }
    return maskSecrets && /^(?:[a-z][a-z0-9+.-]*:|[\\/]{2})[^?#]*@/i.test(
      workingOriginal.replace(/[\t\r\n]/g, "")
    )
      ? "[REDACTED:malformed-url-userinfo]"
      : original;
  }

  let changed = false;
  let source = rawUserInfo.value;
  changed ||= rawUserInfo.changed;
  if (
    maskSecrets &&
    !rawUserInfo.changed &&
    (parsedUrl.username || parsedUrl.password)
  ) {
    try {
      const canonical = new URL(parsedUrl.href);
      canonical.username = "[REDACTED:userinfo]";
      canonical.password = "";
      source = canonical.href;
    } catch {
      source = "[REDACTED:url-userinfo]";
    }
    changed = true;
  }

  const canonicalKartePath = sanitizeCanonicalKartePath(
    source,
    parsedUrl,
    {
      maskSecrets
    }
  );
  source = canonicalKartePath.value;
  changed ||= canonicalKartePath.changed;

  const path = sanitizeRawPathSecrets(
    source,
    parsedUrl.hostname.replace(/\.$/, ""),
    {
      maskSecrets
    }
  );
  source = path.value;
  changed ||= path.changed;

  let hashIndex = source.indexOf("#");
  const queryEnd = hashIndex >= 0 ? hashIndex : source.length;
  const queryStart = source.indexOf("?");
  if (queryStart >= 0 && queryStart < queryEnd) {
    const linked = maskSecrets || maskPersonalData
      ? collectLinkedSensitiveValues([
          relatedBody, ...Array.from(parsedUrl.searchParams, ([key, item]) => ({ [key]: item }))
        ], { maskSecrets, maskPersonalData })
      : null;
    const sanitizedQuery = sanitizeParameterString(
      source.slice(queryStart + 1, queryEnd),
      {
        linked,
        linkedValues,
        maskPersonalData,
        maskSecrets,
        urlDepth: _urlDepth
      }
    );
    if (sanitizedQuery.changed) {
      source =
        `${source.slice(0, queryStart + 1)}${sanitizedQuery.value}${source.slice(queryEnd)}`;
      changed = true;
    }
  }

  hashIndex = source.indexOf("#");
  if (hashIndex >= 0) {
    const sanitizedFragment = sanitizeRawFragment(
      source.slice(hashIndex + 1),
      {
        maskPersonalData,
        maskSecrets,
        urlDepth: _urlDepth
      }
    );
    if (sanitizedFragment.changed) {
      source = `${source.slice(0, hashIndex + 1)}${sanitizedFragment.value}`;
      changed = true;
    }
  }

  if (!changed) {
    return original;
  }
  return protocolRelative && source.startsWith("https:")
    ? source.slice("https:".length)
    : source;
}

// Compare decimal digits and scale, not the spelling of a number (1.20e3
// and 1200 are the same). Never turn a rounded amount into a purchase total.
function decimalIdentity(text) {
  const [mantissa, exponent = "0"] = text.replace(/^[+-]/, "").split(/[eE]/);
  const [whole, fraction = ""] = mantissa.split(".");
  const digits = (whole + fraction).replace(/^0+/, "");
  if (!digits) return "0";
  let end = digits.length;
  while (digits[end - 1] === "0") end--;
  return digits.slice(0, end) + "e" + (Number(exponent) - fraction.length + digits.length - end);
}

export function coerceNumber(value) {
  if (typeof value === "number") {
    return Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER ? value : null;
  }
  if (typeof value !== "string") return null;

  // Strip a currency symbol only at an edge. A comma must separate groups
  // of three digits; deleting arbitrary punctuation or spaces can change value.
  const amount = value.trim().replace(/^[¥$€£]|[¥$€£]$/, "").trim();
  if (!/^[+-]?(?:(?:\d+|\d{1,3}(?:,\d{3})+)(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(amount)) return null;
  const decimal = amount.replaceAll(",", "");
  const number = Number(decimal);
  if (!Number.isFinite(number) || Math.abs(number) > Number.MAX_SAFE_INTEGER) return null;
  return decimalIdentity(decimal) === decimalIdentity(String(number)) ? number : null;
}

const panelTime = new Intl.DateTimeFormat("ja-JP", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  fractionalSecondDigits: 3,
  hour12: false
});

export function formatTime(timestamp) {
  return panelTime.format(new Date(timestamp));
}

export function stableStringify(value) {
  const seen = new WeakSet();
  function sort(current) {
    if (current == null || typeof current !== "object") {
      return current;
    }
    if (seen.has(current)) {
      return "[Circular]";
    }
    seen.add(current);
    if (Array.isArray(current)) {
      return current.map(sort);
    }
    return Object.fromEntries(
      Object.keys(current)
        .sort()
        .map((key) => [key, sort(current[key])])
    );
  }
  return JSON.stringify(sort(value));
}

export function pageEventFingerprint(event) {
  return stableStringify({
    documentSessionId: event.context?.documentSessionId || "",
    frameId: event.context?.frameId ?? 0,
    source: event.source,
    platform: event.platform,
    category: event.category,
    eventName: event.eventName,
    destinationId: event.destinationId,
    payload: event.payload
  });
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

export function downloadBlob(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
