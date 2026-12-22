export const MAX_RESPONSE_PREVIEW_CHARS = 256 * 1024;

// Retain only byte evidence for a locally clipped read. A symbol survives
// the panel's preview copies without serializing the metadata into exports.
const clippedUtf8Read = Symbol("clippedUtf8Read");

export function utf8ReadShape(response) {
  if (response.possiblePartial || response.partialHarBody) return null;
  if (response.truncated) return response[clippedUtf8Read] || null;
  return { bytes: new TextEncoder().encode(response.body).length, splitPair: false };
}

const TEXTUAL_MIME_PATTERN = /^(?:text\/|application\/(?:[a-z0-9.+-]*\+)?(?:json|xml|javascript|x-javascript|ecmascript|x-www-form-urlencoded|graphql)|image\/svg\+xml)/i;
const SECRET_RESPONSE_HEADER_PATTERN = /^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|authentication-info|proxy-authentication-info)$/i;
const PERSONAL_RESPONSE_HEADER_PATTERN = /^set-cookie$/i;

function headerMimeType(headers) {
  const contentType = headers.find(
    (header) => header.name.toLowerCase() === "content-type"
  )?.value || "";
  return String(contentType).split(";", 1)[0].trim();
}

export function normalizeResponseHeaders(headers) {
  if (!Array.isArray(headers)) {
    return [];
  }
  return headers.map((header) => ({
    name: String(header?.name || ""),
    value: String(header?.value || "")
  })).filter((header) => header.name);
}

export function isTextualResponseMimeType(mimeType) {
  const normalized = String(mimeType || "")
    .split(";", 1)[0]
    .trim()
    .toLowerCase();
  return Boolean(normalized && TEXTUAL_MIME_PATTERN.test(normalized));
}

export function isSecretResponseHeader(name) {
  return SECRET_RESPONSE_HEADER_PATTERN.test(String(name || "").trim());
}

export function isPersonalResponseHeader(name) {
  return PERSONAL_RESPONSE_HEADER_PATTERN.test(String(name || "").trim());
}

export function resolveResponseHeaderValue(
  name,
  value,
  {
    maskPersonalData = false,
    maskSecrets = true
  } = {}
) {
  const normalizedName = String(name || "").trim();
  const rawValue = String(value ?? "");
  const maskLabel = normalizedName
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-") || "header";

  if (isPersonalResponseHeader(normalizedName)) {
    return {
      handled: true,
      value: maskPersonalData
        ? `[REDACTED:${maskLabel}]`
        : rawValue
    };
  }
  if (isSecretResponseHeader(normalizedName)) {
    return {
      handled: true,
      value: maskSecrets
        ? `[REDACTED:${maskLabel}]`
        : rawValue
    };
  }
  return {
    handled: false,
    value: rawValue
  };
}

function looksLikeText(content) {
  const sample = String(content || "").slice(0, 4096);
  if (!sample) {
    return true;
  }
  if (sample.includes("\0")) {
    return false;
  }
  let controlCharacters = 0;
  for (const character of sample) {
    const code = character.charCodeAt(0);
    if (code < 32 && !"\t\n\r".includes(character)) {
      controlCharacters += 1;
    }
  }
  return controlCharacters / sample.length < 0.02;
}

function hasNoResponseBody(method, status) {
  return (
    String(method || "GET").toUpperCase() === "HEAD" ||
    status === 204 ||
    status === 205 ||
    status === 304
  );
}

export function attachResponseContent(
  responseCapture,
  content,
  {
    encoding = "",
    maxChars = MAX_RESPONSE_PREVIEW_CHARS
  } = {}
) {
  const normalizedEncoding = String(
    encoding || responseCapture?.encoding || ""
  ).toLowerCase();
  const base = {
    ...responseCapture,
    encoding: normalizedEncoding,
    body: null,
    capturedChars: 0,
    originalChars: 0,
    truncated: false,
    error: ""
  };
  // A new read can supersede inline HAR text. Its byte check must be fresh.
  delete base[clippedUtf8Read];
  delete base.possiblePartial;

  if (normalizedEncoding === "base64") {
    return {
      ...base,
      availability: "encoded"
    };
  }

  if (base.partialHarBody && content === "") {
    return { ...base, availability: "pending" };
  }
  if (content == null || (content === "" && (base.networkError || base.contentSize > 0 || base.bodySize > 0))) {
    return { ...base, availability: "unavailable" };
  }
  const text = String(content);
  if (!text) {
    return {
      ...base,
      availability: "empty"
    };
  }

  if (!looksLikeText(text)) {
    return {
      ...base,
      availability: "not-text"
    };
  }

  const limit = Math.max(0, Number(maxChars) || 0);
  const body = text.slice(0, limit);
  // HAR content.size is decoded bytes, not JS characters or transfer size.
  // A mismatch may be due to transcoding; never promise a complete body.
  // A UTF-8 read containing a multibyte character always has more bytes
  // than JS code units. Reuse the size check; don't re-encode large ASCII.
  const utf8Bytes = !base.partialHarBody && base.contentSize > text.length
    ? new TextEncoder().encode(text).length : null;
  const possiblePartial = base.partialHarBody || (utf8Bytes != null && utf8Bytes < base.contentSize);
  const clipped = body.length < text.length;
  return {
    ...base,
    availability: "available",
    body,
    capturedChars: body.length,
    originalChars: text.length,
    ...(possiblePartial ? { possiblePartial: true } : {}),
    truncated: possiblePartial || clipped,
    ...(clipped && utf8Bytes != null && utf8Bytes === base.contentSize ? {
      [clippedUtf8Read]: { bytes: utf8Bytes, splitPair: text.codePointAt(body.length - 1) > 0xFFFF }
    } : {})
  };
}

export function createResponseCapture(
  response,
  {
    method = "GET",
    canLoadContent = false,
    networkError = "",
    partialHarBody = false
  } = {}
) {
  const source = response || {};
  const content = source.content || {};
  const headers = normalizeResponseHeaders(source.headers);
  const mimeType = String(content.mimeType || headerMimeType(headers) || "")
    .split(";", 1)[0]
    .trim();
  const encoding = String(content.encoding || "").toLowerCase();
  const capture = {
    status: Number(source.status) || 0,
    statusText: String(source.statusText || ""),
    ...(networkError ? { networkError } : {}),
    mimeType,
    headers,
    headersSize: Math.max(0, Number(source.headersSize) || 0),
    bodySize: Math.max(0, Number(source.bodySize) || 0),
    contentSize: Math.max(0, Number(content.size) || 0),
    encoding,
    availability: "unavailable",
    body: null,
    capturedChars: 0,
    originalChars: 0,
    truncated: false,
    error: ""
  };

  if (hasNoResponseBody(method, capture.status)) {
    return {
      ...capture,
      availability: "empty"
    };
  }
  if (encoding === "base64") {
    return {
      ...capture,
      availability: "encoded"
    };
  }
  if (mimeType && !isTextualResponseMimeType(mimeType)) {
    return {
      ...capture,
      availability: "not-text"
    };
  }
  if (partialHarBody) {
    capture.partialHarBody = true;
    capture.availability = "pending";
  }
  if (Object.prototype.hasOwnProperty.call(content, "text")) {
    const inline = attachResponseContent(capture, content.text, { encoding });
    if (!canLoadContent || !["unavailable", "pending"].includes(inline.availability)) return inline;
  }
  if (canLoadContent) {
    return {
      ...capture,
      availability: "not-loaded"
    };
  }
  return capture;
}
