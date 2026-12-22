(() => {
  if (window.__MFR_PAGE_HOOK_INSTALLED__) {
    return;
  }
  Object.defineProperty(window, "__MFR_PAGE_HOOK_INSTALLED__", {
    value: true,
    configurable: false,
    enumerable: false
  });

  const SOURCE = "martech-flight-recorder";
  const MASK_SECRETS_DURING_CAPTURE = false;
  const CAPTURE_LIMITS = Object.freeze({
    maxDepth: 20,
    maxArrayItems: 1000,
    maxObjectKeys: 500,
    maxNodes: 20_000,
    maxCharacters: 256 * 1024,
    maxStringLength: 12_000
  });
  const sessionId = crypto.randomUUID?.() || `${Date.now()}-${Math.random()}`;
  const wrappedQueues = new Map();
  const internalGoogleRoutingCommands = new WeakSet();
  const googleRoutingProbeTimes = new Map();
  const pendingGoogleRoutingProbes = new Set();
  let googleRoutingProbeGeneration = 0;
  const queueIdentities = new WeakMap();
  const yahooSnapshotStates = new WeakMap();
  let previousYahooQueue = null;
  let previousYahooQueueWasNative = false;
  let queueIdentitySequence = 0;
  let lineApiRegistration = null;
  let metaApiRegistration = null;
  let pendingMetaDispatch = null;
  let lastMetaQueue = null;
  let metaStubObserver = null;
  let metaLoadListener = null;
  const knownQueueNames = [
    "dataLayer",
    "adobeDataLayer",
    "lyDataLayer",
    "yjDataLayer",
    "_ltq",
    "ttq"
  ];

  const embeddedAssignmentPattern =
    /(^\s*|[/?&#,{;\r\n]\s*|\s+)(["']?)([a-z0-9_.-]+)\2(\s*[:=]\s*)/gi;
  const embeddedUrlPattern =
    /(?:[a-z][a-z0-9+.-]*:[\t\r\n ]*[\\/]{0,3}|[\\/]{2})[^\s"'<>]+/gi;
  const maxUrlNestingDepth = 32;
  const secretKeyExact = new Set([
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
    "subscription_key",
    "x_functions_key"
  ]);
  const nonSecretKeyExact = new Set([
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
  const secretKeyCompact = new Set(
    [...secretKeyExact].map((key) => key.replaceAll("_", ""))
  );
  const nonSecretKeyCompact = new Set(
    [...nonSecretKeyExact].map((key) => key.replaceAll("_", ""))
  );
  const secretMetadataSuffixes = new Set([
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
  let active = false;
  let scanTimer = null;

  function decodeKeyEscapes(key) {
    return String(key || "")
      .replace(
        /\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi,
        (match, braced, fixed, hex) => {
          const codePoint = Number.parseInt(
            braced || fixed || hex,
            16
          );
          try {
            return String.fromCodePoint(codePoint);
          } catch {
            return match;
          }
        }
      );
  }

  function canonicalKeyName(key) {
    return decodeKeyEscapes(key)
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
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
    if (secretKeyExact.has(canonical)) {
      return true;
    }
    if (nonSecretKeyExact.has(canonical)) {
      return false;
    }

    const words = canonical.split("_");
    while (/^\d+$/.test(words.at(-1) || "")) {
      words.pop();
    }
    canonical = words.join("_");
    if (nonSecretKeyExact.has(canonical)) {
      return false;
    }
    if (secretKeyExact.has(canonical)) {
      return true;
    }
    const compact = canonical.replaceAll("_", "");
    if (nonSecretKeyCompact.has(compact)) {
      return false;
    }
    if (
      secretKeyCompact.has(compact) ||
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
      secretMetadataSuffixes.has(last) ||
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
    return (
      last === "key" &&
      (
        ["api", "write", "private", "signing", "encryption", "secret", "client"].includes(previous) ||
        previous === "access" && beforePrevious === "secret"
      )
    );
  }

  function containsBearerCredential(source) {
    const pattern =
      /\bBearer\s+(?!\[REDACTED(?::[^\]]+)?\])([^,;&\s]+)/gi;
    for (
      let match = pattern.exec(source);
      match;
      match = pattern.exec(source)
    ) {
      if (
        !/^(?:authentication|authorization|credentials?|scheme|tokens?)$/i.test(
          match[1]
        )
      ) {
        return true;
      }
    }
    return false;
  }

  function containsEmbeddedSecretAssignment(source) {
    const pattern = new RegExp(
      embeddedAssignmentPattern.source,
      embeddedAssignmentPattern.flags
    );
    for (
      let match = pattern.exec(source);
      match;
      match = pattern.exec(source)
    ) {
      if (!isSecretKey(match[3])) {
        continue;
      }
      if (
        /^\[REDACTED(?::[^\]]+)?\](?=$|[\s&,;}\]])/i.test(
          source.slice(pattern.lastIndex)
        )
      ) {
        continue;
      }
      return true;
    }
    return false;
  }

  function observeQueueIdentity(queue, { beforePush = false } = {}) {
    if (
      !queue ||
      (typeof queue !== "object" && typeof queue !== "function")
    ) {
      return {
        queueInstanceId: "",
        queueGeneration: 0,
        queueLength: null
      };
    }

    const queueLength = Array.isArray(queue)
      ? queue.length
      : null;
    let identity = queueIdentities.get(queue);
    if (!identity) {
      queueIdentitySequence += 1;
      identity = {
        queueInstanceId: `queue-${queueIdentitySequence}`,
        queueGeneration: 0,
        lastKnownLength: queueLength,
        nextIndex: 0,
        slots: new WeakMap()
      };
      queueIdentities.set(queue, identity);
    } else if (queueLength != null) {
      const wasTruncated =
        identity.lastKnownLength != null &&
        queueLength < identity.lastKnownLength;
      if (wasTruncated || (beforePush && queueLength < identity.nextIndex)) {
        identity.queueGeneration += 1;
        identity.nextIndex = 0;
      }
      identity.lastKnownLength = queueLength;
    }

    return {
      queueInstanceId: identity.queueInstanceId,
      queueGeneration: identity.queueGeneration,
      queueLength
    };
  }

  function updateQueueLength(queue) {
    const identity = queueIdentities.get(queue);
    if (identity && Array.isArray(queue)) {
      identity.lastKnownLength = queue.length;
    }
  }

  // A GTM dispatcher can shift the oldest entries off the array after push.
  // Remember the original occurrence, not the item's current array position.
  // Weak keys don't keep removed payloads alive. Repeated pushes of the
  // *same object* are separate calls, up to the 100-slot recovery window.
  function rememberQueueSlot(identity, item, index) {
    identity.nextIndex = Math.max(identity.nextIndex, index + 1);
    const slot = `${identity.queueGeneration}:${index}`;
    if (item && typeof item === "object") {
      let slots = identity.slots.get(item);
      if (!slots) identity.slots.set(item, slots = []);
      slots.push(slot);
      if (slots.length > 100) slots.shift();
    }
    return slot;
  }

  function snapshotPositions(queue, items) {
    observeQueueIdentity(queue);
    const identity = queueIdentities.get(queue);
    const start = queue.length - items.length;
    const consumed = new WeakMap();
    const positions = [];
    // Match references one-to-one from the end: the retained slice is the
    // tail of the queue. Never match on mutable payloads or event names.
    for (let i = items.length - 1; i >= 0; i--) {
      const item = items[i];
      const slots = identity.slots.get(item);
      if (!slots) continue;
      const offset = (consumed.get(item) || 0) + 1;
      consumed.set(item, offset);
      positions[i] = slots[slots.length - offset];
    }
    for (let i = 0; i < items.length; i++) {
      if (positions[i] || !items[i] || typeof items[i] !== "object") continue;
      const index = start + i;
      if (index < identity.nextIndex) {
        identity.queueGeneration++;
        identity.nextIndex = 0;
      }
      positions[i] = rememberQueueSlot(identity, items[i], index);
    }
    const { queueInstanceId, queueGeneration } = identity;
    const moved = positions.some((slot, i) => slot && slot !== `${queueGeneration}:${start + i}`);
    return { queueInstanceId, queueGeneration, snapshotStartIndex: start,
      ...(moved ? { slotIds: positions } : {}) };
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

  function assignmentValueIsRedacted(source, start) {
    const valueStart = skipJsonTrivia(source, start);
    const quote = source[valueStart];
    if (quote === '"' || quote === "'") {
      const end = quotedStringEnd(source, valueStart, quote);
      return end >= 0 &&
        /^\[REDACTED(?::[^\]]+)?\]$/i.test(
          decodedQuotedValue(source, valueStart, end, quote)
        );
    }
    return /^\[REDACTED(?::[^\]]+)?\](?=$|[\s&,;}\]])/i.test(
      source.slice(valueStart)
    );
  }

  function structuredTextHasSecretAssignment(source) {
    let index = 0;
    while (index < source.length) {
      if (source.startsWith("/*", index)) {
        const commentEnd = source.indexOf("*/", index + 2);
        index = commentEnd < 0
          ? source.length
          : commentEnd + 2;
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
          isSecretKey(decoded)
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
          isSecretKey(decoded)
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

  function structuredTextContainsSecret(
    source,
    depth = 0,
    urlDepth = 0
  ) {
    const structuredCandidate = /^\s*[{[]/.test(source);
    if (depth > 8) {
      return (
        structuredTextHasSecretAssignment(source) ||
        (
          !structuredCandidate &&
          containsEmbeddedSecretAssignment(source)
        ) ||
        (
          !structuredCandidate &&
          containsBearerCredential(source)
        )
      );
    }
    for (let index = 0; index < source.length; index += 1) {
      if (source.startsWith("/*", index)) {
        const commentEnd = source.indexOf("*/", index + 2);
        index = commentEnd < 0
          ? source.length
          : commentEnd + 1;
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
      if (
        (source[after] === ":" || source[after] === "=") &&
        !assignmentValueIsRedacted(source, after + 1) &&
        isSecretKey(decoded)
      ) {
        return true;
      }
      const decodedStructuredCandidate = /^\s*[{[]/.test(decoded);
      if (
        sanitizeCapturedNestedUrlValue(decoded, urlDepth) !== decoded ||
        containsBearerCredential(decoded) ||
        structuredTextHasSecretAssignment(decoded) ||
        (
          !decodedStructuredCandidate &&
          containsEmbeddedSecretAssignment(decoded)
        ) ||
        (decodedStructuredCandidate &&
          structuredTextContainsSecret(
            decoded,
            depth + 1,
            urlDepth
          ))
      ) {
        return true;
      }
      index = end - 1;
    }
    return (
      structuredTextHasSecretAssignment(source) ||
      (
        !structuredCandidate &&
        containsEmbeddedSecretAssignment(source)
      ) ||
      (
        !structuredCandidate &&
        containsBearerCredential(source)
      )
    );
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
    for (
      let iteration = 0;
      iteration < maxIterations;
      iteration += 1
    ) {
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

  function sanitizeCapturedDecodedValue(
    value,
    key = "",
    urlDepth = 0
  ) {
    let current = value;
    let encodedLayers = 0;
    const maxIterations = Math.min(256, String(value).length + 1);
    for (
      let iteration = 0;
      iteration < maxIterations;
      iteration += 1
    ) {
      const sanitized = serializeScalar(
        current,
        key,
        {
          truncate: false,
          urlDepth
        }
      );
      if (sanitized !== current) {
        let reencoded = String(sanitized);
        for (
          let layer = 0;
          layer < encodedLayers;
          layer += 1
        ) {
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

  function sanitizeCapturedParameters(rawParameters, urlDepth = 0) {
    let changed = false;
    const value = rawParameters
      .split("&")
      .map((segment) => {
        const separatorIndex = segment.indexOf("=");
        if (separatorIndex < 0) {
          const decodedSegment = decodeUrlComponentLenient(segment);
          const sanitizedSegment = sanitizeCapturedDecodedValue(
            decodedSegment,
            "",
            urlDepth
          );
          if (!sanitizedSegment.changed) {
            return segment;
          }
          changed = true;
          return encodeURIComponent(sanitizedSegment.value);
        }

        const rawKey = segment.slice(0, separatorIndex);
        const rawValue = segment.slice(separatorIndex + 1);
        const decodedKey = decodeUrlComponentFully(rawKey);
        const key = decodedKey.value;
        if (decodedKey.exhausted || isSecretKey(key)) {
          changed = true;
          return `${rawKey}=${encodeURIComponent(`[REDACTED:${key || "value"}]`)}`;
        }
        const decodedValue = decodeUrlComponentLenient(rawValue);
        const sanitizedValue = sanitizeCapturedDecodedValue(
          decodedValue,
          key,
          urlDepth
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

  function sanitizeCapturedPath(source, hostname) {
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
        return encodeURIComponent(
          "[REDACTED:deeply-encoded-path]"
        );
      }
      const isKarteImplicitApiKey =
        index === firstValueIndex &&
        /(?:^|\.)karte(?:cdn)?\.(?:io|com|tech)$/i.test(hostname) &&
        /^[a-f0-9]{32}$/i.test(decoded);
      if (isKarteImplicitApiKey) {
        changed = true;
        return encodeURIComponent("[REDACTED:path-secret]");
      }
      const sanitized = serializeScalar(
        decoded,
        "",
        {
          truncate: false
        }
      );
      if (sanitized === decoded) {
        return segment;
      }
      changed = true;
      return encodeURIComponent(String(sanitized));
    });
    return changed
      ? {
          changed: true,
          value:
            `${source.slice(0, pathStart)}` +
            `${sanitizedSegments.join("/")}${source.slice(pathEnd)}`
        }
      : {
          changed: false,
          value: source
      };
  }

  function sanitizeCanonicalKartePath(source, parsedUrl) {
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

  function sanitizeCapturedNestedUrlValue(value, urlDepth = 0) {
    const source = String(value);
    const leadingWhitespace = source.match(/^\s*/)?.[0] || "";
    const candidate = source.slice(leadingWhitespace.length);
    const candidateProbe = candidate.replace(/[\t\r\n]/g, "");
    if (
      !/^(?:[a-z][a-z0-9+.-]*:|[\\/]{2})/i.test(candidateProbe)
    ) {
      return source;
    }
    if (urlDepth >= maxUrlNestingDepth) {
      return `${leadingWhitespace}[REDACTED:deeply-nested-url]`;
    }
    const sanitized = sanitizeCapturedUrl(
      candidate,
      urlDepth + 1
    );
    return sanitized === candidate
      ? source
      : `${leadingWhitespace}${sanitized}`;
  }

  function sanitizeCapturedEmbeddedUrls(value, urlDepth = 0) {
    const pattern = new RegExp(
      embeddedUrlPattern.source,
      embeddedUrlPattern.flags
    );
    let changed = false;
    const output = String(value).replace(pattern, (candidate) => {
      if (urlDepth >= maxUrlNestingDepth) {
        changed = true;
        return "[REDACTED:deeply-nested-url]";
      }
      const sanitized = sanitizeCapturedUrl(
        candidate,
        urlDepth + 1
      );
      if (sanitized !== candidate) {
        changed = true;
        return sanitized;
      }
      return candidate;
    });
    return {
      changed,
      value: changed ? output : String(value)
    };
  }

  function sanitizeCapturedUrl(rawUrl, urlDepth = 0) {
    const original = String(rawUrl || "");
    /*
     * Raw values are kept in the extension's in-memory recording flow.
     * Display and export masking are applied later in the DevTools panel so
     * personal data and secrets can be toggled independently.
     */
    if (!MASK_SECRETS_DURING_CAPTURE) {
      return original;
    }
    const protocolRelative = /^[\\/]{2}/.test(original);
    const workingOriginal = protocolRelative
      ? `https:${original}`
      : original;
    let rawSource = workingOriginal;
    let rawUserInfoChanged = false;
    const rawSchemeMatch =
      rawSource.match(/^[a-z][a-z0-9+.-]*:\/\//i);
    if (rawSchemeMatch) {
      const authorityStart = rawSchemeMatch[0].length;
      const authorityEndOffset = rawSource
        .slice(authorityStart)
        .search(/[/?#]/);
      const authorityEnd = authorityEndOffset < 0
        ? rawSource.length
        : authorityStart + authorityEndOffset;
      const authority = rawSource.slice(
        authorityStart,
        authorityEnd
      );
      const atIndex = authority.lastIndexOf("@");
      if (atIndex >= 0) {
        rawSource =
          `${rawSource.slice(0, authorityStart)}` +
          `${encodeURIComponent("[REDACTED:userinfo]")}@` +
          `${authority.slice(atIndex + 1)}` +
          `${rawSource.slice(authorityEnd)}`;
        rawUserInfoChanged = true;
      }
    }
    let parsedUrl;
    try {
      parsedUrl = new URL(workingOriginal);
    } catch {
      if (rawUserInfoChanged) {
        return protocolRelative && rawSource.startsWith("https:")
          ? rawSource.slice("https:".length)
          : rawSource;
      }
      return /^(?:[a-z][a-z0-9+.-]*:|[\\/]{2})[^?#]*@/i.test(
        workingOriginal.replace(/[\t\r\n]/g, "")
      )
        ? "[REDACTED:malformed-url-userinfo]"
        : original;
    }

    let changed = rawUserInfoChanged;
    let source = rawSource;
    const schemeMatch = source.match(/^[a-z][a-z0-9+.-]*:\/\//i);
    if (schemeMatch && !rawUserInfoChanged) {
      const authorityStart = schemeMatch[0].length;
      const authorityEndOffset = source
        .slice(authorityStart)
        .search(/[/?#]/);
      const authorityEnd = authorityEndOffset < 0
        ? source.length
        : authorityStart + authorityEndOffset;
      const authority = source.slice(authorityStart, authorityEnd);
      const atIndex = authority.lastIndexOf("@");
      if (atIndex >= 0) {
        source =
          `${source.slice(0, authorityStart)}` +
          `${encodeURIComponent("[REDACTED:userinfo]")}@` +
          `${authority.slice(atIndex + 1)}${source.slice(authorityEnd)}`;
        changed = true;
      }
    }
    if (
      !changed &&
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
      parsedUrl
    );
    source = canonicalKartePath.value;
    changed ||= canonicalKartePath.changed;

    const sanitizedPath = sanitizeCapturedPath(
      source,
      parsedUrl.hostname.replace(/\.$/, "")
    );
    source = sanitizedPath.value;
    changed ||= sanitizedPath.changed;

    let hashIndex = source.indexOf("#");
    const queryEnd = hashIndex >= 0 ? hashIndex : source.length;
    const queryStart = source.indexOf("?");
    if (queryStart >= 0 && queryStart < queryEnd) {
      const sanitizedQuery = sanitizeCapturedParameters(
        source.slice(queryStart + 1, queryEnd),
        urlDepth
      );
      if (sanitizedQuery.changed) {
        source =
          `${source.slice(0, queryStart + 1)}` +
          `${sanitizedQuery.value}${source.slice(queryEnd)}`;
        changed = true;
      }
    }

    hashIndex = source.indexOf("#");
    if (hashIndex >= 0) {
      const rawFragment = source.slice(hashIndex + 1);
      const fragmentQueryStart = rawFragment.indexOf("?");
      const rawFragmentPrefix = fragmentQueryStart >= 0
        ? rawFragment.slice(0, fragmentQueryStart)
        : "";
      let fragmentPrefix = fragmentQueryStart >= 0
        ? `${rawFragmentPrefix}?`
        : "";
      let fragmentPrefixChanged = false;
      if (rawFragmentPrefix) {
        const decodedPrefix = decodeUrlComponentLenient(
          rawFragmentPrefix
        );
        const sanitizedPrefix = sanitizeCapturedDecodedValue(
          decodedPrefix,
          "",
          urlDepth
        );
        if (sanitizedPrefix.changed) {
          fragmentPrefix =
            `${encodeURIComponent(sanitizedPrefix.value)}?`;
          fragmentPrefixChanged = true;
        }
      }
      const fragmentParameters = fragmentQueryStart >= 0
        ? rawFragment.slice(fragmentQueryStart + 1)
        : rawFragment;
      const sanitizedFragment = sanitizeCapturedParameters(
        fragmentParameters,
        urlDepth
      );
      if (fragmentPrefixChanged || sanitizedFragment.changed) {
        source =
          `${source.slice(0, hashIndex + 1)}${fragmentPrefix}` +
          sanitizedFragment.value;
        changed = true;
      } else {
        const decodedFragment = decodeUrlComponentLenient(rawFragment);
        const sanitizedDecodedFragment = serializeScalar(
          decodedFragment,
          "",
          {
            truncate: false,
            urlDepth
          }
        );
        if (sanitizedDecodedFragment !== decodedFragment) {
          source =
            `${source.slice(0, hashIndex + 1)}` +
            encodeURIComponent(String(sanitizedDecodedFragment));
          changed = true;
        }
      }
    }
    if (!changed) {
      return original;
    }
    return protocolRelative && source.startsWith("https:")
      ? source.slice("https:".length)
      : source;
  }

  function serializeScalar(
    value,
    key = "",
    {
      truncate = true,
      urlDepth = 0
    } = {}
  ) {
    if (typeof value !== "string") {
      return value;
    }
    if (!MASK_SECRETS_DURING_CAPTURE) {
      return truncate && value.length > 4000
        ? `${value.slice(0, 4000)}…`
        : value;
    }
    if (isSecretKey(key)) {
      return `[REDACTED:${key || "secret"}]`;
    }
    const sanitizedUrlValue = sanitizeCapturedNestedUrlValue(
      value,
      urlDepth
    );
    if (sanitizedUrlValue !== value) {
      return sanitizedUrlValue;
    }
    const embeddedUrls = sanitizeCapturedEmbeddedUrls(
      value,
      urlDepth
    );
    if (
      structuredTextContainsSecret(
        embeddedUrls.value,
        0,
        urlDepth
      )
    ) {
      return "[REDACTED:embedded-secret]";
    }
    return truncate && embeddedUrls.value.length > 4000
      ? `${embeddedUrls.value.slice(0, 4000)}…`
      : embeddedUrls.value;
  }

  function isCaptureInputRoot(eventType, path) {
    if (eventType === "queue-push") return path.length === 2 && path[0] === "items" && typeof path[1] === "number";
    if (eventType === "page-snapshot") {
      return path[0] === "queues" && typeof path[1] === "number" && (
        (path.length === 4 && path[2] === "items" && typeof path[3] === "number") ||
        (path.length === 6 && path[2] === "calls" && typeof path[3] === "number" && path[4] === "items" && typeof path[5] === "number")
      );
    }
    if (eventType === "api-call") return path.length === 1 && path[0] === "arguments";
    if (eventType === "alloy-command") return (path.length === 1 && path[0] === "options") ||
      (path.length === 2 && path[0] === "details" && path[1] === "options");
    return false;
  }

  function captureLimit(capture, reason, path, limit, originalSize) {
    capture.truncated = true;
    // Diagnostics are capped, but every completely unread queue slot needs
    // its identity for a later load snapshot. Store indices separately.
    if (capture.eventType === "page-snapshot" && (reason === "characters" || reason === "nodes") &&
        isCaptureInputRoot(capture.eventType, path)) {
      (capture.unreadRoots ??= []).push(path);
    }
    if (capture.reasons.length >= 50) return;
    const location = path.map((part) => typeof part === "number" ? `[${part}]` : String(part).slice(0, 80)).join(".").slice(0, 300);
    if (capture.reasons.some((item) => item.reason === reason && item.path === location)) return;
    capture.reasons.push({ reason, path: location, limit, ...(originalSize == null ? {} : { originalSize }) });
  }

  function captureString(value, key, capture, budget, path) {
    value = String(value ?? "");
    const allowed = Math.min(CAPTURE_LIMITS.maxStringLength, budget.characters);
    const limited = value.length > allowed;
    if (limited) captureLimit(capture, budget.characters < CAPTURE_LIMITS.maxStringLength ? "characters" : "string", path,
      budget.characters < CAPTURE_LIMITS.maxStringLength ? budget.maxCharacters : CAPTURE_LIMITS.maxStringLength, value.length);
    const text = serializeScalar(limited ? value.slice(0, Math.max(0, allowed - 1)) : value, key, { truncate: false });
    const result = limited && allowed > 0 ? `${text}…` : text;
    budget.characters = Math.max(0, budget.characters - result.length);
    return result;
  }

  function serialize(value, depth = 0, key = "", seen = new WeakSet(), capture, path = [], input = false) {
    if (isCaptureInputRoot(capture.eventType, path)) { depth = 0; input = true; }
    const budget = input ? capture.input : capture.metadata;
    if (budget.nodes <= 0) {
      captureLimit(capture, "nodes", path, input ? CAPTURE_LIMITS.maxNodes : 2000);
      return "[Capture node limit]";
    }
    budget.nodes -= 1;
    if (value == null || typeof value === "boolean" || typeof value === "number") {
      return value;
    }
    if (typeof value === "string") {
      return captureString(value, key, capture, budget, path);
    }
    if (typeof value === "bigint") {
      return captureString(String(value), key, capture, budget, path);
    }
    if (typeof value === "function") {
      return captureString(`[Function ${value.name || "anonymous"}]`, key, capture, budget, path);
    }
    if (depth > CAPTURE_LIMITS.maxDepth) {
      captureLimit(capture, "depth", path, CAPTURE_LIMITS.maxDepth);
      return "[Max depth]";
    }
    if (typeof value !== "object") {
      return captureString(String(value), key, capture, budget, path);
    }
    // gtag('js', new Date()) would otherwise serialize as {}. Read the
    // intrinsic value rather than invoking a page-defined toJSON method.
    if (Object.prototype.toString.call(value) === "[object Date]") {
      try {
        const time = Date.prototype.getTime.call(value);
        const date = Number.isFinite(time) ? Date.prototype.toISOString.call(value) : "Invalid Date";
        return captureString(date, key, capture, budget, path);
      } catch { /* A non-Date may declare the Date toStringTag. */ }
    }
    if (seen.has(value)) {
      captureLimit(capture, "circular", path, 0);
      return "[Circular]";
    }
    seen.add(value);

    if (value instanceof Error) {
      const serializedError = {
        name: captureString(String(value.name || ""), "name", capture, budget, [...path, "name"]),
        message: captureString(String(value.message || ""), "message", capture, budget, [...path, "message"]),
        stack: captureString(
          value.stack?.split("\n").slice(0, 8).join("\n"),
          "stack", capture, budget, [...path, "stack"]
        )
      };
      seen.delete(value);
      return serializedError;
    }

    if (Array.isArray(value) || Object.prototype.toString.call(value) === "[object Arguments]") {
      const length = Math.min(Number(value.length) || 0, CAPTURE_LIMITS.maxArrayItems);
      if (value.length > length) captureLimit(capture, "array", path, CAPTURE_LIMITS.maxArrayItems, value.length);
      const serializedArray = new Array();
      for (let index = 0; index < length; index += 1) {
        if (budget.nodes <= 0 || budget.characters <= 0) {
          captureLimit(capture, budget.nodes <= 0 ? "nodes" : "characters", path, budget.nodes <= 0 ? budget.maxNodes : budget.maxCharacters, value.length);
          break;
        }
        try {
          serializedArray.push(serialize(value[index], depth + 1, "", seen, capture, [...path, index], input));
        } catch {
          budget.nodes = Math.max(0, budget.nodes - 1);
          captureLimit(capture, "unreadable", [...path, index], 0);
          serializedArray.push(captureString("[Unreadable]", "", capture, budget, [...path, index]));
        }
      }
      seen.delete(value);
      return serializedArray;
    }

    const output = {};
    const properties = Object.keys(value);
    if (properties.length > CAPTURE_LIMITS.maxObjectKeys) captureLimit(capture, "object", path, CAPTURE_LIMITS.maxObjectKeys, properties.length);
    for (const property of properties.slice(0, CAPTURE_LIMITS.maxObjectKeys)) {
      if (budget.nodes <= 0 || property.length > budget.characters) {
        captureLimit(capture, budget.nodes <= 0 ? "nodes" : "characters", path, budget.nodes <= 0 ? budget.maxNodes : budget.maxCharacters);
        break;
      }
      budget.characters -= property.length;
      try {
        const child =
          MASK_SECRETS_DURING_CAPTURE && isSecretKey(property)
            ? `[REDACTED:${property}]`
            : serialize(
                value[property],
                depth + 1,
                property,
                seen, capture, [...path, property], input
              );
        Object.defineProperty(output, property, { value: child, enumerable: true, writable: true, configurable: true });
      } catch (error) {
        budget.nodes = Math.max(0, budget.nodes - 1);
        let message = "unknown";
        try { message = String(error?.message || "unknown").slice(0, 200); } catch { /* An error can itself have throwing accessors. */ }
        captureLimit(capture, "unreadable", [...path, property], 0);
        Object.defineProperty(output, property, { value: captureString(`[Unreadable: ${message}]`, "errorMessage", capture, budget, [...path, property]), enumerable: true, writable: true, configurable: true });
      }
    }
    seen.delete(value);
    return output;
  }

  function captureKind(value) {
    try {
      if (Object.prototype.toString.call(value) === "[object Arguments]") {
        return "arguments";
      }
      if (Array.isArray(value)) {
        return "array";
      }
      if (value !== null && typeof value === "object") {
        return "object";
      }
      return "primitive";
    } catch {
      return "unknown";
    }
  }

  // Live synchronous stack only. Retain Google container IDs or strict public
  // Adobe CDN path keys (for separate resource-body verification). Never keep
  // stack strings, source URLs or credentials; do not infer ownership.
  const stackTools = (() => {
    try {
      const ctor = Object.getOwnPropertyDescriptor(globalThis, "Error")?.value;
      const capture = ctor && Object.getOwnPropertyDescriptor(ctor, "captureStackTrace")?.value;
      if (typeof capture === "function" &&
          Function.prototype.toString.call(capture) === "function captureStackTrace() { [native code] }" &&
          Function.prototype.toString.call(ctor) === "function Error() { [native code] }") return { ctor, capture };
    } catch { /* Custom page APIs are not needed for normal input capture. */ }
  })();
  let stackBudgetStart = 0, stackBudgetUsed = 0;
  // Keep in sync with the canonical Adobe resource-key validator in the panel.
  const adobeFrameKey = /^https:\/\/assets\.adobedtm\.com(\/(?:[0-9a-f]{12,64}\/){1,4}(?:launch-[a-f0-9]{8,64}(?:-(?:staging|development))?|satelliteLib-[a-f0-9]{16,64}(?:-(?:staging|development))?|RC[a-f0-9]{32}-source)(?:\.min)?\.js):\d+:\d+$/;
  function liveCallerEvidence(appMeasurementTrap) {
    try {
      if (!stackTools || Object.getOwnPropertyDescriptor(globalThis, "Error")?.value !== stackTools.ctor ||
          "prepareStackTrace" in stackTools.ctor) return;
      // Don't overwrite a site's stack depth or call its formatter/accessors.
      const limit = Object.getOwnPropertyDescriptor(stackTools.ctor, "stackTraceLimit")?.value;
      if (!Number.isInteger(limit) || limit < 1 || limit > 64) return;
      const now = Date.now();
      if (now - stackBudgetStart >= 1000 || now < stackBudgetStart) {
        stackBudgetStart = now; stackBudgetUsed = 0;
      }
      if (stackBudgetUsed >= 200) return;
      stackBudgetUsed++;
      const holder = {};
      stackTools.capture(holder, appMeasurementTrap || captureMessage);
      const stack = holder.stack;
      if (typeof stack !== "string" || stack.length > 32_768) return;
      const ids = [], adobeKeys = [];
      const frames = stack.split("\n", 33).slice(1);
      let directPageCaller;
      for (const [index, frame] of frames.entries()) {
        if (/^\s*at async\s/.test(frame)) break;
        // Match the *frame location*, not a URL in a query parameter, source
        // function name, fragment, eval-origin or error message.
        const loc = /^\s*at (?:[^()]* \((https?:\/\/[^()\s]+)\)|(https?:\/\/[^()\s]+))$/.exec(frame);
        if (!loc) continue;
        const location = loc[1] || loc[2];
        // Only the first frame outside the method proxy can identify its
        // immediate caller. Record a category, never a URL or source text.
        if (appMeasurementTrap && index === 0 && /:\d+:\d+$/.test(location)) {
          const caller = new URL(location.replace(/:\d+:\d+$/, ""));
          const page = new URL(window.location.href);
          caller.hash = page.hash = "";
          if (caller.href === page.href) directPageCaller = "document";
          else if (caller.origin === page.origin) directPageCaller = "same-origin";
        }
        if (location.startsWith("https://assets.adobedtm.com/")) {
          const key = adobeFrameKey.exec(location)?.[1];
          if (key && adobeKeys.length <= 8 && !adobeKeys.includes(key)) adobeKeys.push(key);
          continue;
        }
        const file = /^https:\/\/(?:www\.)?googletagmanager\.com\/gtm\.js\?([^#\s]+):\d+:\d+$/.exec(location);
        if (!file || file[1].length > 2048) continue;
        const values = new URL("https://www.googletagmanager.com/gtm.js?" + file[1]).searchParams.getAll("id");
        if (ids.length <= 8 && values.length === 1 && /^GTM-[A-Z0-9]{1,32}$/.test(values[0]) && !ids.includes(values[0])) {
          ids.push(values[0]);
        }
      }
      // Discard an overflowing family, without erasing evidence for the other.
      return {
        ...(directPageCaller ? { directPageCaller } : {}),
        ...(ids.length && ids.length <= 8 ? { gtmCallerIds: ids } : {}),
        ...(adobeKeys.length && adobeKeys.length <= 8 ? { adobeCallerKeys: adobeKeys } : {})
      };
    } catch { /* Observation must not change a site's SDK behavior. */ }
  }

  function captureMessage(eventType, payload, knownEvidence) {
    if (!active) {
      return;
    }
    // Recorder envelope metadata has its own small allowance, so a large input
    // cannot erase its occurrence index, queue length or capture provenance.
    const capture = { eventType, truncated: false, reasons: [],
      input: { nodes: CAPTURE_LIMITS.maxNodes, maxNodes: CAPTURE_LIMITS.maxNodes, characters: CAPTURE_LIMITS.maxCharacters, maxCharacters: CAPTURE_LIMITS.maxCharacters },
      metadata: { nodes: 2000, maxNodes: 2000, characters: 64 * 1024, maxCharacters: 64 * 1024 }
    };
    const hasInputEnvelope = ["queue-push", "page-snapshot", "api-call", "alloy-command"].includes(eventType);
    const caller = hasInputEnvelope && eventType !== "page-snapshot"
      ? knownEvidence ?? liveCallerEvidence() : undefined;
    // A page may extend Object.prototype; never forward inherited evidence or
    // invoke a getter in place of a missing field on a direct-to-queue relay.
    const gtmCallerIds = caller && Object.getOwnPropertyDescriptor(caller, "gtmCallerIds")?.value;
    const adobeCallerKeys = caller && Object.getOwnPropertyDescriptor(caller, "adobeCallerKeys")?.value;
    const capturedPayload = serialize(payload, 0, "", new WeakSet(), capture, [], !hasInputEnvelope);
    for (const path of capture.unreadRoots ?? []) {
      const queue = capturedPayload.queues?.[path[1]];
      const group = path.length === 4 ? queue : queue?.calls?.[path[3]];
      if (Array.isArray(group?.items)) {
        if (!Object.hasOwn(group, "omittedIndices")) group.omittedIndices = [];
        group.omittedIndices.push(path.at(-1));
      }
    }
    return {
      source: SOURCE,
      direction: "page-to-extension",
      event: {
        id: crypto.randomUUID?.() || `${Date.now()}-${Math.random()}`,
        sessionId,
        eventType,
        timestamp: Date.now(),
        pageUrl: sanitizeCapturedUrl(location.href),
        frameUrl: sanitizeCapturedUrl(location.href),
        isTopFrame: window === window.top,
        ...(gtmCallerIds?.length ? { gtmCallerIds } : {}),
        ...(adobeCallerKeys?.length ? { adobeCallerKeys } : {}),
        payload: capturedPayload,
        ...(capture.truncated ? { captureTruncation: { truncated: true, reasons: capture.reasons, limits: CAPTURE_LIMITS } } : {})
      }
    };
  }

  function emit(eventType, payload = {}, knownEvidence) {
    const message = captureMessage(eventType, payload, knownEvidence);
    if (message) window.postMessage(message, "*");
  }

  function wrapQueueTarget(queueName, queue) {
    if (
      !active ||
      !queue ||
      (typeof queue !== "object" && typeof queue !== "function")
    ) {
      return;
    }

    const existingRegistration = wrappedQueues.get(queue);
    if (existingRegistration) {
      if (queue.push === existingRegistration.monitoredPush) {
        return;
      }
      existingRegistration.enabled = false;
      wrappedQueues.delete(queue);
    }

    const originalPush = queue.push;
    if (typeof originalPush !== "function") {
      return;
    }

    /*
     * Yahooのytag.jsは初期化時に
     *   yjDataLayer.push === Array.prototype.push
     * を確認し、先に置換されていると処理を中止する。そのため
     * yjDataLayerだけはvendor初期化前のArrayを絶対に変更せず、
     * vendorがArray subclassへ置き換えた後だけ監視する。
     *
     * lyDataLayerの現行実装にはpush identityのguardがなく、raw Arrayを
     * for-ofで消費して専用dispatcherへ置換する。初期命令を失わないため、
     * こちらはraw Arrayの段階から監視する。
     */
    if (
      queueName === "yjDataLayer" &&
      Array.isArray(queue) &&
      originalPush === Array.prototype.push
    ) {
      return;
    }
    if (
      queueName === "lyDataLayer" &&
      !Array.isArray(queue) &&
      queue.isSetup !== true
    ) {
      return;
    }

    const registration = {
      originalPush,
      monitoredPush: null,
      enabled: true
    };

    function monitoredPush(...items) {
      // A vendor may still delegate to our old push after installing its
      // own. A retired wrapper must not advance the outer observer's slot.
      if (!registration.enabled || !active) return Reflect.apply(originalPush, this, items);
      const targetQueue =
        this &&
        (typeof this === "object" || typeof this === "function")
          ? this
          : queue;
      const queueIdentity = observeQueueIdentity(targetQueue, {
        beforePush: true
      });
      let emittedInput = false;
      if (!items.every((item) =>
        item && typeof item === "object" && internalGoogleRoutingCommands.has(item)
      )) {
        try {
          const pending = pendingMetaDispatch;
          const metaForward = queueName === "fbq.queue" && pending?.queue === targetQueue &&
            items.some(item => captureKind(item) === "arguments" && item.length === pending.args.length &&
              pending.args.every((arg, i) => Object.is(arg, item[i])));
          const ttForward = queueName === "ttq" && pendingTikTokCall?.owner === targetQueue &&
            items.some(item => Array.isArray(item) && item.length === pendingTikTokCall.args.length + 1 &&
              item[0] === pendingTikTokCall.method && pendingTikTokCall.args.every((arg, i) => Object.is(arg, item[i + 1])));
          // Use direct API evidence for a synchronous forward, not the
          // intervening SDK. If another dispatcher placed itself above our
          // saved push, its own stack is not evidence about the page caller.
          let caller = {};
          try {
            caller = metaForward ? pending.caller || {} : ttForward ? pendingTikTokCall.caller || {} :
              Object.getOwnPropertyDescriptor(targetQueue, "push")?.value === monitoredPush ? undefined : {};
          } catch { /* Unknown dispatcher: retain the input without claiming a caller. */ }
          emit("queue-push", {
            queueName,
            items,
            itemKinds: items.map(captureKind),
            queueStartIndex: queueIdentity.queueLength,
            queueInstanceId: queueIdentity.queueInstanceId,
            queueGeneration: queueIdentity.queueGeneration
          }, caller);
          if (queueIdentity.queueLength != null) {
            const identity = queueIdentities.get(targetQueue);
            items.forEach((item, i) => rememberQueueSlot(identity, item, queueIdentity.queueLength + i));
          }
          emittedInput = true;
          if (ttForward) {
            pendingTikTokCall.queued = true;
          }
          // The real Pixel dispatcher can enqueue its own Arguments under a
          // consent lock. In that case the existing queue observation wins and
          // keeps the same occurrence identity as any later queue snapshot.
          if (metaForward) {
            pending.observedInQueue = true;
          }
        } catch {
          // 観測用のserialize等が失敗しても、媒体本来のpushは必ず続行する。
        }
      }
      try {
        return Reflect.apply(originalPush, this, items);
      } finally {
        updateQueueLength(targetQueue);
        if (queueName === "yjDataLayer" && emittedInput && Array.isArray(targetQueue)) {
          const previousSnapshot = yahooSnapshotStates.get(targetQueue);
          const startIndex = queueIdentity.queueLength;
          const contiguous = startIndex === 0 || Boolean(previousSnapshot &&
              previousSnapshot.queueInstanceId === queueIdentity.queueInstanceId &&
              previousSnapshot.queueGeneration === queueIdentity.queueGeneration &&
              previousSnapshot.length === startIndex);
          if (contiguous && targetQueue.length === startIndex + items.length) {
            yahooSnapshotStates.set(targetQueue, {
              queueInstanceId: queueIdentity.queueInstanceId,
              queueGeneration: queueIdentity.queueGeneration,
              length: targetQueue.length
            });
          }
        }
      }
    }
    registration.monitoredPush = monitoredPush;

    try {
      Object.defineProperty(monitoredPush, "__mfrOriginalPush", {
        value: originalPush,
        enumerable: false
      });
      queue.push = monitoredPush;
      wrappedQueues.set(queue, registration);
    } catch {
      // 凍結済みキューなど、変更できないものはネットワーク側のみで観測する。
    }
  }

  function wrapQueue(queueName, recoverQueueHistory) {
    try {
      const queue = window[queueName];
      const previous = wrappedQueues.get(queue);
      const discovered = recoverQueueHistory && queueName !== "yjDataLayer" &&
        Array.isArray(queue) && (!queueIdentities.has(queue) ||
          (previous && queue.push !== previous.monitoredPush));
      wrapQueueTarget(queueName, queue);
      if (discovered) {
        // New queues and replacement dispatchers can receive commands
        // before our next scan. Existing occurrence IDs prevent replay.
        const snapshot = snapshotQueue(queueName, queue);
        if (snapshot.items.length) {
          emit("page-snapshot", { reason: "queue-discovered", queues: [snapshot] });
        }
      }
    } catch {
      // An unsupported queue must not prevent observing the other vendors.
    }
  }

  function snapshotQueue(queueName, queue = window[queueName]) {
    if (!Array.isArray(queue)) {
      return null;
    }
    // Keep queue indices stable while omitting Recorder's own read commands.
    const items = queue.slice(-100).map((item) =>
      item && typeof item === "object" && internalGoogleRoutingCommands.has(item) ? null : item
    );
    const queueIdentity = snapshotPositions(queue, items);
    const snapshot = {
      queueName,
      ...queueIdentity,
      length: queue.length,
      items,
      itemKinds: items.map(captureKind)
    };
    if (queueName === "yjDataLayer") {
      yahooSnapshotStates.set(queue, {
        queueInstanceId: queueIdentity.queueInstanceId,
        queueGeneration: queueIdentity.queueGeneration,
        length: queue.length
      });
    }
    return snapshot;
  }

  function catchUpYahooQueue({ emitHistory = true } = {}) {
    try {
      const queue = window.yjDataLayer;
      if (!Array.isArray(queue)) {
        previousYahooQueue = null;
        previousYahooQueueWasNative = false;
        return;
      }
      const isNative = queue.push === Array.prototype.push;
      // ytag.js copies the raw Array into its dispatcher Array, preserving
      // entries and indices. Only that exact copied prefix shares an identity;
      // equal-looking payloads or an arbitrary replacement do not.
      if (queue !== previousYahooQueue && previousYahooQueueWasNative &&
          previousYahooQueue && !isNative &&
          previousYahooQueue.length <= queue.length &&
          previousYahooQueue.length <= 10_000) {
        let copiedPrefix = true;
        for (let index = 0; index < previousYahooQueue.length; index += 1) {
          if (queue[index] !== previousYahooQueue[index]) {
            copiedPrefix = false;
            break;
          }
        }
        if (copiedPrefix) {
          observeQueueIdentity(previousYahooQueue);
          const previousIdentity = queueIdentities.get(previousYahooQueue);
          if (previousIdentity) {
            queueIdentities.set(queue, {
              ...previousIdentity,
              lastKnownLength: queue.length
            });
          }
          const previousSnapshot = yahooSnapshotStates.get(previousYahooQueue);
          if (previousSnapshot) {
            yahooSnapshotStates.set(queue, { ...previousSnapshot });
          }
        }
      }
      previousYahooQueue = queue;
      previousYahooQueueWasNative = isNative;
      const identity = observeQueueIdentity(queue);
      const previousSnapshot = yahooSnapshotStates.get(queue);
      const sameGeneration = previousSnapshot &&
        previousSnapshot.queueInstanceId === identity.queueInstanceId &&
        previousSnapshot.queueGeneration === identity.queueGeneration;
      if (!emitHistory || queue.length === 0 ||
          (sameGeneration && previousSnapshot.length === queue.length)) {
        return;
      }
      const snapshot = snapshotQueue("yjDataLayer");
      if (!snapshot) return;
      const startIndex = Math.max(0, snapshot.length - snapshot.items.length);
      const firstUnobserved = sameGeneration ? previousSnapshot.length : 0;
      const skip = Math.max(0, firstUnobserved - startIndex);
      snapshot.items = snapshot.items.slice(skip);
      snapshot.itemKinds = snapshot.itemKinds.slice(skip);
      snapshot.snapshotStartIndex += skip;
      if (snapshot.slotIds) snapshot.slotIds = snapshot.slotIds.slice(skip);
      if (snapshot.items.length === 0) return;
      emit("page-snapshot", {
        reason: "yahoo-queue-catch-up",
        title: document.title,
        readyState: document.readyState,
        queues: [snapshot]
      });
    } catch {
      // Read-only history recovery must never interrupt vendor initialization.
    }
  }

  function snapshotMetaQueue(fbqQueue) {
    if (!Array.isArray(fbqQueue)) return null;
    const items = fbqQueue.slice(-100);
    return {
      queueName: "fbq.queue",
      ...snapshotPositions(fbqQueue, items),
      length: fbqQueue.length,
      items,
      itemKinds: items.map(captureKind)
    };
  }

  function snapshotVendorQueues(discoveredOnly = false) {
    const snapshots = [];
    try {
      const meta = !discoveredOnly && snapshotMetaQueue(window.fbq?.queue);
      if (meta) snapshots.push(meta);
    } catch { /* An inaccessible Meta queue must not hide TikTok. */ }

    let ttq;
    try { ttq = window.ttq; } catch { return snapshots; }
    if (ttq && typeof ttq === "object") {
      const calls = [];
      for (const methodName of [
        "_i",
        "_o",
        "_t",
        "track",
        "page",
        "identify",
        "instance"
      ]) {
        let value;
        try {
          value = discoveredOnly
            ? Object.getOwnPropertyDescriptor(ttq, methodName)?.value
            : ttq[methodName];
        } catch { continue; }
        if (Array.isArray(value) && !(discoveredOnly && queueIdentities.has(value))) {
          const items = value.slice(-50);
          const positions = snapshotPositions(value, items);
          if (discoveredOnly && !items.length) continue;
          calls.push({
            methodName,
            ...positions,
            length: value.length,
            items,
            itemKinds: items.map(captureKind)
          });
        }
      }
      if (calls.length > 0) {
        snapshots.push({
          queueName: "ttq",
          calls
        });
      }
    }
    return snapshots;
  }

  // The public fbq function, its _fbq alias, fbq.push and vendor-owned
  // properties remain untouched. Standard stub calls dispatch through its
  // callMethod property; the SDK drains old queue items via a private method.
  function restoreMetaApi() {
    const r = metaApiRegistration;
    if (!r) return;
    r.enabled = false;
    metaApiRegistration = null;
    try {
      if (Object.getOwnPropertyDescriptor(r.owner, "callMethod")?.value === r.proxy) {
        Object.defineProperty(r.owner, "callMethod", { value: r.original });
      }
    } catch { /* Keep any intervening vendor replacement. */ }
  }

  function wrapMetaApi() {
    if (!active) return;
    try {
      const owner = window.fbq;
      const d = typeof owner === "function" ? Object.getOwnPropertyDescriptor(owner, "callMethod") : null;
      if (metaApiRegistration && owner === metaApiRegistration.owner && d?.value === metaApiRegistration.proxy) return;
      restoreMetaApi();
      // Do not manufacture an API, run a getter/setter, or change a read-only slot.
      if (!d?.writable || typeof d.value !== "function") return;
      const r = { owner, original: d.value, enabled: true };
      r.proxy = new Proxy(r.original, {
        apply(target, receiver, args) {
          if (!r.enabled || !active || typeof args[0] !== "string" ||
              !/^(?:init|track(?:Custom|Single(?:Custom)?)?)$/i.test(args[0])) {
            return Reflect.apply(target, receiver, args);
          }
          const previous = pendingMetaDispatch;
          const pending = { args, observedInQueue: false, queue: null };
          let message;
          try {
            pending.queue = Object.getOwnPropertyDescriptor(owner, "queue")?.value;
            message = captureMessage("api-call", { apiName: "fbq", arguments: args, argumentKinds: args.map(captureKind) });
            pending.caller = message?.event;
          } catch { /* The SDK must run even if observation fails. */ }
          pendingMetaDispatch = pending;
          try {
            return Reflect.apply(target, receiver, args);
          } finally {
            pendingMetaDispatch = previous;
            if (r.enabled && active && message && !pending.observedInQueue) {
              try { window.postMessage(message, "*"); } catch { /* Preserve the SDK's result or exception. */ }
            }
          }
        }
      });
      Object.defineProperty(owner, "callMethod", { value: r.proxy });
      metaApiRegistration = r;
    } catch { /* Unsupported page definitions keep the existing queue/HTTP fallback. */ }
  }

  function scanMeta(recoverQueue) {
    if (!active) return;
    try {
      const queue = window.fbq?.queue;
      const previous = wrappedQueues.get(queue);
      const newlySeen = queue !== lastMetaQueue || (previous && queue.push !== previous.monitoredPush);
      lastMetaQueue = queue;
      wrapQueueTarget("fbq.queue", queue);
      wrapMetaApi();
      if (newlySeen && recoverQueue && Array.isArray(queue) && queue.length) {
        emit("page-snapshot", { reason: "meta-queue-discovered", queues: [snapshotMetaQueue(queue)] });
      }
      if (Array.isArray(queue)) {
        metaStubObserver?.disconnect();
        metaStubObserver = null;
      }
    } catch { /* Ignore unsupported page objects. */ }
  }

  function stopMetaBootstrapWatch() {
    try { metaStubObserver?.disconnect(); } catch { /* Page-defined observer. */ }
    metaStubObserver = null;
    try {
      if (metaLoadListener) document.removeEventListener("load", metaLoadListener, true);
    } catch { /* Page-defined event target. */ }
    metaLoadListener = null;
  }

  function watchMetaBootstrap() {
    stopMetaBootstrapWatch();
    if (metaApiRegistration || !active) return;
    // Standard bootstrap inserts the external SDK script, then queues init/
    // PageView synchronously. Check once at the next DOM mutation checkpoint,
    // before the SDK's async script drains them. No DOM traversal or interception.
    if (!lastMetaQueue && typeof window.MutationObserver === "function") {
      metaStubObserver = new window.MutationObserver(() => {
        try {
          if (active && metaStubObserver && typeof window.fbq === "function") scanMeta(true);
        } catch { /* Access to a page-defined global may throw. */ }
      });
      metaStubObserver.observe(document, { childList: true, subtree: true });
    }
    if (typeof document.removeEventListener === "function") {
      metaLoadListener = event => {
        if (!active || event.target?.tagName !== "SCRIPT") return;
        try {
          const url = new URL(event.target.src, location.href);
          if (url.hostname === "connect.facebook.net" && /\/fbevents\.js$/.test(url.pathname)) {
            scanMeta(true);
            stopMetaBootstrapWatch();
          }
        } catch { /* A nonstandard script URL is not evidence of SDK readiness. */ }
      };
      document.addEventListener("load", metaLoadListener, true);
    }
  }

  function wrapLineApi() {
    if (
      !active ||
      !window._ltc ||
      typeof window._lt !== "function"
    ) {
      return;
    }

    if (
      lineApiRegistration &&
      window._lt === lineApiRegistration.monitoredFunction
    ) {
      return;
    }
    if (lineApiRegistration) {
      lineApiRegistration.enabled = false;
      lineApiRegistration = null;
    }

    const originalFunction = window._lt;
    const registration = {
      originalFunction,
      monitoredFunction: null,
      enabled: true
    };

    function monitoredLineApi(...args) {
      if (registration.enabled) {
        try {
          emit("api-call", {
            apiName: "_lt",
            arguments: args,
            argumentKinds: args.map(captureKind)
          });
        } catch {
          // 観測に失敗してもLINE Tag本来の呼び出しと戻り値を優先する。
        }
      }
      return Reflect.apply(originalFunction, this, args);
    }
    registration.monitoredFunction = monitoredLineApi;

    try {
      Object.defineProperty(monitoredLineApi, "__mfrOriginalFunction", {
        value: originalFunction,
        enumerable: false
      });
      window._lt = monitoredLineApi;
      if (window._lt !== monitoredLineApi) {
        registration.enabled = false;
        return;
      }
      lineApiRegistration = registration;
    } catch {
      registration.enabled = false;
    }
  }

  // The standard TikTok bootstrap queues commands in arrays. The mounted SDK
  // instead exposes accessors whose results dispatch directly; retain the API
  // object, original getter semantics, and the identity of instance(id).
  const tikTokTargets = new Map();
  let tikTokRoot = null;
  let pendingTikTokCall = null;
  let tikTokScriptListener = null;

  function restoreTikTokTargets() {
    for (const [owner, slots] of tikTokTargets) {
      for (const [method, slot] of slots) {
        slot.active = false;
        try {
          const current = Object.getOwnPropertyDescriptor(owner, method);
          if (!current || current[slot.field] !== slot.wrapper) continue;
          if (slot.own) Object.defineProperty(owner, method, slot.own);
          else Reflect.deleteProperty(owner, method);
        } catch { /* Leave frozen or vendor-replaced properties alone. */ }
      }
    }
    tikTokTargets.clear();
    tikTokRoot = null;
  }

  function wrapTikTokMethod(owner, method, pixelId) {
    if (!owner || (typeof owner !== "object" && typeof owner !== "function")) return;
    let slots = tikTokTargets.get(owner);
    if (!slots && tikTokTargets.size >= 128) return;
    try {
      const own = Object.getOwnPropertyDescriptor(owner, method);
      const old = slots?.get(method);
      if (old && own?.[old.field] === old.wrapper) return;
      if (old) { old.active = false; slots.delete(method); }
      let descriptor = own;
      for (let proto = Object.getPrototypeOf(owner); !descriptor && proto && proto !== Object.prototype && proto !== Array.prototype; proto = Object.getPrototypeOf(proto)) {
        descriptor = Object.getOwnPropertyDescriptor(proto, method);
      }
      if (!descriptor || (!own && !Object.isExtensible(owner))) return;
      const field = "value" in descriptor ? "value" : "get";
      if (typeof descriptor[field] !== "function" || (own && !own.configurable && (field === "get" || !own.writable))) return;
      const slot = { own, field, active: true, wrapper: null };
      const proxies = new WeakMap();
      const wrap = original => {
        if (typeof original !== "function") return original;
        if (proxies.has(original)) return proxies.get(original);
        const proxy = new Proxy(original, { apply(target, receiver, args) {
          if (!active || !slot.active) return Reflect.apply(target, receiver, args);
          if (method === "instance") {
            const result = Reflect.apply(target, receiver, args);
            if (result !== owner && typeof args[0] === "string" && args[0] && args[0].length <= 128) {
              for (const name of ["page", "track", "identify"]) wrapTikTokMethod(result, name, args[0]);
            }
            return result;
          }
          // Global track/page invokes reporter methods for each pixel. This
          // synchronous fan-out is not additional page input.
          if (pixelId && pendingTikTokCall && !pendingTikTokCall.pixelId && pendingTikTokCall.method === method) {
            return Reflect.apply(target, receiver, args);
          }
          const parent = pendingTikTokCall;
          const call = { owner, method, pixelId, args, queued: false };
          let message;
          try {
            message = captureMessage("api-call", { apiName: "ttq." + method, arguments: args, argumentKinds: args.map(captureKind), ...(pixelId ? { pixelId } : {}) });
            call.caller = message?.event;
          } catch { /* Always forward the actual invocation. */ }
          pendingTikTokCall = call;
          try { return Reflect.apply(target, receiver, args); }
          finally {
            pendingTikTokCall = parent;
            if (!call.queued && message && active && slot.active) {
              try { window.postMessage(message, "*"); } catch { /* Preserve vendor result / exception. */ }
            }
          }
        }});
        proxies.set(original, proxy);
        return proxy;
      };
      slot.wrapper = field === "get" ? function () { return wrap(Reflect.apply(descriptor.get, this, [])); } : wrap(descriptor.value);
      Object.defineProperty(owner, method, { ...descriptor, [field]: slot.wrapper, configurable: own ? own.configurable : true });
      if (!slots) { slots = new Map(); tikTokTargets.set(owner, slots); }
      slots.set(method, slot);
    } catch { /* Non-interposable APIs keep queue/HTTP capture. */ }
  }

  function scanTikTok() {
    try {
      if (!tikTokScriptListener && typeof document.addEventListener === "function") {
        tikTokScriptListener = event => {
          if (!active || event.target?.tagName !== "SCRIPT") return;
          try {
            const url = new URL(event.target.src, location.href);
            if (/(?:^|\.)tiktok\.com$/i.test(url.hostname) && /\/(?:events|main(?:\.[^/]*)?)\.js$/i.test(url.pathname)) scanTikTok();
          } catch { /* Other scripts are not relevant. */ }
        };
        document.addEventListener("load", tikTokScriptListener, true);
      }
      const root = window.ttq;
      if (root !== tikTokRoot) { restoreTikTokTargets(); tikTokRoot = root; }
      for (const method of ["page", "track", "identify", "load", "instance"]) wrapTikTokMethod(root, method, "");
    } catch { /* Fail open for unsupported globals. */ }
  }

  function restoreTikTok() {
    restoreTikTokTargets();
    if (tikTokScriptListener) document.removeEventListener?.("load", tikTokScriptListener, true);
    tikTokScriptListener = null;
  }

  // Only monitor identified AppMeasurement instances. Never initialize a
  // tracker, call s_gi ourselves, or install setters on measurement variables.
  const aaInstances = new Map();
  const aaObservers = new WeakMap();
  const aaFactories = new Map();
  const aaFields = ["pageURL", "referrer"];
  let aaScriptListener = null;

  function aaOwn(object, key) {
    if (object == null) return undefined;
    return Object.getOwnPropertyDescriptor(object, key)?.value;
  }

  function aaField(object, key) {
    if (!object || typeof object !== "object") return;
    const d = Object.getOwnPropertyDescriptor(object, key);
    if (!d) return key in object ? null : undefined;
    if (!Object.hasOwn(d, "value")) return null; // don't invoke page getters
    return !d.value ? undefined : typeof d.value === "string" ? d.value : null;
  }

  function aaState(instance) {
    return { pageURL: aaField(instance, "pageURL"), referrer: aaField(instance, "referrer") };
  }

  function aaPrepared(url) {
    if (typeof url !== "string" || url.length > 131072) return null;
    const { protocol, username, password, origin, pathname, searchParams } = new URL(url);
    // Keep the hit path and split URL checks in sync with appmeasurement-source.js.
    if (!["https:", "http:"].includes(protocol) || username || password ||
        !/^\/b\/ss\/[^/]+\/(?:5\.)?(?:1|10)\/JS-[^/]+\/s\d{10,}$/.test(pathname) ||
        origin.length + pathname.length > CAPTURE_LIMITS.maxStringLength) return null;
    // The standalone MAIN hook cannot import appMeasurementHitFields. Ignore
    // context data (c.&...&.c) and other balanced blocks, including nested keys.
    const blocks = [];
    const fields = Object.create(null);
    for (const [key, value] of searchParams) {
      if (value === "" && key.endsWith(".")) {
        blocks.push(key.slice(0, -1));
      } else if (value === "" && key.startsWith(".")) {
        if (blocks.pop() !== key.slice(1)) return null;
      } else if (!blocks.length && (key === "g" || key === "-g" || key === "r")) {
        if (!value.trim() || Object.hasOwn(fields, key)) return null;
        fields[key] = value;
      }
    }
    if (blocks.length || (fields["-g"] && fields.g?.length !== 255)) return null;
    const prepared = { matches: {} };
    if (fields.g) {
      prepared.pageURL = fields.g + (fields["-g"] || "");
      if (prepared.pageURL.length > CAPTURE_LIMITS.maxStringLength) return null;
      prepared.matches.pageURL = prepared.pageURL === location.href;
    }
    if (fields.r) {
      prepared.referrer = fields.r;
      if (prepared.referrer.length > CAPTURE_LIMITS.maxStringLength) return null;
      prepared.matches.referrer = prepared.referrer === document.referrer;
    }
    return { prepared, hitKey: origin + pathname };
  }

  function aaObserveBuild(instance) {
    // Public API has no unsubscribe. Register once; keep no tracker or
    // payload in our listener and go inert outside a monitored call.
    const register = aaOwn(instance, "registerPreTrackCallback");
    if (typeof register !== "function" || aaObservers.has(instance)) return;
    const observer = { current: null };
    aaObservers.set(instance, observer);
    Reflect.apply(register, instance, [url => {
      const current = observer.current;
      if (!active || !current) return;
      current.count++;
      try { if (current.count === 1) current.hit = aaPrepared(url); }
      catch { /* unavailable: the command still stands */ }
    }]);
  }

  const aaVariable = /^(?:pageURL|referrer|pageName|server|channel|campaign|events|products|purchaseID|transactionID|currencyCode|linkName|linkType|linkTrackVars|linkTrackEvents|(?:eVar|prop|list|hier)\d{1,3})$/;

  function aaVariables(object) {
    const values = {};
    if (!object || typeof object !== "object") return values;
    for (const name of Object.keys(object)) {
      if (!aaVariable.test(name)) continue;
      const value = aaOwn(object, name);
      if (aaFields.includes(name) && !value) continue;
      if (["string", "number", "boolean"].includes(typeof value)) values[name] = value;
    }
    return values;
  }

  function aaInput(reg, method, args, link, trap) {
    const evidence = liveCallerEvidence(trap) || {};
    const s = reg.owner;
    const overridesAt = link ? 3 : 0;
    const origins = {};
    for (const key of aaFields) {
      const override = aaField(args[overridesAt], key);
      const value = aaField(s, key);
      origins[key] = override ? "argument"
        : override === null || value === null || (!link && args[1]) ? "unavailable"
        : !value ? "unset"
        : !reg.previous || reg.previous[key] === null ? "present"
        : reg.previous[key] !== value ? (reg.previousCommandId ? "changed" : "changed-since-attach")
        : reg.previousCommandId ? "retained" : "present";
    }
    // No DOM trees, callback bodies, visitor objects or SDK internals.
    const observed = args.slice(0, link ? 5 : 2).map((arg, index) => {
      if (arg == null || ["string", "number", "boolean"].includes(typeof arg)) return arg;
      if (index === overridesAt && typeof arg === "object") return aaVariables(arg);
      if (typeof arg === "function") return "[関数]";
      return link && index === 0 ? "[リンク要素]" : "[対象外]";
    });
    const account = aaOwn(s, "account");
    const version = aaOwn(s, "version");
    return captureMessage("api-call", {
      apiName: "s." + method,
      arguments: observed,
      account: typeof account === "string" ? account : "",
      version: typeof version === "string" ? version : "",
      origins,
      // The panel may have cleared the comparison baseline without reloading.
      previousCommandId: reg.previousCommandId,
      directPageCaller: aaOwn(evidence, "directPageCaller"),
      // Large eVars can exhaust the metadata budget. Keep the command first.
      variables: aaVariables(s)
    }, evidence);
  }

  // Verify the actual track -> defer -> callback registration in this SDK.
  // Private names change between builds. Never guess from the version or run
  // isReadyToTrack() ourselves: it can start consent / identity work.
  function aaQueuedBuilder(s) {
    const track = aaOwn(s, "track");
    if (typeof track !== "function" || track !== aaOwn(s, "t")) return;
    const source = Function.prototype.toString.call(track).replace(/\s/g, "");
    if (!source.includes(".isReadyToTrack()?")) return;
    const path = /:([\w$]+)\.([\w$]+)\(([\w$]+)\):\1\.([\w$]+)\(\3\);?\}$/.exec(source);
    if (!path) return;
    const defer = aaOwn(s, path[4]);
    const builder = aaOwn(s, path[2]);
    if (typeof defer !== "function" || typeof builder !== "function") return;
    const registration = Function.prototype.toString.call(defer).replace(/\s/g, "");
    if (registration.includes(`.callbackWhenReadyToTrack(${path[1]},${path[1]}.${path[2]},[`)) return builder;
  }

  // 2.6 has a different queue: after ID resolution the SDK drains callbacks
  // via j(), which first checks readiness again, then replays track(overrides,
  // snapshot). Recognize the actual call sites, not just the private names.
  function aaLegacyQueue(s) {
    if (aaOwn(s, "version") !== "2.6.0") return;
    const track = aaOwn(s, "track");
    const defer = aaOwn(s, "fb");
    const drain = aaOwn(s, "j");
    const register = aaOwn(s, "callbackWhenReadyToTrack");
    if (track !== aaOwn(s, "t") ||
        ![track, defer, drain, register].every(fn => typeof fn === "function")) return;
    const code = fn => Function.prototype.toString.call(fn).replace(/\s/g, "");
    if (code(track).includes("t.fb(e)||(i&&t.R(i)") &&
        code(defer).includes("if(!t.isReadyToTrack())") &&
        code(defer).includes("a.push(r),a.push(o),t.callbackWhenReadyToTrack(t,t.track,a)") &&
        code(register).includes("t.o.push(r)") &&
        code(drain).includes("if(t.isReadyToTrack()&&(t.kb(),t.o!=i))") &&
        code(drain).endsWith("(e=t.o.shift()).pb.apply(e.qb,e.nb)}")) {
      return { track, defer, drain, register };
    }
  }

  function aaPreparation(build, reg) {
    if (build.reentered || build.conflict) {
      return { preparation: build.reentered ? "reentered" : "conflict",
        ...(build.uncertainTrack ? { uncertainTrack: true } : {}) };
    }
    if (build.uncertainTrack) return { preparation: "uncertain-track" };
    // If a site locked or replaced the readiness method, the nested-call
    // guard may have been bypassed. Keep the command but not its attribution.
    if (reg.readinessGuardRequired &&
        (!reg.methods.has("isReadyToTrack") ||
         reg.methods.get("isReadyToTrack").proxy !== aaOwn(reg.owner, "isReadyToTrack"))) {
      return { preparation: "unsupported" };
    }
    if (build.count > 1) return { preparation: "multiple" };
    if (build.count === 1) return build.hit || { preparation: "invalid" };
    return { preparation: build.queued ? "no-hit" : "unsupported" };
  }

  function aaQueue(reg, original, receiver, args) {
    const build = reg.invocation;
    const s = reg.owner;
    const observer = aaObservers.get(s);
    if (build && observer && args[0] === s) {
      // A new call can synchronously drain *older* queued work. From this
      // point only the exact callback below may supply this command's URL.
      observer.current = null;
      try {
        const params = args[2];
        const first = aaOwn(params, "0");
        const snapshot = aaOwn(params, "1");
        const track = reg.methods.get("track");
        const replay = reg.legacy && build.waitingForId && !build.reentered &&
          reg.legacy.register === original && aaOwn(s, "fb") === reg.legacy.defer &&
          track?.original === reg.legacy.track && track.proxy === args[1] &&
          params?.length === 2 && snapshot && typeof snapshot === "object";
        const modern = reg.builder && args[1] === reg.builder && params?.length === 1 && first &&
          aaOwn(first, "registerPreTrackCallback") === aaOwn(s, "registerPreTrackCallback");
        if ((!modern && !replay) || build.queued || build.count || receiver !== s || !Array.isArray(params)) {
          build.conflict = true;
        } else {
          build.queued = true;
          // Wrap just this registration. Don't modify the snapshot, inspect
          // its variables or retain it anywhere outside the SDK's own queue.
          // Legacy replay calls the original tracker once, not the recorder's
          // API wrapper: the site made one call, even if the SDK had to wait.
          args[1] = new Proxy(replay ? track.original : reg.builder, {
            apply(fn, owner, values) {
              const previous = observer.current;
              const outer = reg.invocation;
              const valid = active && aaInstances.get(s) === reg;
              if (build.finished || owner !== s || values.length !== (replay ? 2 : 1) ||
                  values[0] !== first || (replay && values[1] !== snapshot)) {
                build.conflict = true;
              }
              if (replay) {
                // tl sets link metadata on the tracker before entering track.
                // A different command resumed inside that call can consume
                // the metadata. Don't assign either mixed Beacon.
                if (reg.draining?.link) {
                  reg.draining.conflict = true;
                  build.conflict = true;
                }
                build.checked = false;
                build.replaying = true;
              }
              observer.current = valid && !build.conflict ? build : null;
              reg.invocation = null;
              try {
                return Reflect.apply(fn, owner, values);
              } finally {
                reg.invocation = outer;
                observer.current = previous;
                if (replay && !build.checked) build.conflict = true;
                build.replaying = false;
                build.finished = true;
                if (build.posted && valid && active && aaInstances.get(s) === reg) {
                  try {
                    emit("appmeasurement-prepared", { commandId: build.id, ...aaPreparation(build, reg) });
                  } catch { /* Never interfere with the original callback. */ }
                }
              }
            }
          });
        }
      } catch { build.conflict = true; }
    }
    return Reflect.apply(original, receiver, args);
  }

  function aaInvoke(reg, method, original, receiver, args, trap) {
    const s = reg.owner;
    const link = method === "tl" || method === "trackLink";
    const observer = aaObservers.get(s);
    let message, skip, delegate, pending;
    const build = { count: 0, link, conflict: Boolean(reg.draining?.link) };
    try {
      // tl delegates to track. The SDK also calls track on ordinary DOM
      // clicks (even when no hit results) and for trackLight.
      // When a 2.6 automatic click/trackLight is deferred, the original
      // flags only survive on the SDK's restored snapshot, not the tracker.
      const restored = reg.draining && method === "track" && args.length === 2 ? args[1] : null;
      skip = !link && (aaOwn(s, "clickObject") || aaOwn(s, "lightProfileID") ||
        aaOwn(restored, "clickObject") || aaOwn(restored, "lightProfileID"));
      delegate = !skip && reg.insideLink && method === "track";
      // A tl reference saved before monitoring bypasses our tl proxy, but
      // still sets these fields before entering track. We observed track,
      // not the original call or its arguments. Do not infer a page view.
      if (!skip && !delegate && !link &&
          ["linkObject", "linkType", "linkName"].some(key =>
            aaOwn(s, key) || aaOwn(restored, key) || aaOwn(args[0], key))) {
        build.uncertainTrack = true;
      }
      if (!skip && !delegate) message = aaInput(reg, method, args, link, trap);
      // In 2.27.0, track() may drain older callbackWhenReadyToTrack entries
      // even when the current hit aborts. Read only the known queue; calling
      // isReadyToTrack() would itself start SDK work.
      const queue = aaOwn(s, "version") === "2.27.0" && aaOwn(s, "j");
      pending = Array.isArray(queue) && aaOwn(queue, "length") > 0;
    } catch { skip = true; }
    if (delegate && !skip) {
      reg.insideLink = false;
      return Reflect.apply(original, receiver, args);
    }
    const parent = observer?.current;
    const outer = reg.invocation;
    // The true tl -> track delegate returned above. An additional API call
    // (including one from a plugin during replay) can overwrite or consume
    // the same link fields. Preserve both records but attribute neither URL.
    if (parent && (parent.link || parent.uncertainTrack || link || build.uncertainTrack)) {
      parent.conflict = true;
      build.conflict = true;
    }
    const insideLink = reg.insideLink;
    build.id = message?.event.id;
    // An automatic click or trackLight inside a plugin is its own operation.
    // Don't let its pre-track callback satisfy the surrounding command.
    reg.invocation = skip ? null : build;
    if (observer) observer.current = skip || pending ? null : build;
    reg.insideLink = link;
    try {
      return Reflect.apply(original, receiver, args);
    } finally {
      reg.insideLink = insideLink;
      reg.invocation = outer;
      if (observer) observer.current = parent;
      if (!skip) {
        try {
          reg.previous = aaState(s);
          reg.previousCommandId = build.id;
          if (active && message && aaInstances.get(s) === reg) {
            const waiting = build.queued && !build.finished && !build.conflict && !build.reentered && !build.uncertainTrack;
            Object.assign(message.event.payload, waiting ? { preparation: "queued" } : aaPreparation(build, reg));
            window.postMessage(message, "*");
            build.posted = true;
          }
        } catch { /* preserve the original return value or exception */ }
      }
    }
  }

  function aaWrap(reg, method, apply) {
    const descriptor = Object.getOwnPropertyDescriptor(reg.owner, method);
    const original = descriptor?.value;
    if (typeof original !== "function" || !descriptor.writable) return;
    if (reg.methods.get(method)?.proxy === original) return;
    const proxy = new Proxy(original, {
      apply: function appMeasurementTrap(fn, receiver, args) {
        if (!active || reg.methods.get(method)?.proxy !== proxy) return Reflect.apply(fn, receiver, args);
        return apply(fn, receiver, args, appMeasurementTrap);
      }
    });
    Object.defineProperty(reg.owner, method, { ...descriptor, value: proxy });
    reg.methods.set(method, { proxy, original });
  }

  function aaAttach(s) {
    if (!s || typeof s !== "object" || aaOwn(s, "_c") !== "s_c" ||
        typeof aaOwn(s, "t") !== "function" || typeof aaOwn(s, "tl") !== "function") return;
    let reg = aaInstances.get(s);
    if (!reg) {
      if (aaInstances.size >= 64) return;
      reg = { owner: s, methods: new Map(), previous: aaState(s), insideLink: false };
      reg.readinessGuardRequired = typeof aaOwn(s, "isReadyToTrack") === "function";
      aaInstances.set(s, reg);
      try { reg.builder = aaQueuedBuilder(s); } catch { /* Only synchronous matching is available. */ }
      try { reg.legacy = aaLegacyQueue(s); } catch { /* Unknown queue: keep the reentry guard. */ }
    }
    if (reg.legacy && aaOwn(s, "j") === reg.legacy.drain) {
      aaWrap(reg, "j", (fn, receiver, args) => {
        // Nothing observed while draining prior work belongs to the surrounding
        // command. Only a verified per-registration callback may restore it.
        const observer = aaObservers.get(s);
        const parent = observer?.current;
        const outer = reg.invocation;
        const draining = reg.draining;
        const insideLink = reg.insideLink;
        reg.insideLink = false;
        const linkBuild = outer?.link ? outer : parent?.link ? parent : null;
        reg.draining = linkBuild ?? draining ?? {};
        // Even callbacks registered before recording or by automatic clicks
        // can consume the outer tl()'s link fields. They have no aaQueue
        // wrapper to report that collision. A nonempty queue is enough to
        // make attribution unsafe, even when only one command is visible.
        if (linkBuild) {
          try {
            const queue = aaOwn(s, "o");
            if (queue != null && (!Array.isArray(queue) || aaOwn(queue, "length"))) linkBuild.conflict = true;
          } catch { linkBuild.conflict = true; }
        }
        if (observer) observer.current = null;
        reg.invocation = null;
        try { return Reflect.apply(fn, receiver, args); }
        finally {
          reg.insideLink = insideLink;
          reg.draining = draining;
          reg.invocation = outer;
          if (observer) observer.current = parent;
        }
      });
    }
    // Even an unrecognized SDK may drain older hits during a later command.
    // In that case suppress attribution but forward the callback unchanged.
    aaWrap(reg, "callbackWhenReadyToTrack", (fn, receiver, args) => aaQueue(reg, fn, receiver, args));
    // A reference to track saved before monitoring bypasses aaInvoke. The SDK
    // still checks readiness on entry. A second check in the same invocation
    // (or any check inside an already resumed callback) makes its scope unsafe.
    // Observe the SDK's own check only; never request consent or readiness.
    aaWrap(reg, "isReadyToTrack", (fn, receiver, args) => {
      const build = aaObservers.get(s)?.current;
      if (build) {
        if ((build.queued && !build.replaying) || build.checked) build.reentered = true;
        build.checked = true;
      }
      const ready = Reflect.apply(fn, receiver, args);
      if (build && reg.legacy) build.waitingForId = ready === false;
      return ready;
    });
    for (const method of ["t", "tl", "track", "trackLink"]) {
      aaWrap(reg, method, (fn, receiver, args, trap) => aaInvoke(reg, method, fn, receiver, args, trap));
    }
    aaObserveBuild(s);
  }

  function aaFactory(owner, name) {
    let reg = aaFactories.get(owner);
    if (!reg) {
      if (aaFactories.size >= 8) return;
      reg = { owner, methods: new Map() };
      aaFactories.set(owner, reg);
    }
    aaWrap(reg, name, (fn, receiver, args) => {
      const s = Reflect.apply(fn, receiver, args);
      try { aaAttach(s); } catch { /* unsupported instance */ }
      return s;
    });
  }

  function scanAppMeasurement() {
    try {
      const instances = aaOwn(window, "s_c_il");
      if (Array.isArray(instances)) {
        for (let i = 0; i < Math.min(instances.length, 128); i++) {
          try { aaAttach(aaOwn(instances, i)); } catch { /* unrelated SDK */ }
        }
      }
      aaAttach(aaOwn(window, "s"));
      const constructor = aaOwn(window, "AppMeasurement");
      if (typeof constructor === "function" && typeof aaOwn(constructor, "getInstance") === "function") {
        aaFactory(window, "s_gi");
        aaFactory(constructor, "getInstance");
      }
    } catch { /* Never change a site's initialization if discovery fails. */ }
  }

  let alloyMonitorAttached = false;
  function attachAlloyMonitor() {
    if (alloyMonitorAttached || globalType("alloy") !== "function") {
      return;
    }

    try {
      window.__alloyMonitors = window.__alloyMonitors || [];
      const monitor = {
        onInstanceCreated(details) {
          emit("alloy-instance-created", details);
        },
        onInstanceConfigured(details) {
          emit("alloy-instance-configured", details);
        },
        onBeforeCommand(details) {
          emit("alloy-command", details);
        },
        onCommandResolved(details) {
          emit("alloy-command-resolved", details);
        },
        onCommandRejected(details) {
          emit("alloy-command-rejected", details);
        }
      };
      window.__alloyMonitors.push(monitor);
      alloyMonitorAttached = true;
      emit("alloy-monitor-attached", {});
    } catch {
      // Alloy実装に干渉しないよう、接続できない場合はネットワーク観測へフォールバック。
    }
  }

  function restoreAppMeasurement() {
    if (aaScriptListener) document.removeEventListener?.("load", aaScriptListener, true);
    aaScriptListener = null;
    for (const map of [aaFactories, aaInstances]) {
      for (const reg of map.values()) {
        for (const [key, { proxy, original }] of reg.methods) {
          try {
            if (aaOwn(reg.owner, key) === proxy) Object.defineProperty(reg.owner, key, { value: original });
          } catch { /* ownership or writability changed */ }
        }
        reg.methods.clear();
      }
      map.clear();
    }
  }

  function scan({ recoverQueueHistory = true } = {}) {
    if (!active) {
      return;
    }
    catchUpYahooQueue({ emitHistory: recoverQueueHistory });
    for (const queueName of knownQueueNames) {
      wrapQueue(queueName, recoverQueueHistory);
    }
    scanMeta(recoverQueueHistory);
    if (recoverQueueHistory) {
      try {
        const queues = snapshotVendorQueues(true);
        if (queues.length) emit("page-snapshot", { reason: "queue-discovered", queues });
      } catch { /* Ignore unsupported vendor objects. */ }
    }
    wrapLineApi();
    scanTikTok();
    scanAppMeasurement();
    attachAlloyMonitor();
  }

  function restoreLineApi() {
    if (!lineApiRegistration) {
      return;
    }
    lineApiRegistration.enabled = false;
    try {
      if (window._lt === lineApiRegistration.monitoredFunction) {
        window._lt = lineApiRegistration.originalFunction;
      }
    } catch {
      // ページ側が再定義した場合は、その状態を優先する。
    }
    lineApiRegistration = null;
  }

  function restoreQueues() {
    for (const [queue, registration] of wrappedQueues.entries()) {
      registration.enabled = false;
      try {
        if (queue.push === registration.monitoredPush) {
          queue.push = registration.originalPush;
        }
      } catch {
        // ページ側が変更したキューは、その状態を優先する。
      }
      wrappedQueues.delete(queue);
    }
    restoreLineApi();
    restoreMetaApi();
    restoreTikTok();
    restoreAppMeasurement();
  }

  function googleRoutingQueue(destinationId) {
    const candidates = [];
    for (const script of Array.from(document.scripts || []).slice(-200)) {
      try {
        const url = new URL(script.src);
        if (!/(?:^|\/)(?:gtag\/js|gtm\.js)$/.test(url.pathname)) continue;
        const id = url.searchParams.get("id") || "";
        if (id !== destinationId && !/^GTM-[A-Z0-9]+$/i.test(id)) continue;
        const queueName = url.searchParams.get("l") || "dataLayer";
        if (!/^[A-Za-z_$][\w$]{0,79}$/.test(queueName) || ["constructor", "prototype", "__proto__"].includes(queueName)) continue;
        candidates.push({ queueName, priority: id === destinationId ? 0 : 1 });
      } catch {
        // An unknown loader URL does not justify creating a Google queue.
      }
    }
    candidates.push({ queueName: "dataLayer", priority: 2 });
    const priorities = new Map();
    for (const { queueName, priority } of candidates) {
      priorities.set(queueName, Math.min(priorities.get(queueName) ?? 2, priority));
    }
    const queues = [...priorities].flatMap(([queueName, priority]) => {
      try {
        if (!Object.hasOwn(window, queueName)) return [];
        const queue = window[queueName];
        if (!queue || typeof queue.push !== "function") return [];
        const registration = wrappedQueues.get(queue);
        const push = registration?.originalPush || queue.push;
        // A raw array has no active Google dispatcher; never queue a future read.
        if (push === Array.prototype.push) return [];
        return [{ queueName, queue, priority, registered: Boolean(registration) }];
      } catch {
        return [];
      }
    });
    // An exact destination loader identifies its layer. Otherwise prefer an
    // already observed dispatcher among the GTM loader's candidate layers.
    queues.sort((left, right) => left.priority - right.priority || Number(right.registered) - Number(left.registered));
    for (const candidate of queues) {
      wrapQueueTarget(candidate.queueName, candidate.queue);
      const registration = wrappedQueues.get(candidate.queue);
      if (registration?.enabled) return { queue: candidate.queue, push: registration.originalPush };
    }
    return null;
  }

  function probeGoogleRouting(message) {
    if (!active) return;
    const { probeToken, destinationId } = message;
    if (typeof probeToken !== "string" || !/^[\w.:-]{1,160}$/.test(probeToken) ||
      typeof destinationId !== "string" || !/^(?:G|GT)-[A-Z0-9_-]{1,100}$/i.test(destinationId)) return;
    const respondEmpty = () => emit("google-routing-setting", { probeToken, destinationId, settings: {} });
    let target;
    try {
      // Reading an unregistered target can load a new vendor runtime. Only query
      // an existing destination, using the public `get` command for its values.
      const registered = window.google_tag_manager?.[destinationId];
      if (!registered || !["object", "function"].includes(typeof registered)) return respondEmpty();
      target = googleRoutingQueue(destinationId);
    } catch {
      return respondEmpty();
    }
    if (!target) return respondEmpty();
    const now = Date.now();
    const previous = googleRoutingProbeTimes.get(destinationId);
    if ((previous !== undefined && now - previous < 30_000) ||
      (previous === undefined && googleRoutingProbeTimes.size >= 32)) return respondEmpty();
    googleRoutingProbeTimes.set(destinationId, now);
    const generation = googleRoutingProbeGeneration;
    const settings = {};
    let serverContainerObservedAt = null;
    const received = new Set();
    const pending = { timer: null };
    let done = false;
    function finish() {
      if (done) return;
      done = true;
      if (pending.timer != null) window.clearTimeout(pending.timer);
      pendingGoogleRoutingProbes.delete(pending);
      if (active && generation === googleRoutingProbeGeneration) {
        emit("google-routing-setting", { probeToken, destinationId, settings, serverContainerObservedAt });
      }
    }
    pendingGoogleRoutingProbes.add(pending);
    pending.timer = window.setTimeout(finish, 2000);
    for (const key of ["server_container_url", "transport_url"]) {
      const callback = (value) => {
        if (done || !active || generation !== googleRoutingProbeGeneration || received.has(key)) return;
        received.add(key);
        if (key === "server_container_url") serverContainerObservedAt = Date.now();
        settings[key] = typeof value === "string" && value.length <= 8192 ? value : null;
        if (received.size === 2) finish();
      };
      const args = (function () { return arguments; })("get", destinationId, key, callback);
      internalGoogleRoutingCommands.add(args);
      try {
        Reflect.apply(target.push, target.queue, [args]);
      } catch {
        // Keep any successful field; an unavailable field is omitted on timeout.
      }
    }
  }

  function stopGoogleRoutingProbes() {
    googleRoutingProbeGeneration += 1;
    for (const pending of pendingGoogleRoutingProbes) {
      if (pending.timer != null) window.clearTimeout(pending.timer);
    }
    pendingGoogleRoutingProbes.clear();
  }

  function startScanning() {
    if (scanTimer != null) {
      window.clearInterval(scanTimer);
    }

    let scanCount = 0;
    scanTimer = window.setInterval(() => {
      if (!active) {
        window.clearInterval(scanTimer);
        scanTimer = null;
        return;
      }
      scan();
      scanCount += 1;
      if (scanCount >= 240) {
        stopMetaBootstrapWatch();
        window.clearInterval(scanTimer);
        // Consent prompts and client-side navigation may create a queue
        // long after load. Keep discovery active, at a lower steady rate.
        scanTimer = window.setInterval(() => {
          if (active) scan();
        }, 1000);
      }
    }, 250);
  }

  function normalizeCaptureProbeId(value) {
    return typeof value === "string" && /^[A-Za-z0-9:_-]{1,128}$/.test(value)
      ? value
      : "";
  }

  function globalType(name) {
    try { return typeof window[name]; } catch { return "unavailable"; }
  }

  function emitSnapshot(reason, captureProbeId = "") {
    const queues = [];
    for (const name of knownQueueNames) {
      try {
        const snapshot = snapshotQueue(name);
        if (snapshot) queues.push(snapshot);
      } catch { /* Isolate inaccessible elements to this queue. */ }
    }
    try { queues.push(...snapshotVendorQueues()); } catch { /* Still send the control reply. */ }

    emit("page-snapshot", {
      reason,
      // Keep the current control response ahead of potentially large queues.
      // Passive load/catch-up snapshots never reuse an earlier check token.
      captureProbeId: normalizeCaptureProbeId(captureProbeId),
      title: document.title,
      readyState: document.readyState,
      queues,
      globals: {
        gtag: globalType("gtag"),
        googleTagManager: globalType("google_tag_manager"),
        fbq: globalType("fbq"),
        ttq: globalType("ttq"),
        alloy: globalType("alloy"),
        s: typeof aaOwn(window, "s")
      },
      scripts: Array.from(document.scripts || [])
        .map((script) => sanitizeCapturedUrl(script.src))
        .filter(Boolean)
        .slice(-200)
    });
  }

  function setActive(nextActive, captureProbeId = "") {
    const shouldActivate = Boolean(nextActive);
    if (shouldActivate === active) {
      if (active) {
        scan();
        // Confirm MAIN-world capture to a replacement panel or navigation.
        emitSnapshot("recording-confirmed", captureProbeId);
      }
      return;
    }

    active = shouldActivate;
    if (active) {
      scan({ recoverQueueHistory: false });
      aaScriptListener = event => {
        if (active && event.target?.tagName === "SCRIPT") scanAppMeasurement();
      };
      document.addEventListener("load", aaScriptListener, true);
      emitSnapshot("recording-activated", captureProbeId);
      try { watchMetaBootstrap(); } catch { /* The bounded scan remains available. */ }
      startScanning();
      return;
    }

    if (scanTimer != null) {
      window.clearInterval(scanTimer);
      scanTimer = null;
    }
    stopGoogleRoutingProbes();
    stopMetaBootstrapWatch();
    lastMetaQueue = null;
    restoreQueues();
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window) {
      return;
    }
    const message = event.data;
    if (
      message?.source === SOURCE &&
      message.direction === "extension-to-page" &&
      message.type === "mfr:recording-state"
    ) {
      setActive(message.active, message.captureProbeId);
    } else if (
      message?.source === SOURCE &&
      message.direction === "extension-to-page" &&
      message.type === "mfr:google-routing-probe"
    ) {
      probeGoogleRouting(message);
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    if (active) {
      scan({ recoverQueueHistory: false });
      emitSnapshot("dom-content-loaded");
    }
  }, { once: true });

  window.addEventListener("load", () => {
    if (active) {
      scan({ recoverQueueHistory: false });
      emitSnapshot("window-load");
    }
  }, { once: true });
})();
