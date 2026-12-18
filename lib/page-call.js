const GTAG_COMMANDS = new Set([
  "config",
  "consent",
  "event",
  "get",
  "js",
  "set"
]);

const IDENTIFIER_PATTERN = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const TIKTOK_METHOD_PATTERN = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

function functionCall(callee, args, {
  capturedVia,
  historical = false,
  confidence = "high",
  reconstruction = "queue-derived"
} = {}) {
  return {
    kind: "function-call",
    callee,
    arguments: args,
    capturedVia,
    reconstruction,
    confidence,
    historical: Boolean(historical)
  };
}

export function buildPageInputCall(queueName, item, {
  itemKind = "",
  historical = false
} = {}) {
  const capturedVia = String(queueName || "queue");
  const arrayItem = Array.isArray(item) ? item : null;

  if (capturedVia === "_ltq" && arrayItem) {
    return functionCall("_lt", [...arrayItem], {
      capturedVia,
      historical,
      confidence: itemKind === "arguments" ? "high" : "inferred"
    });
  }

  if (capturedVia === "fbq.queue" && arrayItem) {
    return functionCall("fbq", [...arrayItem], {
      capturedVia,
      historical,
      confidence: itemKind === "arguments" ? "high" : "inferred"
    });
  }

  if (capturedVia === "ttq" && arrayItem) {
    const [methodName, ...args] = arrayItem;
    if (
      typeof methodName === "string" &&
      TIKTOK_METHOD_PATTERN.test(methodName)
    ) {
      return functionCall(`ttq.${methodName}`, args, {
        capturedVia,
        historical,
        confidence: "inferred"
      });
    }
  }

  if (
    (capturedVia === "yjDataLayer" || capturedVia === "lyDataLayer") &&
    arrayItem?.length === 1 &&
    arrayItem[0] &&
    typeof arrayItem[0] === "object"
  ) {
    return functionCall(
      capturedVia === "yjDataLayer" ? "ytag" : "lytag",
      [arrayItem[0]],
      {
        capturedVia,
        historical,
        confidence: itemKind === "arguments" ? "high" : "inferred"
      }
    );
  }

  if (
    capturedVia === "dataLayer" &&
    arrayItem &&
    (
      itemKind === "arguments" ||
      GTAG_COMMANDS.has(String(arrayItem[0] || "").toLowerCase())
    )
  ) {
    return functionCall("gtag", [...arrayItem], {
      capturedVia,
      historical,
      confidence: itemKind === "arguments" ? "high" : "inferred"
    });
  }

  const queueCallee = IDENTIFIER_PATTERN.test(capturedVia)
    ? `${capturedVia}.push`
    : "queue.push";
  return functionCall(queueCallee, [item], {
    capturedVia,
    historical,
    confidence: "high"
  });
}

export function buildDirectPageInputCall(apiName, args, {
  historical = false, pixelId = ""
} = {}) {
  if (typeof apiName !== "string") return null;
  const isTikTok = /^ttq\.(?:load|page|track|identify)$/.test(apiName);
  const isAppMeasurement = /^s\.(?:t|tl|track|trackLink)$/.test(apiName);
  if (apiName !== "_lt" && apiName !== "fbq" && !isTikTok && !isAppMeasurement) {
    return null;
  }
  if (isAppMeasurement && !Array.isArray(args)) return null;
  const call = functionCall(apiName, Array.isArray(args) ? args : [], {
    capturedVia: apiName,
    historical,
    confidence: "high",
    reconstruction: "direct-api-observed"
  });
  // Keep the observed instance ID separate from the code string for redaction.
  if (isTikTok && typeof pixelId === "string" && pixelId) call.pixelId = pixelId;
  return call;
}

export function buildAlloyPageInputCall(rawEvent) {
  if (rawEvent?.eventType !== "alloy-command") {
    return null;
  }
  const payload = rawEvent.payload || {};
  const details = payload.details || payload;
  const commandName = details.commandName || details.command;
  if (!commandName) {
    return null;
  }
  const args = [String(commandName)];
  if (Object.prototype.hasOwnProperty.call(details, "options")) {
    args.push(details.options);
  }
  const instance = details.instanceName ?? payload.instanceName ?? "alloy";
  if (typeof instance !== "string" || !IDENTIFIER_PATTERN.test(instance)) return null;
  return functionCall(instance, args, {
    capturedVia: "alloy-monitor",
    historical: false,
    confidence: "high",
    reconstruction: "direct-api-observed"
  });
}

function quoteString(value) {
  return `'${String(value)
    .replaceAll("\\", "\\\\")
    .replaceAll("'", "\\'")
    .replaceAll("\r", "\\r")
    .replaceAll("\n", "\\n")
    .replaceAll("\t", "\\t")
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029")}'`;
}

function isScalar(value) {
  return (
    value == null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  );
}

function formatNumber(value) {
  if (Number.isNaN(value)) {
    return "NaN";
  }
  if (value === Infinity) {
    return "Infinity";
  }
  if (value === -Infinity) {
    return "-Infinity";
  }
  return Object.is(value, -0) ? "-0" : String(value);
}

function formatValue(value, depth = 0) {
  if (value === null) {
    return "null";
  }
  if (typeof value === "string") {
    return quoteString(value);
  }
  if (typeof value === "number") {
    return formatNumber(value);
  }
  if (typeof value === "boolean") {
    return String(value);
  }
  if (typeof value === "undefined") {
    return "undefined";
  }
  if (typeof value === "bigint") {
    return `${value}n`;
  }
  if (typeof value !== "object") {
    return quoteString(String(value));
  }

  const indent = "  ".repeat(depth);
  const childIndent = "  ".repeat(depth + 1);

  if (Array.isArray(value)) {
    if (value.length === 0) {
      return "[]";
    }
    if (value.every(isScalar)) {
      const inline = `[${value.map((item) => formatValue(item, depth + 1)).join(", ")}]`;
      if (inline.length <= 88) {
        return inline;
      }
    }
    return `[\n${value
      .map((item) => `${childIndent}${formatValue(item, depth + 1)}`)
      .join(",\n")}\n${indent}]`;
  }

  const entries = Object.entries(value);
  if (entries.length === 0) {
    return "{}";
  }
  return `{\n${entries.map(([key, child]) => {
    const displayedKey = IDENTIFIER_PATTERN.test(key)
      ? key
      : quoteString(key);
    return `${childIndent}${displayedKey}: ${formatValue(child, depth + 1)}`;
  }).join(",\n")}\n${indent}}`;
}

export function formatPageInputCall(call) {
  if (!call || call.kind !== "function-call" || !call.callee) {
    return "";
  }
  const args = Array.isArray(call.arguments) ? call.arguments : [];
  const callee = call.pixelId && /^ttq\.(?:page|track|identify)$/.test(call.callee)
    ? `ttq.instance(${quoteString(call.pixelId)}).${call.callee.slice(4)}` : call.callee;
  const formattedArgs = args.map((argument) => formatValue(argument, 0));
  return `${callee}(${formattedArgs.join(", ")});`;
}
