const DEFAULT_MAX_EMBEDDED_DEPTH = 12;
const DEFAULT_MAX_EMBEDDED_STRING_LENGTH = 2_000_000;
const DEFAULT_MAX_EXPANDED_STRINGS = 2_000;

function nextNonWhitespaceIndex(source, start) {
  let index = start;
  while (index < source.length && /\s/.test(source[index])) {
    index += 1;
  }
  return index;
}

function readJsonStringToken(source, start) {
  let escaped = false;
  for (let index = start + 1; index < source.length; index += 1) {
    const character = source[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\") {
      escaped = true;
      continue;
    }
    if (character === '"') {
      return {
        end: index + 1,
        token: source.slice(start, index + 1)
      };
    }
  }
  return null;
}

function structuredJsonString(value) {
  if (typeof value !== "string") {
    return false;
  }
  const trimmed = value.trim();
  return (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  );
}

function parseStructuredJsonString(value, state, embeddedDepth) {
  if (
    embeddedDepth >= state.maxEmbeddedDepth ||
    state.expandedStrings >= state.maxExpandedStrings ||
    value.length > state.maxEmbeddedStringLength ||
    !structuredJsonString(value)
  ) {
    return null;
  }

  try {
    const parsed = JSON.parse(value);
    if (!parsed || typeof parsed !== "object") {
      return null;
    }
    state.expandedStrings += 1;
    return value.trim();
  } catch {
    return null;
  }
}

function formatJsonText(source, baseDepth, embeddedDepth, state) {
  let output = "";
  let depth = baseDepth;
  let index = 0;

  const newline = () => `\n${state.indent.repeat(depth)}`;

  while (index < source.length) {
    const character = source[index];

    if (/\s/.test(character)) {
      index += 1;
      continue;
    }

    if (character === '"') {
      const stringToken = readJsonStringToken(source, index);
      if (!stringToken) {
        return source;
      }
      const nextIndex = nextNonWhitespaceIndex(source, stringToken.end);
      const isObjectKey = source[nextIndex] === ":";
      let expandedJson = null;

      if (!isObjectKey) {
        try {
          const decoded = JSON.parse(stringToken.token);
          expandedJson = parseStructuredJsonString(
            decoded,
            state,
            embeddedDepth
          );
        } catch {
          expandedJson = null;
        }
      }

      output += expandedJson == null
        ? stringToken.token
        : formatJsonText(expandedJson, depth, embeddedDepth + 1, state);
      index = stringToken.end;
      continue;
    }

    if (character === "{" || character === "[") {
      const closingCharacter = character === "{" ? "}" : "]";
      const nextIndex = nextNonWhitespaceIndex(source, index + 1);
      if (source[nextIndex] === closingCharacter) {
        output += `${character}${closingCharacter}`;
        index = nextIndex + 1;
        continue;
      }
      output += character;
      depth += 1;
      output += newline();
      index += 1;
      continue;
    }

    if (character === "}" || character === "]") {
      depth = Math.max(baseDepth, depth - 1);
      output += newline();
      output += character;
      index += 1;
      continue;
    }

    if (character === ",") {
      output += `,${newline()}`;
      index += 1;
      continue;
    }

    if (character === ":") {
      output += ": ";
      index += 1;
      continue;
    }

    output += character;
    index += 1;
  }

  return output;
}

/**
 * JSON.stringify-compatible display formatter that expands object/array JSON
 * stored inside string values. Expansion is display-only: the input is not
 * mutated, and raw number tokens and duplicate keys inside embedded JSON are
 * retained instead of being round-tripped through JSON.parse.
 *
 * The returned text still needs HTML escaping before it is inserted into HTML.
 */
export function formatJsonForDisplay(value, {
  space = 2,
  maxEmbeddedDepth = DEFAULT_MAX_EMBEDDED_DEPTH,
  maxEmbeddedStringLength = DEFAULT_MAX_EMBEDDED_STRING_LENGTH,
  maxExpandedStrings = DEFAULT_MAX_EXPANDED_STRINGS
} = {}) {
  const serialized = JSON.stringify(value);
  if (serialized === undefined) {
    return undefined;
  }

  const indentWidth = Math.max(0, Math.min(10, Number(space) || 0));
  const state = {
    indent: " ".repeat(indentWidth),
    maxEmbeddedDepth: Math.max(0, Number(maxEmbeddedDepth) || 0),
    maxEmbeddedStringLength: Math.max(
      0,
      Number(maxEmbeddedStringLength) || 0
    ),
    maxExpandedStrings: Math.max(0, Number(maxExpandedStrings) || 0),
    expandedStrings: 0
  };

  return formatJsonText(serialized, 0, 0, state);
}
