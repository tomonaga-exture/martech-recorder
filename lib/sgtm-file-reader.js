// Keep only the Tag Assistant branches consumed by sgtm-import.js. Unselected
// values are still JSON-validated, but their strings/objects are never built.
const ALL = true;
const DROP = false;
const SCALAR = Symbol("scalar");
export { SCALAR as PREVIEW_SCALAR };
const MIB = 1024 * 1024;
export const SGTM_MAX_FILE_BYTES = 512 * MIB;
export const SGTM_MAX_RETAINED_CHARS = 64 * MIB;

const request = { method: ALL, url: ALL, headers: ALL, body: ALL, bodyState: ALL };
const response = { statusCode: ALL, headers: ALL, body: ALL, bodyState: ALL };
const tagIdentity = { index: SCALAR, name: SCALAR, displayName: SCALAR, type: SCALAR, publicId: SCALAR, execute: SCALAR };
const sourceEvent = { event_name: SCALAR };
const executionLog = { entityType: ALL, source: ALL, groupId: ALL, eventId: ALL, messageString: ALL, message: { text: ALL } };
const outbound = {
  groupId: SCALAR, eventId: SCALAR, isBatched: SCALAR, request, response,
  // Parent tag configuration can contain credentials, full event data and
  // another mirror of the same HTTP list. Only these fields identify a firing.
  parentInfo: { ...tagIdentity, eventData: sourceEvent, originalEventData: sourceEvent }
};
const tag = { ...tagIdentity, serverSideHttpMessages: [outbound] };
const message = {
  index: ALL, title: ALL, eventName: ALL, groupId: ALL, eventId: ALL,
  request, response, eventData: ALL,
  clientInfo: { name: ALL, type: ALL, claimed: ALL, params: [{ key: ALL, name: ALL }] },
  transformationInfo: [{
    name: ALL, type: ALL, publicId: ALL, affectedTags: ALL,
    originalEventData: ALL, eventData: ALL
  }],
  tagInfo: [tag], serverSideHttpMessages: [outbound], logInfo: [executionLog]
};
const DOCUMENT_SCHEMA = {
  name: ALL, version: ALL, timestamp: ALL,
  data: { debugContext: SCALAR, containers: [{
    messages: [message],
    groups: [{ groupId: ALL, request, response, serverSideHttpMessages: [outbound], logInfo: [executionLog] }],
    summaryLogInfos: [{ groupId: ALL, timestamp: ALL }]
  }] }
};

function positiveLimit(value, fallback) {
  return Number.isFinite(value) && value >= 0 ? Math.floor(value) : fallback;
}

// Exact interning within one import only. Tag Assistant repeats wire payloads
// under the group, messages, and individual tags, sometimes including large
// bodies. The hash indexes candidates; only exact equality can reuse a value.
// Do not keep serialized URLs/headers/bodies as keys or return this index.
function wireBucketKey(text) {
  let hash = 2166136261;
  for (let index = 0; index < text.length; index++) {
    hash = Math.imul(hash ^ text.charCodeAt(index), 16777619);
  }
  return text.length + ":" + (hash >>> 0);
}

function sameJsonValue(a, b) {
  if (Object.is(a, b)) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object" || Array.isArray(a) !== Array.isArray(b)) return false;
  const keys = Object.keys(a);
  if (keys.length !== Object.keys(b).length) return false;
  return keys.every(key => Object.hasOwn(b, key) && sameJsonValue(a[key], b[key]));
}

class SelectiveJsonReader {
  constructor(reader, options) {
    this.reader = reader;
    this.decoder = new TextDecoder();
    this.text = "";
    this.position = 0;
    this.done = false;
    this.pendingBytes = null;
    this.pendingOffset = 0;
    this.bytesRead = 0;
    this.retainedChars = 0;
    this.wirePool = new Map();
    this.totalBytes = options.totalBytes;
    this.maxFileBytes = options.maxFileBytes;
    this.maxRetainedChars = options.maxRetainedChars;
    this.maxDepth = options.maxDepth;
    this.onProgress = options.onProgress;
    this.lastProgressBytes = 0;
    this.lastProgressAt = 0;
    this.errorLabel = options.errorLabel;
    this.itemsRemaining = options.maxRetainedItems;
    this.rejectDuplicateKeys = options.rejectDuplicateKeys;
  }

  error(detail) {
    return new Error(`${this.errorLabel}を読み込めません: ${detail}`);
  }

  retain(chars) {
    this.retainedChars += chars;
    if (this.retainedChars > this.maxRetainedChars) {
      throw this.error(`解析に必要なデータが保持上限${Math.round(this.maxRetainedChars / MIB)} Mi文字を超えています。短い期間で書き出してください。`);
    }
  }

  progress(force = false) {
    const now = Date.now();
    if (!force && this.bytesRead - this.lastProgressBytes < MIB && now - this.lastProgressAt < 250) return;
    this.lastProgressBytes = this.bytesRead;
    this.lastProgressAt = now;
    this.onProgress?.({ bytesRead: this.bytesRead, totalBytes: this.totalBytes, retainedChars: this.retainedChars });
  }

  async fill() {
    while (this.position >= this.text.length && !this.done) {
      this.position = 0;
      if (!this.pendingBytes || this.pendingOffset >= this.pendingBytes.byteLength) {
        const { value, done } = await this.reader.read();
        this.done = done;
        if (done) {
          this.pendingBytes = null;
          this.text = this.decoder.decode();
          break;
        }
        this.bytesRead += value.byteLength;
        if (this.bytesRead > this.maxFileBytes) {
          throw this.error(`ファイルが上限${Math.round(this.maxFileBytes / MIB)} MiBを超えています。`);
        }
        this.pendingBytes = value;
        this.pendingOffset = 0;
      }
      const end = Math.min(this.pendingOffset + MIB, this.pendingBytes.byteLength);
      this.text = this.decoder.decode(this.pendingBytes.subarray(this.pendingOffset, end), { stream: true });
      this.pendingOffset = end;
      this.progress();
    }
    return this.text[this.position] || "";
  }

  async character() {
    return this.position < this.text.length ? this.text[this.position] : this.fill();
  }

  async whitespace() {
    while (true) {
      while (this.position < this.text.length && /[ \t\r\n]/.test(this.text[this.position])) this.position++;
      if (this.position < this.text.length || this.done) return;
      await this.fill();
    }
  }

  async expected(character) {
    if (await this.character() !== character) throw this.error("JSONの区切りが不正です。");
    this.position++;
  }

  async string(keep, charge = keep, isKey = false) {
    await this.expected('"');
    const pieces = keep ? ['"'] : null;
    let chars = 1;
    if (charge) this.retain(1);
    const append = (text) => {
      chars += text.length;
      if (isKey && chars > 64 * 1024) throw this.error("項目名が長すぎます。");
      if (charge) this.retain(text.length);
      if (keep) pieces.push(text);
    };
    const special = /["\\\u0000-\u001f]/g;
    while (true) {
      if (!await this.character()) throw this.error("JSON文字列が途中で終了しています。");
      special.lastIndex = this.position;
      const match = special.exec(this.text);
      if (!match) {
        append(this.text.slice(this.position));
        this.position = this.text.length;
        continue;
      }
      append(this.text.slice(this.position, match.index));
      const character = match[0];
      this.position = match.index + 1;
      if (character === '"') {
        append('"');
        return keep ? JSON.parse(pieces.join("")) : undefined;
      }
      if (character !== "\\") throw this.error("JSON文字列に制御文字があります。");
      append("\\");
      const escaped = await this.character();
      if (!'"\\/bfnrtu'.includes(escaped) || !escaped) throw this.error("JSONのエスケープが不正です。");
      append(escaped);
      this.position++;
      if (escaped === "u") {
        for (let index = 0; index < 4; index++) {
          const hex = await this.character();
          if (!/^[0-9a-f]$/i.test(hex)) throw this.error("JSONのUnicodeエスケープが不正です。");
          append(hex);
          this.position++;
        }
      }
    }
  }

  async scalar(schema) {
    let token = "";
    while (true) {
      const character = await this.character();
      if (!character || /[ \t\r\n,\]}]/.test(character)) break;
      token += character;
      this.position++;
      if (token.length > 1024) throw this.error("JSONの値が不正です。");
    }
    if (!/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)$/.test(token)) {
      throw this.error("JSONの値が不正です。");
    }
    if (schema === DROP) return undefined;
    this.retain(token.length);
    return JSON.parse(token);
  }

  async value(schema, depth = 0) {
    if (depth > this.maxDepth) throw this.error(`JSONの深さが上限${this.maxDepth}を超えています。`);
    await this.whitespace();
    const character = await this.character();
    // Malformed arrays/objects must not bypass a whitelist by changing the
    // shape of e.g. parentInfo or tagInfo[].serverSideHttpMessages.
    if (schema === SCALAR && (character === "{" || character === "[")) schema = DROP;
    else if (schema !== ALL && schema !== DROP && schema !== SCALAR &&
      character !== "n" && character !== (Array.isArray(schema) ? "[" : "{")) schema = DROP;
    if (character === '"') return this.string(schema !== DROP);
    if (character === "{" && (schema === request || schema === response)) {
      const start = this.retainedChars;
      const object = await this.object(schema, depth);
      const serialized = JSON.stringify(object);
      const key = wireBucketKey(serialized);
      const bucket = this.wirePool.get(key);
      for (const existing of bucket || []) {
        if (sameJsonValue(existing, object)) {
          this.retainedChars = start + 2; // retain only the reference slot
          return existing;
        }
      }
      if (bucket) bucket.push(object);
      else this.wirePool.set(key, [object]);
      return object;
    }
    if (character === "{") return this.object(schema, depth);
    if (character === "[") return this.array(schema, depth);
    return this.scalar(schema);
  }

  async object(schema, depth) {
    this.position++;
    const keep = schema !== DROP;
    const object = keep ? {} : null;
    if (keep) this.retain(2);
    await this.whitespace();
    if (await this.character() === "}") {
      this.position++;
      return object;
    }
    while (true) {
      const key = await this.string(true, false, true);
      await this.whitespace();
      await this.expected(":");
      const childSchema = schema === DROP ? DROP : schema === ALL || Array.isArray(schema)
        ? ALL : Object.hasOwn(schema, key) ? schema[key] : DROP;
      if (this.rejectDuplicateKeys && childSchema !== DROP && Object.hasOwn(object, key)) {
        throw this.error("読み込む項目名が重複しています。");
      }
      if (childSchema !== DROP) this.retain(key.length + 3);
      const value = await this.value(childSchema, depth + 1);
      if (childSchema !== DROP) {
        Object.defineProperty(object, key, { value, enumerable: true, writable: true, configurable: true });
      }
      await this.whitespace();
      const separator = await this.character();
      this.position++;
      if (separator === "}") return object;
      if (separator !== ",") throw this.error("JSON objectの区切りが不正です。");
      await this.whitespace();
    }
  }

  async array(schema, depth) {
    this.position++;
    const keep = schema !== DROP;
    const array = keep ? [] : null;
    if (keep) this.retain(2);
    await this.whitespace();
    if (await this.character() === "]") {
      this.position++;
      return array;
    }
    const childSchema = schema === DROP ? DROP : Array.isArray(schema) ? schema[0] : ALL;
    while (true) {
      if (keep && --this.itemsRemaining < 0) throw this.error("記録の件数上限を超えています。短い期間で書き出してください。");
      const value = await this.value(childSchema, depth + 1);
      if (keep) array.push(value);
      await this.whitespace();
      const separator = await this.character();
      this.position++;
      if (separator === "]") return array;
      if (separator !== ",") throw this.error("JSON arrayの区切りが不正です。");
    }
  }
}

// Shared syntax/stream validation; callers supply their own minimal projection.
// Existing server exports retain the same schema, limits and messages.
export async function readProjectedPreviewFile(file, schema, {
  onProgress,
  rejectDuplicateKeys = false,
  maxFileBytes = SGTM_MAX_FILE_BYTES,
  maxRetainedChars = SGTM_MAX_RETAINED_CHARS,
  maxDepth = 128, maxRetainedItems = Infinity, errorLabel = "sGTM JSON"
} = {}) {
  maxFileBytes = positiveLimit(maxFileBytes, SGTM_MAX_FILE_BYTES);
  maxRetainedChars = positiveLimit(maxRetainedChars, SGTM_MAX_RETAINED_CHARS);
  maxDepth = positiveLimit(maxDepth, 128);
  if (Number(file?.size) > maxFileBytes) {
    throw new Error(`${errorLabel}ファイルが上限${Math.round(maxFileBytes / MIB)} MiBを超えています。`);
  }
  if (typeof file?.stream !== "function") throw new Error(`${errorLabel}ファイルをストリームで取得できません。`);
  const streamReader = file.stream().getReader();
  const parser = new SelectiveJsonReader(streamReader, {
    onProgress, rejectDuplicateKeys, maxFileBytes, maxRetainedChars, maxDepth, maxRetainedItems, errorLabel,
    totalBytes: Number(file.size) || 0
  });
  try {
    const document = await parser.value(schema);
    await parser.whitespace();
    if (await parser.character()) throw parser.error("JSON末尾に余分なデータがあります。");
    parser.progress(true);
    return document;
  } finally {
    await streamReader.cancel().catch(() => {});
    streamReader.releaseLock();
  }
}

export async function readSgtmPreviewFile(file, options) {
  const document = await readProjectedPreviewFile(file, DOCUMENT_SCHEMA, options);
  if (document?.data?.debugContext === "WEB") {
    throw new Error("これはWebコンテナの記録です。Web GTM Preview JSONから読み込んでください。");
  }
  // Preserve the existing server normalization contract: no debug context,
  // including a malformed or unexpected string, is retained in returned data.
  if (document?.data && typeof document.data === "object") delete document.data.debugContext;
  return document;
}
