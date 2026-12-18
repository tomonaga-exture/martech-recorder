import { PREVIEW_SCALAR as S, readProjectedPreviewFile } from "./sgtm-file-reader.js";
import { redactAndInspect } from "./utils.js";

// "tagsFired" is a container-level summary; do not add it to the event's own
// tagInfo list. params, dataLayer, auth, templates, URLs and logs are not read.
const schema = {
  version: S,
  data: {
    debugContext: S,
    containers: [{
      publicId: S, product: S,
      messages: [{
        index: S, eventId: S, eventName: S,
        tagInfo: [{ displayName: S, name: S, execute: S, publicId: S }]
      }]
    }]
  }
};
const VALID_CONTAINER = /^GTM-[A-Z0-9]{1,32}$/;
const statuses = new Map([
  ["execute_succeeded", "execute_succeeded"], ["succeeded", "execute_succeeded"],
  ["execute_failed", "execute_failed"], ["failed", "execute_failed"],
  ["execute_pending", "execute_pending"]
]);
const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
const numberOrNull = value =>
  (typeof value === "number" || typeof value === "string" && /^\d{1,16}$/.test(value)) &&
  Number.isSafeInteger(Number(value)) && Number(value) >= 0 ? Number(value) : null;

function label(value, fallback) {
  if (typeof value !== "string" || !value.trim()) return fallback;
  if (value.length > 300) return "（長い名称を省略）";
  // A label is user-provided text, not trusted markup or an escape hatch for
  // storing URLs with query values. The panel must still escape it as text.
  const clean = value.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, " ")
    .replace(/https?:\/\/\S+/gi, "[URL]").trim();
  return clean ? redactAndInspect(clean, { maskSecrets: true, maskPersonalData: true }).value : fallback;
}

export function normalizeWebGtmPreview(document) {
  if (document?.version !== 2 || document?.data?.debugContext !== "WEB" || !Array.isArray(document.data.containers)) {
    if (["CLOUD", "SERVER", "SERVER_SIDE"].includes(document?.data?.debugContext)) {
      throw new Error("これはサーバーコンテナの記録です。sGTM Preview JSONから読み込んでください。");
    }
    throw new Error("WebコンテナのTag Assistant Preview JSON（WEB、version 2）を選んでください。");
  }
  const containers = [];
  let ignoredContainerCount = 0;
  let messageCount = 0;
  let tagCount = 0;
  for (const container of document.data.containers) {
    if (container?.product !== "GTM" || typeof container.publicId !== "string" || !VALID_CONTAINER.test(container.publicId)) {
      ignoredContainerCount++;
      continue;
    }
    if (containers.length >= 100) throw new Error("Web GTMコンテナ数の上限（100）を超えました。");
    const events = [];
    for (const message of Array.isArray(container.messages) ? container.messages : []) {
      if (!isRecord(message)) continue;
      if (++messageCount > 20000) throw new Error("Web GTMのメッセージ件数が上限（20,000件）を超えました。");
      const tags = [];
      let pausedCount = 0, unknownStatusCount = 0, tagInfoAvailable = false;
      for (const tag of Array.isArray(message.tagInfo) ? message.tagInfo : []) {
        if (!isRecord(tag) || ![tag.name, tag.displayName, tag.publicId, tag.execute].some(v => typeof v === "string" && v)) continue;
        tagInfoAvailable = true;
        // The snapshot includes all registered tags even when they didn't
        // execute. In particular, paused tags also appear without any execute.
        if (typeof tag.execute !== "string" || !tag.execute) continue;
        if (tag.publicId === "paused" || tag.execute === "execute_paused" || tag.execute === "paused") {
          pausedCount++;
          continue;
        }
        const status = statuses.get(tag.execute);
        if (!status) { unknownStatusCount++; continue; }
        if (++tagCount > 50000) throw new Error("Web GTMのタグ実行記録が上限（50,000件）を超えました。");
        tags.push({ name: label(tag.displayName || tag.name, "（タグ名の記録なし）"), status });
      }
      events.push({
        index: numberOrNull(message.index), eventId: numberOrNull(message.eventId),
        eventName: label(message.eventName, "（イベント名の記録なし）"),
        tagInfoAvailable, tags, pausedCount, unknownStatusCount
      });
    }
    containers.push({ containerId: container.publicId, events });
  }
  if (!containers.length) throw new Error("このWebプレビューにはGTM-で始まるWeb GTMコンテナの記録がありません。");
  return { containers, ignoredContainerCount };
}

export async function readWebGtmPreviewFile(file, { onProgress } = {}) {
  const doc = await readProjectedPreviewFile(file, schema, {
    rejectDuplicateKeys: true,
    onProgress, errorLabel: "Web GTM Preview JSON", maxFileBytes: 512 * 1024 * 1024,
    maxRetainedChars: 24 * 1024 * 1024, maxRetainedItems: 300000
  });
  return normalizeWebGtmPreview(doc);
}
