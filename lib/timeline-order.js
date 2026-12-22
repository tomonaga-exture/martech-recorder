import { placeBeforeHits } from "./timeline-hit-order.js";

// Presentation only: never overwrite observation timestamps or create request links.
export const isRecoveredInput = e => e?.stage === "page" && e.context?.historical === true;

function gtmStart(e) {
  if (e.source !== "dataLayer" || e.eventName !== "gtm.js" || e.payload?.event !== "gtm.js") return null;
  const start = e.payload["gtm.start"];
  // Be conservative about stale/malformed/bogus client clocks. Even a valid
  // millisecond value is the page's own timestamp, not a live observation.
  return Number.isSafeInteger(start) && start >= Date.UTC(2000, 0, 1) &&
    start <= e.timestamp && e.timestamp - start <= 86400000 ? start : null;
}

const presentationCache = new WeakMap();
const sourceOrder = new WeakMap();
export function timelinePlacements(events) {
  // The panel's validated event array is replaced, not mutated, on recalculate.
  if (presentationCache.has(events)) return presentationCache.get(events).positions;
  const positions = new Map(), batches = new Map();
  for (const e of events) {
    if (!isRecoveredInput(e)) continue;
    const start = gtmStart(e);
    positions.set(e, { kind: start == null ? "recovery-bound" : "gtm-start", at: start ?? e.timestamp });
    const key = e.context.queueOccurrenceId, match = typeof key === "string" && /\|item:(\d+)$/.exec(key);
    if (!match || !e.context.rawPageEventId) continue;
    const batchKey = JSON.stringify([e.capturePageId, e.context.rawPageEventId, e.timestamp, key.slice(0, match.index)]);
    if (!batches.has(batchKey)) batches.set(batchKey, []);
    batches.get(batchKey).push({ e, index: Number(match[1]) });
  }
  for (const [batchKey, batch] of batches) {
    // A lone anchor may move an entire prefix of that same queue snapshot,
    // never an input from a different queue / document / capture.
    let previous = -Infinity, valid = true;
    for (let i = 0; i < batch.length; i++) {
      const { e, index } = batch[i], pos = positions.get(e);
      if (i && index <= batch[i-1].index) valid = false;
      if (pos.kind !== "gtm-start") continue;
      if (pos.at < previous) valid = false;
      previous = pos.at;
    }
    if (!valid) {
      for (const { e } of batch) positions.set(e, { kind: "recovery-bound", at: e.timestamp });
      batches.delete(batchKey); // A conflicting snapshot is not an HTTP-order anchor either.
      continue;
    }
    let nextStart = null;
    for (let i = batch.length - 1; i >= 0; i--) {
      const { e } = batch[i], pos = positions.get(e);
      if (pos.kind === "gtm-start") nextStart = pos.at;
      else if (nextStart != null) positions.set(e, { kind: "queue-order", at: nextStart });
    }
  }
  const links = placeBeforeHits(events, positions, batches);
  sourceOrder.set(positions, new Map(events.map((e, index) => [e, index])));
  const byEventId = new Map();
  for (const link of links) {
    byEventId.set(link.pageEventId, link);
    byEventId.set(link.networkEventId, link);
  }
  presentationCache.set(events, { positions, links, byEventId });
  return positions;
}

export function timelineCommandLinks(events) {
  timelinePlacements(events);
  return presentationCache.get(events).links;
}

export function timelineCommandLink(events, event) {
  timelinePlacements(events);
  return presentationCache.get(events).byEventId.get(event.id);
}

// HTML uses masked copies in the same array order. Copy presentation coordinates
// only; never re-match masked values (different IDs may have the same mask).
export function reportTimelinePlacements(originals, copies) {
  const source = timelinePlacements(originals), result = new Map();
  copies.forEach((e, i) => { if (source.has(originals[i])) result.set(e, source.get(originals[i])); });
  sourceOrder.set(result, new Map(copies.map((e, i) => [e, i])));
  return result;
}

export function orderedTimelineSections(events, mode, positions = timelinePlacements(events)) {
  if (mode !== "separate") {
    // The source array is in observation order. Stable ties retain source
    // order; do not invent millisecond offsets for items recovered together.
    const when = event => positions.get(event)?.at ?? event.timestamp;
    const order = sourceOrder.get(positions);
    const index = e => positions.get(e)?.beforeIndex ?? order?.get(e) ?? 0;
    return [{ label: "", events: [...events].sort((a, b) => when(a) - when(b) || index(a) - index(b) ||
      Number(positions.get(b)?.beforeIndex != null) - Number(positions.get(a)?.beforeIndex != null)) }];
  }
  const recovered = events.filter(isRecoveredInput);
  if (!recovered.length) return [{ label: "", events }];
  return [
    { label: "観測時刻順（ページ内入力・HTTP）", events: events.filter(e => !isRecoveredInput(e)) },
    { label: "既存Queueから取得（実行時刻不明）", events: recovered }
  ].filter(group => group.events.length);
}

// Pass the displayed (possibly masked) name from the same collection as the
// rendered row, not from the matcher. Filtered views still use the full index.
export function placementReference(position, formatTime, hitName = "") {
  if (position?.kind === "queue-order") return `Queue順：gtm.js（${formatTime(position.at)}）の前`;
  if (position?.kind !== "before-hit" && position?.kind !== "queue-before-hit") return "";
  const basis = position.kind === "before-hit" ? "推定" : "Queue順";
  return `${basis}：${hitName || "HTTP送信"}（${formatTime(position.hitAt)}）の前`;
}

export function placementDescription(event, position, mode, formatTime, hitName = "") {
  if (event?.stage !== "page") return "";
  if (!isRecoveredInput(event)) {
    if (event.context?.historical !== false) return "この記録には、時刻をどの方法で取得したかの情報がありません。";
    return event.source === "alloy-monitor"
      ? "Web SDKがコマンドを処理する直前の通知（onBeforeCommand）をRecorderが観測した時刻です。ページが最初にalloy()を呼んだ時刻や、HTTPの送信開始時刻ではありません。"
      : "Recorderがページ内のQueue/APIへの入力をその場で観測した時刻です。HTTPの送信開始時刻ではありません。";
  }
  const captured = `Queue取得時刻 ${formatTime(event.timestamp)}。実行を観測した時刻ではありません。`;
  if (event.context?.unknownAcrossClear) return `初回のQueue取得前にクリアしました。クリア前の入力か判別できないため、送信との照合は保留します。${captured}`;
  const ref = placementReference(position, formatTime, hitName);
  if (position?.kind === "gtm-start") return `ページが記録した gtm.start（${formatTime(position.at)}）で位置を推定しています。${captured}`;
  if (position?.kind === "queue-order") return `${ref}。同じQueueの中で、この入力が時刻付きのgtm.jsより前に並んでいました。${captured}`;
  if (position?.kind === "queue-before-hit") return `${ref}。同じQueueで、送信候補を絞れた命令より前にあった入力です。この入力がHTTPを送ったという意味ではありません。${captured}`;
  if (position?.kind === "before-hit") return `${ref}。同じ記録ページで媒体・送信先・イベントに合う送信候補が1件です。初期化は同じQueueで送信命令より前にあった場合だけ対象です。命令時刻や因果関係を確定したものではありません。${captured}`;
  if (mode === "separate") return captured;
  return `実行時刻は不明です。取得時点ですでにQueueにあったため、取得位置に仮置きしています。直前のHTTPより後に実行したとは限りません。${captured}`;
}
