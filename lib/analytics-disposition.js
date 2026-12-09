const FETCH_EVENT_TYPE = "decisioning.propositionFetch";
const DROP_REASONS = new Set([
  "proposition-fetch-hit", "proposition-fetch-mapping", "hit", "mapping"
]);

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function booleanFlag(value) {
  if (value === true || value === false) return value;
  const normalized = String(value ?? "").trim().toLowerCase();
  if (normalized === "true" || normalized === "1") return true;
  if (normalized === "false" || normalized === "0") return false;
  return null;
}

function stageForEvent(event) {
  if (event?.observationKind === "upstream-hit") return "hit";
  if (event?.observationKind === "upstream-mapping") return "mapping";
  return "";
}

function droppedForEvent(event, stage) {
  return booleanFlag(event?.payload?.attributes?.[
    stage === "hit" ? "droppedHit" : "droppedContext"
  ]);
}

// Match the event type from this observed AA trace only. A nearby browser
// event, datastream setting, or another hit cannot explain this hit's drop.
function hasExactFetchEventType(event, stage) {
  if (stage === "hit") {
    const kvdata = event?.payload?.context?.fields?.kvdata;
    if (typeof kvdata !== "string") return false;
    const types = [...kvdata.matchAll(/(?:^|\|)a\.x\.eventtype=([^|]*)/gi)]
      .map((match) => match[1]);
    return types.length > 0 && types.every((type) => type === FETCH_EVENT_TYPE);
  }

  const mapped = event?.payload?.context?.mappedQueryParams;
  if (!isRecord(mapped)) return false;
  const queries = Object.values(mapped);
  if (!queries.length) return false;
  return queries.every((query) => {
    if (!isRecord(query)) return false;
    const types = Object.entries(query)
      .filter(([key]) => /^c\.a\.x\.eventtype$/i.test(key))
      .map(([, value]) => value);
    return types.length > 0 && types.every((type) => type === FETCH_EVENT_TYPE);
  });
}

export function analyticsDropReasonForEvent(event) {
  const stage = stageForEvent(event);
  if (!stage || droppedForEvent(event, stage) !== true) return null;
  return hasExactFetchEventType(event, stage)
    ? `proposition-fetch-${stage}` : stage;
}

function presentationForReason(reason) {
  if (reason === "proposition-fetch-hit" || reason === "proposition-fetch-mapping") {
    return {
      label: "AA集計対象外（パーソナライズ照会）",
      tone: "excluded",
      description: "decisioning.propositionFetchのAA除外記録です。パーソナライズ照会をAAの計測hitとして集計しない仕様に対応しており、HTTP送信失敗を意味しません。",
      expected: true
    };
  }
  return {
    label: reason === "mapping"
      ? "AAマッピング除外（理由未特定）" : "AA hit除外（理由未特定）",
    tone: "dropped",
    description: reason === "mapping"
      ? "analytics.mappingにdroppedContext=trueが記録されています。除外理由は特定しておらず、この記録だけでHTTP送信失敗やAA hit受信後の除外とは断定しません。"
      : "analytics.hitにdroppedHit=trueが記録されています。除外理由は特定しておらず、この記録だけでHTTP送信失敗とは断定しません。",
    expected: false
  };
}

export function analyticsDispositionForEvent(event) {
  const stage = stageForEvent(event);
  if (!stage) {
    return {
      label: "AA処理状態不明", tone: "disabled",
      description: "AA hit／マッピングの状態を示す観測ではありません。",
      expected: false
    };
  }
  const dropped = droppedForEvent(event, stage);
  if (dropped === true) {
    // Cached enums are calculated before privacy masking, but may not invent
    // a drop or change its stage when the observed drop flag disagrees.
    const cached = event?.analyticsDropReason;
    const reason = DROP_REASONS.has(cached) &&
      (cached === stage || cached === `proposition-fetch-${stage}`)
      ? cached : analyticsDropReasonForEvent(event);
    return presentationForReason(reason);
  }
  if (dropped === false) {
    return {
      label: stage === "hit" ? "AA hit受信" : "AA形式へ変換済み",
      tone: stage === "hit" ? "analytics" : "disabled",
      description: stage === "hit"
        ? "analytics.hitのdroppedHit=falseを観測しています。Analytics Workspaceへの反映完了までは保証しません。"
        : "analytics.mappingのdroppedContext=falseを観測しています。後続のAA hit受信を示すものではありません。",
      expected: false
    };
  }
  return {
    label: stage === "hit" ? "AA hit状態不明" : "AAマッピング状態不明",
    tone: "disabled",
    description: stage === "hit"
      ? "analytics.hitのdroppedHitを判定できません。受理・除外を推測しません。"
      : "analytics.mappingのdroppedContextを判定できません。除外有無を推測しません。",
    expected: false
  };
}

export function analyticsDropPresentationsForReasons(reasons) {
  const observed = new Set(reasons.filter((reason) => DROP_REASONS.has(reason)));
  const presentations = [];
  if (observed.has("proposition-fetch-hit") || observed.has("proposition-fetch-mapping")) {
    presentations.push(presentationForReason("proposition-fetch-hit"));
  }
  if (observed.has("hit")) presentations.push(presentationForReason("hit"));
  if (observed.has("mapping")) presentations.push(presentationForReason("mapping"));
  return presentations;
}
