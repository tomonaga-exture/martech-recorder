import { analyticsDropPresentationsForReasons } from "./analytics-disposition.js";

export function hasTargetProcessing(transaction = {}) {
  return Boolean(
    transaction?.hasTargetTrace ||
    transaction?.hasTargetResponse ||
    transaction?.hasTargetDecision ||
    transaction?.hasTargetNotification ||
    transaction?.hasTargetA4tPayload ||
    transaction?.hasTargetExchange ||
    transaction?.hasTargetReportingExchange
  );
}

// A title names observed processing, not successful delivery or every service
// mentioned in a log. Explicit not-enabled evidence belongs in the status badge.
export function traceServiceLabels(transaction = {}) {
  if (transaction?.kind === "sgtm-preview") {
    const labels = transaction.outboundPlatformLabels ||
      transaction.outboundPlatforms || [];
    return labels.length > 0 ? labels : ["sGTM処理"];
  }
  const labels = [];
  if (transaction?.hasAepDatasetRouting || transaction?.hasAepDatasetValidation) {
    labels.push("AEP Dataset");
  }
  if (
    transaction?.hasAnalyticsMapping ||
    transaction?.hasAnalyticsHit ||
    transaction?.hasAnalyticsResponse ||
    transaction?.hasAnalyticsPostProcessed
  ) {
    labels.push("Adobe Analytics");
  }
  if (hasTargetProcessing(transaction)) labels.push("Adobe Target");
  return labels.length > 0 ? labels : ["Edge処理"];
}

export function analyticsDropPresentations(transaction = {}) {
  const reasons = Array.isArray(transaction.analyticsDropReasons)
    ? transaction.analyticsDropReasons
    : [
        transaction.hasAnalyticsDroppedHit ? "hit" : "",
        transaction.hasAnalyticsDroppedContext ? "mapping" : ""
      ];
  return analyticsDropPresentationsForReasons(reasons);
}

export function targetNotEnabledPresentation(transaction = {}) {
  if (!transaction?.targetNotEnabled) return null;
  const mixed = hasTargetProcessing(transaction);
  const reportingOnly = transaction.hasTargetReportingExchange &&
    !hasTargetProcessing({ ...transaction, hasTargetReportingExchange: false });
  return {
    mixed,
    label: mixed
      ? reportingOnly ? "Target連携・未実行ログあり" : "Target処理・未実行ログあり"
      : "この取引ではTarget未実行",
    description: reportingOnly
      ? "同じ取引にTarget→AA連携記録とTarget未実行の記録が含まれます。連携記録をTargetのdecision生成・配信成功と同一視せず、個々の観測記録を確認してください。"
      : mixed
      ? "同じ取引にTarget処理の記録と未実行の記録が含まれます。取引全体を未実行とは断定せず、個々の観測記録を確認してください。"
      : "このEdge取引ではTargetサービスが実行対象になっていません。"
  };
}

export function targetReportingExchangePresentation(transaction = {}) {
  if (!transaction?.hasTargetReportingExchange) return null;
  const counts = transaction.targetReportingExchangeStatusCounts || {};
  const success = Number(counts.success) || 0;
  const failure = Number(counts.failure) || 0;
  const unknown = Number(counts.unknown) || 0;
  const mixed = [success, failure, unknown].filter((count) => count > 0).length > 1;
  return {
    label: mixed ? "Target→AA連携記録（複数状態）"
      : failure > 0 ? "Target→AA連携失敗記録"
        : success > 0 ? "Target→AA連携成功記録"
          : "Target→AA連携記録（状態不明）",
    tone: failure > 0 ? "dropped" : "target",
    description: "AAマッピング内のTarget reporting交換記録です。success／failureはこの連携記録の状態であり、Targetのdecision生成・配信・画面表示やAA集計の成功とは別です。",
    counts: { success, failure, unknown }
  };
}

export function traceOriginPresentation(transaction = {}) {
  return transaction.kind === "sgtm-preview"
    ? {
        label: "sGTM Preview",
        platform: "gtm"
      }
    : {
        label: "AEP Edge",
        platform: "adobe_web_sdk"
      };
}

export function httpStatusClass(status) {
  const value = Number(status) || 0;
  if (value >= 400) {
    return "bad";
  }
  if (value >= 300) {
    return "redirect";
  }
  if (value >= 200) {
    return "good";
  }
  return "";
}

export function sgtmOutboundAssociationPresentation(
  outbound = {},
  eventsById = new Map(),
  orderedEvents = []
) {
  const origin = outbound.firingOrigin;
  if (origin?.kind === "event") {
    const manyTags = origin.tagPosition == null && origin.candidateCount > 1;
    return { eventLabel: origin.eventName || "論理イベント（名称未取得）", reasonLabel: "",
      note: manyTags ? "イベントは特定できましたが、このHTTPがその中のどのタグ実行に対応するかは未特定です。" : "" };
  }
  if (origin?.kind === "ambiguous") {
    const names = [...new Set((origin.candidates || []).map(ref => {
      const event = orderedEvents[ref.eventPosition];
      return event?.eventName || event?.name;
    }).filter(Boolean))];
    const shortNames = names.slice(0, 4).join(" ／ ");
    const more = names.length > 4 || origin.candidateCount > (origin.candidates?.length || 0);
    return {
      eventLabel: origin.eventName || (shortNames ? `候補：${shortNames}${more ? " ほか" : ""}` : "発火元の候補が複数"),
      reasonLabel: "このHTTPに対応するタグ実行は未特定",
      note: origin.eventName
        ? `候補のイベント名は「${origin.eventName}」です。どの回の実行に対応するかは記録から区別できません。`
        : "発火したタグはイベントごとに表示しています。このHTTPを特定の実行に割り当てるだけの記録はありません。"
    };
  }
  if (origin?.kind === "conflict" || origin?.kind === "unknown") {
    return {
      eventLabel: origin.eventName || "未特定",
      reasonLabel: origin.kind === "conflict" ? "発火元を示す記録が一致しません" : "発火元を特定できる記録がありません",
      note: "出口HTTPは観測されています。どのタグ実行が送ったかは断定していません。"
    };
  }
  const attributedEventId = String(outbound.attributedEventId || "");
  const attributedEvent = eventsById instanceof Map
    ? eventsById.get(attributedEventId)
    : Array.isArray(eventsById)
      ? eventsById.find((event) => event?.id === attributedEventId)
      : null;

  if (outbound.scope === "event") {
    return {
      eventLabel: outbound.attributedEventName ||
        attributedEvent?.eventName || attributedEvent?.name ||
        "論理イベント（名称未取得）",
      reasonLabel: "",
      note: ""
    };
  }
  if (outbound.association === "unmatched-event-id") {
    return {
      eventLabel: "未特定",
      reasonLabel: "sGTM Preview内部eventIdを同じRequest group内で一意照合できず",
      note: "同じRequest group内の特定イベントへは推測で紐付けていません。"
    };
  }
  return {
    eventLabel: "イベント単位の対応なし",
    reasonLabel: "sGTM Preview内部eventIdなし（Request group共通）",
    note: "同じRequest group内の特定イベントへは推測で紐付けていません。"
  };
}

// Each link points into the one physical HTTP list. Position is preserved across
// independent display redaction of events and transactions; IDs are a legacy fallback.
export function sgtmFiringLinksByEvent(events, outbounds) {
  const byId = new Map(events.map((event, position) => [event.id, position]));
  const rows = events.map(() => ({ confirmed: [], byTag: new Map(), unassigned: [] }));
  const add = (origin, index, candidate) => {
    const position = Number.isInteger(origin.eventPosition) ? origin.eventPosition : byId.get(origin.eventId);
    const row = rows[position];
    if (!row) return;
    if (!candidate) row.confirmed.push(index);
    const tag = origin.tagPosition;
    const ref = { index, candidate };
    if (Number.isInteger(tag) && events[position]?.payload?.tags?.[tag]) {
      if (!row.byTag.has(tag)) row.byTag.set(tag, []);
      row.byTag.get(tag).push(ref);
    } else {
      row.unassigned.push(ref);
    }
  };
  outbounds.forEach((outbound, index) => {
    const origin = outbound.firingOrigin;
    if (origin?.kind === "event") {
      add(origin, index, false);
      if (origin.tagPosition == null) {
        for (const ref of origin.candidates || []) {
          if (Number.isInteger(ref.tagPosition)) add(ref, index, true);
        }
      }
    }
    else if (origin?.kind === "ambiguous") {
      for (const ref of origin.candidates || []) add(ref, index, true);
    } else if (!origin && outbound.scope === "event") {
      add({ eventId: outbound.attributedEventId }, index, false);
    }
  });
  return rows;
}

export function sgtmHttpBodyPresentation(body, {
  bodyState = "",
  kind = "Request",
  method = ""
} = {}) {
  const normalizedBodyState = String(bodyState || "");
  const explicitNoBody = normalizedBodyState.toUpperCase() === "NO_BODY";
  const hasBody = !explicitNoBody && body != null;
  const qualifiers = [
    String(method || "").toUpperCase(),
    normalizedBodyState
  ].filter(Boolean);
  return {
    hasBody,
    emptyLabel: `${kind} Body${explicitNoBody ? "はありません" : "を取得できません"}${qualifiers.length > 0
      ? `（${qualifiers.join(" / ")}）`
      : ""}。`
  };
}
