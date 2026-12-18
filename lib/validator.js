import { platformLabel } from "./platforms.js";
import { stableStringify } from "./utils.js";

export const DEFAULT_RULES = {
  project: "Default project",
  options: {
    duplicateWindowMs: 5000,
    configurationDuplicateWindowMs: 5000,
    purchaseWindowMs: 15000,
    warnOnAdRequestWhenAdStorageDenied: true
  },
  events: {
    purchase: {
      aliases: [
        "purchase",
        "conversion",
        "completepayment",
        "buy",
        "order"
      ],
      requiredFields: [
        "value",
        "currency"
      ],
      checks: {
        sameValueAcrossDestinations: true,
        sameCurrencyAcrossDestinations: true,
        prohibitDuplicateNetworkEvents: true
      },
      destinations: {}
    }
  }
};

function warning({
  severity = "warning",
  code,
  title,
  detail,
  eventIds = [],
  sensitiveValues = []
}) {
  return {
    id: `${code}-${eventIds.join("-")}-${Math.random().toString(36).slice(2, 7)}`,
    severity,
    code,
    title,
    detail,
    eventIds,
    sensitiveValues
  };
}

function canonicalEventName(event, rules) {
  const normalized = String(event.eventName || "").toLowerCase();
  for (const [canonical, config] of Object.entries(rules.events || {})) {
    const aliases = [canonical, ...(config.aliases || [])]
      .map((alias) => String(alias).toLowerCase());
    if (aliases.some((alias) => normalized.includes(alias))) {
      return canonical;
    }
  }
  return "";
}

function duplicateKey(event) {
  const payloadIdentity = stableStringify(event.payload || {});
  if (
    !event.transactionId &&
    !event.eventId &&
    !event.destinationId &&
    event.value == null &&
    !event.currency &&
    payloadIdentity === "{}"
  ) {
    return "";
  }
  const identity =
    event.transactionId ||
    event.eventId ||
    payloadIdentity;
  return [
    event.stage,
    event.platform,
    event.eventName,
    event.destinationId,
    identity
  ].join("|");
}

function isPreflightOrMetadataRequest(event) {
  return /^(?:OPTIONS|HEAD)$/i.test(event.request?.method || "");
}

function usesCommonCommerceFields(event) {
  if (event.platform === "adobe_analytics_appmeasurement") {
    return false;
  }
  if (
    event.platform === "adobe_web_sdk" &&
    event.context?.adobeHasAnalyticsData &&
    !event.context?.adobeHasXdm
  ) {
    return false;
  }
  return true;
}

function latestConsentState(events, index) {
  const state = {};
  for (let cursor = 0; cursor <= index; cursor += 1) {
    const event = events[cursor];
    if (event.category === "consent" && event.consentState) {
      Object.assign(state, event.consentState);
    }
  }
  return state;
}

function groupPurchaseEvents(events, windowMs) {
  const purchases = events.filter((event) =>
    event.isPurchaseLike &&
    !event.context?.pendingHar &&
    !event.context?.unpairedHar &&
    event.category !== "configuration" &&
    !isPreflightOrMetadataRequest(event)
  );
  const groups = new Map();

  for (const event of purchases) {
    const key = event.transactionId || event.eventId;
    if (!key) {
      continue;
    }
    if (!groups.has(key)) {
      groups.set(key, []);
    }
    groups.get(key).push(event);
  }
  return groups;
}

export function validateEvents(inputEvents, suppliedRules = DEFAULT_RULES) {
  const rules = {
    ...DEFAULT_RULES,
    ...suppliedRules,
    options: {
      ...DEFAULT_RULES.options,
      ...(suppliedRules?.options || {})
    },
    events: suppliedRules?.events || DEFAULT_RULES.events
  };

  const events = [...inputEvents]
    .sort((left, right) => left.timestamp - right.timestamp)
    .map((event) => ({ ...event, warnings: [] }));
  const warnings = [];
  const requestScopedWarnings = new Map();

  // Count a finding once per physical request, but keep every affected
  // logical event reachable from the issue filter and its detail panel.
  function addRequestWarning(event, details, suffix = "") {
    const requestGroupId = event.context?.requestGroupId;
    const key = JSON.stringify([details.code, requestGroupId, suffix]);
    const previous = requestGroupId && requestScopedWarnings.get(key);
    if (previous) {
      previous.eventIds.push(event.id);
      return;
    }
    const item = warning({ ...details, eventIds: [event.id] });
    if (requestGroupId) requestScopedWarnings.set(key, item);
    warnings.push(item);
  }

  for (const event of events) {
    if (event.piiFindings?.length > 0) {
      const distinctFindings = [];
      const seenFindings = new Set();
      for (const finding of event.piiFindings) {
        const key = `${finding.type}|${finding.label}`;
        if (!seenFindings.has(key)) {
          seenFindings.add(key);
          distinctFindings.push(finding);
        }
      }
      const hasSecret = distinctFindings.some(
        (finding) => finding.type === "secret"
      );
      const visibleFindings = distinctFindings.slice(0, 8);
      if (
        hasSecret &&
        !visibleFindings.some((finding) => finding.type === "secret")
      ) {
        visibleFindings[visibleFindings.length - 1] = distinctFindings.find(
          (finding) => finding.type === "secret"
        );
      }
      const secretLabels = visibleFindings
        .filter((finding) => finding.type === "secret")
        .map((finding) => finding.label);
      const personalLabels = visibleFindings
        .filter((finding) => finding.type !== "secret")
        .map((finding) => finding.label);
      const findingFingerprint = distinctFindings
        .map((finding) => JSON.stringify([finding.type, finding.label]))
        .sort();
      const detectedLabels = [
        secretLabels.length > 0
          ? `Secret候補: ${secretLabels.join(", ")}`
          : "",
        personalLabels.length > 0
          ? `個人情報候補: ${personalLabels.join(", ")}`
          : ""
      ].filter(Boolean).join("／");
      addRequestWarning(event, {
        severity: hasSecret ? "error" : "warning",
        code: "sensitive-data",
        title: "機密情報・個人情報の候補",
        detail: hasSecret
          ? `${platformLabel(event.platform)}のPayloadで ${detectedLabels || "Secret候補"} を検出しました。上部のSecret表示切替でマスクできます。${personalLabels.length > 0 ? "個人情報候補は個人値表示切替でマスクできます。" : ""}`
          : `${platformLabel(event.platform)}のPayloadで ${detectedLabels || "個人情報候補"} を検出しました。上部の表示切替で個人値をマスクできます。`
      }, findingFingerprint);
    }

    const canonical = canonicalEventName(event, rules);
    const config = canonical ? rules.events[canonical] : null;
    if (
      config &&
      event.stage === "network" &&
      event.isPurchaseLike &&
      event.category !== "configuration" &&
      !isPreflightOrMetadataRequest(event) &&
      usesCommonCommerceFields(event)
    ) {
      for (const field of config.requiredFields || []) {
        const value = event[field];
        if (value == null || value === "") {
          warnings.push(warning({
            severity: "warning",
            code: `missing-${field}`,
            title: `${field}がありません`,
            detail: `${platformLabel(event.platform)}の${event.eventName}に${field}が見つかりません。`,
            eventIds: [event.id]
          }));
        }
      }
    }

    if (
      event.isPurchaseLike &&
      !isPreflightOrMetadataRequest(event) &&
      usesCommonCommerceFields(event) &&
      event.rawValue != null &&
      event.value == null
    ) {
      warnings.push(warning({
        severity: "warning",
        code: "invalid-value-type",
        title: "金額を数値として解釈できません",
        detail: `${platformLabel(event.platform)}のvalueが数値形式ではありません。`,
        eventIds: [event.id]
      }));
    }

    if (
      event.stage === "page" &&
      event.isPurchaseLike &&
      typeof event.rawValue === "string" &&
      event.value != null
    ) {
      warnings.push(warning({
        severity: "warning",
        code: "value-is-string",
        title: "金額が文字列です",
        detail: `${platformLabel(event.platform)}のページ内イベントではvalueをnumberとして送ることを推奨します。`,
        eventIds: [event.id]
      }));
    }

    if (
      event.request &&
      event.request.status >= 400
    ) {
      addRequestWarning(event, {
        severity: "error",
        code: "http-error",
        title: `HTTP ${event.request.status}`,
        detail: `${platformLabel(event.platform)}へのリクエストがエラー応答になりました。`
      });
    }
  }

  const seenDuplicates = new Map();
  for (const event of events) {
    if (
      event.stage !== "network" ||
      event.context?.pendingHar ||
      event.context?.unpairedHar ||
      event.context?.requestBodyIncomplete ||
      event.category === "inventory" ||
      event.category === "configuration" ||
      event.context?.duplicateEligible === false ||
      /^(?:OPTIONS|HEAD)$/i.test(event.request?.method || "")
    ) {
      continue;
    }
    const key = duplicateKey(event);
    if (!key) {
      continue;
    }
    const previous = seenDuplicates.get(key);
    if (
      previous &&
      (
        !previous.context?.requestGroupId ||
        !event.context?.requestGroupId ||
        previous.context.requestGroupId !== event.context.requestGroupId
      ) &&
      event.timestamp - previous.timestamp <= rules.options.duplicateWindowMs
    ) {
      warnings.push(warning({
        severity: "warning",
        code: "possible-duplicate",
        title: "同一イベントの重複候補",
        detail: `${platformLabel(event.platform)}の${event.eventName}が${Math.round(event.timestamp - previous.timestamp)}ms以内に複数回送信されました。`,
        eventIds: [previous.id, event.id]
      }));
    }
    seenDuplicates.set(key, event);
  }

  const configGroups = new Map();
  for (const event of events) {
    if (
      event.stage !== "page" ||
      event.category !== "configuration" ||
      !event.destinationId
    ) {
      continue;
    }
    const documentScope =
      event.context?.documentSessionId ||
      event.context?.pageUrl ||
      "unknown-document";
    const frameScope = event.context?.frameId ?? 0;
    const key = [
      event.platform,
      event.eventName,
      event.destinationId,
      documentScope,
      frameScope
    ].join("|");
    if (!configGroups.has(key)) {
      configGroups.set(key, []);
    }
    configGroups.get(key).push(event);
  }

  const configWindowMs = Number(
    rules.options.configurationDuplicateWindowMs ??
    DEFAULT_RULES.options.configurationDuplicateWindowMs
  );
  for (const targetGroup of configGroups.values()) {
    const exactPayloadGroups = new Map();
    for (const event of targetGroup) {
      const payloadKey = stableStringify(event.payload || {});
      if (!exactPayloadGroups.has(payloadKey)) {
        exactPayloadGroups.set(payloadKey, []);
      }
      exactPayloadGroups.get(payloadKey).push(event);
    }

    for (const exactGroup of exactPayloadGroups.values()) {
      const ordered = [...exactGroup].sort(
        (left, right) => left.timestamp - right.timestamp
      );
      const clusters = [];
      for (const event of ordered) {
        const current = clusters.at(-1);
        const previous = current?.at(-1);
        if (
          !current ||
          event.timestamp - previous.timestamp > configWindowMs
        ) {
          clusters.push([event]);
        } else {
          current.push(event);
        }
      }

      for (const group of clusters) {
        if (group.length < 2) {
          continue;
        }
        const first = group[0];
        const historicalCount = group.filter(
          (event) => event.context?.historical
        ).length;
        const liveCount = group.length - historicalCount;
        const observationBreakdown = [
          historicalCount > 0
            ? `既存Queueから取得 ${historicalCount}回`
            : "",
          liveCount > 0
            ? `記録中 ${liveCount}回`
            : ""
        ].filter(Boolean).join("、");
        const isGoogleConfig =
          first.eventName === "config" &&
          ["google_ads", "ga4", "gtm", "floodlight"].includes(first.platform);
        const parameters = first.payload?.parameters || {};
        const isUpdate = parameters.update === true;
        const pageViewSuppressed = parameters.send_page_view === false;
        const googleQualifier = [
          isUpdate ? "`update: true`" : "",
          pageViewSuppressed ? "`send_page_view: false`" : ""
        ].filter(Boolean).join("、");
        const timingNote = historicalCount ? "既存Queueの実行時刻・実行間隔は不明" : `${configWindowMs}ms以内`;
        const detail = isGoogleConfig
          ? `${platformLabel(first.platform)} ${first.destinationId} への同一parametersのconfig入力を${group.length}回観測しました（${observationBreakdown}、${timingNote}）。Googleタグはロード済みdestination JSの再ロードを通常抑止するため、これはライブラリの二重ロードを意味しません。ただし、同じconfig命令をコード上で複数回投入している冗長な実装の候補です。${googleQualifier ? `${googleQualifier} が指定されています。` : "設定の再適用や自動ページ／リマーケティング処理への影響を確認してください。"}物理ロード回数はRequestsで確認してください。`
          : `${platformLabel(first.platform)} ${first.destinationId} への同一内容の${first.eventName}入力を${group.length}回観測しました（${observationBreakdown}、${timingNote}）。これはページ内Queue/APIへの入力回数です。実際のHTTP通信はRequestsで確認してください。`;
        warnings.push(warning({
          severity: isGoogleConfig ? "warning" : "info",
          code: "repeated-configuration",
          title: isGoogleConfig
            ? isUpdate
              ? "冗長なconfig update命令の候補"
              : "冗長なconfig命令の候補"
            : "同一設定・初期化入力の反復",
          detail,
          eventIds: group.map((event) => event.id)
        }));
      }
    }
  }

  const purchaseGroups = groupPurchaseEvents(
    events,
    rules.options.purchaseWindowMs
  );
  for (const [groupKey, group] of purchaseGroups) {
    const networkEvents = group.filter((event) =>
      event.stage === "network" &&
      usesCommonCommerceFields(event)
    );
    const networkPlatforms = new Set(
      networkEvents.map((event) => event.platform)
    );
    const values = new Map();
    const currencies = new Map();

    for (const event of networkEvents) {
      if (event.value != null) {
        if (!values.has(event.value)) {
          values.set(event.value, []);
        }
        values.get(event.value).push(event);
      }
      if (event.currency) {
        if (!currencies.has(event.currency)) {
          currencies.set(event.currency, []);
        }
        currencies.get(event.currency).push(event);
      }
    }

    if (networkPlatforms.size > 1 && values.size > 1) {
      warnings.push(warning({
        severity: "error",
        code: "value-mismatch",
        title: "媒体間で金額が一致しません",
        detail: `${groupKey}: ${[...values.entries()].map(([value, grouped]) =>
          `${value} (${grouped.map((event) => platformLabel(event.platform)).join("/")})`
        ).join(", ")}`,
        eventIds: networkEvents.map((event) => event.id),
        sensitiveValues: [groupKey]
      }));
    }

    if (networkPlatforms.size > 1 && currencies.size > 1) {
      warnings.push(warning({
        severity: "error",
        code: "currency-mismatch",
        title: "媒体間で通貨が一致しません",
        detail: `${groupKey}: ${[...currencies.entries()].map(([currency, grouped]) =>
          `${currency} (${grouped.map((event) => platformLabel(event.platform)).join("/")})`
        ).join(", ")}`,
        eventIds: networkEvents.map((event) => event.id),
        sensitiveValues: [groupKey]
      }));
    }

    const canonical = "purchase";
    const requiredDestinations =
      rules.events?.[canonical]?.destinations || {};
    const presentPlatforms = new Set(networkEvents.map((event) => event.platform));
    for (const [platform, destinationConfig] of Object.entries(requiredDestinations)) {
      if (destinationConfig?.required && !presentPlatforms.has(platform)) {
        warnings.push(warning({
          severity: "error",
          code: "missing-destination",
          title: `${platformLabel(platform)}への送信がありません`,
          detail: `${groupKey}のpurchaseで必須送信先${platformLabel(platform)}を確認できませんでした。`,
          eventIds: group.map((event) => event.id),
          sensitiveValues: [groupKey]
        }));
      }
    }
  }

  if (rules.options.warnOnAdRequestWhenAdStorageDenied) {
    events.forEach((event, index) => {
      if (
        event.stage !== "network" ||
        event.category !== "advertising" ||
        isPreflightOrMetadataRequest(event)
      ) {
        return;
      }
      const consent = latestConsentState(events, index);
      if (consent.ad_storage === "denied") {
        addRequestWarning(event, {
          severity: "warning",
          code: "ad-request-while-denied",
          title: "ad_storage=denied時の広告通信",
          detail: `${platformLabel(event.platform)}の通信を確認しました。Google以外についてはチームルール上の参考警告です。`
        });
      }
    });
  }

  const warningsByEvent = new Map();
  for (const item of warnings) {
    for (const eventId of item.eventIds) {
      if (!warningsByEvent.has(eventId)) {
        warningsByEvent.set(eventId, []);
      }
      warningsByEvent.get(eventId).push(item);
    }
  }

  const validatedEvents = events.map((event) => ({
    ...event,
    warnings: warningsByEvent.get(event.id) || []
  }));

  return {
    events: validatedEvents,
    warnings,
    summary: {
      eventCount: validatedEvents.length,
      networkCount: validatedEvents.filter((event) => event.stage === "network").length,
      pageCount: validatedEvents.filter((event) => event.stage === "page").length,
      warningCount: warnings.filter((item) => item.severity === "warning").length,
      errorCount: warnings.filter((item) => item.severity === "error").length,
      infoCount: warnings.filter((item) => item.severity === "info").length,
      platforms: [...new Set(
        validatedEvents
          .filter((event) => event.platform !== "generic")
          .map((event) => event.platform)
      )]
    }
  };
}
