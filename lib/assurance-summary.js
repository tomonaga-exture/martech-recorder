import {
  hasTargetProcessing,
  targetNotEnabledPresentation,
  targetReportingExchangePresentation
} from "./trace-presentation.js";
import {
  analyticsObservationKind,
  analyticsProcessingEvents,
  targetDecisionPayloads,
  targetReportingExchangesForEvents
} from "./assurance-import.js";
import { analyticsDispositionForEvent } from "./analytics-disposition.js";
import { analyticsHitIdentity, analyticsSuiteCorrelationKey } from "./analytics-identity.js";

function isRecord(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function parseMaybeJson(value) {
  if (typeof value !== "string") {
    return value;
  }
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function booleanFlag(value) {
  if (value === true || value === false) {
    return value;
  }
  const normalized = String(value ?? "").trim().toLowerCase();
  if (normalized === "true" || normalized === "1") {
    return true;
  }
  if (normalized === "false" || normalized === "0") {
    return false;
  }
  return null;
}

function hasDisplayValue(value) {
  return value !== undefined && value !== null && value !== "";
}

function firstDisplayValue(...values) {
  return values.find(hasDisplayValue);
}

function variableNumber(name) {
  const match = String(name || "").match(/(\d+)$/);
  return match ? Number(match[1]) : Number.MAX_SAFE_INTEGER;
}

function compareVariableRows(left, right) {
  return (
    variableNumber(left.name) - variableNumber(right.name) ||
    left.name.localeCompare(right.name)
  );
}

function variableRows(record, pattern, labelForName) {
  if (!isRecord(record)) {
    return [];
  }
  return Object.entries(record)
    .filter(([name, value]) => pattern.test(name) && hasDisplayValue(value))
    .map(([name, value]) => ({
      name: labelForName(name),
      value
    }))
    .sort(compareVariableRows);
}

function coreRows(definitions) {
  return definitions
    .map(({ name, label, values }) => ({
      name,
      label,
      value: firstDisplayValue(...values)
    }))
    .filter((row) => hasDisplayValue(row.value));
}

function suitesForEvent(event) {
  const explicitSuites = new Set();
  for (const value of [
    event?.payload?.attributes?.reportSuiteId,
    event?.payload?.reportSuite
  ]) {
    if (typeof value === "string" && value) {
      explicitSuites.add(String(value));
    }
  }
  if (explicitSuites.size > 0) {
    return explicitSuites.size === 1 ? [...explicitSuites] : [];
  }
  // Do not restore a masked or missing suite from the original transaction.
  // Unlike per-suite mapping dictionary entries, a single hit's field values
  // must not be copied to every possible destination when the suite is unclear.
  const suites = [...new Set((event?.reportSuites || []).filter((suite) =>
    typeof suite === "string" && suite
  ))];
  return suites.length === 1 ? suites : [];
}

function hitKeys(event) {
  const { keys, unsafe } = Array.isArray(event.analyticsCorrelationKeys)
    ? { keys: event.analyticsCorrelationKeys, unsafe: event.analyticsIdentityUnsafe }
    : analyticsHitIdentity(event.payload || {}, event.observationKind);
  // XDM IDs identify an input, not the AA hit. Mask placeholders and
  // explicitly unsafe evidence must never become a shared identity.
  return unsafe ? [] : keys.filter((key) => typeof key === "string" &&
    /^(?:primary|hit)(?:-parts|-u64)?:.+/.test(key) && !/\[(?:REDACTED|PRESENT|MASKED)\b/i.test(key));
}

function postProcessedCandidate(event) {
  const payload = event.payload || {};
  const suites = suitesForEvent(event);
  const summary = {
    stage: "postprocessed",
    stageLabel: "AA処理後",
    sourceEventName: event.name || "analytics.postprocesseddata",
    statusLabel: "処理後データ観測",
    statusTone: "processed",
    timestamp: event.timestamp,
    core: coreRows([
      {
        name: "pageName",
        label: "Page Name",
        values: [payload.pageName]
      },
      {
        name: "pagenameNoUrl",
        label: "pagenameNoUrl（AA内部値）",
        values: [payload.pagenameNoUrl]
      },
      { name: "pageUrl", label: "Page URL", values: [payload.pageUrl] },
      { name: "server", label: "Server", values: [payload.server] },
      { name: "channel", label: "Channel", values: [payload.channel] },
      {
        name: "campaign",
        label: "Campaign",
        values: [payload["campaign/tracking-code"], payload.campaign]
      },
      { name: "events", label: "Events", values: [payload.events] },
      {
        name: "products",
        label: "Products",
        values: [payload.products, payload["product-string"]]
      },
      {
        name: "currency",
        label: "Currency",
        values: [payload.currency, payload["currency-code"]]
      },
      {
        name: "transactionId",
        label: "Transaction ID",
        values: [
          payload["transaction-id"],
          payload.transactionId,
          payload.transactionID
        ]
      },
      {
        name: "purchaseId",
        label: "Purchase ID",
        values: [payload["purchase-id"], payload.purchaseId, payload.purchaseID]
      },
      { name: "referrer", label: "Referrer", values: [payload.referrer] },
      {
        name: "pageType",
        label: "Page Type",
        values: [payload.pageType, payload["page-type"]]
      },
      {
        name: "hitType",
        label: "Hit / Link Type",
        values: [payload.pageEvent, payload.page_event]
      },
      {
        name: "linkUrl",
        label: "Link URL",
        values: [payload.linkUrl, payload.linkURL]
      },
      {
        name: "linkName",
        label: "Link Name",
        values: [payload.linkName]
      }
    ]),
    props: variableRows(
      payload.props,
      /^prop\d+$/i,
      (name) => `prop${variableNumber(name)}`
    ),
    eVars: variableRows(
      payload.evars,
      /^evar\d+$/i,
      (name) => `eVar${variableNumber(name)}`
    )
  };
  return (suites.length > 0 ? suites : [""]).map((reportSuite) => ({
    ...summary,
    reportSuite
  }));
}

function analyticsHitCandidate(event) {
  const fields = event.payload?.context?.fields || {};
  const disposition = analyticsDispositionForEvent({ ...event, observationKind: analyticsObservationKind(event) });
  const suites = suitesForEvent(event);
  const summary = {
    stage: "hit",
    stageLabel: "AA hit処理時",
    sourceEventName: event.name || "analytics.hit",
    statusLabel: disposition.label,
    statusTone: disposition.tone,
    statusDescription: disposition.description,
    evidenceSource: event.evidenceSource || "",
    evidencePath: event.evidencePath || "",
    timestamp: event.timestamp,
    core: coreRows([
      { name: "pageName", label: "Page Name", values: [fields.pagename] },
      { name: "pageUrl", label: "Page URL", values: [fields.page_url] },
      {
        name: "server",
        label: "Server",
        values: [fields.server, fields.user_server]
      },
      { name: "channel", label: "Channel", values: [fields.channel] },
      { name: "campaign", label: "Campaign", values: [fields.campaign] },
      { name: "events", label: "Events", values: [fields.event_list] },
      { name: "products", label: "Products", values: [fields.product_list] },
      {
        name: "currency",
        label: "Currency",
        values: [fields.currency, fields.currency_code]
      },
      {
        name: "transactionId",
        label: "Transaction ID",
        values: [fields.transaction_id, fields.transactionid]
      },
      {
        name: "purchaseId",
        label: "Purchase ID",
        values: [fields.purchase_id, fields.purchaseid]
      },
      { name: "referrer", label: "Referrer", values: [fields.referrer] },
      {
        name: "pageType",
        label: "Page Type",
        values: [fields.page_type, fields.pagetype]
      },
      {
        name: "hitType",
        label: "Hit / Link Type",
        values: [fields.page_event]
      },
      {
        name: "linkUrl",
        label: "Link URL",
        values: [fields.link_url, fields.linkurl]
      },
      {
        name: "linkName",
        label: "Link Name",
        values: [fields.link_name, fields.linkname]
      }
    ]),
    props: variableRows(
      fields,
      /^prop\d+$/i,
      (name) => `prop${variableNumber(name)}`
    ),
    eVars: variableRows(
      fields,
      /^evar\d+$/i,
      (name) => `eVar${variableNumber(name)}`
    )
  };
  return (suites.length > 0 ? suites : [""]).map((reportSuite) => ({
    ...summary,
    reportSuite
  }));
}

function mappingCandidates(event) {
  const mappedQueryParams = event.payload?.context?.mappedQueryParams;
  if (!isRecord(mappedQueryParams)) {
    return [];
  }
  const disposition = analyticsDispositionForEvent({ ...event, observationKind: analyticsObservationKind(event) });
  return Object.entries(mappedQueryParams).map(([reportSuite, query]) => ({
    stage: "mapping",
    stageLabel: "マッピング時（AA受信前）",
    sourceEventName: event.name || "analytics.mapping",
    statusLabel: disposition.label,
    statusTone: disposition.tone,
    statusDescription: disposition.description,
    evidenceSource: event.evidenceSource || "",
    evidencePath: event.evidencePath || "",
    timestamp: event.timestamp,
    reportSuite,
    core: coreRows([
      {
        name: "pageName",
        label: "Page Name",
        values: [query?.pageName, query?.gn]
      },
      { name: "pageUrl", label: "Page URL", values: [query?.pageUrl, query?.g] },
      { name: "server", label: "Server", values: [query?.server, query?.sv] },
      {
        name: "channel",
        label: "Channel",
        values: [query?.channel, query?.ch]
      },
      {
        name: "campaign",
        label: "Campaign",
        values: [query?.campaign, query?.v0]
      },
      { name: "events", label: "Events", values: [query?.events, query?.ev] },
      { name: "products", label: "Products", values: [query?.products, query?.pl] },
      {
        name: "currency",
        label: "Currency",
        values: [query?.currencyCode, query?.currency, query?.cc]
      },
      {
        name: "transactionId",
        label: "Transaction ID",
        values: [query?.transactionID, query?.transactionId, query?.xact]
      },
      {
        name: "purchaseId",
        label: "Purchase ID",
        values: [query?.purchaseID, query?.purchaseId]
      },
      { name: "referrer", label: "Referrer", values: [query?.referrer, query?.r] },
      {
        name: "pageType",
        label: "Page Type",
        values: [query?.pageType, query?.gt]
      },
      {
        name: "hitType",
        label: "Hit / Link Type",
        values: [query?.linkType, query?.pe]
      },
      {
        name: "linkUrl",
        label: "Link URL",
        values: [query?.linkURL, query?.linkUrl, query?.pev1]
      },
      {
        name: "linkName",
        label: "Link Name",
        values: [query?.linkName, query?.pev2]
      }
    ]),
    props: variableRows(
      query,
      /^c(?:[1-9]\d*)$/i,
      (name) => `prop${variableNumber(name)}`
    ),
    eVars: variableRows(
      query,
      /^v(?:[1-9]\d*)$/i,
      (name) => `eVar${variableNumber(name)}`
    )
  }));
}

const ANALYTICS_STAGE_PRIORITY = {
  mapping: 1,
  hit: 2,
  postprocessed: 3
};

// Within one transaction and suite, find the full set of observations that
// claim the same AA identities before accepting ANY association. Picking the
// closest timestamp, or matching greedily as records arrive, would attach a
// postprocessed observation to the first of two indistinguishable mappings.
function groupAnalyticsCandidates(candidates) {
  const parent = candidates.map((_, i) => i);
  function root(i) {
    while (parent[i] !== i) {
      parent[i] = parent[parent[i]];
      i = parent[i];
    }
    return i;
  }
  const firstByKey = new Map();
  for (const [index, { keys }] of candidates.entries()) {
    for (const key of keys) {
      if (firstByKey.has(key)) parent[root(index)] = root(firstByKey.get(key));
      else firstByKey.set(key, index);
    }
  }
  const components = new Map();
  for (const [i, record] of candidates.entries()) {
    const id = root(i);
    if (!components.has(id)) components.set(id, []);
    components.get(id).push(record);
  }

  const groups = [];
  for (const component of components.values()) {
    const stages = new Set();
    const byFamily = new Map();
    let unique = true;
    for (const { stage, keys } of component) {
      if (stages.has(stage.stage)) unique = false;
      stages.add(stage.stage);
      for (const key of keys) {
        // A shared primaryHitId must not override a contradictory hitId (or
        // vice versa). Two opaque or incomparable representations are not proof.
        const family = key.startsWith("primary") ? "primary" : "hit";
        if (byFamily.has(family) && byFamily.get(family) !== key) unique = false;
        byFamily.set(family, key);
      }
    }
    if (unique) groups.push(component.map(({ stage }) => stage));
    else for (const { stage } of component) groups.push([stage]);
  }
  return groups;
}

function scopedSuite(event, stage) {
  const masked = (value) => typeof value === "string" && /\[(?:REDACTED|MASKED|PRESENT)\b/i.test(value);
  let key = analyticsSuiteCorrelationKey(stage.reportSuite);
  const saved = event.analyticsSuiteKeys;
  if (Array.isArray(saved) && saved.length > 0) {
    if (!key && saved.length === 1 && !masked(saved[0])) key = saved[0];
    else if (key && !saved.includes(key)) key = ""; // Conflicting suite identity.
  }
  // The redactor does not rewrite dictionary property names. Never re-expose
  // a mapping key that is masked as a suite value elsewhere in this event.
  const labels = event.reportSuites || [];
  if (stage.stage === "mapping" && labels.some(masked) && !labels.includes(stage.reportSuite)) {
    stage.reportSuite = "（マスク済み）";
  }
  return key;
}

export function buildAnalyticsHitSummaries(transaction, events = []) {
  const buckets = new Map();
  for (const event of analyticsProcessingEvents(events)) {
    const kind = analyticsObservationKind(event);
    const candidates = kind === "post-processed-hit" ? postProcessedCandidate(event)
      : kind === "upstream-hit" ? analyticsHitCandidate(event)
      : kind === "upstream-mapping" ? mappingCandidates(event) : [];
    const keys = hitKeys(event);
    // Callers supply the selected transaction's records, but do not allow two
    // explicitly different source/request identities to bridge even if mixed.
    const scope = event.analyticsScopeKey || event.requestId || event.payload?.attributes?.requestId || "";
    for (const stage of candidates) {
      const suite = scopedSuite(event, stage);
      // A masked placeholder by itself never proves same suite or request.
      const bucketId = suite && !/\[(?:REDACTED|MASKED|PRESENT)\b/i.test(scope)
        ? JSON.stringify([event.sourceId || "", scope, suite]) : Symbol();
      if (!buckets.has(bucketId)) buckets.set(bucketId, []);
      buckets.get(bucketId).push({ keys, stage });
    }
  }
  const summaries = [];
  for (const candidates of buckets.values()) {
    const cards = groupAnalyticsCandidates(candidates).map((group) => {
      // Stage snapshots contain only presentation fields; never return identity
      // keys, even nested. The outer summary remains the latest observed stage.
      const stages = group.sort((a, b) => ANALYTICS_STAGE_PRIORITY[a.stage] - ANALYTICS_STAGE_PRIORITY[b.stage]);
      return { ...stages.at(-1), stages };
    }).sort((a, b) => Number(a.timestamp) - Number(b.timestamp));
    for (const [hitIndex, card] of cards.entries()) {
      summaries.push({ ...card, hitIndex, hitCount: cards.length });
    }
  }
  return summaries.sort((a, b) => a.reportSuite.localeCompare(b.reportSuite) || Number(a.timestamp) - Number(b.timestamp));
}

function targetTracesForEvents(events) {
  return events
    .filter((event) =>
      event.observationKind === "decisioning-trace" &&
      isRecord(event.payload?.context?.targetTrace)
    )
    .map((event) => event.payload.context.targetTrace);
}

function distinctJoined(values) {
  const unique = [...new Set(values.filter(hasDisplayValue).map(String))];
  return unique.join(", ");
}

function targetResponseDetails(events) {
  const handleTypes = new Set();
  const decisionScopes = new Set();
  const notificationTypes = new Set(
    events.flatMap((event) => event.targetNotificationTypes || [])
  );
  let decisionPayloadCount = 0;
  let decisionItemCount = 0;
  let notificationEventCount = 0;
  let exchangeDataCount = 0;
  let a4tDataCount = 0;
  let errorCount = 0;

  for (const event of events) {
    if ((event.targetNotificationTypes || []).length > 0) {
      notificationEventCount += 1;
    }
  }

  for (const event of events.filter((item) => item.targetResponse)) {
    const messages = Array.isArray(event.payload?.messages) ? event.payload.messages : [];
    for (const [messageIndex, message] of messages.entries()) {
      const parsed = parseMaybeJson(message);
      const body = parsed?.body;
      if (!isRecord(body)) {
        continue;
      }
      errorCount += Array.isArray(body.errors) ? body.errors.length : 0;
      const handles = Array.isArray(body.handle) ? body.handle : [];
      for (const [handleIndex, handle] of handles.entries()) {
        if (hasDisplayValue(handle?.type)) {
          handleTypes.add(String(handle.type));
        }
        const flags = event.targetResponse.decisionFlags?.[messageIndex]?.[handleIndex];
        for (const payload of targetDecisionPayloads(handle, flags)) {
          decisionPayloadCount += 1;
          if (hasDisplayValue(payload?.scope)) {
            decisionScopes.add(String(payload.scope));
          }
          decisionItemCount += Array.isArray(payload?.items)
            ? payload.items.length
            : 0;
        }
      }
      for (const exchange of Array.isArray(body.exchange)
        ? body.exchange
        : []) {
        for (const data of Array.isArray(exchange?.data)
          ? exchange.data
          : []) {
          exchangeDataCount += 1;
          if (
            isRecord(data) &&
            (
              Object.hasOwn(data, "tnta") ||
              String(data.pe || "").toLowerCase() === "tnt"
            )
          ) {
            a4tDataCount += 1;
          }
        }
      }
    }
  }
  return {
    handleTypes: [...handleTypes].sort(),
    decisionScopes: [...decisionScopes].sort(),
    notificationTypes: [...notificationTypes].sort(),
    decisionPayloadCount,
    decisionItemCount,
    notificationEventCount,
    exchangeDataCount,
    a4tDataCount,
    errorCount
  };
}

export function buildTargetProcessingSummary(transaction, events = []) {
  if (
    !hasTargetProcessing(transaction) &&
    !transaction?.targetNotEnabled
  ) {
    return null;
  }
  const traces = targetTracesForEvents(events);
  const notEnabled = targetNotEnabledPresentation(transaction);
  const requests = traces.map((trace) => trace.request || {});
  const mboxes = requests.map((request) => request.mbox || {});
  const response = targetResponseDetails(events);
  // A reporting-only exchange is Target-specific evidence of that integration,
  // not evidence that generic proposition events were Target notifications.
  if (!transaction.hasTargetNotification) {
    response.notificationTypes = [];
    response.notificationEventCount = 0;
  }
  const reportingExchanges = targetReportingExchangesForEvents(events);
  const reportingExchange = targetReportingExchangePresentation(transaction);
  const campaigns = traces.flatMap((trace) =>
    Array.isArray(trace?.campaigns) ? trace.campaigns : []
  )
    .map((campaign) => ({
      id: campaign?.id,
      name: campaign?.campaignName,
      type: campaign?.campaignType,
      branch: campaign?.branchName,
      responseType: campaign?.displayResponseType,
      offerCount: Array.isArray(campaign?.offers)
        ? campaign.offers.length
        : 0
    }));

  let statusLabel = "Target応答観測";
  let statusTone = "target";
  let description = "Target応答の記録があります。判定の詳細や提案の生成、画面表示はこの記録だけでは確認できません。";
  if (response.errorCount > 0 || transaction.targetResponseErrorCount > 0) {
    statusLabel = "Target処理エラー";
    statusTone = "error";
    description = "Target responseにエラーが含まれます。";
  } else if (transaction.hasTargetDecision) {
    statusLabel = "Target decision観測";
    description = "Targetの評価結果を含むdecision payloadをTarget→Edge応答で観測しました。Web SDK側へのpersonalization:decisions返却や画面表示完了とは別です。";
  } else if (transaction.hasTargetNotification) {
    const types = transaction.targetNotificationTypes ||
      response.notificationTypes;
    statusLabel = `Target ${types.join("/") || "proposition"}通知観測`;
    description = "decisionProviderがTGTの表示・操作等のproposition eventを観測しました。Targetでの受理や画面表示の完了までは確認できません。";
  } else if (transaction.hasTargetA4tPayload) {
    statusLabel = "A4T payload観測";
    description = "Targetのアクティビティ／エクスペリエンス情報をAnalyticsへ渡すA4T交換データを観測しました。";
  } else if (reportingExchange) {
    statusLabel = reportingExchange.label;
    statusTone = reportingExchange.tone;
    description = reportingExchange.description;
  } else if (notEnabled) {
    statusLabel = notEnabled.label;
    statusTone = notEnabled.mixed ? "target" : "disabled";
    description = notEnabled.description;
  } else if (transaction.hasTargetTrace) {
    statusLabel = "Target処理trace";
    description = "Targetの判定過程をAssuranceで観測しました。";
  } else if (transaction.hasTargetExchange) {
    statusLabel = "Target交換データ観測";
    description = "Target応答に交換データがあります。提案の生成や通知の記録とは区別しています。";
  }
  if (notEnabled?.mixed && statusLabel !== notEnabled.label) {
    description += ` ${notEnabled.description}`;
  }

  if (traces.length > 1) {
    description += ` ${traces.length}件のTarget traceを集計しています。`;
  }

  return {
    statusLabel,
    statusTone,
    description,
    pathDescription: notEnabled && !notEnabled.mixed
      ? "この取引ではTarget Edgeへの転送を観測していません。"
      : reportingExchange && !transaction.hasTargetTrace && !transaction.hasTargetResponse
        ? "ブラウザからAEP Edgeへの通信とは別のAssurance処理記録です。このJSONにはTargetの詳細trace／応答がなく、decision生成・配信内容・画面表示までは確認できません。Target→AA連携記録だけからTarget通知を補完しません。"
      : !transaction.hasTargetTrace
        ? "Assuranceの処理記録です。Targetの詳細traceがなく、ブラウザやEdgeからの実際の送信内容・経路はこの記録だけでは確認できません。"
      : "Web SDKのInteract APIはat.js 1.x／2.xのhitとは異なります。Target traceのmbox parameterは正規化された情報で、実際のブラウザ通信や、Edge→Target間の送信形式が公開Delivery APIと同じかどうかは、この記録だけでは確認できません。",
    traceCount: traces.length,
    reportingExchanges,
    reportingExchangeStatusCounts: reportingExchange?.counts || { success: 0, failure: 0, unknown: 0 },
    request: coreRows([
      {
        name: "clientCode",
        label: "Target Client",
        values: [distinctJoined(traces.map((trace) => trace.clientCode))]
      },
      {
        name: "mbox",
        label: "Target mbox（Edge変換後）",
        values: [distinctJoined(mboxes.map((mbox) => mbox.name))]
      },
      {
        name: "requestType",
        label: "Request Type",
        values: [distinctJoined(mboxes.map((mbox) => mbox.type))]
      },
      {
        name: "requestVersion",
        label: "Target内部要求version（at.js版ではない）",
        values: [distinctJoined(mboxes.map((mbox) => mbox.version))]
      },
      {
        name: "webSdkVersion",
        label: "Targetへ渡されたWeb SDK version",
        values: [distinctJoined(mboxes.map((mbox) =>
          mbox.parameters?.["implementationDetails.version"]
        ))]
      },
      {
        name: "pageUrl",
        label: "Page URL",
        values: [distinctJoined(requests.map((request) => request.pageURL))]
      }
    ]),
    response,
    campaigns,
    evaluatedCampaignTargetCount: traces.reduce((sum, trace) =>
      sum + (
        Array.isArray(trace?.evaluatedCampaignTargets)
          ? trace.evaluatedCampaignTargets.length
          : 0
      ), 0)
  };
}
