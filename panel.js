import {
  applyAppMeasurementPreparation,
  isAdobeEdgeTransportUrl,
  parseNetworkEntries,
  parsePageEvent,
  platformLabel,
  supportedNetworkFamily
} from "./lib/platforms.js";
import { correlatePageInputsToNetwork } from "./lib/event-linker.js";
import { reserveObservation, prepareNetworkSnapshot, networkRequestCounts } from "./lib/network-observations.js";
import {
  normalizeAssuranceDocument,
  traceEventsForOutput,
  traceEventsForTransaction
} from "./lib/assurance-import.js";
import { sgtmEventsForTransaction } from "./lib/sgtm-import.js";
import {
  buildAnalyticsHitSummaries,
  buildTargetProcessingSummary
} from "./lib/assurance-summary.js";
import {
  buildSgtmClientMapping,
  buildSgtmTransformationDiff,
  compareSgtmTransformation,
  flattenSgtmFields
} from "./lib/sgtm-summary.js";
import { formatJsonForDisplay } from "./lib/display-json.js";
import { buildSgtmFailureSummary } from "./lib/sgtm-failures.js";
import { buildSgtmSuppressionSummary } from "./lib/sgtm-diagnostics.js";
import { buildAdobeIngress } from "./lib/adobe-ingress.js";
import { buildRequestFieldGroups, buildTimelineFieldGroups, flattenRequestFields } from "./lib/request-presentation.js";
import { buildRequestRoutes } from "./lib/request-routing.js";
import { createPanelConnection } from "./lib/panel-connection.js";
import { createTimelineSelection } from "./lib/timeline-selection.js";
import { clearRows, patchRows } from "./lib/row-list.js";
import {
  adobeEdgeRequestIdsFromResponse,
  correlateAssuranceToBrowser
} from "./lib/assurance-linker.js";
import {
  sgtmBodyFormat,
  correlateSgtmToBrowserWithDiagnostics
} from "./lib/sgtm-linker.js";
import {
  httpStatusClass,
  analyticsDropPresentations,
  sgtmFiringLinksByEvent,
  sgtmHttpBodyPresentation,
  sgtmOutboundAssociationPresentation,
  targetNotEnabledPresentation,
  targetReportingExchangePresentation,
  traceServiceLabels,
  traceOriginPresentation
} from "./lib/trace-presentation.js";
import {
  buildRequestMeaningSummaries,
  extractAdobeSignalSections
} from "./lib/detail-extractors.js";
import { formatPageInputCall } from "./lib/page-call.js";
import { appMeasurementBeaconKeys, appMeasurementMatch } from "./lib/appmeasurement-source.js";
import { orderedTimelineSections, placementDescription, placementReference, timelineCommandLink, timelinePlacements, reportTimelinePlacements } from "./lib/timeline-order.js";
import { gtmCallerPresentation } from "./lib/gtm-caller.js";
import { buildAdobeCallerIndex, resolveAdobeCaller } from "./lib/adobe-tags-caller.js";
import { extractRequestCallerEvidence, reconcileRequestCaller, resolveRequestCallerEvidence } from "./lib/request-caller.js";
import { DETECTION_KNOWLEDGE } from "./lib/detection-rules.js";
import { DEFAULT_RULES, assertValidRules, validateEvents } from "./lib/validator.js";
import {
  MAX_RESPONSE_PREVIEW_CHARS,
  attachResponseContent,
  createResponseCapture,
  resolveResponseHeaderValue
} from "./lib/response-preview.js";
import {
  collectLinkedSensitiveValues,
  downloadBlob,
  escapeHtml,
  formatTime,
  pageEventFingerprint,
  inspectJsonBody,
  inspectRequestBody,
  redactAndInspect,
  sanitizeUrl
} from "./lib/utils.js";

const tabId = chrome.devtools.inspectedWindow.tabId;
const panelConnection = createPanelConnection({
  runtime: chrome.runtime,
  tabId,
  sessionId: crypto.randomUUID(),
  onPageEvent: handleLivePageEvent,
  onDisconnected() {
    pageCaptureCheckGeneration += 1;
    pageCaptureProbeId = "";
    pageCaptureConfirmedProbeId = "";
    window.clearTimeout(pageCaptureWatchdog);
    if (state.recording) setPageCaptureStatus("disconnected");
  }
});
let pageCaptureWatchdog = null;
let pageCaptureCheckGeneration = 0;
let pageCaptureProbeId = "";
let pageCaptureConfirmedProbeId = "";

const state = {
  recording: true,
  pageCaptureStatus: "pending",
  preserveLog: false,
  saveReminderDismissed: false,
  capturePageId: 0,
  capturePageStartedAt: 0,
  documentCapturePageIds: new Map(),
  confirmedPageSession: "",
  pendingNavigationInputs: null,
  startupAppMeasurementUpdates: new Map(),
  requestRoutes: new Map(),
  googleRoutingSettings: [],
  maskPersonalData: false,
  maskSecrets: true,
  rawEvents: [],
  capturedRequests: [],
  validatedEvents: [],
  pageNetworkLinks: [],
  pageReplayPending: true,
  unconfirmedFrameReplay: null,
  traceSources: [],
  traceEvents: [],
  traceTransactions: [],
  browserTraceLinks: [],
  browserTraceDiagnostics: [],
  warnings: [],
  summary: {
    eventCount: 0,
    pageCount: 0,
    networkCount: 0,
    warningCount: 0,
    errorCount: 0,
    infoCount: 0,
    platforms: []
  },
  rules: structuredClone(DEFAULT_RULES),
  selectedEventId: null,
  selectedRequestGroupId: null,
  selectedTraceTransactionId: null,
  requestDetailMode: "request",
  requestContentMode: "organized",
  timelineContentMode: "organized",
  timelineOrderMode: "estimated",
  detailLinkPosition: "top",
  fieldGroupOpen: new Map(),
  selectedKnowledgeRuleId: null,
  timelineRuleFilter: "",
  activeTab: "timeline",
  page: {
    title: "",
    url: ""
  },
  seenRawPageEventIds: new Set(),
  seenLivePageFingerprintCounts: new Map(),
  matchedHistoricalPageFingerprintCounts: new Map(),
  seenPageOccurrenceIds: new Set(),
  seenLegacyHistoricalFingerprints: new Set(),
  networkObservations: new Map()
};
let requestSequence = 0;
let captureGeneration = 0;
const googleRoutingProbes = new Map();
const GOOGLE_ROUTING_PROBE_TTL_MS = 30_000;
let sgtmImportGeneration = 0;
let sgtmImportJob = null;
let sgtmImportRunning = false;
// The optional Web preview is session-local, independent of recording, HTTP and server traces.
const webGtmUi = {
  job: null, result: null, container: 0, page: 0, selected: -1, tagLimit: 50, containerOnly: false
};
const webGtmControls = Object.fromEntries([
  "ImportButton", "FileInput", "RemoveButton", "CancelButton", "Status", "Content",
  "Summary", "Container", "Search", "Range", "Previous", "Next", "Events", "Detail"
].map(key => [key, document.querySelector("#webGtm" + key)]));
let recalculateTimer = null;
let adobeEdgeCorrelationGeneration = 0;
let renderedTraceTransactionId = null;
const responseContentLoaders = new Map();
const pendingAdobeLibraryReads = new Map();
const librarySourceBytes = new WeakMap();
// Keep only validated IDs with their source response, never the large
// untrimmed body or a projected request ID that can later change.
const previewEdgeIds = new WeakMap();
const adobeEdgeCorrelationRequestIds = new Map();
const adobeEdgeCorrelationLoads = new Map();
const networkRequestRevisions = new Map();
const RECALCULATE_DEBOUNCE_MS = 50;
const networkFingerprintSalt =
  crypto.randomUUID?.() ||
  `${Date.now()}-${Math.random()}`;

const elements = {
  pageContext: document.querySelector("#pageContext"),
  eventCount: document.querySelector("#eventCount"),
  eventBreakdown: document.querySelector("#eventBreakdown"),
  errorCount: document.querySelector("#errorCount"),
  warningCount: document.querySelector("#warningCount"),
  platformSummary: document.querySelector("#platformSummary"),
  timelineTabCount: document.querySelector("#timelineTabCount"),
  requestTabCount: document.querySelector("#requestTabCount"),
  traceTabCount: document.querySelector("#traceTabCount"),
  warningTabCount: document.querySelector("#warningTabCount"),
  eventList: document.querySelector("#eventList"),
  emptyTimeline: document.querySelector("#emptyTimeline"),
  detailEmpty: document.querySelector("#detailEmpty"),
  eventDetail: document.querySelector("#eventDetail"),
  requestSearchInput: document.querySelector("#requestSearchInput"),
  requestList: document.querySelector("#requestList"),
  emptyRequests: document.querySelector("#emptyRequests"),
  requestDetailEmpty: document.querySelector("#requestDetailEmpty"),
  requestDetail: document.querySelector("#requestDetail"),
  traceSearchInput: document.querySelector("#traceSearchInput"),
  traceSourceList: document.querySelector("#traceSourceList"),
  traceList: document.querySelector("#traceList"),
  emptyTraces: document.querySelector("#emptyTraces"),
  traceDetailEmpty: document.querySelector("#traceDetailEmpty"),
  traceDetail: document.querySelector("#traceDetail"),
  warningList: document.querySelector("#warningList"),
  emptyWarnings: document.querySelector("#emptyWarnings"),
  searchInput: document.querySelector("#searchInput"),
  pageCaptureStatus: document.querySelector("#pageCaptureStatus"),
  saveReminder: document.querySelector("#saveReminder"),
  dismissSaveReminder: document.querySelector("#dismissSaveReminder"),
  platformFilter: document.querySelector("#platformFilter"),
  stageFilter: document.querySelector("#stageFilter"),
  timelineOrderMode: document.querySelector("#timelineOrderMode"),
  detailLinkPosition: document.querySelector("#detailLinkPosition"),
  issuesOnlyFilter: document.querySelector("#issuesOnlyFilter"),
  detectionRuleFilterStatus: document.querySelector("#detectionRuleFilterStatus"),
  detectionRuleFilterLabel: document.querySelector("#detectionRuleFilterLabel"),
  clearDetectionRuleFilter: document.querySelector("#clearDetectionRuleFilter"),
  knowledgeSearchInput: document.querySelector("#knowledgeSearchInput"),
  knowledgeGroupFilter: document.querySelector("#knowledgeGroupFilter"),
  knowledgeRoleFilter: document.querySelector("#knowledgeRoleFilter"),
  knowledgeList: document.querySelector("#knowledgeList"),
  emptyKnowledge: document.querySelector("#emptyKnowledge"),
  toggleMaskButton: document.querySelector("#toggleMaskButton"),
  toggleSecretsButton: document.querySelector("#toggleSecretsButton"),
  toggleRecordingButton: document.querySelector("#toggleRecordingButton"),
  recordingDot: document.querySelector("#recordingDot"),
  recordingLabel: document.querySelector("#recordingLabel"),
  reloadButton: document.querySelector("#reloadButton"),
  togglePreserveLogButton: document.querySelector("#togglePreserveLogButton"),
  clearButton: document.querySelector("#clearButton"),
  importAssuranceButton: document.querySelector("#importAssuranceButton"),
  importSgtmButton: document.querySelector("#importSgtmButton"),
  traceImportButton: document.querySelector("#traceImportButton"),
  traceSgtmImportButton: document.querySelector("#traceSgtmImportButton"),
  assuranceFileInput: document.querySelector("#assuranceFileInput"),
  sgtmFileInput: document.querySelector("#sgtmFileInput"),
  sgtmImportStatus: document.querySelector("#sgtmImportStatus"),
  sgtmImportStatusText: document.querySelector("#sgtmImportStatusText"),
  cancelSgtmImportButton: document.querySelector("#cancelSgtmImportButton"),
  exportHtmlButton: document.querySelector("#exportHtmlButton"),
  exportJsonButton: document.querySelector("#exportJsonButton"),
  rulesEditor: document.querySelector("#rulesEditor"),
  rulesStatus: document.querySelector("#rulesStatus"),
  saveRulesButton: document.querySelector("#saveRulesButton"),
  resetRulesButton: document.querySelector("#resetRulesButton"),
  toast: document.querySelector("#toast")
};
const timelineSelection = createTimelineSelection(elements.eventList, id => {
  state.selectedEventId = id;
  renderDetail();
}, () => renderTimeline(true));

const knowledgeById = new Map(
  DETECTION_KNOWLEDGE.map((rule) => [rule.id, rule])
);
const KNOWLEDGE_ROLE_LABELS = {
  "pixel-specific": "Pixel別設定JS",
  plugin: "追加機能",
  "common-runtime": "共通ライブラリ",
  event: "イベント",
  diagnostics: "SDK診断通信",
  "base-tag": "共通ライブラリ／初期化",
  runtime: "用途別ライブラリ",
  conversion: "コンバージョン",
  retargeting: "リターゲティング",
  "storage-config": "保存・共通設定",
  library: "ライブラリ読込",
  container: "コンテナライブラリ",
  "file-transform": "Tags経由ライブラリ",
  delivery: "配信リクエスト"
};
let knowledgeFiltersReady = false;

function showToast(message, type = "success") {
  elements.toast.textContent = message;
  elements.toast.className = `toast visible ${type}`;
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => {
    elements.toast.className = "toast";
  }, 2600);
}

function sanitizeUrlStrings(
  value,
  {
    maskPersonalData = state.maskPersonalData,
    maskSecrets = state.maskSecrets,
    linkedValues,
    relatedBody
  } = {},
  seen = new WeakSet()
) {
  if (typeof value === "string") {
    if (relatedBody && /^\/(?!\/)/.test(value)) {
      const base = "https://sgtm.invalid";
      return sanitizeUrl(base + value, { relatedBody, linkedValues, maskPersonalData, maskSecrets, mixedText: true }).slice(base.length);
    }
    return /^https?:\/\//i.test(value)
      ? sanitizeUrl(value, {
          mixedText: true,
          relatedBody,
          linkedValues,
          maskPersonalData,
          maskSecrets
        })
      : value;
  }
  if (value == null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  if (Array.isArray(value)) {
    const output = value.map((item) =>
      sanitizeUrlStrings(item, {
        relatedBody,
        linkedValues,
        maskPersonalData,
        maskSecrets
      }, seen)
    );
    seen.delete(value);
    return output;
  }
  const output = Object.fromEntries(
    Object.entries(value).map(([key, child]) => [
      key,
      sanitizeUrlStrings(child, {
        linkedValues,
        relatedBody: (key === "url" || key === "headers") && Object.hasOwn(value, "body")
          ? { body: value.body } : relatedBody,
        maskPersonalData,
        maskSecrets
      }, seen)
    ])
  );
  seen.delete(value);
  return output;
}

function sanitizeOutputValue(value, { exportMode = false, relatedUrl, relatedBody, linkedValues } = {}) {
  // Query and body may contain the same secret under different names.
  // Feed the unmasked keys into alias detection, never into the output.
  let relatedValues;
  if (relatedUrl && (state.maskPersonalData || state.maskSecrets)) {
    try {
      relatedValues = Array.from(new URL(relatedUrl).searchParams, ([key, item]) => ({ [key]: item }));
    } catch { /* No query aliases for an invalid URL. */ }
  }
  return redactAndInspect(sanitizeUrlStrings(value, {
    linkedValues,
    maskPersonalData: state.maskPersonalData,
    maskSecrets: state.maskSecrets
  }), {
    exportMode,
    relatedValues: relatedBody == null ? relatedValues : [relatedBody, relatedValues],
    maskPersonalData: state.maskPersonalData,
    maskSecrets: state.maskSecrets,
    truncateCollections: false,
    truncateStrings: false
  }).value;
}

function cloneCapturedValue(value) {
  try {
    return structuredClone(value);
  } catch {
    return "[Unserializable captured data]";
  }
}

function highlightJavaScript(source) {
  const text = String(source || "");
  let index = 0;
  let output = "";

  function token(type, value) {
    return `<span class="syntax-${type}">${escapeHtml(value)}</span>`;
  }

  while (index < text.length) {
    const character = text[index];

    if (/\s/.test(character)) {
      let end = index + 1;
      while (end < text.length && /\s/.test(text[end])) {
        end += 1;
      }
      output += escapeHtml(text.slice(index, end));
      index = end;
      continue;
    }

    if (character === "'" || character === '"') {
      const quote = character;
      let end = index + 1;
      while (end < text.length) {
        if (text[end] === "\\") {
          end += 2;
          continue;
        }
        end += 1;
        if (text[end - 1] === quote) {
          break;
        }
      }
      output += token("string", text.slice(index, end));
      index = end;
      continue;
    }

    if (
      /\d/.test(character) ||
      character === "-" && /\d/.test(text[index + 1] || "")
    ) {
      let end = index + 1;
      while (end < text.length && /[0-9A-Fa-f_xXobOn.+-]/.test(text[end])) {
        end += 1;
      }
      output += token("number", text.slice(index, end));
      index = end;
      continue;
    }

    if (/[A-Za-z_$]/.test(character)) {
      let end = index + 1;
      while (end < text.length && /[A-Za-z0-9_$]/.test(text[end])) {
        end += 1;
      }
      const value = text.slice(index, end);
      const nextCharacter = text.slice(end).match(/\S/)?.[0] || "";
      const type = ["true", "false", "null", "undefined", "NaN", "Infinity"]
        .includes(value)
        ? "literal"
        : nextCharacter === ":"
          ? "property"
          : nextCharacter === "(" || nextCharacter === "."
            ? "callee"
            : "identifier";
      output += token(type, value);
      index = end;
      continue;
    }

    if ("(){}[],:;.".includes(character)) {
      output += token("punctuation", character);
    } else {
      output += escapeHtml(character);
    }
    index += 1;
  }

  return output;
}

function warningForOutput(item) {
  const {
    sensitiveValues = [],
    ...warning
  } = item;
  let detail = String(warning.detail || "");
  if (state.maskPersonalData) {
    for (const sensitiveValue of sensitiveValues) {
      if (sensitiveValue != null && String(sensitiveValue) !== "") {
        detail = detail.replaceAll(
          String(sensitiveValue),
          "[REDACTED:transaction-id]"
        );
      }
    }
  }
  return sanitizeOutputValue({
    ...warning,
    detail
  }, {
    exportMode: state.maskPersonalData
  });
}

function addNormalizedEvents(events, { earlierVisit = false } = {}) {
  let changed = false;
  let omittedSlots;
  for (const event of events) {
    if (!event) {
      continue;
    }
    if (event.stage === "page") {
      const occurrenceId = event.context?.queueOccurrenceId;
      if (occurrenceId) {
        if (state.seenPageOccurrenceIds.has(occurrenceId)) {
          // The startup buffer can arrive after a snapshot of the same
          // mutable object. The original arguments at push time win.
          if (!event.context.historical) {
            const index = state.rawEvents.findIndex(row => row.context?.historical &&
              row.context.queueOccurrenceId === occurrenceId);
            if (index !== -1) {
              const old = state.rawEvents[index];
              // On a BFCache return, a new snapshot can still contain a
              // push that the worker recorded during an earlier visit.
              state.rawEvents[index] = { ...event, id: old.id,
                capturePageId: earlierVisit ? event.capturePageId : old.capturePageId };
              changed = true;
            }
          } else if (state.hasOmittedSlots && !event.context.captureTruncation?.truncated) {
            // A later snapshot may fill an empty placeholder, never overwrite
            // actual arguments. Keep the original warning to veto inferred links.
            omittedSlots ??= new Map(state.rawEvents.flatMap((row, i) =>
              row.context?.omittedQueueInput ? [[row.context.queueOccurrenceId, i]] : []));
            const index = omittedSlots.get(occurrenceId);
            const old = state.rawEvents[index];
            if (old?.context?.omittedQueueInput && old.context.historical &&
                old.capturePageId === event.capturePageId && old.timestamp <= event.timestamp) {
              state.rawEvents[index] = { ...event, id: old.id, context: { ...event.context,
                captureTruncation: old.context.captureTruncation, recoveredQueueInput: true,
                initialSnapshotAt: old.timestamp } };
              changed = true;
            }
          }
          continue;
        }
        state.seenPageOccurrenceIds.add(occurrenceId);
        if (event.context.omittedQueueInput) state.hasOmittedSlots = true;
      } else {
        // Never use content equality to discard a known queue occurrence.
        const fingerprint = pageEventFingerprint(event);
        if (event.context?.historical) {
          const liveCount = state.seenLivePageFingerprintCounts.get(fingerprint) || 0;
          const matchedCount = state.matchedHistoricalPageFingerprintCounts.get(fingerprint) || 0;
          if (matchedCount < liveCount) {
            state.matchedHistoricalPageFingerprintCounts.set(fingerprint, matchedCount + 1);
            continue;
          }
          if (state.seenLegacyHistoricalFingerprints.has(fingerprint)) continue;
          state.seenLegacyHistoricalFingerprints.add(fingerprint);
        } else {
          state.seenLivePageFingerprintCounts.set(
            fingerprint,
            (state.seenLivePageFingerprintCounts.get(fingerprint) || 0) + 1
          );
        }
      }
    }
    event.capturePageId ??= state.capturePageId;
    state.rawEvents.push(event);
    changed = true;
  }
  if (changed) {
    scheduleRecalculate();
  }
}

function rawPageEventKey(rawEvent) {
  if (!rawEvent?.id) {
    return "";
  }
  return `${rawEvent.sessionId || "unknown-document"}|${rawEvent.id}`;
}

function ingestRawPageEvent(rawEvent, { capturePageId = state.capturePageId, earlierVisit = false } = {}) {
  const documentId = rawEvent?.sessionId;
  // An earlier visit to this same document must not claim its live scope.
  if (documentId && !earlierVisit) {
    if (state.documentCapturePageIds.has(documentId)) {
      capturePageId = state.documentCapturePageIds.get(documentId);
    } else {
      // A late, previously unseen document must not supply settings for this page.
      if (capturePageId === state.capturePageId && Number(rawEvent.timestamp) < state.capturePageStartedAt) {
        capturePageId = `previous-document:${state.capturePageId}`;
      }
      state.documentCapturePageIds.set(documentId, capturePageId);
    }
  }
  const key = rawPageEventKey(rawEvent);
  if (key && state.seenRawPageEventIds.has(key)) {
    return;
  }
  if (rawEvent.eventType === "appmeasurement-prepared") {
    if (applyAppMeasurementPreparation(state.rawEvents, rawEvent, capturePageId) ||
        (state.pendingNavigationInputs && applyAppMeasurementPreparation(state.pendingNavigationInputs, rawEvent, capturePageId))) {
      if (key) state.seenRawPageEventIds.add(key);
      scheduleRecalculate();
    } else if (key && state.startupAppMeasurementUpdates?.size < 64 &&
        rawEvent.isTopFrame === true && (rawEvent.frameId ?? 0) === 0 &&
        documentId && rawEvent.payload?.commandId) {
      // The live port can beat the startup buffer containing the command.
      // Retry only during that replay, never invent an input from this result.
      state.startupAppMeasurementUpdates.set(key, rawEvent);
    }
    return;
  }
  if (key) {
    state.seenRawPageEventIds.add(key);
  }
  if (rawEvent.eventType === "google-routing-setting") {
    acceptGoogleRoutingSettings(rawEvent, capturePageId);
    return;
  }
  const events = parsePageEvent(rawEvent).map((event) => ({ ...event, capturePageId }));
  // A snapshot or push already observed when Clear was pressed can still
  // be in transit. Keep slot identities so load cannot revive those calls.
  if (["page-snapshot", "queue-push"].includes(rawEvent.eventType) && state.manualClearAt &&
      (rawEvent.timestamp < state.manualClearAt ||
       (rawEvent.timestamp === state.manualClearAt && state.clearedProbeId &&
        rawEvent.payload?.captureProbeId === state.clearedProbeId))) {
    const replays = new Set();
    for (const event of events) {
      const slot = event.context?.queueOccurrenceId;
      if (!slot) continue;
      if (state.seenPageOccurrenceIds.has(slot)) replays.add(slot);
      state.seenPageOccurrenceIds.add(slot);
    }
    // A newer snapshot can arrive first on another delivery channel.
    // Never remove a live input or match on the value of the command.
    if (replays.size) {
      const keep = state.rawEvents.filter(row =>
        !row.context?.historical || !replays.has(row.context.queueOccurrenceId));
      if (keep.length !== state.rawEvents.length) {
        state.rawEvents = keep;
        scheduleRecalculate();
      }
    }
    return;
  }
  if (state.clearBeforeActivation && rawEvent.eventType === "page-snapshot" &&
      (rawEvent.frameId ?? 0) === 0 && rawEvent.isTopFrame === true &&
      ["recording-activated", "recording-confirmed"].includes(rawEvent.payload?.reason)) {
    // The site's queue was first observed AFTER Clear. Keep its contents,
    // but don't place calls of unknown age against new sends.
    state.clearBeforeActivation = false;
    for (const event of events) event.context.unknownAcrossClear = true;
  }
  // Clearing the panel doesn't restart the SDK monitor. Only describe a
  // comparison when its exact preceding command is still in this recording.
  const previous = rawEvent.payload?.previousCommandId;
  if (typeof previous === "string" && previous &&
      !state.seenRawPageEventIds.has(rawPageEventKey({ sessionId: documentId, id: previous }))) {
    for (const event of events) {
      if (event.source !== "appmeasurement") continue;
      const origins = event.payload.origins;
      for (const field of ["pageURL", "referrer"]) {
        if (["changed", "retained"].includes(origins?.[field])) origins[field] = "present";
      }
    }
  }
  invalidateGoogleRoutingSettings(events);
  addNormalizedEvents(events, { earlierVisit });
}

function invalidateGoogleRoutingSettings(events) {
  for (const event of events) {
    if (event.capturePageId !== state.capturePageId) continue;
    const args = event.context?.pageInputCall?.arguments;
    let parameters = event.payload?.command === "config" ? event.payload.parameters : null;
    if (args?.[0] === "config") parameters = args[2];
    if (args?.[0] === "set") parameters = typeof args[1] === "string" ? { [args[1]]: args[2] } : args[1];
    if (parameters && ["server_container_url", "transport_url"].some((key) => Object.hasOwn(parameters, key))) {
      cancelGoogleRoutingProbes();
      return;
    }
  }
}

function cancelGoogleRoutingProbes() {
  for (const probe of googleRoutingProbes.values()) window.clearTimeout(probe.timer);
  googleRoutingProbes.clear();
}

function acceptGoogleRoutingSettings(rawEvent, capturePageId) {
  const payload = rawEvent.payload || {};
  const probe = [...googleRoutingProbes.values()].find((entry) => entry.probeToken === payload.probeToken);
  if (!probe || probe.capturePageId !== capturePageId || capturePageId !== state.capturePageId ||
      probe.destinationId !== payload.destinationId || probe.complete) return;
  window.clearTimeout(probe.timer);
  probe.complete = true;
  probe.settings = Object.fromEntries(["server_container_url", "transport_url"]
    .filter((key) => Object.hasOwn(payload.settings || {}, key))
    .map((key) => [key, typeof payload.settings[key] === "string" ? payload.settings[key].slice(0, 16_384) : null]));
  if (Object.keys(probe.settings).length) {
    probe.observation = {
      capturePageId, destinationId: probe.destinationId, settings: probe.settings,
      documentSessionId: rawEvent.sessionId, isTopFrame: rawEvent.isTopFrame, frameId: rawEvent.frameId,
      // The other get() may finish much later or time out.
      observedAt: Number.isFinite(payload.serverContainerObservedAt) &&
        payload.serverContainerObservedAt >= probe.startedAt && payload.serverContainerObservedAt <= rawEvent.timestamp
        ? payload.serverContainerObservedAt : null,
      requestGroupIds: [...probe.requestGroupIds]
    };
    state.googleRoutingSettings.push(probe.observation);
    scheduleRecalculate();
  }
}

function requestGoogleRoutingSettings(request, events) {
  if (request.capturePageId !== state.capturePageId || !state.recording) return;
  const ids = [...new Set(events.filter((event) => event.platform === "ga4" &&
    event.context?.viaCustomEndpoint && !["OPTIONS", "HEAD"].includes(event.request?.method))
    .map((event) => event.destinationId).filter((id) => /^G-[A-Z0-9_-]+$/i.test(id)))];
  for (const destinationId of ids) {
    const cacheKey = `${request.capturePageId}|${destinationId}`;
    const previous = googleRoutingProbes.get(cacheKey);
    if (previous && Date.now() - previous.startedAt < GOOGLE_ROUTING_PROBE_TTL_MS) {
      previous.requestGroupIds.add(request.id);
      if (previous.observation) previous.observation.requestGroupIds = [...previous.requestGroupIds];
      continue;
    }
    if (!previous && googleRoutingProbes.size >= 32) continue;
    const probe = {
      probeToken: crypto.randomUUID(), destinationId, capturePageId: request.capturePageId,
      startedAt: Date.now(), requestGroupIds: new Set([request.id]), complete: false
    };
    probe.timer = window.setTimeout(() => { probe.complete = true; }, 2500);
    googleRoutingProbes.set(cacheKey, probe);
    const message = JSON.stringify({ source: "martech-flight-recorder", direction: "extension-to-page",
      type: "mfr:google-routing-probe", probeToken: probe.probeToken, destinationId });
    chrome.devtools.inspectedWindow.eval(`window.postMessage(${message}, '*'); true`, (_result, exception) => {
      if (exception?.isException) { window.clearTimeout(probe.timer); probe.complete = true; }
    });
  }
}

function recalculateBrowserTraceLinks() {
  let pendingEdgeRead = false;
  const capturedRequests = state.capturedRequests.map((request) => {
    // A known short HAR must not authorize XDM fallback before the tab
    // opens, or supply an ID from a syntactically valid response prefix.
    const retained = previewEdgeIds.get(request.response) ?? adobeEdgeCorrelationRequestIds.get(request.id);
    // Correlation reads, unlike preview reads, leave availability unchanged.
    // [] means a completed read without an ID; it still permits XDM fallback.
    const awaitingEdgeId = !retained && request.response?.availability === "not-loaded" &&
      responseContentLoaders.has(request.id) && isAdobeEdgeTransportUrl(request.request?.url);
    if (request.request?.method === "POST" &&
        (request.response?.availability === "loading" || adobeEdgeCorrelationLoads.has(request.id)) &&
        isAdobeEdgeTransportUrl(request.request.url)) pendingEdgeRead = true;
    const correlationRequestIds = request.response?.partialHarBody || awaitingEdgeId ? [null] : retained;
    if (!correlationRequestIds) {
      return request;
    }
    return {
      ...request,
      response: {
        ...request.response,
        correlationRequestIds
      }
    };
  });
  let assuranceLinks = correlateAssuranceToBrowser({
    transactions: state.traceTransactions.filter((transaction) =>
      transaction.kind !== "sgtm-preview"
    ),
    capturedRequests
  });
  // Even a different XDM event may return the same requestId. While a
  // preview or private read is pending, keep only still-valid prior links.
  if (pendingEdgeRead) {
    const previous = new Map(state.browserTraceLinks.map(link => [link.id, link.relationType]));
    assuranceLinks = assuranceLinks.filter(link => previous.get(link.id) === link.relationType);
  }
  const sgtmCorrelation = correlateSgtmToBrowserWithDiagnostics({
    transactions: state.traceTransactions,
    capturedRequests,
    events: state.traceEvents
  });
  state.browserTraceLinks = [
    ...assuranceLinks,
    ...sgtmCorrelation.links
  ].sort(
    (left, right) =>
      String(left.requestGroupId).localeCompare(String(right.requestGroupId)) ||
      String(left.transactionId).localeCompare(String(right.transactionId))
  );
  state.browserTraceDiagnostics = sgtmCorrelation.diagnostics;
  state.requestRoutes = buildRequestRoutes({
    capturedRequests: state.capturedRequests,
    pageEvents: state.rawEvents,
    browserTraceLinks: state.browserTraceLinks,
    runtimeSettings: state.googleRoutingSettings
  });
}

// The validated event array is replaced on each recalculation. Reuse the
// per-page script-body index for both input and HTTP stack verification.
const adobeIndexCache = new WeakMap();
function adobeIndexFor(events) {
  if (!adobeIndexCache.has(events)) adobeIndexCache.set(events, buildAdobeCallerIndex(events));
  return adobeIndexCache.get(events);
}

function pageLinksForTimeline(events) {
  // Live inputs can arrive while the worker still has a competing iframe
  // call in its buffer. Never publish a provisional link during startup.
  if (state.pageReplayPending) return [];
  const links = correlatePageInputsToNetwork(events);
  const guard = state.unconfirmedFrameReplay;
  if (!guard || !links.length) return links;
  // A missing iframe competitor can make a parent input look unique.
  // Veto after correlation so this never promotes a different candidate.
  const affected = new Set(events.filter(event => event.stage === "page" &&
    event.capturePageId === guard.page).map(event => event.id));
  return links.filter(link => !affected.has(link.pageEventId));
}

function recalculate(live = false) {
  if (recalculateTimer !== null) {
    clearTimeout(recalculateTimer);
    recalculateTimer = null;
  }
  const result = validateEvents(state.rawEvents, state.rules);
  // HAR body identification may arrive after the live call. Reconcile in
  // one pass on the current capture data, never using display/sort times.
  if (result.events.some(event => event.context?.adobeCallerKeys?.length)) {
    const index = adobeIndexFor(result.events);
    for (const event of result.events) {
      if (!event.context?.adobeCallerKeys?.length) continue;
      const evidence = resolveAdobeCaller(event, index);
      if (evidence.length) event.context = { ...event.context, adobeTagsCallerEvidence: evidence };
    }
  }
  state.validatedEvents = result.events;
  state.pageNetworkLinks = pageLinksForTimeline(result.events);
  recalculateBrowserTraceLinks();
  state.warnings = result.warnings;
  state.summary = result.summary;

  if (
    state.selectedEventId &&
    !state.validatedEvents.some((event) => event.id === state.selectedEventId)
  ) {
    state.selectedEventId = null;
  }
  if (
    state.selectedRequestGroupId &&
    !state.capturedRequests.some((request) =>
      request.id === state.selectedRequestGroupId
    )
  ) {
    state.selectedRequestGroupId = null;
  }
  if (
    state.selectedTraceTransactionId &&
    !state.traceTransactions.some((transaction) =>
      transaction.id === state.selectedTraceTransactionId
    )
  ) {
    state.selectedTraceTransactionId = null;
  }

  render(live);
  chrome.runtime.sendMessage({
    type: "mfr:set-badge",
    tabId,
    warningCount: state.summary.errorCount + state.summary.warningCount
  }).catch(() => {});
}

function scheduleRecalculate() {
  if (recalculateTimer !== null) {
    return;
  }
  recalculateTimer = setTimeout(() => {
    recalculateTimer = null;
    recalculate(true);
  }, RECALCULATE_DEBOUNCE_MS);
}

function render(live = false) {
  renderPrivacyToggle();
  renderPreserveLogToggle();
  renderHeader();
  renderActiveTab(live);
}

function renderActiveTab(live = false) {
  if (state.activeTab === "requests") return renderRequests();
  if (state.activeTab === "traces") return renderTraces();
  if (state.activeTab === "warnings") return renderWarnings();
  if (state.activeTab === "knowledge") return renderKnowledge();
  if (state.activeTab !== "timeline") return;
  renderPlatformFilter();
  renderRuleFilterStatus();
  renderTimeline(live);
  renderDetail();
}

// A hidden tab can wait for new data, but must not retain cleared or unmasked
// rows/detail markup after a session reset or a privacy setting change.
function resetRenderedRecords({ keepActiveDetail = false } = {}) {
  for (const list of [elements.eventList, elements.requestList, elements.traceList,
    elements.traceSourceList, elements.warningList, elements.knowledgeList]) clearRows(list);
  for (const detail of [elements.eventDetail, elements.requestDetail, elements.traceDetail]) {
    if (keepActiveDetail && detail.closest(".tab-panel.active")) continue;
    detail.replaceChildren();
    delete detail.dataset.navigationId;
  }
  if (!keepActiveDetail || state.activeTab !== "traces") renderedTraceTransactionId = null;
}

function renderPreserveLogToggle() {
  elements.togglePreserveLogButton.textContent = `ログ保持：${state.preserveLog ? "ON" : "OFF"}`;
  elements.togglePreserveLogButton.setAttribute("aria-pressed", String(state.preserveLog));
  elements.togglePreserveLogButton.classList.toggle("active", state.preserveLog);
}

function requestRouteFor(value) {
  const id = typeof value === "string" ? value : value?.context?.requestGroupId || value?.id;
  return state.requestRoutes.get(id);
}

function renderRequestRouteBadge(value) {
  const route = requestRouteFor(value);
  return route
    ? `<span class="request-route route-${escapeHtml(route.confidence)}" title="${escapeHtml(route.evidence)}">${escapeHtml(route.label)}</span>`
    : "";
}

function renderRequestRouteDetail(value) {
  const route = requestRouteFor(value);
  return route ? `<section class="detail-section route-explanation">
    <h3>送信経路 ${renderRequestRouteBadge(value)}</h3>
    <p class="detail-section-description">${escapeHtml(route.evidence)}</p>
  </section>` : "";
}

function renderPrivacyToggle() {
  elements.toggleMaskButton.classList.toggle(
    "active",
    state.maskPersonalData
  );
  elements.toggleMaskButton.setAttribute(
    "aria-pressed",
    String(state.maskPersonalData)
  );
  elements.toggleMaskButton.textContent = state.maskPersonalData
    ? "個人値：マスク"
    : "個人値：表示";
  elements.toggleSecretsButton.classList.toggle(
    "active",
    state.maskSecrets
  );
  elements.toggleSecretsButton.setAttribute(
    "aria-pressed",
    String(state.maskSecrets)
  );
  elements.toggleSecretsButton.textContent = state.maskSecrets
    ? "Secret：マスク"
    : "Secret：表示";
}

function valueVisibilitySummary() {
  return [
    `個人値 ${state.maskPersonalData ? "マスク" : "表示"}`,
    `Secret ${state.maskSecrets ? "マスク" : "表示"}`
  ].join("・");
}

function renderSaveReminder() {
  // Display heuristic only. The same HTTP can also be a timeline item.
  const count = Math.max(state.summary.eventCount, state.capturedRequests.length, state.traceTransactions.length);
  elements.saveReminder.classList.toggle("hidden", state.saveReminderDismissed || count < 1000);
}

function renderHeader() {
  renderSaveReminder();
  const displayedPage = sanitizeOutputValue(state.page);
  elements.pageContext.textContent = displayedPage.url
    ? `${displayedPage.title ? `${displayedPage.title} — ` : ""}${displayedPage.url}`
    : "対象ページを確認しています…";
  elements.eventCount.textContent = state.summary.eventCount;
  const { physicalRequestCount: requestCount, unpairedHistoryCount: unmatched } =
    networkRequestCounts(state.capturedRequests, state.networkObservations);
  elements.eventBreakdown.textContent =
    `ページ内 ${state.summary.pageCount} · HTTP判別 ${state.summary.networkCount} · HTTP Requests ${unmatched ? "少なくとも " : ""}${requestCount}${unmatched ? "（対応未確定の履歴 " + unmatched + " 行）" : ""} · Downstream ${state.traceTransactions.length}`;
  elements.errorCount.textContent = state.summary.errorCount;
  elements.warningCount.textContent = state.summary.warningCount;
  elements.timelineTabCount.textContent = state.summary.eventCount;
  elements.requestTabCount.textContent = unmatched ? requestCount + "以上・未確定 " + unmatched + "行" : requestCount;
  elements.traceTabCount.textContent = state.traceTransactions.length;
  elements.warningTabCount.textContent =
    state.summary.errorCount + state.summary.warningCount + state.summary.infoCount;

  if (state.summary.platforms.length === 0) {
    elements.platformSummary.innerHTML =
      '<span class="muted">まだ検出されていません</span>';
  } else {
    elements.platformSummary.innerHTML = state.summary.platforms
      .map((platform) =>
        `<span class="platform-chip platform-${escapeHtml(platform)}">${escapeHtml(platformLabel(platform))}</span>`
      )
      .join("");
  }
}

function renderPlatformFilter() {
  const current = elements.platformFilter.value;
  const platforms = [...state.summary.platforms].sort();
  elements.platformFilter.innerHTML = [
    '<option value="all">すべての媒体</option>',
    ...platforms.map((platform) =>
      `<option value="${escapeHtml(platform)}">${escapeHtml(platformLabel(platform))}</option>`
    )
  ].join("");
  elements.platformFilter.value = platforms.includes(current) ? current : "all";
}

function renderRuleFilterStatus() {
  const rule = knowledgeById.get(state.timelineRuleFilter);
  elements.detectionRuleFilterStatus.classList.toggle("hidden", !rule);
  elements.detectionRuleFilterLabel.textContent = rule
    ? `判定: ${rule.title}`
    : "";
}

function filteredEvents() {
  const query = elements.searchInput.value.trim().toLowerCase();
  const platform = elements.platformFilter.value;
  const stage = elements.stageFilter.value;
  const issuesOnly = elements.issuesOnlyFilter.checked;

  return state.validatedEvents.filter((event) => {
    if (
      state.timelineRuleFilter &&
      event.context?.detection?.ruleId !== state.timelineRuleFilter
    ) {
      return false;
    }
    if (platform !== "all" && event.platform !== platform) {
      return false;
    }
    if (stage !== "all" && event.stage !== stage) {
      return false;
    }
    if (issuesOnly && event.warnings.length === 0) {
      return false;
    }
    if (query) {
      const severity = highestSeverity(event.warnings || []);
      const observation = eventStagePresentation(event);
      const position = observation.recovered ? timelinePlacements(state.validatedEvents).get(event) : null;
      const caller = gtmCallerPresentation(event);
      const haystack = [
        event.eventName,
        event.platformLabel,
        event.destinationId,
        event.transactionId,
        event.request?.url,
        requestRouteFor(event)?.label,
        eventRole(event)?.label,
        isAppMeasurementBeacon(event) ? "Beacon" : "",
        caller?.hasCandidate ? caller.label : "",
        observation.label,
        observation.timePrefix,
        timelineCommandLink(state.validatedEvents, event) ? (event.stage === "page" ? "送信候補" : "命令候補") : "",
        observation.recovered ? timelineTimeLabel(event, position) : "",
        state.timelineOrderMode !== "separate" && ["before-hit", "queue-before-hit", "queue-order"].includes(position?.kind)
          ? "推定位置に表示" : "",
        observation.recovered ? "復元 推定位置 取得時刻 実行時刻不明" : "",
        event.request?.status ? `HTTP ${event.request.status}` : "",
        event.request?.networkError ? `通信エラー ${event.request.networkError}` : "",
        severity ? `${severityLabel(severity)} ${event.warnings.length}` : ""
      ].join(" ").toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }
    return true;
  });
}

function highestSeverity(warnings) {
  if (warnings.some((item) => item.severity === "error")) {
    return "error";
  }
  if (warnings.some((item) => item.severity === "warning")) {
    return "warning";
  }
  if (warnings.some((item) => item.severity === "info")) {
    return "info";
  }
  return "";
}

function severityLabel(severity) {
  return {
    error: "要対応",
    warning: "確認",
    info: "情報"
  }[severity] || "検出事項";
}

function cssToken(value) {
  return String(value || "unknown").replace(/[^a-z0-9_-]+/gi, "-");
}

function renderCodePlacementComparison(rule, { detail = false } = {}) {
  const modes = rule?.codePlacementModes || [];
  if (modes.length === 0) {
    return "";
  }
  const headingTag = detail ? "h4" : "h5";
  return `
    <div class="code-placement-comparison ${detail ? "detail-placement" : "knowledge-placement"}">
      <${headingTag}>Core Custom Codeの配置条件</${headingTag}>
      ${rule.codePlacementScope
        ? `<p class="code-placement-scope">${escapeHtml(rule.codePlacementScope)}</p>`
        : ""}
      <div class="code-placement-modes">
        ${modes.map((mode) => `
          <section class="code-placement-mode placement-${escapeHtml(cssToken(mode.id))}">
            <div class="code-placement-mode-heading">
              <strong>${escapeHtml(mode.label)}</strong>
              <span>${escapeHtml(mode.statusLabel)}</span>
            </div>
            <dl>
              <div>
                <dt>Rule条件</dt>
                <dd>${escapeHtml(mode.condition)}</dd>
              </div>
              <div>
                <dt>build結果</dt>
                <dd><code>${escapeHtml(mode.buildSetting)}</code></dd>
              </div>
              <div>
                <dt>観測方法</dt>
                <dd>${escapeHtml(mode.observation)}</dd>
              </div>
            </dl>
          </section>
        `).join("")}
      </div>
      ${rule.codePlacementCaution
        ? `<p class="code-placement-caution"><strong>判定上の注意</strong>${escapeHtml(rule.codePlacementCaution)}</p>`
        : ""}
    </div>
  `;
}

function eventRole(event) {
  if (event.context?.transportRoleLabel) {
    return {
      label: event.context.transportRoleLabel,
      role: "transport"
    };
  }
  const detection = event.context?.detection;
  return detection?.roleLabel
    ? {
        label: detection.roleLabel,
        role: detection.role || "detected"
      }
    : null;
}

function eventStagePresentation(event) {
  if (event.stage === "page" && event.context?.historical === true) {
    return {
      recovered: true,
      label: "ページ内入力 · 既存Queue",
      title: "既存Queueを後から読んだ入力です。実行時刻は直接観測していません。"
    };
  }
  return event.stage === "page"
    ? {
        label: "ページ内入力",
        timePrefix: event.context?.historical !== false ? "" :
          event.source === "alloy-monitor" ? "SDK観測" : "入力観測",
        title: "dataLayer等のQueue/APIで観測した入力。HTTP送信や成功の証明ではありません。"
      }
    : {
        label: "HTTPから判別",
        title: "HTTPリクエストのURL・Query・Bodyから意味を読み取った項目です。"
      };
}

function placementHitName(position, records = state.validatedEvents) {
  const target = Number.isInteger(position?.hitIndex) ? records[position.hitIndex] : null;
  return target?.stage === "network" ? displayedEventName(target) : "";
}

function timelineTimeLabel(event, position, records = state.validatedEvents) {
  if (event.stage !== "page") return formatTime(event.timestamp);
  const stage = eventStagePresentation(event);
  if (!stage.recovered) return stage.timePrefix ? `${stage.timePrefix} ${formatTime(event.timestamp)}` : "時刻種別不明";
  if (state.timelineOrderMode === "separate") return `取得 ${formatTime(event.timestamp)}`;
  if (position?.kind === "gtm-start") return `推定 ${formatTime(position.at)}`;
  const ref = placementReference(position, formatTime, placementHitName(position, records));
  if (ref) return ref;
  return `時刻不明 ≤ ${formatTime(event.timestamp)}`;
}

function recoveredTimingDetails(event, position, hitName) {
  const ref = placementReference(position, formatTime, hitName);
  const basis = ref || (position?.kind === "gtm-start" ? `gtm.start（${formatTime(position.at)}）` :
    "特定できず（取得時にはすでにQueue内に存在）");
  const explanation = position?.kind === "queue-before-hit" ? "同じQueueで送信候補を絞れた命令より先にあった入力です。この入力が通信を送ったという意味ではありません。" :
    position?.kind === "before-hit" ? "媒体・送信先・イベントに合うHTTP候補は1件です。通信との対応は推定で、発火を確定したものではありません。" :
    position?.kind === "queue-order" ? "同じQueueでgtm.jsより前にありました。何秒前かは不明です。" :
    position?.kind === "gtm-start" ? "ページが初期化時に記入した値です。" : "周囲のHTTPとの前後は、この記録からは決まりません。";
  return `<dl class="recovery-time-facts">
    <dt>Queue取得時刻</dt><dd><time>${escapeHtml(formatTime(event.timestamp))}</time>（入力の実行時刻ではありません）</dd>
    <dt>並びの基準</dt><dd>${escapeHtml(basis)}<small>${escapeHtml(explanation)}</small></dd>
  </dl>`;
}

function timelineSections(events, positions) {
  return orderedTimelineSections(events, state.timelineOrderMode, positions);
}

function eventMaskContext(event, group) {
  const id = event?.context?.requestGroupId;
  const source = group || (id && state.capturedRequests?.find(r => r.id === id));
  return { relatedBody: source?.rawBody ?? event?.payload, relatedUrl: event?.request?.url };
}

function displayedDestinationId(event, options) {
  if (!event?.destinationId) {
    return "";
  }
  const key = event.platform === "karte"
    ? "api_key"
    : "destination_id";
  return sanitizeOutputValue({
    [key]: event.destinationId
  }, options ?? eventMaskContext(event))[key];
}

function displayedVisitorId(event) {
  if (!event?.visitorId) {
    return "";
  }
  return sanitizeOutputValue({
    visitor_id: event.visitorId
  }).visitor_id;
}

function destinationMetricLabel(event) {
  if (event.context?.accountScope === "global") {
    return "Scope";
  }
  return event.platform === "karte"
    ? "Project / App key"
    : "Destination ID";
}

function karteAssetLabel(event) {
  if (
    event.platform !== "karte" ||
    event.category !== "configuration"
  ) {
    return "";
  }
  const segments = String(event.context?.path || "")
    .split("/")
    .filter(Boolean)
    .filter((segment) => !/^[a-f0-9]{32}$/i.test(segment));
  if (segments.length === 0) {
    return "";
  }
  return segments.slice(-2).join("/");
}

function displayedEventName(event) {
  return String(sanitizeOutputValue(event?.eventName || "", eventMaskContext(event)));
}

function eventSecondaryLabel(event) {
  const options = eventMaskContext(event);
  const values = sanitizeOutputValue({ value: event.value, currency: event.currency, tx: event.transactionId }, options);
  const labels = [];
  if (isAppMeasurementBeacon(event) && eventRole(event)?.label !== "Beacon") labels.push("Beacon");
  if (event.destinationId) {
    labels.push(displayedDestinationId(event, options));
  } else if (event.context?.ruleComponentId) {
    labels.push(event.context.ruleComponentId);
  } else if (event.context?.accountScope === "global") {
    labels.push(event.context.accountScopeLabel || "共通設定");
  }
  if (event.value != null) {
    labels.push(`${values.value}${values.currency ? ` ${values.currency}` : ""}`);
  }
  if (event.transactionId) {
    labels.push(
      state.maskPersonalData
        ? "tx:[MASKED]"
        : `tx:${values.tx}`
    );
  }
  if (event.context?.viaCustomEndpoint) {
    labels.push("custom endpoint");
  }
  if (event.context?.libraryVersion) {
    labels.push(`v${event.context.libraryVersion}`);
  }
  if (event.context?.runtimeVersion) {
    labels.push(`Turbine v${event.context.runtimeVersion}`);
  }
  const assetLabel = karteAssetLabel(event);
  if (assetLabel) {
    labels.push(assetLabel);
  }
  if (event.context?.adobeServices?.length > 0) {
    labels.push(event.context.adobeServices.join(" + "));
  }
  if (event.context?.preflightFor) {
    labels.push(`対象: ${event.context.preflightFor}`);
  } else if (event.context?.metadataFor) {
    labels.push(`対象: ${event.context.metadataFor}`);
  }
  return String(
    sanitizeOutputValue(labels.join(" · ") || event.source)
  );
}

function renderTimeline(live = false) {
  if (state.activeTab !== "timeline") return;
  if (!timelineSelection.canRender(live)) return;
  const events = filteredEvents();
  const positions = timelinePlacements(state.validatedEvents);
  const relations = new Map();
  const hasCandidate = event => Boolean(timelineCommandLink(state.validatedEvents, event));
  for (const { pageEventId, networkEventId } of state.pageNetworkLinks) {
    for (const id of [pageEventId, networkEventId]) relations.set(id, (relations.get(id) || 0) + 1);
  }
  elements.emptyTimeline.classList.toggle("hidden", events.length > 0);
  const renderRow = (event) => {
    const severity = highestSeverity(event.warnings);
    const selected = state.selectedEventId === event.id;
    const status = event.request?.status || 0;
    const role = eventRole(event);
    const stage = eventStagePresentation(event);
    const relationCount = relations.get(event.id) || 0;
    const position = positions.get(event);
    const hitName = placementHitName(position);
    const ref = state.timelineOrderMode !== "separate" ? placementReference(position, formatTime, hitName) : "";
    const time = ref ? "実行時刻不明" : timelineTimeLabel(event, position);
    return `
      <div class="event-row ${selected ? "selected" : ""}${stage.recovered ? " timeline-recovered" : ""}" data-event-id="${escapeHtml(event.id)}" ${stage.recovered ? `data-placement="${escapeHtml(positions.get(event)?.kind || "recovery-bound")}"` : ""} role="button" tabindex="0" aria-pressed="${selected}">
        <span class="event-time" title="${escapeHtml(placementDescription(event, position, state.timelineOrderMode, formatTime, hitName))}">${escapeHtml(time)}${ref ? '<span class="event-placement-note">推定位置に表示</span>' : ""}</span>
        <span class="event-main">
          <span class="event-title-row">
            <span class="event-platform platform-${escapeHtml(event.platform)}">${escapeHtml(event.platformLabel)}</span>
            ${renderRequestRouteBadge(event)}
            ${event.context?.unpairedHar ? '<span class="event-role role-unclassified">履歴・対応未確定</span>' : ""}
            ${role ? `<span class="event-role role-${escapeHtml(cssToken(role.role))}">${escapeHtml(role.label)}</span>` : ""}
            <span class="event-title">${escapeHtml(displayedEventName(event))}</span>
          </span>
          <span class="event-meta">
            <span class="event-stage stage-${escapeHtml(event.stage)}" title="${escapeHtml(stage.title)}">${escapeHtml(stage.label)}</span>
            ${relationCount > 0
              ? `<span class="relation-badge">↔ ${event.stage === "page" ? "HTTP" : "入力"} ${relationCount}</span>`
              : hasCandidate(event)
                ? `<span class="relation-badge candidate">↔ ${event.stage === "page" ? "送信候補" : "命令候補"}</span>`
              : ""}
            <span class="event-secondary">${escapeHtml(eventSecondaryLabel(event))}</span>
          </span>
          ${ref ? `<span class="event-order-reference">${escapeHtml(ref)}</span>` : ""}
        </span>
        <span class="event-issues">
          ${severity
            ? `<span class="finding-indicator ${severity}" title="HTTP statusとは別の検出事項: ${escapeHtml(severityLabel(severity))} ${event.warnings.length}件"><span class="issue-dot ${severity}" aria-hidden="true"></span><span>${escapeHtml(severityLabel(severity))} ${event.warnings.length}</span></span>`
            : ""}
          ${event.request?.networkError || status ? renderHttpBadge(event.request) : ""}
        </span>
      </div>
    `;
  };
  timelineSelection.update(() => {
    patchRows(elements.eventList, add => {
      for (const { label, events: rows } of timelineSections(events, positions)) {
        if (label) add("heading:" + label, [rows.length], () =>
          `<h3 class="timeline-section-label">${escapeHtml(label)} · ${rows.length}件</h3>`);
        for (const event of rows) {
          // Captured fields are immutable per event id. Later observations
          // can still change badges and the inferred position of older rows.
          const route = requestRouteFor(event);
          const pos = positions.get(event);
          add(event.id, [
            event.warnings.length, highestSeverity(event.warnings), relations.get(event.id), hasCandidate(event),
            event.request?.status, event.request?.networkError, event.context?.pendingHar, event.context?.unpairedHar,
            event.context?.historical, event.context?.rawPageEventId,
            route?.confidence, route?.label, route?.evidence, state.timelineOrderMode,
            pos?.kind, pos?.at, pos?.hitAt, state.validatedEvents[pos?.hitIndex]?.id
          ], () => renderRow(event));
        }
      }
    });
    timelineSelection.select(state.selectedEventId);
  }, live);
}

function physicalRequests() {
  const eventsByRequest = new Map();
  for (const event of state.validatedEvents) {
    const requestGroupId = event.context?.requestGroupId;
    if (
      event.stage !== "network" ||
      !event.request ||
      !requestGroupId
    ) {
      continue;
    }
    if (!eventsByRequest.has(requestGroupId)) {
      eventsByRequest.set(requestGroupId, []);
    }
    eventsByRequest.get(requestGroupId).push(event);
  }
  return state.capturedRequests
    .map((request) => ({
      ...request,
      events: eventsByRequest.get(request.id) || []
    }))
    .sort((left, right) => left.timestamp - right.timestamp);
}

function physicalRequestForEvent(event) {
  const requestGroupId = event?.context?.requestGroupId;
  return requestGroupId
    ? physicalRequests().find((group) => group.id === requestGroupId) || null
    : null;
}

function pageNetworkLinksForEvent(event) {
  if (!event) {
    return [];
  }
  const field = event.stage === "page"
    ? "pageEventId"
    : "networkEventId";
  return state.pageNetworkLinks
    .filter((link) => link[field] === event.id)
    .sort((left, right) =>
      left.deltaMs - right.deltaMs ||
      left.id.localeCompare(right.id)
    );
}

function eventForLink(link, stage) {
  const eventId = stage === "page"
    ? link.pageEventId
    : link.networkEventId;
  return state.validatedEvents.find((event) => event.id === eventId) || null;
}

function summarizedCallArgument(value) {
  if (typeof value === "string") {
    return `'${value
      .replaceAll("\\", "\\\\")
      .replaceAll("'", "\\'")
      .replaceAll("\n", "\\n")}'`;
  }
  if (
    value == null ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return String(value);
  }
  return "…";
}

function pageCallSummary(event) {
  const call = event?.context?.pageInputCall;
  if (!call?.callee) {
    return `${event?.source || "Queue/API"} · ${
      displayedEventName(event) || "event"
    }`;
  }
  const args = sanitizeOutputValue(
    Array.isArray(call.arguments) ? call.arguments : []
  );
  const command = String(args[0] || "").toLowerCase();
  const visibleArgumentCount =
    call.callee === "fbq" && /^tracksingle/.test(command)
      ? 3
      : call.callee === "fbq" ||
          call.callee === "gtag" ||
          call.callee === "_lt"
        ? 2
        : 1;
  const displayedArguments = args
    .slice(0, visibleArgumentCount)
    .map(summarizedCallArgument);
  if (
    args.length > visibleArgumentCount &&
    displayedArguments.at(-1) !== "…"
  ) {
    displayedArguments.push("…");
  }
  return `${call.callee}(${displayedArguments.join(", ")})`;
}

function linkConfidenceClass(link) {
  return link.confidence === "direct" ? "high" : "medium";
}

function renderLinkEvidence(link) {
  return (link.evidence || []).map((evidence) => `
    <li>
      <strong>${escapeHtml(evidence.label || evidence.code || "一致")}</strong>
      <span>${escapeHtml(evidence.detail || "")}</span>
    </li>
  `).join("");
}

function renderTimelineCandidate(event, candidate, related) {
  const sending = event.stage === "page";
  const name = sending ? displayedEventName(related) : pageCallSummary(related);
  const key = candidate.discriminator ? "送信先・イベント・識別情報" : "送信先・イベント";
  const init = candidate.soleInit ? "送信先は、先に観測した唯一の初期化先から推定しています。" : "";
  return `<section class="detail-section relation-section">
    <h3>${sending ? "送信候補" : "命令候補"}：${escapeHtml(name)}</h3>
    <p class="detail-section-description">同じページで${key}が一致する命令と送信が1件ずつあります。${init}命令がこの送信を発生させたと確定したわけではありません。</p>
  </section>`;
}

function renderPageNetworkRelation(event, links) {
  if (links.length === 0) {
    return "";
  }
  const isPageInput = event.stage === "page";
  return `
    <section class="detail-section relation-section">
      <div class="detail-section-heading">
        <h3>ページ入力 ↔ HTTP</h3>
        <span class="relation-count">${links.length}件</span>
      </div>
      <p class="detail-section-description">
        ${isPageInput
          ? "Web SDKのXDM／DATAがEdge logical eventへ一致した場合だけ表示します。"
          : "このEdge logical eventとXDM／DATAが一致したsendEvent入力を表示します。"}
        複数のsendEventが1本のEdge Requestへbatchされる場合があります。
      </p>
      <div class="relation-list">
        ${links.map(({ link, relatedEvent }) => {
          return `
            <article class="relation-card">
              <div class="relation-card-main">
                <div class="relation-card-heading">
                  <span class="event-platform platform-${escapeHtml(relatedEvent.platform)}">${escapeHtml(relatedEvent.platformLabel)}</span>
                  <span class="confidence-chip confidence-${linkConfidenceClass(link)}">${escapeHtml(link.confidenceLabel || (link.confidence === "direct" ? "高確度" : "有力候補"))}</span>
                  <span class="relation-delta">+${Math.max(0, Math.round(link.deltaMs))}ms</span>
                </div>
                <strong>${escapeHtml(
                  isPageInput
                    ? displayedEventName(relatedEvent)
                    : pageCallSummary(relatedEvent)
                )}</strong>
                <ul class="relation-evidence">${renderLinkEvidence(link)}</ul>
              </div>
            </article>
          `;
        }).join("")}
      </div>
    </section>
  `;
}

function pageInputLinksForRequest(requestGroupId) {
  const bestByPage = new Map();
  for (const link of state.pageNetworkLinks) {
    if (link.requestGroupId !== requestGroupId) {
      continue;
    }
    const previous = bestByPage.get(link.pageEventId);
    const linkRank =
      (link.confidence === "direct" ? 1000 : 0) +
      (link.evidence?.length || 0) * 10 -
      Math.min(link.deltaMs || 0, 9999) / 10000;
    const previousRank = previous
      ? (previous.confidence === "direct" ? 1000 : 0) +
        (previous.evidence?.length || 0) * 10 -
        Math.min(previous.deltaMs || 0, 9999) / 10000
      : -Infinity;
    if (linkRank > previousRank) {
      bestByPage.set(link.pageEventId, link);
    }
  }
  return [...bestByPage.values()]
    .map((link) => ({
      link,
      event: eventForLink(link, "page")
    }))
    .filter((item) => item.event);
}

function placeDetailNavigation(root, nav) {
  const subtitle = root.querySelector(".detail-header .detail-subtitle");
  if (state.detailLinkPosition === "bottom" || !subtitle) root.append(nav);
  else subtitle.after(nav);
}

// Keep existing evidence in place; the same controls move without copying
// the detail DOM or losing the active field/response/AA-stage selection.
// The markup must reflect late responses, links and masking changes even
// when the selected record hasn't changed. Retain only transient UI state.
function rememberDetailView(root, id) {
  if (root.dataset.navigationId !== id) return null;
  const pane = root.closest(".detail-pane");
  const sections = new Map();
  for (const section of root.querySelectorAll("details:not([data-field-group])")) {
    const key = detailSectionKey(section);
    if (!sections.has(key)) sections.set(key, []);
    sections.get(key).push(section.open);
  }
  const scrolls = [];
  for (const [index, block] of root.querySelectorAll("pre").entries()) {
    if (block.scrollTop || block.scrollLeft) {
      scrolls.push({ index, className: block.className, top: block.scrollTop, left: block.scrollLeft });
    }
  }
  return { top: pane.scrollTop, sections, scrolls };
}

function detailSectionKey(section) {
  const label = section.querySelector("summary")?.textContent.trim().split(" — ")[0];
  return section.className + ":" + label;
}

function restoreDetailView(root, view) {
  if (!view) return;
  for (const section of root.querySelectorAll("details:not([data-field-group])")) {
    const open = view.sections.get(detailSectionKey(section))?.shift();
    if (open !== undefined) section.open = open;
  }
  if (view.scrolls.length) {
    const blocks = root.querySelectorAll("pre");
    for (const { index, className, top, left } of view.scrolls) {
      if (blocks[index]?.className === className) blocks[index].scrollTo(left, top);
    }
  }
  root.closest(".detail-pane").scrollTop = view.top;
}

function mountDetailNavigation(root, id, groups = []) {
  const nav = document.createElement("nav");
  nav.className = "detail-navigation";
  nav.setAttribute("aria-label", "関連する項目へ移動");
  for (const { label, targets, describe, open } of groups) {
    if (!targets.length) continue;
    if (targets.length === 1) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "button button-ghost button-compact";
      button.textContent = label + " →";
      button.addEventListener("click", () => open(targets[0].id));
      nav.append(button);
    } else {
      const select = document.createElement("select");
      const prompt = `${label}（${targets.length}件）`;
      select.setAttribute("aria-label", prompt);
      select.add(new Option(prompt, ""));
      select.options[0].disabled = true;
      targets.forEach((target, index) => {
        select.add(new Option(`${index + 1}. ${describe(target)}`, target.id));
      });
      select.selectedIndex = 0;
      select.addEventListener("change", () => {
        const targetId = select.value;
        select.selectedIndex = 0;
        if (targetId) open(targetId);
      });
      nav.append(select);
    }
  }
  // Source-specific buttons exist only for validated matches. Move the
  // original nodes so their evidence conditions and handlers are unchanged.
  for (const button of root.querySelectorAll("[data-open-aa-beacon], .appmeasurement-source [data-open-request-page], [data-open-trace-request]")) {
    button.classList.add("button-compact");
    nav.append(button);
  }
  // Keep a pending/ambiguous Beacon in the same slot as the link it replaces.
  const pending = root.querySelector("[data-aa-match-reason]");
  if (pending) {
    nav.append(pending);
    nav.setAttribute("aria-label", "対応する送信");
  }
  if (nav.childElementCount) placeDetailNavigation(root, nav);
  if (root.dataset.navigationId !== id) {
    root.dataset.navigationId = id;
    root.closest(".detail-pane")?.scrollTo({ top: 0 });
  }
}

function timelineDestination(event) {
  return [displayedEventName(event), event.platformLabel, displayedDestinationId(event)]
    .filter(Boolean).join(" · ");
}

function downstreamNavigation(transactions, shared = false) {
  return {
    label: shared ? "同じ通信のDownstream" : "Downstreamを見る", targets: transactions, open: revealTraceTransaction,
    describe: item => `${traceOriginPresentation(item).label} · ${sanitizeOutputValue(traceServiceLabels(item).join(" + "))} · ${formatTime(item.timestamp)}`
  };
}

function revealRequestGroup(requestGroupId) {
  const group = physicalRequests().find((item) =>
    item.id === requestGroupId
  );
  if (!group) {
    showToast("対応するHTTPリクエストが見つかりません。", "error");
    return;
  }
  if (!filteredRequests().some((item) => item.id === requestGroupId)) {
    elements.requestSearchInput.value = "";
  }
  state.selectedRequestGroupId = requestGroupId;
  state.requestDetailMode = "request";
  state.requestContentMode = "organized";
  delete elements.requestDetail.dataset.navigationId;
  switchTab("requests");
  window.requestAnimationFrame(() => {
    elements.requestList.querySelector(
      `[data-request-group-id="${CSS.escape(requestGroupId)}"]`
    )?.scrollIntoView({
      block: "center",
      behavior: "smooth"
    });
  });
}

function revealTimelineEvent(eventId) {
  const event = state.validatedEvents.find((item) => item.id === eventId);
  if (!event) {
    showToast("対応する解析項目が見つかりません。", "error");
    return;
  }
  if (!filteredEvents().some((item) => item.id === eventId)) {
    state.timelineRuleFilter = "";
    elements.searchInput.value = "";
    elements.platformFilter.value = "all";
    elements.stageFilter.value = "all";
    elements.issuesOnlyFilter.checked = false;
  }
  state.selectedEventId = eventId;
  delete elements.eventDetail.dataset.navigationId;
  switchTab("timeline");
  window.requestAnimationFrame(() => {
    elements.eventList.querySelector(
      `[data-event-id="${CSS.escape(eventId)}"]`
    )?.scrollIntoView({
      block: "center",
      behavior: "smooth"
    });
  });
}

function requestUrlParts(rawUrl) {
  try {
    const url = new URL(rawUrl);
    return {
      host: url.hostname,
      path: `${url.pathname}${url.hash || ""}`,
      query: [...url.searchParams.entries()].reduce((output, [key, value]) => {
        if (!Object.prototype.hasOwnProperty.call(output, key)) {
          output[key] = value;
        } else if (Array.isArray(output[key])) {
          output[key].push(value);
        } else {
          output[key] = [output[key], value];
        }
        return output;
      }, Object.create(null))
    };
  } catch {
    return {
      host: "",
      path: String(rawUrl || ""),
      query: {}
    };
  }
}

function requestBodyFor(group) {
  if (group.rawBody != null || group.requestBodyIncomplete) {
    return group.rawBody;
  }
  const directBody = group.events.find((event) =>
    event.payload &&
    typeof event.payload === "object" &&
    Object.prototype.hasOwnProperty.call(event.payload, "body")
  )?.payload?.body;
  if (directBody != null) {
    return directBody;
  }

  const adobeEvents = group.events
    .filter((event) => Number.isInteger(event.context?.adobeEventIndex))
    .sort((left, right) =>
      left.context.adobeEventIndex - right.context.adobeEventIndex
    );
  if (adobeEvents.length > 0) {
    const requestContext = adobeEvents[0].payload?.requestContext || {};
    return {
      events: adobeEvents.map((event) => event.payload?.event),
      ...(requestContext.meta ? { meta: requestContext.meta } : {}),
      ...(requestContext.query ? { query: requestContext.query } : {})
    };
  }
  return null;
}

function requestPlatforms(group) {
  const platforms = [...new Map(
    group.events.map((event) => [event.platform, event.platformLabel])
  ).entries()].map(([platform, label]) => ({ platform, label }));
  if (platforms.length === 0 && group.family) {
    platforms.push(group.family);
  }
  return platforms;
}

function requestMeaningSummaries(group) {
  const eventsById = new Map(
    group.events.map((event) => [event.id, event])
  );
  return buildRequestMeaningSummaries(
    group.events,
    knowledgeById
  ).map((summary) => {
    const event = eventsById.get(summary.eventId);
    const options = { relatedBody: group.rawBody, relatedUrl: group.request.url };
    return {
      ...summary,
      originLabel: String(sanitizeOutputValue(summary.originLabel)),
      roleLabel: String(sanitizeOutputValue(summary.roleLabel)),
      eventName: String(sanitizeOutputValue(summary.eventName, options)),
      destinationId: event
        ? displayedDestinationId(event, eventMaskContext(event, group))
        : String(sanitizeOutputValue(summary.destinationId, options)),
      title: String(sanitizeOutputValue(summary.title, options)),
      provenance: String(sanitizeOutputValue(summary.provenance))
    };
  });
}

function renderRequestMeaningChips(summary) {
  return `
    ${summary.originLabel
      ? `<span class="event-role role-origin">${escapeHtml(summary.originLabel)}</span>`
      : ""}
    ${summary.roleLabel
      ? `<span class="event-role role-${escapeHtml(cssToken(summary.role))}">${escapeHtml(summary.roleLabel)}</span>`
      : ""}
  `;
}

function filteredRequests() {
  const query = elements.requestSearchInput.value.trim().toLowerCase();
  return physicalRequests().filter((group) => {
    if (!query) {
      return true;
    }
    const parts = requestUrlParts(group.request.url);
    const meanings = buildRequestMeaningSummaries(
      group.events,
      knowledgeById
    );
    const haystack = [
      group.request.method,
      group.request.status,
      group.request.status ? `HTTP ${group.request.status}` : "",
      group.request.networkError ? `通信エラー ${group.request.networkError}` : "",
      group.events.length === 0 ? "未分類endpoint" : "",
      parts.host,
      parts.path,
      ...group.events.flatMap((event) => [
        event.platformLabel,
        event.eventName,
        event.destinationId
      ]),
      ...meanings.flatMap((meaning) => [
        meaning.originLabel,
        meaning.roleLabel,
        meaning.title,
        meaning.provenance
      ]),
      requestRouteFor(group)?.label
    ].join(" ").toLowerCase();
    return haystack.includes(query);
  });
}

function renderHttpBadge(request) {
  const status = Number(request.status) || 0;
  const label = status ? `HTTP ${status}` : "";
  if (request.networkError) {
    return `<span class="http-status bad" title="${escapeHtml(request.networkError)}">${label ? label + " · " : ""}通信エラー</span>`;
  }
  return `<span class="http-status ${httpStatusClass(status)}">${label || "—"}</span>`;
}

function networkErrorNote(request) {
  if (!request?.networkError) return "";
  const reason = request.networkError === "UNKNOWN" ? "理由未特定" : request.networkError;
  return `<p class="response-preview-note">通信エラー：${escapeHtml(reason)}。応答の受信完了は確認できません。送信先での処理結果は判断できません。</p>`;
}

function renderRequests() {
  if (state.activeTab !== "requests") return;
  const requests = filteredRequests();
  elements.emptyRequests.classList.toggle("hidden", requests.length > 0);
  const pageInputs = new Map();
  const traces = new Map();
  for (const { requestGroupId, pageEventId } of state.pageNetworkLinks) {
    if (!pageInputs.has(requestGroupId)) pageInputs.set(requestGroupId, new Set());
    pageInputs.get(requestGroupId).add(pageEventId);
  }
  for (const { requestGroupId, transactionId } of state.browserTraceLinks) {
    if (!traces.has(requestGroupId)) traces.set(requestGroupId, new Set());
    traces.get(requestGroupId).add(transactionId);
  }
  const renderRow = (group) => {
    const displayedUrl = sanitizeUrl(group.request.url, {
      relatedBody: group.rawBody,
      maskPersonalData: state.maskPersonalData,
      maskSecrets: state.maskSecrets
    });
    const parts = requestUrlParts(displayedUrl);
    const platforms = requestPlatforms(group);
    const meanings = requestMeaningSummaries(group);
    const selected = state.selectedRequestGroupId === group.id;
    const relatedPageInputCount = pageInputs.get(group.id)?.size || 0;
    const relatedTraceCount = traces.get(group.id)?.size || 0;
    return `
      <button class="request-row ${selected ? "selected" : ""}" data-request-group-id="${escapeHtml(group.id)}" type="button">
        <span class="event-time">${escapeHtml(formatTime(group.timestamp))}</span>
        <span class="request-main">
          <span class="request-title-row">
            <span class="request-method method-${escapeHtml(cssToken(group.request.method))}">${escapeHtml(group.request.method || "メソッド未取得")}</span>
            <strong class="request-host">${escapeHtml(parts.host || "unknown host")}</strong>
            <code class="request-path">${escapeHtml(parts.path || "/")}</code>
          </span>
          <span class="request-meta">
            <span class="request-platforms">
              ${platforms.map(({ platform, label }) =>
                `<span class="event-platform platform-${escapeHtml(platform)}">${escapeHtml(label)}</span>`
              ).join("")}
              ${renderRequestRouteBadge(group)}
              ${group.unpairedHar ? '<span class="event-role role-unclassified">履歴・対応未確定</span>' : ""}
              ${group.parseFailed ? '<span class="event-role role-unclassified">解析失敗</span>' : ""}
              ${group.requestBodyIncomplete && group.rawBody == null ? '<span class="event-role role-unclassified">Body未取得</span>' : ""}
              ${group.classified
                ? ""
                : '<span class="event-role role-unclassified">未分類endpoint</span>'}
            </span>
            ${meanings.length > 0
              ? `
                <span class="request-meanings">
                  ${meanings.slice(0, 3).map((meaning) => `
                    <span class="request-meaning-compact">
                      ${renderRequestMeaningChips(meaning)}
                      <code>${escapeHtml(meaning.eventName || meaning.title)}</code>
                    </span>
                  `).join("")}
                  ${meanings.length > 3
                    ? `<span class="request-meaning-more">+${meanings.length - 3}</span>`
                    : ""}
                </span>
              `
              : ""}
            <span>判別結果 ${group.events.length}件</span>
            ${relatedPageInputCount > 0
              ? `<span class="relation-badge">↔ ページ入力 ${relatedPageInputCount}</span>`
              : ""}
            ${relatedTraceCount > 0
              ? `<span class="relation-badge downstream">→ Downstream ${relatedTraceCount}</span>`
              : ""}
          </span>
        </span>
        <span class="request-result">
          ${renderHttpBadge(group.request)}
          <span>${Math.round(group.request.duration || 0)}ms</span>
        </span>
      </button>
    `;
  };
  patchRows(elements.requestList, add => {
    for (const group of requests) {
      const route = requestRouteFor(group);
      add(group.id, [
        networkRequestRevisions.get(group.id), state.selectedRequestGroupId === group.id,
        pageInputs.get(group.id)?.size, traces.get(group.id)?.size,
        route?.confidence, route?.label, route?.evidence, ...group.events.map(event => event.id)
      ], () => renderRow(group));
    }
  });
  renderRequestDetail(requests);
}

function traceSourceFor(sourceId) {
  return state.traceSources.find((source) => source.id === sourceId) || null;
}

function browserTraceLinkForTransaction(transactionId) {
  return state.browserTraceLinks.find((link) =>
    link.transactionId === transactionId
  ) || null;
}

function browserTraceDiagnosticForTransaction(transactionId) {
  return state.browserTraceDiagnostics.find((diagnostic) =>
    diagnostic.transactionId === transactionId
  ) || null;
}

function traceTransactionsForRequest(requestGroupId) {
  const transactionIds = new Set(
    state.browserTraceLinks
      .filter((link) => link.requestGroupId === requestGroupId)
      .map((link) => link.transactionId)
  );
  return state.traceTransactions.filter((transaction) =>
    transactionIds.has(transaction.id)
  );
}

function clientClaimLabel(claimed) {
  return claimed === true ? "Client claim" : claimed === false ? "Client未claim" : "Clientの記録なし";
}

function traceStatusChips(transaction) {
  if (transaction.kind === "sgtm-preview") {
    return `
      ${transaction.clientClaimed
        ? '<span class="trace-status-chip sgtm">Client claim</span>'
        : `<span class="trace-status-chip disabled">${clientClaimLabel(transaction.clientClaimed)}</span>`}
      ${transaction.tagSuccessCount > 0
        ? `<span class="trace-status-chip sgtm">Tag成功 ${transaction.tagSuccessCount}</span>`
        : ""}
      ${transaction.tagFailureCount > 0
        ? `<span class="trace-status-chip error">Tag失敗 ${transaction.tagFailureCount}</span>`
        : ""}
      ${transaction.destinationRejectedTagCount > 0
        ? `<span class="trace-status-chip dropped" title="送信先設定による拒否ログです。Tag実行結果やHTTP statusとは別の観測です。">送信抑止 ${transaction.destinationRejectedTagCount}</span>`
        : ""}
      ${transaction.httpSuccessCount > 0
        ? `<span class="trace-status-chip processed">HTTP 2xx ${transaction.httpSuccessCount}</span>`
        : ""}
      ${transaction.httpFailureCount > 0
        ? `<span class="trace-status-chip error">HTTP非2xx ${transaction.httpFailureCount}</span>`
        : ""}
      ${transaction.partialFailureCount > 0
        ? `<span class="trace-status-chip error">API部分失敗 ${transaction.partialFailureCount}</span>`
        : ""}
      ${transaction.expectedStatusMismatchCount > 0
        ? `<span class="trace-status-chip error">媒体期待status外 ${transaction.expectedStatusMismatchCount}</span>`
        : ""}
      ${transaction.outboundCount === 0
        ? '<span class="trace-status-chip disabled">outbound未観測</span>'
        : ""}
    `;
  }
  return `
    ${transaction.hasAepDatasetRouting
      ? '<span class="trace-status-chip aep">AEP dataset route</span>'
      : ""}
    ${transaction.hasAepDatasetValidation
      ? '<span class="trace-status-chip aep">AEP XDM検証観測</span>'
      : ""}
    ${transaction.hasAepRoutingValidationMatch
      ? '<span class="trace-status-chip aep">Dataset / Flow / Schema一致</span>'
      : ""}
    ${transaction.aepValidationErrorCount > 0
      ? '<span class="trace-status-chip error">AEP validation error</span>'
      : ""}
    ${transaction.hasAnalyticsAcceptedHit
      ? '<span class="trace-status-chip analytics">AA hit accepted</span>'
      : ""}
    ${analyticsDropPresentations(transaction).map((item) => `<span class="trace-status-chip ${escapeHtml(cssToken(item.tone))}" title="${escapeHtml(item.description)}">${escapeHtml(item.label)}</span>`).join("")}
    ${transaction.hasAnalyticsUnknownHit && !transaction.hasAnalyticsAcceptedHit
      ? '<span class="trace-status-chip disabled">AA hit状態不明</span>'
      : ""}
    ${transaction.hasAnalyticsPostProcessed
      ? '<span class="trace-status-chip processed">AA処理済み</span>'
      : ""}
    ${transaction.hasTargetTrace
      ? '<span class="trace-status-chip target">Target trace</span>'
      : ""}
    ${transaction.hasTargetDecision
      ? '<span class="trace-status-chip target">Target decision</span>'
      : ""}
    ${transaction.hasTargetNotification
      ? `<span class="trace-status-chip target">Target ${escapeHtml((transaction.targetNotificationTypes || []).join("/") || "proposition")}通知</span>`
      : ""}
    ${transaction.hasPropositionEvent && !transaction.hasTargetNotification
      ? `<span class="trace-status-chip disabled">Proposition ${escapeHtml((transaction.propositionEventTypes || []).join("/") || "event")}観測</span>`
      : ""}
    ${transaction.hasTargetA4tPayload
      ? '<span class="trace-status-chip target">A4T payload</span>'
      : ""}
    ${transaction.hasTargetExchange && !transaction.hasTargetA4tPayload
      ? '<span class="trace-status-chip target">Target exchange</span>'
      : ""}
    ${targetReportingExchangePresentation(transaction)
      ? `<span class="trace-status-chip ${escapeHtml(cssToken(targetReportingExchangePresentation(transaction).tone))}" title="${escapeHtml(targetReportingExchangePresentation(transaction).description)}">${escapeHtml(targetReportingExchangePresentation(transaction).label)}</span>`
      : ""}
    ${transaction.targetNotEnabled
      ? `<span class="trace-status-chip disabled">${escapeHtml(targetNotEnabledPresentation(transaction).label)}</span>`
      : ""}
    ${transaction.hasError
      ? '<span class="trace-status-chip error">Error</span>'
      : ""}
  `;
}

function filteredTraceTransactions() {
  const query = elements.traceSearchInput.value.trim().toLowerCase();
  return state.traceTransactions.filter((transaction) => {
    if (!query) {
      return true;
    }
    const source = traceSourceFor(transaction.sourceId);
    const haystack = [
      source?.fileName,
      transaction.kind === "sgtm-preview" ? "sGTM" : "AEP Edge",
      transaction.requestKey,
      ...traceServiceLabels(transaction),
      transaction.eventName,
      ...(transaction.eventNames || []),
      transaction.clientName,
      transaction.clientType,
      transaction.destinationRejectedTagCount > 0 ? "送信抑止 送信先設定による拒否 destination rejected" : "",
      ...(transaction.clientNames || []),
      ...(transaction.reportSuites || []),
      ...(transaction.datastreamIds || []),
      ...(transaction.datasetIds || []),
      ...(transaction.flowIds || []),
      ...(transaction.schemaRefs || []),
      transaction.hasAepDatasetRouting ? "AEP dataset route routing" : "",
      transaction.hasAepDatasetValidation ? "AEP XDM validation observed" : "",
      transaction.hasAepRoutingValidationMatch ? "Dataset Flow Schema 一致" : "",
      transaction.hasAnalyticsPostProcessed ? "AA処理済み post processed" : "",
      ...analyticsDropPresentations(transaction).map((item) => item.label),
      transaction.hasTargetTrace ? "Target trace decisioning" : "",
      transaction.hasTargetDecision ? "Target decision delivery" : "",
      transaction.hasTargetNotification
        ? `Target notification ${(transaction.targetNotificationTypes || []).join(" ")}`
        : "",
      transaction.hasPropositionEvent && !transaction.hasTargetNotification
        ? `Proposition event ${(transaction.propositionEventTypes || []).join(" ")}`
        : "",
      transaction.hasTargetA4tPayload ? "A4T payload Target Analytics" : "",
      transaction.hasTargetExchange ? "Target exchange" : "",
      targetReportingExchangePresentation(transaction)?.label || "",
      targetNotEnabledPresentation(transaction)?.label || "",
      transaction.targetNotEnabled ? "この取引ではTarget未実行" : ""
    ].join(" ").toLowerCase();
    return haystack.includes(query);
  });
}

function revealTraceTransaction(transactionId) {
  const transaction = state.traceTransactions.find((item) =>
    item.id === transactionId
  );
  if (!transaction) {
    showToast("対応するAssurance取引が見つかりません。", "error");
    return;
  }
  if (!filteredTraceTransactions().some((item) => item.id === transactionId)) {
    elements.traceSearchInput.value = "";
  }
  state.selectedTraceTransactionId = transactionId;
  delete elements.traceDetail.dataset.navigationId;
  switchTab("traces");
  window.requestAnimationFrame(() => {
    elements.traceList.querySelector(
      `[data-trace-transaction-id="${CSS.escape(transactionId)}"]`
    )?.scrollIntoView({
      block: "center",
      behavior: "smooth"
    });
  });
}

function renderTraceSources() {
  const renderSource = source => {
    const fileName = String(sanitizeOutputValue(source.fileName));
    const isSgtm = source.kind === "sgtm-preview";
    return `
      <article class="trace-source-card">
        <span class="trace-source-kind">${isSgtm ? "sGTM Preview JSON" : "Assurance JSON"}</span>
        <strong title="${escapeHtml(fileName)}">${escapeHtml(fileName)}</strong>
        <span>${source.transactionCount}取引 · ${source.eventCount} events</span>
        ${source.unlinkedEventCount > 0
          ? `<span class="trace-source-note" title="Downstream取引の構成に使わなかったイベント">取引外 ${source.unlinkedEventCount} events</span>`
          : ""}
        ${source.warnings?.length > 0
          ? `<span class="trace-source-warning" title="${isSgtm ? escapeHtml(source.warnings.slice(0, 10).map(warning => warning.detail).join("\n")) : ""}">警告 ${source.warnings.length}</span>`
          : ""}
      </article>
    `;
  };
  patchRows(elements.traceSourceList, add => {
    for (const source of state.traceSources) add(source.id, [source], () => renderSource(source));
  });
}

function traceObservationPayload(event) {
  const payload = event?.payload || {};
  if (event.name === "datastream" && event.aepRouting) {
    return {
      datastreamIds: event.datastreamIds,
      aepDatasetRouting: event.aepRouting,
      attributes: payload.attributes,
      context: payload.context,
      messages: payload.messages
    };
  }
  if (event.observationKind === "dataset-validation") {
    return {
      aepDatasetValidation: event.aepValidation,
      header: payload.header,
      body: payload.body
    };
  }
  if (event.name === "analytics.mapping") {
    return {
      reportSuites: event.reportSuites,
      mappedQueryParams: payload.context?.mappedQueryParams,
      mappedHeaders: payload.context?.mappedHeaders,
      attributes: payload.attributes,
      messages: payload.messages
    };
  }
  if (event.name === "analytics.hit") {
    return {
      reportSuites: event.reportSuites,
      fields: payload.context?.fields,
      attributes: payload.attributes,
      messages: payload.messages
    };
  }
  if (event.observationKind === "post-processed-hit") {
    return payload;
  }
  if (event.name === "com.adobe.target.trace") {
    return {
      targetTrace: payload.context?.targetTrace,
      attributes: payload.attributes,
      messages: payload.messages
    };
  }
  return payload;
}

function traceSummaryValue(value) {
  if (typeof value === "string") {
    return value;
  }
  if (value == null) {
    return "—";
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function renderTraceFieldTable(rows, {
  emptyText = "該当フィールドなし",
  showFriendlyLabel = false,
  valueHeading = "最終観測値"
} = {}) {
  if (!Array.isArray(rows) || rows.length === 0) {
    return `<p class="trace-summary-empty">${escapeHtml(emptyText)}</p>`;
  }
  return `
    <div class="trace-field-table-wrap">
      <table class="trace-field-table">
        <thead>
          <tr><th>項目</th><th>${escapeHtml(valueHeading)}</th></tr>
        </thead>
        <tbody>
          ${rows.map((row) => `
            <tr>
              <th scope="row">
                <code>${escapeHtml(row.name)}</code>
                ${showFriendlyLabel && row.label && row.label !== row.name
                  ? `<span>${escapeHtml(row.label)}</span>`
                  : ""}
              </th>
              <td>${escapeHtml(traceSummaryValue(row.value))}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function sgtmCoreHitRows(hit = {}) {
  const labels = {
    eventName: "Event",
    destinationId: "Destination ID",
    eventId: "Event ID / Deduplication ID",
    eventSnippetId: "Event Snippet ID",
    transactionId: "Transaction / Order ID",
    conversionLabel: "Conversion Label",
    value: "Value",
    currency: "Currency",
    items: "Items"
  };
  return Object.entries(labels).flatMap(([name, label]) => {
    const value = name === "destinationId" && hit.destinationConflict
      ? "送信先IDの重複・競合のため判定保留（Query／Body参照）" : hit[name];
    if (
      value == null ||
      value === "" ||
      Array.isArray(value) && value.length === 0
    ) {
      return [];
    }
    return [{ name, label, value }];
  });
}

function renderSgtmClientMappingTable(mapping) {
  if (!mapping?.rows?.length) {
    return '<p class="trace-summary-empty">この受信形式で確定的に対応づけられるGA4 wire parameterはありません。</p>';
  }
  return `
    <div class="trace-field-table-wrap">
      <table class="trace-field-table sgtm-mapping-table">
        <thead>
          <tr><th>受信parameter</th><th>受信値</th><th>Event Data</th><th>生成値</th></tr>
        </thead>
        <tbody>
          ${mapping.rows.map((row) => `
            <tr>
              <th scope="row"><code>${escapeHtml(row.sourceName)}</code></th>
              <td>${escapeHtml(traceSummaryValue(row.sourceValue))}</td>
              <th scope="row"><code>${escapeHtml(row.targetName)}</code></th>
              <td>${escapeHtml(traceSummaryValue(row.targetValue))}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderSgtmTransformationDiff(transformation) {
  const comparison = transformation.comparison || compareSgtmTransformation(transformation);
  const missing = [comparison.missingBefore && "変換前", comparison.missingAfter && "変換後"].filter(Boolean);
  if (missing.length) {
    return `<p class="trace-summary-empty">${missing.join("・")}のEvent Dataを取得できないため、比較できません。</p>`;
  }
  const diff = buildSgtmTransformationDiff(transformation);
  if (comparison.changes.length && !diff.length) {
    return '<p class="trace-summary-empty">Event Dataに変更がありますが、変更箇所を表示できません。</p>';
  }
  if (diff.length === 0) {
    return '<p class="trace-summary-empty">Event Dataの変更は観測されませんでした。</p>';
  }
  const changeLabels = {
    added: "追加",
    removed: "削除",
    changed: "変更"
  };
  return `
    <div class="trace-field-table-wrap">
      <table class="trace-field-table sgtm-diff-table">
        <thead><tr><th>項目</th><th>変更</th><th>Before</th><th>After</th></tr></thead>
        <tbody>
          ${diff.map((row) => `
            <tr>
              <th scope="row"><code>${escapeHtml(row.name)}</code></th>
              <td>${escapeHtml(changeLabels[row.change] || row.change)}</td>
              <td>${escapeHtml(row.before === null ? "null" : traceSummaryValue(row.before))}</td>
              <td>${escapeHtml(row.after === null ? "null" : traceSummaryValue(row.after))}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
    ${comparison.omittedCount ? `<p>表示上限のため、ほか${escapeHtml(comparison.omittedCount)}件の変更を省略しています。</p>` : ""}
  `;
}

function sgtmHitHeading(outbound, index, count) {
  if (outbound?.classifier?.kind === "ga4") {
    return count > 1 ? `送信イベント ${index + 1} / ${count}` : "送信イベント";
  }
  return count > 1 ? `Hit ${index + 1}` : "Hit parameters";
}

function sgtmOutboundPlatformLabel(outbound) {
  return outbound?.platformLabel ||
    outbound?.classifier?.label ||
    outbound?.classification?.platformLabel ||
    outbound?.classification?.label ||
    outbound?.logicalHits?.[0]?.label ||
    "外部HTTP";
}

function sgtmOutboundStatus(outbound) {
  const status = Number(
    outbound?.response?.statusCode ?? outbound?.response?.status ?? 0
  );
  const succeeded = outbound?.httpSuccess === true ||
    (outbound?.httpSuccess == null && status >= 200 && status < 300);
  const failed = outbound?.httpSuccess === false ||
    (outbound?.httpSuccess == null && status > 0 && !succeeded);
  const expectedStatusMatched = outbound?.expectedStatusMatched;
  const successRule = outbound?.classifier?.successRule || "";
  return {
    status,
    succeeded,
    failed,
    expectedStatusMatched,
    expectationLabel: expectedStatusMatched === true
      ? `媒体期待status一致${successRule ? ` (${successRule})` : ""}`
      : expectedStatusMatched === false
        ? `媒体期待status外${successRule ? ` (${successRule})` : ""}`
        : `媒体期待status未判定${successRule ? ` (${successRule})` : ""}`,
    label: status
      ? `HTTP ${status}${succeeded ? " · 2xx" : failed ? " · 非2xx" : ""}`
      : "HTTP status未取得"
  };
}

function sgtmObservedParentTag(outbound, events) {
  const parent = outbound.parentTag || outbound.tag || {};
  const origin = outbound.firingOrigin;
  const execution = origin?.kind === "event" && Number.isInteger(origin.tagPosition)
    ? events?.[origin.eventPosition]?.payload?.tags?.[origin.tagPosition] : null;
  return {
    name: parent.name || parent.displayName || execution?.name || execution?.displayName,
    type: parent.type || execution?.type,
    status: outbound.tagStatus || parent.execute || parent.status || execution?.execute || execution?.status
  };
}

function renderSgtmOutboundSummary(outbound, index, total, eventsById, events) {
  const status = sgtmOutboundStatus(outbound);
  const logicalHits = Array.isArray(outbound.logicalHits)
    ? outbound.logicalHits
    : [];
  const request = outbound.request || {};
  const response = outbound.response || {};
  const requestQuery = request.query || {};
  const requestBody = request.parsedBody ?? request.body ?? null;
  const responseBody = response.parsedBody ?? response.body ?? null;
  const tag = sgtmObservedParentTag(outbound, events);
  const tagStatus = tag.status;
  const platformLabel = sgtmOutboundPlatformLabel(outbound);
  const platform = outbound?.classifier?.platform ||
    logicalHits[0]?.platform || "generic";
  const tagName = tag.name || tag.displayName || "タグ名を取得できません";
  const association = sgtmOutboundAssociationPresentation(
    outbound,
    eventsById, events
  );
  const requestBodyPresentation = sgtmHttpBodyPresentation(requestBody, {
    bodyState: request.bodyState,
    kind: "Request",
    method: request.method
  });
  const responseBodyPresentation = sgtmHttpBodyPresentation(responseBody, {
    bodyState: response.bodyState,
    kind: "Response"
  });
  return `
    <article class="trace-outcome-card outcome-sgtm" id="sgtm-outbound-${index}" tabindex="-1">
      <header class="trace-outcome-header">
        <div class="trace-outbound-identity">
          <span class="trace-outcome-kicker">出口HTTP #${index + 1} ／ 全${total}本</span>
          <h4 class="trace-outbound-platform platform-${escapeHtml(cssToken(platform))}">${escapeHtml(platformLabel)}</h4>
          <div class="trace-outbound-tag">
            <span>発火タグ</span>
            <strong>${escapeHtml(tagName)}</strong>
          </div>
        </div>
        <div class="trace-status-row">
          <span class="trace-status-chip ${status.failed ? "error" : status.succeeded ? "processed" : "disabled"}">${escapeHtml(status.label)}</span>
          <span class="trace-status-chip ${status.expectedStatusMatched === false ? "error" : status.expectedStatusMatched === true ? "processed" : "disabled"}">${escapeHtml(status.expectationLabel)}</span>
          ${outbound.partialFailure ? '<span class="trace-status-chip error">API部分失敗</span>' : ""}
        </div>
      </header>
      <div class="trace-outcome-meta">
        ${tag.type ? `<span>タグ種別 <strong>${escapeHtml(tag.type)}</strong></span>` : ""}
        ${tagStatus ? `<span>実行結果 <strong>${escapeHtml(tagStatus)}</strong></span>` : ""}
        ${outbound.isBatched ? '<span title="タグ実行との対応はHTTP単位です。バッチ内の各hitの発生元は別です。"><strong>batched</strong></span>' : ""}
      </div>
      <div class="trace-outbound-association">
        <span>発火元イベント名 <strong>${escapeHtml(association.eventLabel)}</strong>${sgtmOccurrenceLabel(outbound)}</span>
        ${association.reasonLabel ? `<span>理由 <strong>${escapeHtml(association.reasonLabel)}</strong></span>` : ""}
        ${association.note ? `<small>${escapeHtml(association.note)}</small>` : ""}
      </div>
      <p class="trace-path-note"><strong>HTTP:</strong> ${escapeHtml(request.method || "メソッド未取得")} ${escapeHtml(request.url || "—")}</p>
      ${logicalHits.length > 0
        ? `<div class="trace-field-groups">
            ${logicalHits.map((hit, hitIndex) => `
              <section class="trace-field-group ${logicalHits.length === 1 ? "trace-field-group-core" : ""}">
                <h5>${sgtmHitHeading(outbound, hitIndex, logicalHits.length)} <span>${escapeHtml(hit.eventName || "event")}</span></h5>
                ${renderTraceFieldTable(sgtmCoreHitRows(hit), {
                  emptyText: "共通化できるhit項目はありません。",
                  showFriendlyLabel: true
                })}
              </section>
            `).join("")}
          </div>`
        : `<p class="trace-summary-empty">${outbound.classifier?.kind === "ga4" ? "この通信から送信イベントを特定できません。必要に応じてQuery／Bodyを確認してください。" : "この通信はevent hitへ展開されない補助／汎用Requestです。"}</p>`}
      <details class="trace-payload sgtm-http-details">
        <summary>HTTP Request詳細 — Query／Header／Body・${escapeHtml(valueVisibilitySummary())}</summary>
        <div class="trace-field-groups">
          <section class="trace-field-group">
            <h5>Query</h5>
            ${renderTraceFieldTable(flattenSgtmFields(requestQuery), {
              emptyText: "Query parameterはありません。"
            })}
          </section>
          <section class="trace-field-group">
            <h5>Headers</h5>
            ${renderTraceFieldTable(flattenSgtmFields(request.headers || []), {
              emptyText: "Request headerはありません。"
            })}
          </section>
        </div>
        <section class="sgtm-http-body">
          <h5>Request Body</h5>
          ${requestBodyPresentation.hasBody
            ? `<pre class="code-block">${escapeHtml(formatJsonForDisplay(requestBody))}</pre>`
            : `<p class="trace-summary-empty sgtm-body-empty">${escapeHtml(requestBodyPresentation.emptyLabel)}${Object.keys(requestQuery).length > 0 ? " 送信パラメータは上のQueryにあります。" : ""}</p>`}
        </section>
      </details>
      <details class="trace-payload sgtm-http-details" data-sgtm-response>
        <summary>HTTP Response詳細 — status／Header／Body・${escapeHtml(valueVisibilitySummary())}</summary>
        <h5 class="sgtm-http-subheading">Response Headers</h5>
        ${renderTraceFieldTable(flattenSgtmFields(response.headers || []), {
          emptyText: "Response headerはありません。"
        })}
        <section class="sgtm-http-body">
          <h5>Response Body</h5>
          ${responseBodyPresentation.hasBody
            ? `<pre class="code-block">${escapeHtml(formatJsonForDisplay(responseBody))}</pre>`
            : `<p class="trace-summary-empty sgtm-body-empty">${escapeHtml(responseBodyPresentation.emptyLabel)}</p>`}
        </section>
      </details>
      <p class="trace-outcome-footnote">Tag実行結果、HTTPの2xx／非2xx、媒体テンプレートが期待するstatusとの一致は別の観測です。2xxでも媒体管理画面での登録や広告帰属を保証しません。</p>
    </article>
  `;
}

function renderAnalyticsStage(summary) {
  const sourceDescription = summary.stage === "postprocessed"
    ? "Adobe Analyticsが処理した後の値です。ブラウザに返ったHTTPレスポンスではありません。"
    : summary.stage === "hit"
      ? "Adobe Analyticsのhit処理時に記録された値です。"
      : "EdgeがAdobe Analytics向けに変換した時点の値です。この段階だけではAAの受信を証明しません。";
  return `
      <div class="trace-outcome-meta">
        <span>観測段階 <strong>${escapeHtml(summary.stageLabel)}</strong></span>
        <code>${escapeHtml(summary.sourceEventName)}</code>
        <span class="trace-status-chip ${escapeHtml(cssToken(summary.statusTone))}">${escapeHtml(summary.statusLabel)}</span>
      </div>
      <p class="trace-outcome-description">${escapeHtml(sourceDescription)}${summary.evidenceSource === "analytics-response-trace" ? " AA応答内のtraceから抽出しています（独立したAssurance eventとしては数えません）。" : ""}</p>
      ${summary.statusDescription ? `<p class="trace-stage-description">${escapeHtml(summary.statusDescription)}</p>` : ""}
      <div class="trace-field-groups">
        <section class="trace-field-group trace-field-group-core">
          <h5>基本項目 <span>${summary.core.length}</span></h5>
          ${renderTraceFieldTable(summary.core, {
            emptyText: "Page Name、Events等の基本項目はありません。",
            valueHeading: "この段階の値",
            showFriendlyLabel: true
          })}
        </section>
        <section class="trace-field-group">
          <h5>Props <span>${summary.props.length}</span></h5>
          ${renderTraceFieldTable(summary.props, {
            emptyText: "propはありません。", valueHeading: "この段階の値"
          })}
        </section>
        <section class="trace-field-group">
          <h5>eVars <span>${summary.eVars.length}</span></h5>
          ${renderTraceFieldTable(summary.eVars, {
            emptyText: "eVarはありません。", valueHeading: "この段階の値"
          })}
        </section>
      </div>
  `;
}

function renderAnalyticsHitSummary(summary, index, sectionIndex = 0) {
  const stages = summary.stages?.length ? summary.stages : [summary];
  const labels = { mapping: "マッピング時", hit: "AA hit処理時", postprocessed: "AA処理後" };
  // Use local positions, not raw hit IDs. Each hit (also in a multi-transaction
  // standalone HTML report) has its own native, keyboard-operable radio group.
  const group = `aa-stage-${sectionIndex}-${index}`;
  return `<article class="trace-outcome-card outcome-analytics">
    <header class="trace-outcome-header">
      <div><span class="trace-outcome-kicker">Adobe Analytics</span><h4>AAヒット</h4></div>
      <div class="trace-outcome-meta"><span>Report Suite <strong>${escapeHtml(summary.reportSuite || "—")}</strong></span>
        <span>ヒット観測 <strong>${summary.hitIndex + 1} / ${summary.hitCount}</strong></span>
      </div>
    </header>
    ${stages.length === 1 ? renderAnalyticsStage(stages[0]) : `
      <fieldset class="aa-hit-stages">
        <legend>このヒットの観測段階</legend>
        <div class="aa-stage-switcher">${stages.map((stage, position) => {
          const id = `${group}-${position}`;
          return `<input class="aa-stage-choice" type="radio" name="${group}" id="${id}" value="${escapeHtml(stage.stage)}" ${stage.stage === summary.stage ? "checked" : ""}>
            <label for="${id}">${escapeHtml(labels[stage.stage] || stage.stageLabel)}</label>
            <div class="aa-stage-panel">${renderAnalyticsStage(stage)}</div>`;
        }).join("")}</div>
      </fieldset>`}
  </article>`;
}

function renderTargetProcessingSummary(summary) {
  const reportingExchanges = summary.reportingExchanges || [];
  const responseRows = [
    {
      name: "handleTypes",
      label: "Response Handle",
      value: summary.response.handleTypes.join(", ")
    },
    {
      name: "decisionScopes",
      label: "Decision Scopes",
      value: summary.response.decisionScopes.join(", ")
    },
    {
      name: "decisionPayloads",
      label: "Decision Payloads",
      value: summary.response.decisionPayloadCount
    },
    {
      name: "decisionItems",
      label: "Decision Items",
      value: summary.response.decisionItemCount
    },
    {
      name: "propositionEventTypes",
      label: "Proposition Event Types",
      value: summary.response.notificationTypes.join(", ")
    },
    {
      name: "propositionEventObservations",
      label: "Proposition Event Observations",
      value: summary.response.notificationEventCount
    },
    {
      name: "a4tPayloads",
      label: "A4T Payload Records",
      value: summary.response.a4tDataCount
    },
    {
      name: "exchangeRecords",
      label: "Target→Edge Exchange Records",
      value: summary.response.exchangeDataCount
    },
    {
      name: "errors",
      label: "Errors",
      value: summary.response.errorCount
    },
    {
      name: "evaluatedCampaignTargets",
      label: "評価されたcampaign targetログ件数",
      value: summary.evaluatedCampaignTargetCount
    }
  ].filter((row) => row.value !== "" && row.value !== 0);
  return `
    <article class="trace-outcome-card outcome-target">
      <header class="trace-outcome-header">
        <div>
          <span class="trace-outcome-kicker">Adobe Target</span>
          <h4>最終観測処理</h4>
        </div>
        <span class="trace-status-chip ${escapeHtml(cssToken(summary.statusTone))}">${escapeHtml(summary.statusLabel)}</span>
      </header>
      <p class="trace-outcome-description">${escapeHtml(summary.description)}</p>
      <p class="trace-path-note"><strong>通信経路:</strong> ${escapeHtml(summary.pathDescription)}</p>
      <div class="trace-field-groups">
        <section class="trace-field-group">
          <h5>Target Edge要求（正規化trace） <span>${summary.request.length}</span></h5>
          ${renderTraceFieldTable(summary.request, {
            emptyText: "このJSONにはTarget要求の要約フィールドがありません（未観測）。",
            showFriendlyLabel: true
          })}
        </section>
        <section class="trace-field-group">
          <h5>Target応答</h5>
          ${renderTraceFieldTable(responseRows, {
            emptyText: "decision／proposition event／A4Tデータの記録は未観測です。未実行を意味しません。",
            showFriendlyLabel: true
          })}
        </section>
      </div>
      ${reportingExchanges.length > 0 ? `
        <section class="trace-field-group target-reporting-exchanges">
          <h5>Target→Adobe Analytics連携 <span>${reportingExchanges.length}</span></h5>
          <p class="trace-stage-description">AAマッピング内のreporting交換記録です。実HTTPではなくAssuranceの処理記録で、連携の状態とTargetの提案生成・画面表示、AA集計の成否は別です。</p>
          <div class="trace-field-table-wrap"><table class="trace-field-table">
            <thead><tr><th>連携先／Report Suite</th><th>記録された状態</th><th>観測元</th></tr></thead>
            <tbody>${reportingExchanges.map((exchange) => `<tr>
              <td><code>${escapeHtml(exchange.name)}</code><br>${escapeHtml(exchange.reportSuite || "—")}</td>
              <td>${escapeHtml({ success: "連携成功の記録", failure: "連携失敗の記録", unknown: "状態不明" }[exchange.statusKind] || "状態不明")}<br><code>${escapeHtml(exchange.status || "status未記録")}</code></td>
              <td>${(exchange.observations || []).map((observation) => `<div>${observation.source === "analytics-response-trace" ? "AA応答内のマッピング" : "AAマッピング"}<br><code>${escapeHtml([observation.parentEvidencePath, ...(observation.evidencePaths || [])].filter(Boolean).join(" / "))}</code></div>`).join("")}</td>
            </tr>`).join("")}</tbody>
          </table></div>
        </section>
      ` : ""}
      <p class="trace-outcome-footnote">${summary.traceCount > 0
        ? 'このTarget要求は<code>com.adobe.target.trace</code>に記録された診断用の正規化表現です。Edge→Target間の物理HTTP bodyそのものとは断定しません。'
        : "Target要求の正規化traceはこのJSONで未観測です。連携の観測と提案の生成・画面表示は区別しています。"}</p>
      ${summary.campaigns.length > 0
        ? `
          <section class="trace-campaign-summary">
            <h5>適合したTargetアクティビティ <span>${summary.campaigns.length}</span></h5>
            <div class="trace-field-table-wrap">
              <table class="trace-field-table trace-campaign-table">
                <thead><tr><th>ID</th><th>名前</th><th>Type</th><th>Branch</th><th>Offers</th></tr></thead>
                <tbody>
                  ${summary.campaigns.map((campaign) => `
                    <tr>
                      <td><code>${escapeHtml(traceSummaryValue(campaign.id))}</code></td>
                      <td>${escapeHtml(traceSummaryValue(campaign.name))}</td>
                      <td>${escapeHtml(traceSummaryValue(campaign.type))}</td>
                      <td>${escapeHtml(traceSummaryValue(campaign.branch))}</td>
                      <td>${escapeHtml(traceSummaryValue(campaign.offerCount))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          </section>
        `
        : ""}
    </article>
  `;
}

function renderDownstreamBody(body, options = {}) {
  const presentation = sgtmHttpBodyPresentation(body, options);
  return presentation.hasBody
    ? `<pre class="code-block">${escapeHtml(formatJsonForDisplay(body))}</pre>`
    : `<p class="trace-summary-empty sgtm-body-empty">${escapeHtml(presentation.emptyLabel)}</p>`;
}

function renderAdobeIngress(ingress, { interactive = true, requestGroupId = "" } = {}) {
  const unavailableReason = {
    unlinked: "対応するブラウザRequestは未リンクです。同じEdge ResponseのrequestId、または一意に対応するXDM _idで照合します。時刻やイベント名だけでは推測しません。",
    "missing-request": "リンク先のブラウザRequestを参照できません。Query・Bodyは未取得です。",
    ambiguous: "対応するブラウザRequestを一意に特定できません。Query・Bodyは表示しません。"
  }[ingress.state] || "対応するブラウザRequestを取得できません。";
  return `<section class="detail-section adobe-inbound-section">
    <div class="detail-section-heading">
      <div>
        <h3>入口 — ブラウザ → AEP Edge</h3>
        <p class="detail-section-description">紐付いたブラウザHTTPの取得済みURL・Query・Bodyです。AssuranceのXDMからHTTPを再構成したものではありません。</p>
      </div>
      <span class="confidence-chip confidence-${ingress.available ? "high" : "medium"}">${ingress.available ? "ブラウザRequestと高確度リンク" : "ブラウザRequest未取得"}</span>
    </div>
    <span class="trace-data-source source-http">実HTTP・ブラウザ観測</span>
    ${ingress.available ? `<article class="trace-observation service-edge adobe-inbound-card">
      <div class="trace-observation-marker" aria-hidden="true"></div>
      <div class="trace-observation-content">
        <strong class="trace-path-note">${escapeHtml(ingress.request.method || "—")} ${escapeHtml(ingress.request.url)}</strong>
        <p class="detail-section-description">HTTP ${escapeHtml(ingress.request.status ?? "未取得")} · ${escapeHtml(ingress.request.duration == null ? "所要時間未取得" : `${ingress.request.duration}ms`)}</p>
        ${interactive && requestGroupId ? `<button class="button button-ghost" data-open-trace-request="${escapeHtml(requestGroupId)}" type="button">ブラウザ側の物理HTTP Requestを見る →</button>` : ""}
        <details class="trace-payload sgtm-http-details" open>
          <summary>送信Request詳細 — Query／Body・${escapeHtml(valueVisibilitySummary())}</summary>
          <section class="trace-field-group"><h5>Query</h5>${renderTraceFieldTable(Object.keys(ingress.query).length ? flattenSgtmFields(ingress.query) : [], { emptyText: "Query parameterはありません。" })}</section>
          <section class="trace-field-group"><h5>Request Body</h5>${renderDownstreamBody(ingress.body, { bodyState: ingress.bodyState, method: ingress.request.method })}</section>
          <p class="trace-stage-description">Request Headerは現在記録していません。Bodyはブラウザで取得・解析できた値で、サーバー受信内容や元のバイト列の完全な記録ではありません。</p>
        </details>
      </div>
    </article>` : `<p class="trace-summary-empty">${escapeHtml(unavailableReason)} Assuranceの処理記録は下で確認できますが、入口HTTPの代わりには使いません。</p>`}
  </section>`;
}

function adobeIngressForOutput(transaction, options = {}) {
  const ingress = buildAdobeIngress(transaction, {
    browserLinks: state.browserTraceLinks,
    capturedRequests: state.capturedRequests
  });
  // Resolve original IDs first, then sanitize Query and Body in one context.
  return { ingress: sanitizeOutputValue(ingress, options), requestGroupId: ingress.requestGroupId };
}

function traceOutcomeModel(transaction, sanitizedEvents) {
  return {
    analyticsSummaries: buildAnalyticsHitSummaries(transaction, sanitizedEvents),
    targetSummary: buildTargetProcessingSummary(transaction, sanitizedEvents)
  };
}

function renderTraceOutcomeSummary(transaction, sanitizedEvents, model = null, sectionIndex = 0) {
  const { analyticsSummaries, targetSummary } = model || traceOutcomeModel(transaction, sanitizedEvents);
  return `
    <section class="detail-section trace-outcome-section">
      <div class="detail-section-heading">
        <div>
          <h3>出口 — Adobeサービスでの最終観測</h3>
          <p class="detail-section-description">宛先で最終的にどう見えたかを、Assuranceで取得できた最後の処理記録から整理します。Adobe内部の送信HTTP Request／Responseではありません。</p>
        </div>
        <span class="trace-data-source source-assurance">Assuranceの処理記録</span>
      </div>
      <div class="trace-outcome-list">
        ${analyticsSummaries.map((summary, index) =>
          renderAnalyticsHitSummary(summary, index, sectionIndex)
        ).join("")}
        ${targetSummary ? renderTargetProcessingSummary(targetSummary) : '<p class="trace-summary-empty target-unobserved">このJSONには、この取引のTarget処理記録がありません。Target未実行を示す記録もないため、実行の有無は判断できません。</p>'}
        ${analyticsSummaries.length === 0 && !targetSummary ? '<p class="trace-summary-empty">この取引には整理表示できる最終処理記録がありません。未送信・失敗を意味するものではなく、下流への実HTTPも未取得です。内部処理の個々の観測記録を確認してください。</p>' : ""}
      </div>
      <p class="trace-outcome-footnote">ここでの「最終」はAssurance内の最終観測点です。Analytics Workspace反映やTargetオファーの画面表示完了までを保証しません。</p>
    </section>
  `;
}

function renderSgtmFailureSummary(summary, { interactive = true, outboundRequests = [] } = {}) {
  if (!summary.items.length) return "";
  return `<section class="detail-section sgtm-failure-summary">
    <h3>失敗・確認が必要な処理</h3>
    <p class="detail-section-description">失敗したTagとHTTPの内訳です。HTTP 2xxでも、応答本文に部分失敗が記録される場合があります。</p>
    <div class="sgtm-failure-list">
      ${summary.items.map((item) => {
        const eventPosition = item.eventPosition;
        const tagTarget = Number.isInteger(eventPosition) && Number.isInteger(item.tagPosition)
          ? `sgtm-tag-${eventPosition}-${item.tagPosition}` : "";
        const outboundPositions = (item.outboundPositions || []).filter((position) => Number.isInteger(position) && position >= 0 && position < outboundRequests.length);
        const codes = [...new Set((item.responseErrors || []).map((error) => error.code).filter(Boolean))];
        const reason = String(item.reason || "失敗理由は記録されていません。");
        const shortReason = reason.length > 800 ? `${reason.slice(0, 800)}…` : reason;
        return `<article class="sgtm-failure-card">
          <div class="sgtm-failure-heading">
            <strong>${escapeHtml(item.kind === "tag" && item.tagPosition == null ? item.title : item.tagName || item.title || "失敗した処理")}</strong>
            <span class="trace-status-row">
              <span class="trace-status-chip error">${item.kind === "tag" ? "Tag実行失敗" : item.httpFailure ? "HTTP非2xx" : item.kind === "partial-failure" ? "API部分失敗" : "媒体期待status外"}</span>
              ${item.kind === "tag" && item.httpFailure ? '<span class="trace-status-chip error">HTTP非2xx</span>' : ""}
              ${item.expectedStatusMismatch && item.kind !== "expected-status" ? '<span class="trace-status-chip error">媒体期待status外</span>' : ""}
              ${item.kind !== "partial-failure" && (item.responseErrors || []).some((error) => error.kind === "partial-failure") ? '<span class="trace-status-chip error">API部分失敗</span>' : ""}
            </span>
          </div>
          <div class="sgtm-failure-meta">
            <span>イベント <strong>${escapeHtml(item.eventName || "通信共通／未特定")}</strong></span>
            ${item.tagStatus ? `<span>実行結果 <code>${escapeHtml(item.tagStatus)}</code></span>` : ""}
            <span>${item.statusCodes.length ? `対応HTTP ${escapeHtml(item.statusCodes.join(" / "))}${item.unknownStatusCount ? ` ／ status未取得 ${item.unknownStatusCount}件` : ""}` : item.outboundIds.length ? "対応HTTPのstatusは未取得" : "対応するHTTPは未観測／対応未確定"}</span>
          </div>
          ${codes.length ? `<p class="sgtm-failure-codes">${codes.map((code) => `<code>${escapeHtml(code)}</code>`).join(" ")}</p>` : ""}
          <p class="sgtm-failure-reason">${escapeHtml(shortReason)}</p>
          ${item.observation ? `<p class="sgtm-failure-observation">${escapeHtml(item.observation)}</p>` : ""}
          ${reason !== shortReason ? `<details class="trace-payload"><summary>エラー要約の続きを見る</summary><pre class="code-block">${escapeHtml(reason)}</pre></details>` : ""}
          ${(item.reasonPaths || []).length ? `<p class="sgtm-failure-path">取得箇所: ${item.reasonPaths.map((path) => `<code>${escapeHtml(path)}</code>`).join(" · ")}</p>` : ""}
          ${interactive ? `<div class="sgtm-failure-actions">
            ${tagTarget ? `<button class="button button-ghost button-compact" type="button" data-sgtm-failure-target="${tagTarget}">Tag実行の行を見る ↓</button>` : ""}
            ${outboundPositions.map((position) => `<button class="button button-ghost button-compact" type="button" data-sgtm-failure-target="sgtm-outbound-${position}" data-sgtm-failure-response="true">HTTP応答を見る${outboundPositions.length > 1 ? ` (${position + 1})` : ""} ↓</button>`).join("")}
          </div>` : ""}
        </article>`;
      }).join("")}
    </div>
  </section>`;
}

function renderSgtmSuppressionSummary(summary, { interactive = true } = {}) {
  if (!summary.count) return "";
  return `<section class="sgtm-suppression-summary">
    <h3>送信抑止の記録 <span>${summary.count}</span></h3>
    <p class="detail-section-description">Tag実行成功でも、送信先設定によりイベントが拒否された記録です。HTTP送信後のエラーやTag実行失敗とは別に表示します。</p>
    <div class="sgtm-suppression-list">${summary.items.map((item) => `<article class="sgtm-suppression-card">
      <header><strong>${escapeHtml(item.tagName)}</strong><span class="trace-status-row">
        <span class="trace-status-chip ${item.tagSuccess ? "processed" : item.tagFailed ? "error" : "disabled"}">${item.tagSuccess ? "Tag実行成功" : item.tagFailed ? "Tag実行失敗" : "Tag状態不明"}</span>
        <span class="trace-status-chip dropped">送信抑止</span></span></header>
      <p class="sgtm-suppression-event">イベント: <strong>${escapeHtml(item.eventName)}</strong></p>
      <p>送信先設定によりイベントが拒否されました。具体的な拒否条件は、このログには記録されていません。</p>
      ${item.reasons.map((reason) => `<blockquote>${escapeHtml(reason.reason)}</blockquote><p class="sgtm-suppression-path">取得箇所: ${reason.evidencePaths.map((path) => `<code>${escapeHtml(path)}</code>`).join(" · ")}</p>`).join("")}
      ${interactive ? `<button class="button button-ghost button-compact" type="button" data-sgtm-failure-target="sgtm-tag-${item.eventPosition}-${item.tagPosition}">Tag実行の行を見る ↑</button>` : ""}
    </article>`).join("")}</div>
    ${summary.omittedCount > 0 ? `<p>ほか${summary.omittedCount}件は表示を省略しています。JSON内のタグ診断記録を確認してください。</p>` : ""}
    <p class="trace-outcome-footnote">${summary.outboundCount === 0 ? "この取引の出口HTTPは0件です。" : `同じ取引には別途${summary.outboundCount}件の出口HTTPがあります。取引全体を未送信とは判定しません。`} HTTPがないだけの取引を送信抑止とは判定せず、明示的な拒否ログがあるタグだけを表示します。</p>
  </section>`;
}

function renderSgtmHttpRefs(refs, outbounds, prefix = "") {
  return (refs || []).map(({ index, candidate }) => {
    const request = outbounds[index]?.request || {};
    let endpoint = "";
    try {
      const url = new URL(request.url);
      endpoint = url.host + url.pathname;
    } catch { /* Method and HTTP number still identify the captured row. */ }
    const label = escapeHtml(`${candidate ? "候補 " : ""}HTTP #${index + 1} · ${request.method || ""} ${endpoint}`.trim());
    return prefix
      ? `<a class="sgtm-http-ref" href="#${prefix}outbound-${index}">${label}</a>`
      : `<button class="sgtm-http-ref text-link" type="button" data-sgtm-failure-target="sgtm-outbound-${index}">${label}</button>`;
  }).join("");
}

function sgtmOccurrenceLabel(outbound) {
  const origin = outbound.firingOrigin;
  return origin?.kind === "event" && Number.isInteger(origin.eventPosition)
    ? `（論理イベント ${origin.eventPosition + 1}）` : "";
}

function renderSgtmTagTable(tags = [], eventPosition = 0, links, outbounds = [], prefix = "") {
  if (!tags.length) {
    return '<p class="trace-summary-empty">実行結果を持つTagはありません。</p>';
  }
  return `
    <div class="trace-field-table-wrap">
      <table class="trace-field-table sgtm-tag-table">
        <thead><tr><th>Tag</th><th>Type</th><th>Template</th><th>実行結果</th><th>送信リクエスト</th></tr></thead>
        <tbody>
          ${[...tags.entries()].sort(([,left], [,right]) => Number(right.success === false) - Number(left.success === false)).map(([tagPosition, tag]) => `
            <tr id="${prefix || "sgtm-"}tag-${eventPosition}-${tagPosition}" tabindex="-1" class="${tag.success === false ? "sgtm-tag-failed" : ""}">
              <th scope="row">${escapeHtml(tag.name || tag.displayName || "—")}</th>
              <td>${escapeHtml(tag.type || "—")}</td>
              <td><code>${escapeHtml(tag.publicId || "—")}</code></td>
              <td><span class="trace-status-chip ${tag.success === false ? "error" : tag.success === true ? "processed" : "disabled"}">${escapeHtml(tag.label || (tag.success === false ? "Tag実行失敗" : tag.success === true ? "Tag実行成功" : "状態不明"))}</span><small class="sgtm-tag-raw-status">${escapeHtml(tag.execute || tag.status || "—")}</small>
                ${tag.destinationRejected === true ? '<span class="trace-status-chip dropped sgtm-tag-suppressed">送信抑止</span><small class="sgtm-tag-raw-status">送信先設定による拒否ログあり。出口の理由を確認してください。</small>' : ""}
              </td>
              <td>${links?.byTag.has(tagPosition)
                ? renderSgtmHttpRefs(links.byTag.get(tagPosition), outbounds, prefix)
                : "この実行に対応付けたHTTPなし"}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderSgtmEventProcessing(event, index, total, inboundRequest, links, outbounds) {
  const payload = event.payload || {};
  const client = payload.client || {};
  const eventData = payload.eventData || {};
  const transformations = Array.isArray(payload.transformations)
    ? payload.transformations
    : [];
  const tags = Array.isArray(payload.tags) ? payload.tags : [];
  const mapping = buildSgtmClientMapping({ inboundRequest, eventData });
  const clientParameters = client.parameterNames ||
    client.configuredParamNames ||
    client.configuredParameters ||
    client.params || [];
  return `
    <section class="sgtm-event-chain">
      <header class="sgtm-event-chain-header">
        <div>
          <span>論理イベント ${index + 1}${total > 1 ? ` / ${total}` : ""}</span>
          <h4>${escapeHtml(event.eventName || event.name || "event")}</h4>
        </div>
        <div class="trace-status-row">
          <span class="trace-status-chip ${client.claimed ? "sgtm" : "disabled"}">${clientClaimLabel(client.claimed)}</span>
          <span class="trace-status-chip disabled">Tag ${tags.length}</span>
          <span class="trace-status-chip disabled">対応する出口HTTP ${links.confirmed.length}本</span>
        </div>
      </header>
      <div class="trace-observation-list">
        <article class="trace-observation service-sgtm">
          <div class="trace-observation-marker" aria-hidden="true"></div>
          <div class="trace-observation-content">
            <header><span class="trace-stage-label">Client変換</span><span class="trace-service service-sgtm">${escapeHtml(client.name || "Client")}</span></header>
            <strong>${escapeHtml(client.type || "Client")}${client.claimed ? " — claimed" : ""}</strong>
            <p class="trace-stage-description">この論理イベントについて、Clientが受信parameterをEvent Data objectへ変換した結果です。</p>
            ${clientParameters.length > 0
              ? `<span class="trace-observation-meta">設定parameter: ${escapeHtml(clientParameters.map((item) => typeof item === "string" ? item : item.name || item.key || "").filter(Boolean).join(", "))}</span>`
              : ""}
            <div class="sgtm-client-mapping">
              <h5>観測できたGA4 wire parameter → Event Data対応</h5>
              ${renderSgtmClientMappingTable(mapping)}
            </div>
            <details class="trace-payload">
              <summary>生成されたEvent Data全体 — ${escapeHtml(valueVisibilitySummary())}</summary>
              <pre class="code-block">${escapeHtml(formatJsonForDisplay(eventData))}</pre>
            </details>
          </div>
        </article>
        ${transformations.map((transformation) => `
          <article class="trace-observation service-sgtm">
            <div class="trace-observation-marker" aria-hidden="true"></div>
            <div class="trace-observation-content">
              <header><span class="trace-stage-label">Transformation</span><span class="trace-service service-sgtm">sGTM</span></header>
              <strong>${escapeHtml(transformation.name || transformation.type || "Transformation")}</strong>
              <p class="trace-stage-description">Client生成後、Tagへ公開されるEvent Dataに対して追加・変更・削除された項目です。</p>
              ${renderSgtmTransformationDiff(transformation)}
              <details class="trace-payload">
                <summary>Transformation前後のEvent Data — ${escapeHtml(valueVisibilitySummary())}</summary>
                <pre class="code-block">${escapeHtml(formatJsonForDisplay({ before: transformation.originalEventData, after: transformation.eventData }))}</pre>
              </details>
            </div>
          </article>
        `).join("")}
        <article class="trace-observation service-sgtm">
          <div class="trace-observation-marker" aria-hidden="true"></div>
          <div class="trace-observation-content">
            <header><span class="trace-stage-label">Tag実行</span><span class="trace-service service-sgtm">sGTM</span></header>
            <strong>Tag execution results</strong>
            <p class="trace-stage-description">この論理イベントでのTag実行結果です。後続HTTPのstatusとは別の観測です。</p>
            ${renderSgtmTagTable(tags, index, links, outbounds)}
            ${links.unassigned.length ? `<p>タグ実行を特定できないHTTP：${renderSgtmHttpRefs(links.unassigned, outbounds)}</p>` : ""}
          </div>
        </article>
      </div>
    </section>
  `;
}

function renderSgtmTraceDetail(transaction) {
  const source = traceSourceFor(transaction.sourceId);
  const rawEvents = sgtmEventsForTransaction(transaction, state.traceEvents);
  const rawPrimaryEventIndex = Math.max(0, rawEvents.findIndex((event) =>
    event.id === transaction.primaryEventId
  ));
  const displayed = sgtmTraceForOutput(transaction, rawEvents);
  const { transaction: displayedTransaction, events } = displayed;
  const primaryEvent = events[rawPrimaryEventIndex] || events[0] || {};
  const primaryPayload = primaryEvent.payload || {};
  const inboundRequest = displayedTransaction.inboundRequest ||
    primaryPayload.inboundRequest || {};
  const inboundResponse = displayedTransaction.inboundResponse ||
    primaryPayload.inboundResponse || {};
  const outboundRequests = Array.isArray(displayedTransaction.outboundRequests)
    ? displayedTransaction.outboundRequests
    : Array.isArray(primaryPayload.outboundRequests)
      ? primaryPayload.outboundRequests
      : [];
  const browserLink = browserTraceLinkForTransaction(transaction.id);
  const browserDiagnostic = browserTraceDiagnosticForTransaction(
    transaction.id
  );
  const fileName = String(sanitizeOutputValue(
    source?.fileName || "sGTM Preview JSON"
  ));
  const eventNames = events.map((event) =>
    event.eventName || event.name || "event"
  );
  const clientNames = displayedTransaction.clientNames || [
    displayedTransaction.clientName
  ].filter(Boolean);
  const requestQuery = inboundRequest.query || {};
  const requestBody = inboundRequest.parsedBody ?? inboundRequest.body ?? null;
  const responseBody = inboundResponse.parsedBody ?? inboundResponse.body ?? null;
  const traceEventsById = new Map(events.map((event) => [event.id, event]));
  const firingLinks = sgtmFiringLinksByEvent(events, outboundRequests);
  const failures = sgtmFailureSummaryForOutput(transaction, rawEvents, displayed);
  const suppressions = sgtmSuppressionSummaryForOutput(transaction, rawEvents, displayed);

  elements.traceDetail.innerHTML = `
    <header class="detail-header">
      <div class="detail-kicker">
        <span class="detail-platform platform-gtm">sGTM Preview</span>
        <span class="detail-time">${escapeHtml(formatTime(transaction.timestamp))}</span>
      </div>
      <h2 class="detail-title">sGTM Request → ${escapeHtml(traceServiceLabels(transaction).join(" + "))}</h2>
      <p class="detail-subtitle">${escapeHtml(fileName)} · ${escapeHtml(transaction.requestKey)} · ${events.length} logical event${events.length === 1 ? "" : "s"}: ${escapeHtml(eventNames.join(" / ") || "—")}</p>
      <div class="trace-status-row">${traceStatusChips(transaction)}</div>
    </header>

    ${renderSgtmFailureSummary(failures, { outboundRequests })}

    <div class="detail-metrics">
      <div class="detail-metric"><span>入口Request</span><strong>${transaction.inboundMissing ? "未取得" : "1"}</strong></div>
      <div class="detail-metric"><span>論理イベント</span><strong>${events.length}</strong></div>
      <div class="detail-metric"><span>Client</span><strong class="scope-value">${escapeHtml(clientNames.join(", ") || "—")}</strong></div>
      <div class="detail-metric"><span>Tag成功／失敗</span><strong>${transaction.tagSuccessCount || 0} / ${transaction.tagFailureCount || 0}</strong></div>
      <div class="detail-metric"><span>物理Outbound</span><strong>${outboundRequests.length}</strong></div>
      <div class="detail-metric"><span>発火元イベント未特定のHTTP</span><strong>${outboundRequests.length - firingLinks.reduce((count, links) => count + links.confirmed.length, 0)}</strong></div>
      <div class="detail-metric"><span>HTTP 2xx／非2xx</span><strong>${transaction.httpSuccessCount || 0} / ${transaction.httpFailureCount || 0}</strong></div>
    </div>

    <section class="detail-section sgtm-inbound-section">
      <div class="detail-section-heading">
        <div>
          <h3>入口 — ブラウザ等 → sGTM</h3>
          <p class="detail-section-description">${events.length ? "同じ入口Requestに対応する論理イベントと出口HTTPを表示します。" : "論理イベントの記録がないため、Clientの処理とTagの実行結果は未特定です。"}</p>
        </div>
        ${browserLink
          ? '<span class="confidence-chip confidence-high">ブラウザRequestと高確度リンク</span>'
          : `<span class="confidence-chip confidence-medium">${escapeHtml(browserDiagnostic?.label || "ブラウザRequest未リンク")}</span>`}
      </div>
      <article class="trace-observation service-edge sgtm-inbound-card">
        <div class="trace-observation-marker" aria-hidden="true"></div>
        <div class="trace-observation-content">
          <header><span class="trace-stage-label">sGTM受信</span><span class="trace-service service-edge">Server Container</span><span class="trace-data-source source-http">実HTTP・sGTM Preview観測</span></header>
          <strong>${escapeHtml(inboundRequest.method || "メソッド未取得")} ${escapeHtml(inboundRequest.url || "—")}</strong>
          <p class="trace-stage-description">${transaction.inboundMissing ? "入口Requestの記録を取得できません。" : "sGTM Previewに記録された受信Requestです。"}</p>
          ${browserLink
            ? `<p class="detail-section-description">${escapeHtml(browserLink.evidence?.[0]?.detail || "ブラウザRequestとsGTM受信Requestが一致しました。")} 比較値そのものはrelationへ保存しません。</p>
              <button class="button button-ghost" data-open-trace-request="${escapeHtml(browserLink.requestGroupId)}" type="button">ブラウザ側の物理HTTP Requestを見る →</button>`
            : `<p class="detail-section-description">${escapeHtml(browserDiagnostic?.detail || "method、Host補完後URLと、必要な場合はbodyまで一意に一致したときだけリンクします。")}</p>`}
          <details class="trace-payload sgtm-http-details" open>
            <summary>受信Request詳細 — Query／Header／Body・${escapeHtml(valueVisibilitySummary())}</summary>
            <div class="trace-field-groups">
              <section class="trace-field-group"><h5>Query</h5>${renderTraceFieldTable(Object.keys(requestQuery).length ? flattenSgtmFields(requestQuery) : [], { emptyText: "Query parameterはありません。" })}</section>
              <section class="trace-field-group"><h5>Headers</h5>${renderTraceFieldTable(flattenSgtmFields(inboundRequest.headers || {}), { emptyText: "Request headerはありません。" })}</section>
            </div>
            <section class="trace-field-group"><h5>Request Body</h5>${renderDownstreamBody(requestBody, { bodyState: inboundRequest.bodyState, method: inboundRequest.method })}</section>
          </details>
          <details class="trace-payload sgtm-http-details">
            <summary>sGTM Response詳細 — status／Header／Body・${escapeHtml(valueVisibilitySummary())}</summary>
            ${renderTraceFieldTable(flattenSgtmFields(inboundResponse.headers || {}), { emptyText: "Response headerはありません。" })}
            <p class="trace-stage-description">HTTP ${escapeHtml(inboundResponse.statusCode ?? "未取得")}</p>
            <section class="trace-field-group"><h5>Response Body</h5>${renderDownstreamBody(responseBody, { bodyState: inboundResponse.bodyState, kind: "Response" })}</section>
          </details>
        </div>
      </article>
    </section>

    <section class="detail-section">
      <h3>sGTM内の論理イベント処理</h3>
      <p class="detail-section-description">${events.length ? "同じ入口Requestから複数イベントが生成された場合も、Client変換・Transformation・Tag実行をイベント別に分けます。" : "論理イベント未記録。HTTPの記録だけを表示します。"}</p>
      <div class="sgtm-event-chain-list">
        ${events.map((event, index) =>
          renderSgtmEventProcessing(event, index, events.length, inboundRequest, firingLinks[index], outboundRequests)
        ).join("")}
      </div>
    </section>

    <section class="detail-section trace-outcome-section sgtm-outcome-section">
      <div class="detail-section-heading">
        <div>
          <h3>出口 — sGTM → 各媒体</h3>
          <p class="detail-section-description">出口のHTTPを1本ずつ表示します。タグ表のHTTP番号は、この一覧の番号です。同じバッチ通信がプレビュー内の複数箇所に記録されていても、本数は増えません。</p>
        </div>
      </div>
      <div class="trace-outcome-list">
        ${renderSgtmSuppressionSummary(suppressions)}
        ${outboundRequests.length > 0
          ? outboundRequests.map((outbound, index) =>
              renderSgtmOutboundSummary(
                outbound,
                index,
                outboundRequests.length,
                traceEventsById, events
              )
            ).join("")
          : '<p class="trace-summary-empty">このRequest groupではoutbound HTTP Requestが観測されていません。Tag設定から疑似hitは生成しません。</p>'}
      </div>
    </section>

    <section class="detail-section trace-provenance">
      <h3>この表示が証明する範囲</h3>
      <p>Tag Assistant Previewが記録したsGTMの実行観測です。outbound Request／Responseは実際に観測されたHTTPですが、2xxやTag成功だけで媒体管理画面への登録、コンバージョン計上、広告帰属までは保証しません。Google組み込みClient／Tagの非公開ソースコードも含みません。</p>
      <details class="trace-payload">
        <summary>正規化済みRequest group JSON — 元exportのcontainer／macro／credential metadataは保持しません</summary>
        <pre class="code-block">${escapeHtml(formatJsonForDisplay({ transaction: displayedTransaction, events }))}</pre>
      </details>
    </section>
  `;
  for (const button of elements.traceDetail.querySelectorAll("[data-sgtm-failure-target]")) {
    button.addEventListener("click", () => {
      const target = elements.traceDetail.querySelector(`#${CSS.escape(button.dataset.sgtmFailureTarget)}`);
      if (!target) return;
      if (button.dataset.sgtmFailureResponse) {
        const response = target.querySelector("[data-sgtm-response]");
        if (response) response.open = true;
      }
      target.scrollIntoView({ block: "center", behavior: "smooth" });
      target.focus({ preventScroll: true });
    });
  }

  elements.traceDetail.querySelector("[data-open-trace-request]")
    ?.addEventListener("click", (clickEvent) => {
      revealRequestGroup(clickEvent.currentTarget.dataset.openTraceRequest);
    });
  mountDetailNavigation(elements.traceDetail, transaction.id);
  renderedTraceTransactionId = transaction.id;
}

function renderTraceObservation(event, { sanitized = false } = {}) {
  const displayedPayload = sanitized
    ? traceObservationPayload(event)
    : sanitizeOutputValue(traceObservationPayload(event));
  return `
    <article class="trace-observation service-${escapeHtml(cssToken(event.service))}">
      <div class="trace-observation-marker" aria-hidden="true"></div>
      <div class="trace-observation-content">
        <header>
          <span class="trace-stage-label">${escapeHtml(event.stageLabel)}</span>
          <span class="trace-service service-${escapeHtml(cssToken(event.service))}">${escapeHtml(
            event.service === "analytics"
              ? "Adobe Analytics"
              : event.service === "target"
                ? "Adobe Target"
                : event.service === "aep"
                  ? "Adobe Experience Platform"
                : event.service === "edge"
                  ? "AEP Edge"
                  : "Client"
          )}</span>
          <time>${escapeHtml(formatTime(event.timestamp))}</time>
        </header>
        <strong>${escapeHtml(event.name)}</strong>
        <p class="trace-stage-description">${escapeHtml(event.stageDescription || "Assuranceに記録された処理eventです。")}</p>
        ${event.analyticsEvidence?.length > 0 ? `<details class="trace-payload analytics-response-evidence" open>
          <summary>AA応答内の処理記録（${event.analyticsEvidence.length}件・独立event数には含めません）</summary>
          ${event.analyticsEvidence.map((evidence) => `<div class="analytics-evidence-record"><strong>${escapeHtml(evidence.name)}</strong><span class="trace-observation-meta">取得箇所: ${escapeHtml(evidence.evidencePath || "AA応答内trace")}</span></div>`).join("")}
        </details>` : ""}
        ${event.reportSuites.length > 0
          ? `<span class="trace-observation-meta">Report Suite: ${escapeHtml(event.reportSuites.join(", "))}</span>`
          : ""}
        ${event.datasetIds?.length > 0
          ? `<span class="trace-observation-meta">AEP Dataset: ${escapeHtml(event.datasetIds.join(", "))}</span>`
          : ""}
        ${event.flowIds?.length > 0
          ? `<span class="trace-observation-meta">Flow: ${escapeHtml(event.flowIds.join(", "))}</span>`
          : ""}
        ${event.schemaRefs?.length > 0
          ? `<span class="trace-observation-meta">Schema: ${escapeHtml(event.schemaRefs.join(", "))}</span>`
          : ""}
        ${event.targetResponse
          ? `<span class="trace-observation-meta">Target ${escapeHtml(event.targetResponse.interactionKind)} · decision payload ${event.targetResponse.handlePayloadCount} · A4T data ${event.targetResponse.a4tDataCount} · exchange records ${event.targetResponse.exchangeDataCount} · errors ${event.targetResponse.errorCount}</span>`
          : ""}
        <details class="trace-payload">
          <summary>Adobe生payload（調査用・入れ子JSONは表示時整形） — ${escapeHtml(valueVisibilitySummary())}</summary>
          <pre class="code-block">${escapeHtml(formatJsonForDisplay(displayedPayload))}</pre>
        </details>
      </div>
    </article>
  `;
}

function renderTraceDetail() {
  const transaction = filteredTraceTransactions().find((item) =>
    item.id === state.selectedTraceTransactionId
  );
  const transactionChanged = Boolean(
    transaction && transaction.id !== renderedTraceTransactionId
  );
  elements.traceDetailEmpty.classList.toggle("hidden", Boolean(transaction));
  elements.traceDetail.classList.toggle("hidden", !transaction);
  if (!transaction) {
    elements.traceDetail.innerHTML = "";
    renderedTraceTransactionId = null;
    return;
  }

  const view = rememberDetailView(elements.traceDetail, transaction.id);
  if (transaction.kind === "sgtm-preview") {
    renderSgtmTraceDetail(transaction);
    restoreDetailView(elements.traceDetail, view);
    return;
  }

  const source = traceSourceFor(transaction.sourceId);
  const events = traceEventsForTransaction(transaction, state.traceEvents);
  const displayedEvents = sanitizeOutputValue(events);
  const { ingress, requestGroupId } = adobeIngressForOutput(transaction);
  // Live HTTP updates and mask toggles may redraw the same immutable trace.
  // Don't move the analyst back to the last stage while reading a mapping.
  const selectedStages = transactionChanged ? new Map() : new Map(
    Array.from(elements.traceDetail.querySelectorAll(".aa-stage-choice:checked"), (input) => [input.name, input.value])
  );
  const services = traceServiceLabels(transaction);
  const traceTitle = services.length === 1 && services[0] === "Edge処理"
    ? "AEP Edge処理"
    : `AEP Edge → ${services.join(" + ")}`;
  const fileName = String(sanitizeOutputValue(source?.fileName || "Assurance JSON"));

  elements.traceDetail.innerHTML = `
    <header class="detail-header">
      <div class="detail-kicker">
        <span class="detail-platform platform-adobe_web_sdk">外部トレース観測</span>
        <span class="detail-time">${escapeHtml(formatTime(transaction.timestamp))}</span>
      </div>
      <h2 class="detail-title">${escapeHtml(traceTitle)}</h2>
      <p class="detail-subtitle">${escapeHtml(fileName)} · ${escapeHtml(transaction.requestKey)}</p>
      <div class="trace-status-row">${traceStatusChips(transaction)}</div>
    </header>

    <div class="detail-metrics">
      <div class="detail-metric">
        <span>Assurance events</span>
        <strong>${events.length}</strong>
      </div>
      <div class="detail-metric">
        <span>Report Suite</span>
        <strong class="scope-value">${escapeHtml(sanitizeOutputValue(transaction.reportSuites).join(", ") || "—")}</strong>
      </div>
      <div class="detail-metric">
        <span>Datastream</span>
        <strong class="identifier-value">${escapeHtml(sanitizeOutputValue(transaction.datastreamIds).join(", ") || "—")}</strong>
      </div>
      <div class="detail-metric">
        <span>AEP Dataset</span>
        <strong class="identifier-value">${escapeHtml(sanitizeOutputValue(transaction.datasetIds).join(", ") || "—")}</strong>
      </div>
      <div class="detail-metric">
        <span>Flow</span>
        <strong class="identifier-value">${escapeHtml(sanitizeOutputValue(transaction.flowIds).join(", ") || "—")}</strong>
      </div>
    </div>

    ${renderAdobeIngress(ingress, { requestGroupId })}

    <section class="detail-section adobe-processing-section">
      <div class="detail-section-heading">
        <h3>内部処理 — AEP Edgeの処理チェーン</h3>
        <span class="trace-data-source source-assurance">Assuranceの処理記録</span>
      </div>
      <p class="detail-section-description">論理的な処理記録を概念上の順に並べています。Adobe内部の物理HTTPではありません。各eventの時刻はAssuranceへ到着した順序と前後する場合があります。</p>
      <div class="trace-observation-list">
        ${displayedEvents.map((event) =>
          renderTraceObservation(event, { sanitized: true })
        ).join("")}
      </div>
    </section>

    ${renderTraceOutcomeSummary(transaction, displayedEvents)}

    <section class="detail-section trace-provenance">
      <h3>この表示が証明する範囲</h3>
      <p>入口はリンク済みブラウザHTTPの観測、内部処理・出口はAdobe公式Assuranceが記録した論理処理です。AAはmapping・hit・post-processed data、Targetはdecisioning trace、AEP DatasetはDatastreamの転送先設定とstreaming validationのXDM観測を示します。Adobe内部の物理HTTPを直接取得したものではなく、Data Lakeへの永続化やCJA Connection・Data Viewでの利用可能性は別途確認が必要です。</p>
    </section>
  `;

  for (const input of elements.traceDetail.querySelectorAll(".aa-stage-choice")) {
    if (selectedStages.get(input.name) === input.value) input.checked = true;
  }
  elements.traceDetail.querySelector("[data-open-trace-request]")
    ?.addEventListener("click", (event) => {
      revealRequestGroup(event.currentTarget.dataset.openTraceRequest);
    });
  mountDetailNavigation(elements.traceDetail, transaction.id);
  renderedTraceTransactionId = transaction.id;
  restoreDetailView(elements.traceDetail, view);
}

function renderTraces() {
  if (state.activeTab !== "traces") return;
  renderTraceSources();
  const transactions = filteredTraceTransactions();
  elements.emptyTraces.classList.toggle("hidden", transactions.length > 0);
  if (!transactions.length) {
    const filtered = state.traceTransactions.length > 0;
    elements.emptyTraces.querySelector("h2").textContent = filtered
      ? "検索に一致する取引はありません" : "Downstream traceはまだありません";
    elements.emptyTraces.querySelector("p").textContent = filtered
      ? `読み込み済みの${state.traceTransactions.length}件を表示するには検索欄を空にしてください。`
      : "Assurance JSONまたはsGTM PreviewのTag Assistant JSONを読み込んでください。";
  }
  const linked = new Set(state.browserTraceLinks.map(link => link.transactionId));
  const diagnostics = new Map(state.browserTraceDiagnostics.map(item => [item.transactionId, item.label]));
  let eventsById;
  const renderRow = (transaction) => {
    const source = traceSourceFor(transaction.sourceId);
    const selected = transaction.id === state.selectedTraceTransactionId;
    const browserLink = browserTraceLinkForTransaction(transaction.id);
    const isSgtm = transaction.kind === "sgtm-preview";
    const browserDiagnostic = isSgtm
      ? browserTraceDiagnosticForTransaction(transaction.id)
      : null;
    const fileName = String(sanitizeOutputValue(
      source?.fileName || (isSgtm ? "sGTM Preview JSON" : "Assurance JSON")
    ));
    const sgtmEventCount = transaction.eventCount ||
      transaction.eventIds?.length || 0;
    let sgtmEventLabel = "";
    if (isSgtm) {
      eventsById ??= new Map(state.traceEvents.map(event => [event.id, event]));
      const events = transaction.eventIds.map(id => eventsById.get(id)).filter(Boolean);
      sgtmEventLabel = sanitizeOutputValue(transaction.eventName || "event", {
        relatedBody: { transaction, events }
      });
    }
    const sgtmMoreLabel = sgtmEventCount > 1
      ? ` +${sgtmEventCount - 1}`
      : "";
    const serviceLabel = traceServiceLabels(transaction).join(" + ");
    return `
      <button class="trace-row ${selected ? "selected" : ""}" data-trace-transaction-id="${escapeHtml(transaction.id)}" type="button">
        <span class="event-time">${escapeHtml(formatTime(transaction.timestamp))}</span>
        <span class="trace-row-main">
          <span class="trace-row-title">
            <span class="event-platform ${isSgtm ? "platform-gtm" : "platform-adobe_web_sdk"}">${isSgtm ? "sGTM" : "AEP Edge"}</span>
            <strong>${escapeHtml(isSgtm
              ? `${sgtmEventLabel}${sgtmMoreLabel} → ${serviceLabel}`
              : serviceLabel)}</strong>
            <code>${escapeHtml(transaction.requestKey)}</code>
          </span>
          <span class="trace-row-meta">
            <span title="${escapeHtml(fileName)}">${escapeHtml(fileName)}</span>
            ${traceStatusChips(transaction)}
            ${browserLink
              ? '<span class="relation-badge">↔ Request</span>'
              : browserDiagnostic
                ? `<span class="trace-status-chip disabled">${escapeHtml(browserDiagnostic.label)}</span>`
                : ""}
          </span>
        </span>
        <span class="trace-event-count">${isSgtm
          ? `${sgtmEventCount} event${sgtmEventCount === 1 ? "" : "s"} · ${transaction.outboundCount || 0} outbound`
          : `${transaction.eventIds.length} events`}</span>
      </button>
    `;
  };
  patchRows(elements.traceList, add => {
    for (const tx of transactions) {
      add(tx.id, [tx, state.selectedTraceTransactionId === tx.id, linked.has(tx.id), diagnostics.get(tx.id)],
        () => renderRow(tx));
    }
  });
  renderTraceDetail();
}

function renderQueryParameters(query) {
  const displayed = sanitizeOutputValue(query);
  const entries = Object.entries(displayed || {});
  if (entries.length === 0) {
    return '<p class="muted">Query parameterはありません。</p>';
  }
  return `
    <dl class="request-parameters">
      ${entries.map(([key, value]) => `
        <div>
          <dt><code>${escapeHtml(key)}</code></dt>
          <dd><code>${escapeHtml(
            typeof value === "string"
              ? value
              : JSON.stringify(value, null, 2)
          )}</code></dd>
        </div>
      `).join("")}
    </dl>
  `;
}

function formatByteSize(value) {
  const bytes = Math.max(0, Number(value) || 0);
  if (!bytes) {
    return "—";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function responseMaskContext(group) {
  return { relatedUrl: group?.request?.url, relatedBody: group?.rawBody };
}

function displayedResponseHeaderValue(name, value, group) {
  const resolved = resolveResponseHeaderValue(name, value, {
    maskPersonalData: state.maskPersonalData,
    maskSecrets: state.maskSecrets
  });
  if (resolved.handled) {
    return resolved.value;
  }
  const keyedValue = Object.create(null);
  keyedValue[String(name || "header")] = resolved.value;
  const displayed = sanitizeOutputValue(keyedValue, responseMaskContext(group));
  return String(displayed?.[String(name || "header")] ?? "");
}

function renderResponseHeaders(response, group) {
  const headers = Array.isArray(response?.headers)
    ? response.headers
    : [];
  if (headers.length === 0) {
    return '<p class="muted">Response headerは取得できませんでした。</p>';
  }
  return `
    <dl class="request-parameters response-headers">
      ${headers.map((header) => `
        <div>
          <dt><code>${escapeHtml(header.name)}</code></dt>
          <dd><code>${escapeHtml(
            displayedResponseHeaderValue(header.name, header.value, group)
          )}</code></dd>
        </div>
      `).join("")}
    </dl>
  `;
}

function responseForOutput(response, group) {
  if (!response) {
    return null;
  }
  return {
    ...response,
    headers: (response.headers || []).map((header) => ({
      name: String(header.name || ""),
      value: displayedResponseHeaderValue(header.name, header.value, group)
    })),
    body: typeof response.body === "string"
      ? sanitizeOutputValue(response.body, {
          ...responseMaskContext(group),
          exportMode: state.maskPersonalData || state.maskSecrets
        })
      : null,
    error: response.error
      ? String(sanitizeOutputValue(response.error))
      : ""
  };
}

function displayedResponseBody(response, group) {
  const body = response?.body;
  if (typeof body !== "string") {
    return null;
  }
  const trimmed = body.trim();
  if (
    /(?:^|[+/])json$/i.test(response.mimeType || "") ||
    /^[\[{]/.test(trimmed)
  ) {
    const json = inspectJsonBody(body);
    // Keep the source of duplicate keys and oversized numbers intact.
    if (json && !json.incomplete) return JSON.stringify(sanitizeOutputValue(json.body, responseMaskContext(group)), null, 2);
  }
  return String(sanitizeOutputValue(body, responseMaskContext(group)));
}

function renderResponseBody(response, group) {
  const availability = response?.availability || "unavailable";
  if (availability === "pending") {
    return '<p class="muted">通信履歴では受信途中の可能性があります。Response本文の有無はまだ判断できません。</p>';
  }
  if (availability === "loading" || availability === "not-loaded") {
    return '<p class="muted response-loading">Response bodyを取得しています…</p>';
  }
  if (availability === "empty") {
    return '<p class="muted">Response bodyはありません。</p>';
  }
  if (availability === "not-text") {
    return '<p class="muted">画像・フォントなどの非テキストResponseです。本文プレビューは保持していません。</p>';
  }
  if (availability === "encoded") {
    return '<p class="muted">base64等でエンコードされたResponseです。本文プレビューは保持していません。</p>';
  }
  if (availability === "error") {
    return `<p class="muted">Response bodyを取得できませんでした。${response.error
      ? ` ${escapeHtml(String(sanitizeOutputValue(response.error)))}`
      : ""}</p>`;
  }
  if (availability !== "available") {
    return '<p class="muted">Response bodyはChromeから取得できませんでした。</p>';
  }
  const body = displayedResponseBody(response, group);
  return `
    ${response.networkError
      ? `<p class="response-preview-note">通信エラーのため全文かどうかは不明です。取得できた先頭 ${response.capturedChars.toLocaleString()} 文字を表示します。</p>`
      : response.partialHarBody
      ? `<p class="response-preview-note">通信履歴では受信途中の可能性があります。取得できた先頭 ${response.capturedChars.toLocaleString()} 文字を表示します。</p>`
      : response.possiblePartial
      ? `<p class="response-preview-note">記録サイズより短い本文です。取得できた先頭 ${response.capturedChars.toLocaleString()} 文字を表示します。全文はNetworkで確認してください。</p>`
      : response.truncated
      ? `<p class="response-preview-note">先頭 ${response.capturedChars.toLocaleString()} 文字を表示しています（全 ${response.originalChars.toLocaleString()} 文字）。全文はChrome DevToolsのNetworkで確認してください。</p>`
      : ""}
    <pre class="code-block response-body-block">${escapeHtml(body || "")}</pre>
  `;
}

function requestFieldValue(value) {
  return typeof value === "string" ? value : formatJsonForDisplay(value);
}

function renderRequestFieldRows(rows, { showSource = false } = {}) {
  return `<dl class="request-parameters request-field-table">
    ${rows.map((row) => `<div>
      <dt><code>${escapeHtml(row.label || row.path)}</code>
        ${row.label && row.label !== row.path
          ? `<small>${escapeHtml(row.path)}</small>` : ""}
        ${showSource ? `<span class="request-field-source">${escapeHtml(row.source)}</span>` : ""}
      </dt>
      <dd><code>${escapeHtml(requestFieldValue(row.value))}</code></dd>
    </div>`).join("")}
  </dl>`;
}

function renderFieldGroups(organized, { description, emptyMessage, limitMessage }) {
  if (!organized.groups.length) return `<p class="muted">${escapeHtml(emptyMessage)}</p>`;
  return `
    <div class="field-groups" data-field-groups>
      <div class="field-groups-toolbar">
        <p class="muted request-field-note">${escapeHtml(description)}</p>
        <div class="field-group-actions">
          <button class="button button-ghost button-compact" type="button" data-field-groups-action="open">すべて開く</button>
          <button class="button button-ghost button-compact" type="button" data-field-groups-action="close">すべて閉じる</button>
        </div>
      </div>
      ${organized.groups.map((section) => {
        const open = state.fieldGroupOpen.get(section.label) ?? !["その他の送信項目", "その他の入力項目"].includes(section.label);
        return `<details class="request-field-group" data-field-group="${escapeHtml(section.label)}" ${open ? "open" : ""}>
          <summary><span>${escapeHtml(section.label)}</span><small>${section.rows.length}件</small></summary>
          ${renderRequestFieldRows(section.rows, { showSource: true })}
        </details>`;
      }).join("")}
      ${organized.truncated ? `<p class="response-preview-note">${escapeHtml(limitMessage)}</p>` : ""}
    </div>
  `;
}

function setFieldGroupOpen(label, open) {
  state.fieldGroupOpen.set(label, open);
  // Both detail panes share preferences, including a pane currently hidden by its tab.
  for (const group of document.querySelectorAll("[data-field-group]")) {
    if (group.dataset.fieldGroup === label && group.open !== open) group.open = open;
  }
}

function bindFieldGroups(root) {
  for (const group of root.querySelectorAll("[data-field-group]")) {
    group.addEventListener("toggle", () => {
      if (group.isConnected) setFieldGroupOpen(group.dataset.fieldGroup, group.open);
    });
  }
  for (const button of root.querySelectorAll("[data-field-groups-action]")) {
    button.addEventListener("click", () => {
      const open = button.dataset.fieldGroupsAction === "open";
      for (const group of button.closest("[data-field-groups]").querySelectorAll("[data-field-group]")) {
        setFieldGroupOpen(group.dataset.fieldGroup, open);
      }
    });
  }
}

function renderOrganizedRequest(query, body, group) {
  const platforms = requestPlatforms(group);
  const platform = platforms.length === 1 ? platforms[0].platform : "";
  const organized = buildRequestFieldGroups({ query, body, platform });
  return renderFieldGroups(organized, {
    description: "この通信全体の送信値です。Query／Bodyは値の出所を示します。",
    emptyMessage: "送信項目はありません。",
    limitMessage: "項目表は出所ごとに先頭1,000項目まで表示します。残りはQuery／Bodyの元データで確認できます。"
  });
}

function isAppMeasurementBeacon(event) {
  return event?.stage === "network" && event.platform === "adobe_analytics_appmeasurement" &&
    !event.context?.transportRole &&
    /^adobe\.appmeasurement-(?:beacon|page-view|link)$/.test(event.context?.detection?.ruleId);
}

// Only the instance snapshot belongs in these two cells. Even an explicit
// argument is separate from the value of s immediately before the call.
function appMeasurementValues(payload) {
  const descriptions = {
    "changed-since-attach": "監視開始時と異なる値（設定元不明）",
    changed: "前回の命令処理直後と異なる値（設定元不明）",
    retained: "前回の処理直後と同じ値"
  };
  const rows = ["pageURL", "referrer"].map(key => {
    const value = payload.variables?.[key];
    const origin = payload.origins?.[key];
    const hint = typeof origin === "string" && Object.hasOwn(descriptions, origin) ? descriptions[origin] : "";
    return `<tr>
      <th scope="row"><code>s.${key}</code></th>
      <td>${value == null ? "" : escapeHtml(String(value))}${value && hint ? `<small>${hint}</small>` : ""}</td>
    </tr>`;
  }).join("");
  return `<table class="aa-values">
    <thead><tr><th>項目</th><th>呼出時の <code>s</code> の値</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <p class="detail-section-description">空欄は、呼出時の <code>s</code> に値を確認できなかった項目です。送信時にSDKが補うことがあり、未送信を意味しません。</p>`;
}

function renderAppMeasurementSource(event, report = false) {
  const beacon = isAppMeasurementBeacon(event);
  const input = event?.stage === "page" && event.source === "appmeasurement";
  if (!input && !beacon) return "";
  if (report) return input
    ? `<details><summary>命令時のページURL・参照元</summary>${appMeasurementValues(event.payload)}</details>` : "";
  const { pair, reason } = appMeasurementMatch(event, state.validatedEvents);
  if (beacon) {
    const page = pair?.page;
    if (!page) {
      return `<section class="detail-section appmeasurement-source">
        <p class="detail-section-description">対応する命令を特定できません。${escapeHtml(reason)} 送信値はこのBeaconのQuery／Bodyで確認できます。</p>
      </section>`;
    }
    const caller = gtmCallerPresentation(page);
    const auto = ["pageURL", "referrer"].filter(key => page.payload.origins?.[key] === "unset" &&
      page.payload.prepared?.matches?.[key] === true && pair.wire[key]);
    return `<section class="detail-section appmeasurement-source">
      <h3>照合した命令：${escapeHtml(page.eventName)} · ${caller?.hasCandidate ? escapeHtml(caller.label) : "呼び出し元不明"}</h3>
      ${auto.length ? `<p class="detail-section-description">自動取得候補：${auto.join("・")}。呼出時は未設定で、送信値がブラウザの値と一致しました。別のコードが同じ値を設定した可能性もあります。</p>` : ""}
      <button type="button" class="button button-ghost button-compact" data-open-request-page="${escapeHtml(page.id)}">命令時の引数・変数を見る →</button>
    </section>`;
  }
  return `${pair
      ? `<button type="button" class="button button-ghost button-compact" data-open-aa-beacon="${escapeHtml(pair.beacon.id)}">解析タイムラインで対応するBeaconを見る →</button>`
      : `<p class="detail-section-description" data-aa-match-reason><strong>対応するBeacon：未特定</strong>　${escapeHtml(reason)} 未送信を意味しません。</p>`}
  <section class="detail-section appmeasurement-source">
    <h3>ページURL・参照元</h3>
    ${appMeasurementValues(sanitizeOutputValue(event.payload))}
  </section>`;
}

function renderTimelinePayload(event, displayedPayload, displayedPageInputCall, relatedBody) {
  const isPage = event.stage === "page";
  const aaInput = isPage && event.source === "appmeasurement";
  const title = aaInput ? "命令時の引数・変数" : isPage ? "ページ内入力の項目"
    : isAppMeasurementBeacon(event) ? "Beaconの送信項目" : "イベントの項目";
  const organized = state.timelineContentMode === "organized"
    ? buildTimelineFieldGroups({
        platform: event.platform,
        stage: event.stage,
        payload: displayedPayload,
        request: event.request ? {
          url: sanitizeUrl(event.request.url, {
            relatedBody,
            maskPersonalData: state.maskPersonalData,
            maskSecrets: state.maskSecrets
          })
        } : null,
        context: { ...event.context, pageInputCall: displayedPageInputCall }
      })
    : null;
  return `
    <section class="detail-section timeline-payload-section">
      <h3>${title} — ${valueVisibilitySummary()}</h3>
      ${event.context?.requestBodyNote ? `<p class="response-preview-note">${escapeHtml(event.context.requestBodyNote)}</p>` : ""}
      ${event.context?.destinationNote ? `<p class="response-preview-note">${escapeHtml(event.context.destinationNote)}</p>` : ""}
      ${event.platform === "ga4" && event.context?.requestEventCount > 1
        ? `<p class="detail-section-description">同じHTTP内のイベント ${event.context.requestEventIndex + 1} / ${event.context.requestEventCount}。Queryは共通、Bodyは選択したイベントの行です。</p>` : ""}
      <div class="request-response-tabs" role="tablist" aria-label="解析項目の表示">
        ${[["organized", "整理表示"], ["payload", "解析Payload"]].map(([mode, label]) => `
          <button type="button" role="tab" class="request-response-tab ${state.timelineContentMode === mode ? "active" : ""}"
            data-timeline-content-mode="${mode}" aria-selected="${state.timelineContentMode === mode}"
            aria-controls="timelinePayloadPanel">${label}</button>`).join("")}
      </div>
      <div id="timelinePayloadPanel" class="timeline-payload-panel" role="tabpanel">
        ${organized ? renderFieldGroups(organized, {
          description: aaInput
            ? "「呼出時」は実行直前の変数、「引数」は命令に渡した値です。"
            : isPage
            ? "このページ内入力で観測した値です。HTTPのQuery／Bodyではありません。"
            : "選択した解析項目の値です。複数イベントを含む通信では、通信共通の値を出所で区別します。",
          emptyMessage: aaInput ? "呼び出し時に表示できる引数・変数はありません。実際の送信項目はBeaconで確認できます。" : "この項目の値はありません。",
          limitMessage: "項目表の表示上限に達しました。続きは解析Payloadで確認できます。"
        }) : `<pre class="code-block">${escapeHtml(JSON.stringify(displayedPayload, null, 2))}</pre>`}
      </div>
    </section>
  `;
}

function renderRequestBodyFields(body, incomplete) {
  if (body == null && incomplete) return '<p class="muted">Request Bodyは未取得です。</p>';
  if (body == null) return '<p class="muted">Request bodyはありません。</p>';
  const fields = flattenRequestFields(body);
  return `
    ${renderRequestFieldRows(fields.rows)}
    ${fields.truncated ? '<p class="response-preview-note">項目表は先頭1,000項目まで表示します。</p>' : ""}
    <details class="request-body-original">
      <summary>Body全体を見る — ${valueVisibilitySummary()}</summary>
      <pre class="code-block">${escapeHtml(formatJsonForDisplay(body))}</pre>
    </details>
  `;
}

function renderRequestPane(displayedUrl, parts, displayedBody, group) {
  const displayedQuery = sanitizeOutputValue(parts.query);
  const queryCount = Object.values(displayedQuery).reduce((count, value) => count + (Array.isArray(value) ? value.length : 1), 0);
  const hasBody = displayedBody != null;
  const tabs = [
    ["organized", "整理表示"],
    ["query", `Query ${queryCount ? `(${queryCount})` : "なし"}`],
    ["body", hasBody ? "Body" : group.requestBodyIncomplete ? "Body 未取得" : "Body なし"]
  ];
  return `
    <section class="detail-section">
      <h3>Request URL</h3>
      ${group.unpairedHar ? '<p class="response-preview-note">履歴と完了通知の対応が不明です。この履歴は別の観測として保持し、独立した送信とは断定しません。</p>' : ""}
      ${group.parseFailed ? '<p class="response-preview-note">媒体の解析に失敗しました。取得できたHTTP情報を表示します。</p>' : ""}
      ${group.requestBodyNote ? `<p class="response-preview-note">${escapeHtml(group.requestBodyNote)}</p>` : ""}
      ${group.destinationNote ? `<p class="response-preview-note">${escapeHtml(group.destinationNote)}</p>` : ""}
      <pre class="code-block request-url-block">${escapeHtml(displayedUrl)}</pre>
    </section>

    <div class="request-response-tabs request-content-tabs" role="tablist" aria-label="Requestの送信項目表示">
      ${tabs.map(([mode, label]) => `<button type="button" role="tab"
        class="request-response-tab ${state.requestContentMode === mode ? "active" : ""}"
        data-request-content-mode="${mode}" aria-selected="${state.requestContentMode === mode}">${label}</button>`).join("")}
    </div>
    <section class="detail-section request-content-panel" role="tabpanel">
      <h3>${state.requestContentMode === "query" ? "Query parameters" : state.requestContentMode === "body" ? "Request body" : "送信項目"} — ${valueVisibilitySummary()}</h3>
      ${state.requestContentMode === "query"
        ? renderQueryParameters(displayedQuery)
        : state.requestContentMode === "body"
          ? renderRequestBodyFields(displayedBody, group.requestBodyIncomplete)
          : renderOrganizedRequest(displayedQuery, displayedBody, group)}
    </section>
  `;
}

function renderResponsePane(group) {
  if (group.pendingHar) {
    return '<p class="muted">完了前の通信履歴です。Response本文の有無はまだ判断できません。</p>';
  }
  const response = group.response || {};
  const size = response.bodySize || response.contentSize || 0;
  const statusText = String(sanitizeOutputValue(response.statusText || ""));
  return `
    <div class="detail-metrics response-metrics">
      <div class="detail-metric">
        <span>Content-Type</span>
        <strong class="scope-value">${escapeHtml(response.mimeType || "—")}</strong>
      </div>
      <div class="detail-metric">
        <span>Response size</span>
        <strong>${escapeHtml(formatByteSize(size))}</strong>
      </div>
      <div class="detail-metric">
        <span>Status text</span>
        <strong class="scope-value">${escapeHtml(statusText || "—")}</strong>
      </div>
    </div>

    <section class="detail-section">
      <h3>Response headers — ${valueVisibilitySummary()}</h3>
      ${renderResponseHeaders(response, group)}
    </section>

    <section class="detail-section">
      <h3>Response body — ${valueVisibilitySummary()}</h3>
      ${renderResponseBody(response, group)}
    </section>
  `;
}

function requestInitiatorFor(group) {
  if (!group.callerEvidence) return null;
  const origins = resolveRequestCallerEvidence(group.callerEvidence, group.capturePageId,
    group.callerEvidence.adobeKeys.length ? adobeIndexFor(state.validatedEvents) : null);
  return origins.gtmIds.length || origins.adobeSources.length ? origins : null;
}

function renderRequestInitiator(group) {
  const origins = requestInitiatorFor(group);
  const sources = origins ? [
    ...origins.gtmIds.map(id => `Web GTM：${id}`),
    ...origins.adobeSources.map(item => item.kind === "rule"
      ? `Adobe Tags：外部ルールコード ${item.componentId}` : "Adobe Tags：コンテナライブラリ")
  ] : [];
  return `<section class="detail-section" data-request-initiator>
    <h3>この通信を開始したコードの経路</h3>
    ${sources.length ? `<p><strong>${sources.map(item => escapeHtml(sanitizeOutputValue(item))).join(" ／ ")}</strong></p>
      <p class="detail-section-description">Chromeがこのリクエストの開始時に記録した呼び出し履歴に含まれます。${origins.adobeSources.length ? "Adobe Tagsは同じページ記録のスクリプト本文とも照合しました。" : ""}個別のタグ名・ルール名や、複数候補のうちどれが発火したかまでは特定していません。</p>`
      : '<p class="detail-section-description">特定できません。この通信の開始履歴からは、Web GTM・Adobe Tagsを示す根拠を確認できません。ページ直書きという意味ではありません。</p>'}
  </section>`;
}

function renderRequestDetail(requests) {
  try {
    drawRequestDetail(requests);
  } catch (error) {
    detailRenderFailed(elements.requestDetail, elements.requestDetailEmpty, error);
  }
}

function detailRenderFailed(detail, placeholder, error) {
  // Never leave a previous record visible under a new selection.
  placeholder.classList.add("hidden");
  detail.classList.remove("hidden");
  delete detail.dataset.navigationId;
  detail.textContent = "この行の詳細を表示できませんでした。保存したJSONとChromeのNetworkで元の記録を確認してください。";
  console.error("Recorder detail render failed", error?.name || "Error");
}

function drawRequestDetail(requests) {
  if (state.activeTab !== "requests") return;
  const group = (requests || filteredRequests()).find((item) =>
    item.id === state.selectedRequestGroupId
  );
  elements.requestDetailEmpty.classList.toggle("hidden", Boolean(group));
  elements.requestDetail.classList.toggle("hidden", !group);
  if (!group) {
    elements.requestDetail.innerHTML = "";
    return;
  }

  const displayedUrl = sanitizeUrl(group.request.url, {
    relatedBody: group.rawBody,
    maskPersonalData: state.maskPersonalData,
    maskSecrets: state.maskSecrets
  });
  const parts = requestUrlParts(displayedUrl);
  const body = requestBodyFor(group);
  const displayedBody = body == null
    ? null
    : sanitizeOutputValue(body, { relatedUrl: group.request.url });
  const platforms = requestPlatforms(group);
  const meanings = requestMeaningSummaries(group);
  const relatedPageInputs = pageInputLinksForRequest(group.id);
  const relatedTraceTransactions = traceTransactionsForRequest(group.id);
  const status = Number(group.request.status) || 0;

  const view = rememberDetailView(elements.requestDetail, group.id);
  elements.requestDetail.innerHTML = `
    <header class="detail-header">
      <div class="detail-kicker">
        <div class="request-platforms">
          ${platforms.map(({ platform, label }) =>
            `<span class="detail-platform platform-${escapeHtml(platform)}">${escapeHtml(label)}</span>`
          ).join("")}
          ${renderRequestRouteBadge(group)}
          ${group.classified
            ? ""
            : '<span class="event-role role-unclassified">未分類endpoint</span>'}
        </div>
        <span class="detail-time">${escapeHtml(formatTime(group.timestamp))}</span>
      </div>
      <h2 class="request-detail-title">
        <span class="request-method method-${escapeHtml(cssToken(group.request.method))}">${escapeHtml(group.request.method || "メソッド未取得")}</span>
        <span>${escapeHtml(parts.host || "unknown host")}</span>
      </h2>
      <p class="detail-subtitle">${escapeHtml(parts.path || "/")}</p>
      ${networkErrorNote(group.request)}
      ${meanings.length > 0
        ? `
          <div class="request-meaning-detail-list">
            ${meanings.map((meaning) => `
              <article class="request-meaning-detail">
                <span class="request-meaning-detail-chips">
                  ${renderRequestMeaningChips(meaning)}
                </span>
                <strong>${escapeHtml(meaning.title || meaning.eventName)}</strong>
                ${meaning.title !== meaning.eventName && meaning.eventName
                  ? `<code>${escapeHtml(meaning.eventName)}</code>`
                  : ""}
                ${meaning.destinationId
                  ? `<small>送信先 ${escapeHtml(meaning.destinationId)}</small>`
                  : ""}
              </article>
            `).join("")}
          </div>
        `
        : ""}
    </header>

    ${renderRequestInitiator(group)}
    ${renderAppMeasurementSource(group.events.find(isAppMeasurementBeacon))}
    ${renderRequestRouteDetail(group)}
    <div class="detail-metrics">
      <div class="detail-metric">
        <span>HTTP status</span>
        <strong class="${status >= 400 ? "count-error" : ""}">${status || "—"}</strong>
      </div>
      <div class="detail-metric">
        <span>Duration</span>
        <strong>${Math.round(group.request.duration || 0)}ms</strong>
      </div>
      <div class="detail-metric">
        <span>HTTPから判別した項目</span>
        <strong>${group.events.length}</strong>
      </div>
    </div>

    ${relatedPageInputs.length > 0
      ? `
        <section class="detail-section relation-section">
          <div class="detail-section-heading">
            <h3>対応するページ入力</h3>
            <span class="relation-count">${relatedPageInputs.length}件</span>
          </div>
          <p class="detail-section-description">Web SDKのXDM／DATA一致を根拠にしたsendEvent入力です。単なる時刻の近さだけでは表示しません。</p>
          <div class="relation-list">
            ${relatedPageInputs.map(({ link, event }) => `
              <article class="relation-card">
                <span class="relation-card-main">
                  <span class="relation-card-heading">
                    <span class="event-platform platform-${escapeHtml(event.platform)}">${escapeHtml(event.platformLabel)}</span>
                    <span class="confidence-chip confidence-${linkConfidenceClass(link)}">${escapeHtml(link.confidenceLabel || (link.confidence === "direct" ? "高確度" : "有力候補"))}</span>
                    <span class="relation-delta">+${Math.max(0, Math.round(link.deltaMs))}ms</span>
                  </span>
                  <strong>${escapeHtml(pageCallSummary(event))}</strong>
                  ${gtmCallerPresentation(event)?.hasCandidate
                    ? `<small>${escapeHtml(sanitizeOutputValue(gtmCallerPresentation(event).label))}（入力側の証拠）</small>`
                    : ""}
                  <span class="relation-evidence-inline">${escapeHtml((link.evidence || []).map((item) => item.detail || item.label).filter(Boolean).join(" · "))}</span>
                </span>
              </article>
            `).join("")}
          </div>
        </section>
      `
      : ""}

    ${relatedTraceTransactions.length > 0
      ? `
        <section class="detail-section relation-section downstream-relation-section">
          <div class="detail-section-heading">
            <h3>対応するDownstream trace</h3>
            <span class="relation-count">${relatedTraceTransactions.length}件</span>
          </div>
          <p class="detail-section-description">AssuranceはEdge responseのrequestId／XDM _id、sGTM Previewは受信HTTPのmethod／URLと必要時bodyの一意な完全一致を根拠にしています。</p>
          <div class="relation-list">
            ${relatedTraceTransactions.map((transaction) => {
              const origin = traceOriginPresentation(transaction);
              const traceLink = browserTraceLinkForTransaction(transaction.id);
              const deltaMs = traceLink?.deltaMs;
              const responseRemainderMs = !group.request.networkError && group.request.status > 0 &&
                Number.isFinite(group.request.duration) ? group.request.duration - deltaMs : null;
              const sgtmTiming = transaction.kind === "sgtm-preview" &&
                Number.isFinite(deltaMs) &&
                deltaMs >= 0
                  ? `記録時刻ベース: ブラウザ開始→sGTM Preview初観測 ${Math.round(deltaMs)}ms${Number.isFinite(responseRemainderMs) && responseRemainderMs >= 0 ? ` · 以後Response完了まで ${Math.round(responseRemainderMs)}ms` : ""}（時計差を含む目安）`
                  : "";
              return `
                <article class="relation-card">
                  <span class="relation-card-main">
                    <span class="relation-card-heading">
                      <span class="event-platform platform-${escapeHtml(origin.platform)}">${escapeHtml(origin.label)}</span>
                      <span class="confidence-chip confidence-high">高確度</span>
                    </span>
                    <strong>${escapeHtml(traceServiceLabels(transaction).join(" + "))}</strong>
                    <span class="trace-status-row">${traceStatusChips(transaction)}</span>
                    ${sgtmTiming ? `<span class="relation-evidence-inline">${escapeHtml(sgtmTiming)}</span>` : ""}
                  </span>
                </article>
              `;
            }).join("")}
          </div>
        </section>
      `
      : ""}

    <div class="request-response-tabs" role="tablist" aria-label="HTTP通信のRequestとResponse">
      <button
        class="request-response-tab ${state.requestDetailMode === "request" ? "active" : ""}"
        data-request-detail-mode="request"
        role="tab"
        aria-selected="${state.requestDetailMode === "request"}"
        type="button"
      >Request</button>
      <button
        class="request-response-tab ${state.requestDetailMode === "response" ? "active" : ""}"
        data-request-detail-mode="response"
        role="tab"
        aria-selected="${state.requestDetailMode === "response"}"
        type="button"
      >Response</button>
    </div>
    <div class="request-response-panel" role="tabpanel">
      ${state.requestDetailMode === "response"
        ? renderResponsePane(group)
        : renderRequestPane(displayedUrl, parts, displayedBody, group)}
    </div>

    ${group.events.length === 0
      ? '<p class="muted">対応媒体の通信ですが、既知のendpointルールには一致しませんでした。Query・Bodyを確認してください。</p>'
      : ""}
  `;

  mountDetailNavigation(elements.requestDetail, group.id, [
    { label: "解析タイムラインで見る", targets: group.events, open: revealTimelineEvent, describe: timelineDestination },
    { label: "ページ入力を見る", targets: relatedPageInputs.map(item => item.event), open: revealTimelineEvent, describe: timelineDestination },
    downstreamNavigation(relatedTraceTransactions)
  ]);
  for (const button of elements.requestDetail.querySelectorAll("[data-open-request-page]")) {
    button.addEventListener("click", () => revealTimelineEvent(button.dataset.openRequestPage));
  }
  for (const button of elements.requestDetail.querySelectorAll(
    "[data-request-content-mode]"
  )) {
    button.addEventListener("click", () => {
      const mode = button.dataset.requestContentMode;
      state.requestContentMode = ["organized", "query", "body"].includes(mode) ? mode : "organized";
      renderRequestDetail();
      elements.requestDetail.querySelector(`[data-request-content-mode="${state.requestContentMode}"]`)?.focus({ preventScroll: true });
    });
  }
  for (const button of elements.requestDetail.querySelectorAll(
    "[data-request-detail-mode]"
  )) {
    button.addEventListener("click", () => {
      state.requestDetailMode = button.dataset.requestDetailMode === "response"
        ? "response"
        : "request";
      renderRequestDetail();
    });
  }
  bindFieldGroups(elements.requestDetail);
  restoreDetailView(elements.requestDetail, view);
  // A pending HAR entry may complete while this pane remains open.
  if (state.requestDetailMode === "response" && !group.pendingHar &&
      group.response?.availability === "not-loaded") {
    void loadResponseContent(group.id);
  }
}

function renderCaptureTruncationNotice(event) {
  if (!event.context?.captureTruncation?.truncated) return "";
  if (event.context.recoveredQueueInput) {
    return '<section class="detail-section capture-limit-notice"><h3>既存Queueを再取得</h3><p>初回は取得上限で引数を読み取れなかったため、同じQueue項目を後から読み取った値です。実行時の値とは限らないため送信との照合は保留します。</p></section>';
  }
  const capture = sanitizeOutputValue({ payload: event.payload, capture: event.context.captureTruncation }).capture;
  const labels = { depth: "入れ子の深さ", array: "配列の要素数", object: "オブジェクトの項目数", nodes: "取得データ量", characters: "取得文字量", string: "文字列の長さ", circular: "循環参照", unreadable: "読み取れない値" };
  const reasons = Array.isArray(capture.reasons) ? capture.reasons : [];
  return `<section class="detail-section capture-limit-notice">
    <h3>取得時に一部省略されています</h3>
    <p>この取得記録には、上限・循環参照などにより保持できなかった部分があります。表示は取得できた範囲であり、元データの全件ではありません。省略済みの値は、この記録から復元できません。</p>
    <details><summary>省略された箇所・理由（${reasons.length}件まで記録）</summary><ul>
      ${reasons.slice(0, 8).map((item) => `<li>${escapeHtml(labels[item.reason] || "取得上限")}${Number(item.limit) > 0 ? `（上限 ${escapeHtml(item.limit)}${item.originalSize != null ? ` ／ 元の大きさ ${escapeHtml(item.originalSize)}` : ""}）` : ""}<code>${escapeHtml(item.path || "入力データ")}</code></li>`).join("")}
      ${reasons.length > 8 ? '<li>ほかの省略箇所はJSON保存から確認できます。</li>' : ""}
    </ul></details>
  </section>`;
}

// A live stack identifies code on the input side, never the owner of a fired
// tag. Keep it off list rows. An exported report has no selection pane, so
// expose the same evidence there only when the reader opens the details.
function renderInputCallPath(event, report = false) {
  const caller = gtmCallerPresentation(event);
  const aa = event.source === "appmeasurement";
  if (!caller || (!caller.hasCandidate && !aa)) return "";
  const heading = aa ? "命令の呼び出し元：" + escapeHtml(caller.hasCandidate ? caller.label : "不明")
    : "この入力を呼んだコードの経路";
  const evidence = `<p class="detail-section-description">${escapeHtml(caller.evidence)}</p>`;
  if (report) return `<details><summary>${heading}</summary>${evidence}</details>`;
  const links = caller.ids.filter(id => webGtmContainerIndex(id) >= 0).map(id =>
    `<button type="button" class="button button-ghost button-compact" data-open-web-container="${escapeHtml(id)}" title="同じコンテナのプレビューを開きます。この入力に対応する個別イベント・タグ・HTTPは選びません。">${escapeHtml(id)} のWebプレビューを見る →</button>`
  ).join("");
  return `<section class="detail-section${aa ? " appmeasurement-source" : ""}"><h3>${heading}</h3>${evidence}${links}</section>`;
}

function renderDetail() {
  try {
    drawEventDetail();
  } catch (error) {
    detailRenderFailed(elements.eventDetail, elements.detailEmpty, error);
  }
}

function drawEventDetail() {
  if (state.activeTab !== "timeline") return;
  const visibleEventIds = new Set(filteredEvents().map((item) => item.id));
  if (
    state.selectedEventId &&
    !visibleEventIds.has(state.selectedEventId)
  ) {
    state.selectedEventId = null;
  }
  const event = state.validatedEvents.find((item) =>
    item.id === state.selectedEventId
  );
  elements.detailEmpty.classList.toggle("hidden", Boolean(event));
  elements.eventDetail.classList.toggle("hidden", !event);
  if (!event) {
    elements.eventDetail.innerHTML = "";
    return;
  }

  const status = event.request?.status || "";
  const requestLabel = event.request
    ? `${event.request.method} · ${status || (event.request.networkError ? "HTTP status未取得" : "応答待ち")} · ${Math.round(event.request.duration)}ms`
    : `ページ内入力 · ${event.source}`;
  const findings = event.warnings.length > 0
    ? event.warnings.map((rawItem) => {
        const item = warningForOutput(rawItem);
        return `
        <div class="finding-inline ${escapeHtml(item.severity)}">
          <strong>${escapeHtml(item.title)}</strong>
          <p>${escapeHtml(item.detail)}</p>
        </div>
      `;
      }).join("")
    : '<p class="muted">このイベントに紐づく検出事項はありません。</p>';

  const attribution = event.attributionSignals?.length > 0
    ? `
      <section class="detail-section">
        <h3>Attribution signals</h3>
        <div class="attribution-list">
          ${event.attributionSignals.map((signal) =>
            `<code>${escapeHtml(signal)}: present</code>`
          ).join("")}
        </div>
      </section>
    `
    : "";

  const linkedRequest = physicalRequestForEvent(event);
  const request = event.request
    ? `
      <section class="detail-section">
        <h3>HTTP Request</h3>
        <pre class="code-block">${escapeHtml(`${event.request.method} ${sanitizeUrl(event.request.url, {
          relatedBody: linkedRequest?.rawBody,
          maskPersonalData: state.maskPersonalData,
          maskSecrets: state.maskSecrets
        })}\nHTTP ${event.request.status || "unknown"} · ${Math.round(event.request.duration)}ms`)}</pre>
      </section>
    `
    : "";
  const pageInputExplanation = event.stage === "page"
    ? `
      <section class="detail-section page-input-explanation">
        <h3>ページ内入力とは</h3>
        <p><code>${escapeHtml(event.source)}</code>のQueue/APIで観測した値または命令です。時刻だけではHTTPへ紐付けません。${
          event.platform === "adobe_web_sdk"
            ? "現在は<code>alloy('sendEvent')</code>のXDM／DATAとEdge logical eventが十分に一致した場合だけ、上の「ページ入力 ↔ HTTP」に表示します。"
            : event.source === "appmeasurement"
              ? "Beacon側に、一意に照合できた命令だけを表示します。<code>s</code>は説明用の変数名です。引数と変数は主要な項目のみ記録し、DOM要素・関数の中身は省略します。"
              : "送信命令と送信先・イベントが一意に合う場合は、解析タイムライン内の「送信候補」へ移動できます。データ層への入力や初期化だけではリンクしません。"
        }</p>
      </section>
    `
    : "";
  const relatedInputs = pageNetworkLinksForEvent(event).map(link => ({
    link, relatedEvent: eventForLink(link, event.stage === "page" ? "network" : "page")
  })).filter(item => item.relatedEvent);
  const candidate = timelineCommandLink(state.validatedEvents, event);
  const counterpart = candidate && eventForLink(candidate, event.stage === "page" ? "network" : "page");
  const pageNetworkRelation = counterpart
    ? renderTimelineCandidate(event, candidate, counterpart)
    : renderPageNetworkRelation(event, relatedInputs);
  const googleConfigExplanation =
    event.stage === "page" &&
    event.eventName === "config" &&
    ["google_ads", "ga4", "gtm", "floodlight"].includes(event.platform)
      ? `
        <section class="detail-section page-input-explanation">
          <h3>Google configの見方</h3>
          <p><code>destination_id</code>はconfigの第2引数、<code>parameters</code>は第3引数です。<code>parameters: {}</code>は第3引数が指定されていない状態で、Payloadの取得失敗ではありません。この項目はconfig入力であり、gtag.jsの物理ロードはRequestsで別に確認します。</p>
        </section>
      `
      : "";
  const displayedPayload = sanitizeOutputValue(event.payload, {
    relatedBody: linkedRequest?.rawBody, relatedUrl: event.request?.url
  });
  // The pre-track callback runs later; don't present it as part of the call.
  if (event.source === "appmeasurement") delete displayedPayload.prepared;
  const pageInputCall = event.context?.pageInputCall;
  const displayedPageInputCall = pageInputCall
    ? {
        ...pageInputCall,
        arguments: event.source === "appmeasurement" ? displayedPayload.arguments : sanitizeOutputValue(pageInputCall.arguments)
      }
    : null;
  const reconstructedPageCode = formatPageInputCall(displayedPageInputCall);
  const pageInvocationSection = reconstructedPageCode
    ? `
      <section class="detail-section page-call-section">
        <div class="detail-section-heading">
          <h3>呼び出し内容（コード形式）</h3>
          <span class="page-call-origin">
            観測元 <code>${escapeHtml(pageInputCall.capturedVia || event.source)}</code>
            <span class="page-call-confidence confidence-${escapeHtml(pageInputCall.confidence || "inferred")}">${
              pageInputCall.reconstruction === "direct-api-observed"
                ? "API呼び出しを観測"
                : pageInputCall.confidence === "inferred"
                  ? "API形式を推定"
                  : "引数形状を観測"
            }</span>
          </span>
        </div>
        <p class="detail-section-description">Queue/APIに渡された引数を、読みやすいコード形式で表示しています。ページに記述された変数名・コメント・改行を含む原文ソースそのものではありません。</p>
        <pre class="code-block page-call-code"><code>${highlightJavaScript(reconstructedPageCode)}</code></pre>
      </section>
    `
    : "";
  const eventOptions = eventMaskContext(event, linkedRequest);
  const { value: displayedValue, currency: displayedCurrency } = sanitizeOutputValue(
    { value: event.value, currency: event.currency }, eventOptions
  );
  const displayedKarteVisitorId = displayedVisitorId(event);
  const detection = event.context?.detection;
  const detectionRule = knowledgeById.get(detection?.ruleId);
  const displayedEvidence = (detection?.evidence || []).map((item) =>
    sanitizeOutputValue(item, eventOptions)
  );
  const transportTarget = String(sanitizeOutputValue(
    event.context?.preflightFor ||
    event.context?.metadataFor ||
    ""
  ));
  const detectionAnalysis = detection
    ? `
      <section class="detail-section detection-detail">
        <div class="detail-section-heading">
          <h3>判定根拠</h3>
          ${detectionRule
            ? `<button class="button button-ghost button-compact" data-open-knowledge="${escapeHtml(detection.ruleId)}" type="button">Knowledgeで見る</button>`
            : ""}
        </div>
        <div class="detection-summary">
          <span class="event-role role-${escapeHtml(cssToken(detection.role))}">${escapeHtml(detection.roleLabel || "判定済み")}</span>
          <span class="confidence-chip confidence-${escapeHtml(cssToken(detection.confidence))}">確度 ${escapeHtml(detection.confidenceLabel || detection.confidence || "—")}</span>
          <strong>${escapeHtml(detectionRule?.title || detection.ruleId)}</strong>
        </div>
        ${detectionRule?.purpose
          ? `<p class="detection-purpose">${escapeHtml(detectionRule.purpose)}</p>`
          : ""}
        ${transportTarget
          ? `<p class="transport-target">この通信の対象: <code>${escapeHtml(transportTarget)}</code></p>`
          : ""}
        ${displayedEvidence.length > 0
          ? `<dl class="evidence-list">${displayedEvidence.map((item) => `
              <div>
                <dt>${escapeHtml(item.condition || "一致条件")}</dt>
                <dd><code>${escapeHtml(item.observed || "一致")}</code></dd>
              </div>
            `).join("")}</dl>`
          : '<p class="muted">個別の一致値は記録されていません。</p>'}
        ${renderCodePlacementComparison(detectionRule, { detail: true })}
      </section>
    `
    : "";

  // Extract after masking: an AA eVar can copy an identifier from XDM.
  const adobeSignalSections = extractAdobeSignalSections({ ...event, payload: displayedPayload });
  const adobeAnalysis =
    event.context?.adobeServices?.length > 0 ||
    adobeSignalSections.length > 0
    ? `
      <section class="detail-section adobe-signal-analysis">
        <h3>Adobe Web SDK — 判定に使ったPayload</h3>
        <div class="attribution-list">
          ${(event.context?.adobeServices || []).map((signal) =>
            `<code>${escapeHtml(signal)}</code>`
          ).join("")}
        </div>
        <p class="detail-section-description">
          この行の用途判定に使った部分だけを抽出しています。下部の「解析Payload」には従来どおり全体を表示します。
        </p>
        <div class="adobe-signal-grid">
          ${adobeSignalSections.map((section) => {
            return `
              <article class="adobe-signal-card signal-${escapeHtml(section.key)}">
                <header>
                  <strong>${escapeHtml(section.label)}</strong>
                  ${section.scope === "request"
                    ? '<span class="signal-scope">Request共通</span>'
                    : '<span class="signal-scope">このevent</span>'}
                </header>
                <code class="signal-path">${escapeHtml(section.path)}</code>
                <pre class="code-block signal-code">${escapeHtml(JSON.stringify(section.value, null, 2))}</pre>
              </article>
            `;
          }).join("")}
        </div>
        <p class="muted adobe-signal-note">
          ${event.context.adobeHasAnalyticsData
            ? "<code>data.__adobe.analytics</code> があるためAA形式データは確認できます。ただし、実際のReport Suite配送はdatastream設定に依存します。"
            : "AA形式の <code>data.__adobe.analytics</code> はこのイベントでは見つかりません。"}
          ${event.context.adobeHasPersonalizationQuery
            ? " <code>query.personalization</code> は照会を示しますが、Target・AJO・Offer Decisioningのどれが応答元かはこれだけでは確定しません。"
            : ""}
        </p>
        ${event.context.adobeCjaStatus
          ? `<p class="muted">${escapeHtml(event.context.adobeCjaStatus)}</p>`
          : ""}
      </section>
    `
    : "";
  const embeddedLibraries = event.context?.embeddedLibraries || [];
  const adobeAssetAnalysis =
    event.context?.assetProvenanceLabel || embeddedLibraries.length > 0
      ? `
        <section class="detail-section">
          <h3>Adobeの配信構造</h3>
          ${event.context?.assetProvenanceLabel
            ? `<p class="detection-purpose">${escapeHtml(event.context.assetProvenanceLabel)}${event.context.runtimeVersion ? ` <code>Turbine v${escapeHtml(event.context.runtimeVersion)}</code>` : ""}</p>`
            : ""}
          ${event.context?.ruleComponentId
            ? `<p class="detail-section-description">Rule Component ID <code>${escapeHtml(event.context.ruleComponentId)}</code></p>`
            : ""}
          ${embeddedLibraries.length > 0
            ? `
              <p class="detail-section-description">以下はこのレスポンス本文にコードが含まれていたコンポーネントです。この時点では実行や送信までは確認していません。Targetは<code>/m2/.../mbox/json</code>または<code>/rest/v1/delivery</code>、Analyticsは<code>/b/ss/</code>、Web SDKはEdgeの<code>/ee/.../interact</code>または<code>/collect</code>を別のHTTP Requestとして確認します。</p>
              <dl class="evidence-list">
                ${embeddedLibraries.map((component) => `
                  <div>
                    <dt>${escapeHtml(component.label || component.component || "Adobe component")}</dt>
                    <dd>
                      <code>${escapeHtml(component.version ? `v${component.version}` : "version未確認")}</code>
                      <span>${escapeHtml(component.observation || "コード内で検出")} · ${escapeHtml(component.executionStatus || "実行未確認")}</span>
                    </dd>
                  </div>
                `).join("")}
              </dl>
            `
            : ""}
        </section>
      `
      : "";

  const timingPosition = timelinePlacements(state.validatedEvents).get(event);
  const view = rememberDetailView(elements.eventDetail, event.id);
  elements.eventDetail.innerHTML = `
    <header class="detail-header">
      <div class="detail-kicker">
        <span class="detail-platform platform-${escapeHtml(event.platform)}">${escapeHtml(event.platformLabel)}</span>
        ${renderRequestRouteBadge(event)}
        <span class="detail-time">${escapeHtml(timingPosition ? "既存Queueから復元" : timelineTimeLabel(event, timingPosition))}</span>
      </div>
      <h2 class="detail-title">${escapeHtml(displayedEventName(event))}</h2>
      <p class="detail-subtitle">${escapeHtml(requestLabel)}</p>
      ${networkErrorNote(event.request)}
      ${timingPosition ? recoveredTimingDetails(event, timingPosition, placementHitName(timingPosition)) :
        event.stage === "page" ? `<p class="detail-section-description">${escapeHtml(placementDescription(event, timingPosition, state.timelineOrderMode, formatTime))}</p>` : ""}
    </header>

    <div class="detail-metrics">
      <div class="detail-metric">
        <span>${escapeHtml(destinationMetricLabel(event))}</span>
        <strong class="${event.context?.accountScope === "global" ? "scope-value" : "identifier-value"}" title="${escapeHtml(displayedDestinationId(event) || event.context?.accountScopeLabel || "")}">${escapeHtml(
          event.context?.accountScope === "global"
            ? event.context.accountScopeLabel || "共通設定（アカウントIDなし）"
            : displayedDestinationId(event) || "—"
        )}</strong>
      </div>
      ${event.platform === "karte" && event.visitorId
        ? `
          <div class="detail-metric">
            <span>Visitor ID</span>
            <strong class="identifier-value" title="${escapeHtml(displayedKarteVisitorId)}">${escapeHtml(displayedKarteVisitorId)}</strong>
          </div>
        `
        : ""}
      <div class="detail-metric">
        <span>Value</span>
        <strong>${event.value != null ? escapeHtml(displayedValue) : "—"}</strong>
      </div>
      <div class="detail-metric">
        <span>Currency</span>
        <strong>${escapeHtml(displayedCurrency || "—")}</strong>
      </div>
    </div>

    ${renderCaptureTruncationNotice(event)}
    ${renderInputCallPath(event)}
    ${linkedRequest && isAppMeasurementBeacon(event) && requestInitiatorFor(linkedRequest) ? renderRequestInitiator(linkedRequest) : ""}
    ${renderAppMeasurementSource(event)}
    ${renderRequestRouteDetail(event)}
    ${pageNetworkRelation}
    ${renderTimelinePayload(event, displayedPayload, displayedPageInputCall, linkedRequest?.rawBody)}
    ${adobeAnalysis}
    <section class="detail-section">
      <h3>Findings</h3>
      ${findings}
    </section>
    ${detectionAnalysis}
    ${pageInputExplanation}
    ${pageInvocationSection}
    ${googleConfigExplanation}
    ${attribution}
    ${adobeAssetAnalysis}
    ${request}
  `;

  bindFieldGroups(elements.eventDetail);
  for (const button of elements.eventDetail.querySelectorAll("[data-open-web-container]")) {
    button.addEventListener("click", () => showWebGtmContainer(button.dataset.openWebContainer));
  }
  for (const button of elements.eventDetail.querySelectorAll("[data-timeline-content-mode]")) {
    button.addEventListener("click", () => {
      state.timelineContentMode = button.dataset.timelineContentMode === "payload" ? "payload" : "organized";
      renderDetail();
      elements.eventDetail.querySelector(`[data-timeline-content-mode="${state.timelineContentMode}"]`)?.focus({ preventScroll: true });
    });
  }
  const openKnowledgeButton = elements.eventDetail.querySelector(
    "[data-open-knowledge]"
  );
  openKnowledgeButton?.addEventListener("click", () => {
    openKnowledgeRule(openKnowledgeButton.dataset.openKnowledge);
  });
  const destinations = [];
  if (counterpart) {
    destinations.push({
      label: event.stage === "page" ? "解析タイムラインで送信候補を見る" : "解析タイムラインで命令候補を見る",
      targets: [counterpart], open: revealTimelineEvent
    });
  }
  if (linkedRequest) {
    destinations.push(
      { label: "元のHTTPをRequestsで見る", targets: [linkedRequest], open: revealRequestGroup },
      downstreamNavigation(traceTransactionsForRequest(linkedRequest.id), linkedRequest.events.length > 1)
    );
  }
  destinations.push({
    label: event.stage === "page" ? "解析タイムラインで送信を見る" : "ページ入力を見る",
    targets: relatedInputs.map(({ relatedEvent }) => relatedEvent),
    open: revealTimelineEvent, describe: timelineDestination
  });
  mountDetailNavigation(elements.eventDetail, event.id, destinations);
  restoreDetailView(elements.eventDetail, view);
  for (const button of elements.eventDetail.querySelectorAll(
    "[data-open-request-page], [data-open-aa-beacon]"
  )) {
    button.addEventListener("click", () => {
      revealTimelineEvent(button.dataset.openRequestPage || button.dataset.openAaBeacon);
    });
  }
}

function initializeKnowledgeFilters() {
  if (knowledgeFiltersReady) {
    return;
  }
  const groups = new Map();
  const roles = new Set();
  for (const rule of DETECTION_KNOWLEDGE) {
    groups.set(rule.group, rule.groupLabel);
    roles.add(rule.role);
  }
  elements.knowledgeGroupFilter.innerHTML = [
    '<option value="all">すべての媒体</option>',
    ...[...groups.entries()].map(([value, label]) =>
      `<option value="${escapeHtml(value)}">${escapeHtml(label)}</option>`
    )
  ].join("");
  elements.knowledgeRoleFilter.innerHTML = [
    '<option value="all">すべての種別</option>',
    ...[...roles].map((role) =>
      `<option value="${escapeHtml(role)}">${escapeHtml(KNOWLEDGE_ROLE_LABELS[role] || role)}</option>`
    )
  ].join("");
  knowledgeFiltersReady = true;
}

function filteredKnowledgeRules() {
  const query = elements.knowledgeSearchInput.value.trim().toLowerCase();
  const group = elements.knowledgeGroupFilter.value;
  const role = elements.knowledgeRoleFilter.value;
  return DETECTION_KNOWLEDGE.filter((rule) => {
    if (group !== "all" && rule.group !== group) {
      return false;
    }
    if (role !== "all" && rule.role !== role) {
      return false;
    }
    if (!query) {
      return true;
    }
    const haystack = [
      rule.id,
      rule.groupLabel,
      platformLabel(rule.platform),
      rule.roleLabel,
      rule.sourceKindLabel,
      rule.title,
      rule.timelineName,
      rule.purpose,
      rule.idSource,
      rule.eventSource,
      rule.limitations,
      rule.codePlacementScope,
      rule.codePlacementCaution,
      ...(rule.codePlacementModes || []).flatMap((mode) =>
        Object.values(mode)
      ),
      ...(rule.conditions || [])
    ].join(" ").toLowerCase();
    return haystack.includes(query);
  });
}

function renderKnowledgeCard(rule, sessionCount) {
  const selected = state.selectedKnowledgeRuleId === rule.id;
  return `
    <article
      id="knowledge-rule-${escapeHtml(rule.id)}"
      class="knowledge-card ${selected ? "selected" : ""}"
      data-knowledge-rule="${escapeHtml(rule.id)}"
    >
      <header class="knowledge-card-header">
        <div>
          <div class="knowledge-card-kicker">
            <span class="event-stage knowledge-source source-${escapeHtml(rule.sourceKind)}">${escapeHtml(rule.sourceKindLabel)}</span>
            <span class="event-platform platform-${escapeHtml(rule.platform)}">${escapeHtml(platformLabel(rule.platform))}</span>
            <span class="event-role role-${escapeHtml(cssToken(rule.role))}">${escapeHtml(rule.roleLabel)}</span>
            <span class="confidence-chip confidence-${escapeHtml(cssToken(rule.confidence))}">確度 ${escapeHtml(rule.confidenceLabel)}</span>
          </div>
          <h4>${escapeHtml(rule.title)}</h4>
        </div>
        <span class="session-rule-count">セッション ${sessionCount}件</span>
      </header>

      <p class="knowledge-purpose">${escapeHtml(rule.purpose)}</p>

      <dl class="knowledge-facts">
        <div>
          <dt>判定対象</dt>
          <dd><strong>${escapeHtml(rule.sourceKindLabel)}</strong></dd>
        </div>
        <div>
          <dt>解析タイムライン表示</dt>
          <dd><code>${escapeHtml(rule.timelineName)}</code></dd>
        </div>
        <div>
          <dt>送信先ID</dt>
          <dd>${escapeHtml(rule.idSource)}</dd>
        </div>
        <div>
          <dt>イベント名</dt>
          <dd>${escapeHtml(rule.eventSource)}</dd>
        </div>
      </dl>

      <div class="knowledge-conditions">
        <h5>この条件で判定</h5>
        <ul>
          ${(rule.conditions || []).map((condition) =>
            `<li><code>${escapeHtml(condition)}</code></li>`
          ).join("")}
        </ul>
      </div>

      ${renderCodePlacementComparison(rule)}

      ${rule.limitations
        ? `<p class="knowledge-limitations"><strong>注意</strong>${escapeHtml(rule.limitations)}</p>`
        : ""}

      ${rule.relatedRuleId
        ? `<p class="knowledge-related">対応する別レイヤー: <code>${escapeHtml(rule.relatedRuleId)}</code></p>`
        : ""}

      <footer class="knowledge-card-footer">
        <code class="rule-id">${escapeHtml(rule.id)}</code>
        <button class="button button-ghost button-compact" data-timeline-rule="${escapeHtml(rule.id)}" type="button">
          解析タイムラインで見る
        </button>
      </footer>
    </article>
  `;
}

function renderKnowledge() {
  initializeKnowledgeFilters();
  const rules = filteredKnowledgeRules();
  const sessionCounts = new Map();
  for (const event of state.validatedEvents) {
    const ruleId = event.context?.detection?.ruleId;
    if (ruleId) {
      sessionCounts.set(ruleId, (sessionCounts.get(ruleId) || 0) + 1);
    }
  }
  const grouped = new Map();
  for (const rule of rules) {
    if (!grouped.has(rule.group)) {
      grouped.set(rule.group, {
        label: rule.groupLabel,
        rules: []
      });
    }
    grouped.get(rule.group).rules.push(rule);
  }

  elements.emptyKnowledge.classList.toggle("hidden", rules.length > 0);
  patchRows(elements.knowledgeList, add => {
    for (const [group, entry] of grouped) {
      const counts = entry.rules.map(rule => sessionCounts.get(rule.id) || 0);
      const selected = entry.rules.some(rule => rule.id === state.selectedKnowledgeRuleId);
      add(group, [selected && state.selectedKnowledgeRuleId, ...entry.rules, ...counts], () => {
      const detected = entry.rules.reduce(
        (sum, rule) => sum + (sessionCounts.get(rule.id) || 0),
        0
      );
      return `
        <section class="knowledge-group" data-knowledge-group="${escapeHtml(group)}">
          <header class="knowledge-group-header">
            <h3>${escapeHtml(entry.label)}</h3>
            <span>${entry.rules.length}ルール · セッション ${detected}件</span>
          </header>
          <div class="knowledge-card-list">
            ${entry.rules.map((rule) =>
              renderKnowledgeCard(rule, sessionCounts.get(rule.id) || 0)
            ).join("")}
          </div>
        </section>
      `;
      });
    }
  });
}

function openKnowledgeRule(ruleId) {
  if (!knowledgeById.has(ruleId)) {
    return;
  }
  state.selectedKnowledgeRuleId = ruleId;
  initializeKnowledgeFilters();
  elements.knowledgeSearchInput.value = "";
  elements.knowledgeGroupFilter.value = "all";
  elements.knowledgeRoleFilter.value = "all";
  switchTab("knowledge");
  window.requestAnimationFrame(() => {
    document.getElementById(`knowledge-rule-${ruleId}`)?.scrollIntoView({
      block: "center",
      behavior: "smooth"
    });
  });
}

function filterTimelineByRule(ruleId) {
  state.timelineRuleFilter = ruleId;
  elements.searchInput.value = "";
  elements.platformFilter.value = "all";
  elements.stageFilter.value = "all";
  elements.issuesOnlyFilter.checked = false;
  state.selectedEventId = state.validatedEvents.find(
    (event) => event.context?.detection?.ruleId === ruleId
  )?.id || null;
  switchTab("timeline");
}

function renderWarnings() {
  const severityOrder = { error: 0, warning: 1, info: 2 };
  const items = [...state.warnings].sort((left, right) =>
    severityOrder[left.severity] - severityOrder[right.severity]
  ).map(warningForOutput);
  elements.emptyWarnings.classList.toggle("hidden", items.length > 0);
  const renderRow = item => `
    <article class="warning-card ${escapeHtml(item.severity)}">
      <span class="warning-icon">${item.severity === "error" ? "!" : item.severity === "warning" ? "△" : "i"}</span>
      <div>
        <h3>${escapeHtml(item.title)}</h3>
        <p>${escapeHtml(item.detail)}</p>
      </div>
      <div class="warning-action">
        ${item.eventIds[0] ? `<button class="button button-ghost" data-finding-event="${escapeHtml(item.eventIds[0])}" type="button">解析項目を見る</button>` : ""}
      </div>
    </article>
  `;
  patchRows(elements.warningList, add => {
    // Validation generates new warning IDs on each pass. The same check
    // can also yield multiple findings for one event.
    for (const item of items) {
      const key = JSON.stringify([item.code, item.eventIds]);
      add(key, [item.severity, item.title, item.detail], () => renderRow(item));
    }
  });
}

function switchTab(tabName) {
  state.activeTab = tabName;
  for (const button of document.querySelectorAll(".tab-button")) {
    button.classList.toggle("active", button.dataset.tab === tabName);
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.classList.toggle("active", panel.id === `${tabName}Tab`);
  }
  renderActiveTab();
}

function clearSession({ notify = true, navigation = false } = {}) {
  captureGeneration += 1;
  state.manualClearAt = navigation ? 0 : Date.now();
  state.clearedProbeId = navigation ? "" : pageCaptureProbeId;
  state.clearBeforeActivation = !navigation && !state.confirmedPageSession;
  resetRenderedRecords();
  resetWebGtmPreview();
  cancelSgtmImport();
  cancelGoogleRoutingProbes();
  state.googleRoutingSettings = [];
  state.rawEvents = [];
  state.saveReminderDismissed = false;
  state.capturedRequests = [];
  state.validatedEvents = [];
  state.pageNetworkLinks = [];
  state.pageReplayPending = false;
  state.unconfirmedFrameReplay = null;
  state.traceSources = [];
  state.traceEvents = [];
  state.traceTransactions = [];
  state.browserTraceLinks = [];
  state.browserTraceDiagnostics = [];
  state.requestRoutes.clear();
  state.warnings = [];
  state.selectedEventId = null;
  state.selectedRequestGroupId = null;
  state.selectedTraceTransactionId = null;
  state.requestDetailMode = "request";
  state.requestContentMode = "organized";
  state.timelineContentMode = "organized";
  state.timelineRuleFilter = "";
  // The timeline may be hidden for the whole interval when there are no
  // platforms. Don't let an old filter silently apply to the next capture.
  elements.platformFilter.value = "all";
  elements.traceSearchInput.value = "";
  state.seenRawPageEventIds.clear();
  state.hasOmittedSlots = false;
  state.pendingNavigationInputs = null;
  state.startupAppMeasurementUpdates = null;
  state.seenLivePageFingerprintCounts.clear();
  state.matchedHistoricalPageFingerprintCounts.clear();
  // Manual clear doesn't remove commands from the site's queues. Keep only
  // slot identities so resume/load cannot revive cleared calls or link them.
  if (navigation) state.seenPageOccurrenceIds.clear();
  state.seenLegacyHistoricalFingerprints.clear();
  state.networkObservations.clear();
  responseContentLoaders.clear();
  pendingAdobeLibraryReads.clear();
  adobeEdgeCorrelationGeneration += 1;
  adobeEdgeCorrelationRequestIds.clear();
  adobeEdgeCorrelationLoads.clear();
  networkRequestRevisions.clear();
  requestSequence = 0;
  chrome.runtime.sendMessage({
    type: "mfr:clear-buffer",
    tabId
  }).catch(() => {});
  recalculate();
  if (notify) {
    showToast("セッションをクリアしました。");
  }
}

function setPageCaptureStatus(status) {
  state.pageCaptureStatus = status;
  const descriptions = {
    pending: "ページ内入力：接続確認中",
    connected: "ページ内入力：監視中（HTTPとは別に取得）",
    paused: "ページ内入力：一時停止",
    disconnected: "ページ内入力：未接続 — 現在のページ監視への接続を確認できません。取得済みログとは別の状態です。「再読込して記録」で再接続できます。",
    unconfirmed: "ページ内入力：監視応答なし — Queue/APIの未実行とは区別してください。「再読込して記録」で再接続できます。"
  };
  if (elements.pageCaptureStatus) {
    elements.pageCaptureStatus.textContent = descriptions[status] || descriptions.pending;
    elements.pageCaptureStatus.classList.toggle("capture-disconnected", ["disconnected", "unconfirmed"].includes(status));
  }
}

function acceptPageCaptureHeartbeat(rawEvent) {
  if (!state.recording || (rawEvent?.frameId ?? 0) !== 0 || rawEvent?.isTopFrame === false) return;
  // A fresh MAIN-world reply certifies the current document even when its first
  // document_start event arrived before DevTools' onNavigated notification.
  // Queue entries, buffered snapshots and another check's replies cannot do so.
  if (!pageCaptureProbeId || rawEvent?.eventType !== "page-snapshot" ||
      rawEvent.payload?.captureProbeId !== pageCaptureProbeId ||
      typeof rawEvent.sessionId !== "string" || !rawEvent.sessionId) return;
  const previousScope = state.documentCapturePageIds.get(rawEvent.sessionId);
  state.documentCapturePageIds.set(rawEvent.sessionId, state.capturePageId);
  const firstReply = pageCaptureConfirmedProbeId !== pageCaptureProbeId;
  pageCaptureConfirmedProbeId = pageCaptureProbeId;
  window.clearTimeout(pageCaptureWatchdog);
  setPageCaptureStatus("connected");
  return { previousScope, firstReply };
}

async function setRecording(active) {
  const checkGeneration = ++pageCaptureCheckGeneration;
  window.clearTimeout(pageCaptureWatchdog);
  state.recording = Boolean(active);
  const probeId = state.recording ? crypto.randomUUID() : "";
  pageCaptureProbeId = probeId;
  pageCaptureConfirmedProbeId = "";
  if (!state.recording) setPageCaptureStatus("paused");
  else setPageCaptureStatus("pending");
  elements.recordingDot.classList.toggle("paused", !state.recording);
  elements.recordingLabel.textContent = state.recording ? "記録中" : "一時停止";
  elements.toggleRecordingButton.textContent = state.recording
    ? "一時停止"
    : "記録を再開";
  const response = await panelConnection.setRecording(state.recording, probeId).catch(() => null);
  if (checkGeneration !== pageCaptureCheckGeneration || !state.recording) return;
  // Receiving this check's top-frame MAIN reply is stronger evidence than a
  // delayed control-channel failure during navigation.
  if (pageCaptureConfirmedProbeId === probeId) return;
  if (!response?.ok || response.bridgeAvailable === false) {
    setPageCaptureStatus("disconnected");
  } else if (state.pageCaptureStatus !== "connected") {
    pageCaptureWatchdog = window.setTimeout(() => {
      if (checkGeneration === pageCaptureCheckGeneration && state.recording && state.pageCaptureStatus === "pending") setPageCaptureStatus("unconfirmed");
    }, 2000);
  }
}

function buildExportData({ sgtmFailureSummaries, sgtmSuppressionSummaries } = {}) {
  // A save can land between capture and the next debounced validation.
  // Export the derived items and links for those requests in the same snapshot.
  if (recalculateTimer !== null) recalculate(true);
  const warnings = state.warnings.map(warningForOutput);
  const warningsById = new Map(
    warnings.map((warning) => [warning.id, warning])
  );
  const bodyByGroup = new Map(state.capturedRequests.map(r => [r.id, r.rawBody]));
  const events = state.validatedEvents.map((event) => {
    const {
      warnings: eventWarnings,
      ...eventData
    } = event;
    const { adobeCallerAssetKey, adobeCallerKeys, appMeasurementHitKey, ...exportContext } = event.context || {};
    const relatedBody = bodyByGroup.get(event.context?.requestGroupId);
    const exportPayload = sanitizeOutputValue(event.payload, {
      relatedBody, relatedUrl: event.request?.url,
      exportMode: state.maskPersonalData || state.maskSecrets
    });
    if (event.source === "appmeasurement" && exportContext.pageInputCall) {
      exportContext.pageInputCall = { ...exportContext.pageInputCall, arguments: exportPayload.arguments };
    }
    return sanitizeOutputValue({
      ...eventData,
      destinationId: displayedDestinationId(event, { relatedBody: relatedBody ?? event.payload, relatedUrl: event.request?.url }),
      transactionId: state.maskPersonalData && event.transactionId
        ? "[REDACTED:transaction-id]"
        : event.transactionId,
      eventId: state.maskPersonalData && event.eventId
        ? "[REDACTED:event-id]"
        : event.eventId,
      payload: exportPayload,
      request: event.request
        ? {
            ...event.request,
            url: sanitizeUrl(event.request.url, {
              relatedBody,
              maskPersonalData: state.maskPersonalData,
              maskSecrets: state.maskSecrets
            })
          }
        : null,
      context: sanitizeOutputValue({
        ...exportContext,
        ...(requestRouteFor(event) ? { requestRoute: requestRouteFor(event) } : {})
      }, {
        exportMode: state.maskPersonalData || state.maskSecrets
      }),
      warnings: eventWarnings.map((warning) =>
        warningsById.get(warning.id) || warningForOutput(warning)
      )
    }, {
      relatedBody, relatedUrl: event.request?.url,
      exportMode: state.maskPersonalData || state.maskSecrets
    });
  });
  const requests = physicalRequests().map((group) =>
    sanitizeOutputValue({
      id: group.id,
      capturePageId: group.capturePageId,
      timestamp: group.timestamp,
      request: {
        ...group.request,
        url: sanitizeUrl(group.request.url, {
          relatedBody: group.rawBody,
          maskPersonalData: state.maskPersonalData,
          maskSecrets: state.maskSecrets
        })
      },
      body: group.rawBody,
      requestBodyFormat: group.requestBodyFormat,
      ...(group.requestBodyNote ? { requestBodyNote: group.requestBodyNote } : {}),
      ...(group.destinationConflict ? { destinationConflict: true, destinationNote: group.destinationNote } : {}),
      ...(group.requestBodyIncomplete ? { requestBodyIncomplete: true } : {}),
      ...(group.unpairedHar ? { unpairedHar: true } : {}),
      // Explicit false distinguishes terminal status=0 from legacy HAR snapshots.
      pendingHar: Boolean(group.pendingHar),
      ...(group.parseFailed ? { parseFailed: true } : {}),
      response: responseForOutput(group.pendingHar && group.response && group.response.body == null
        ? { ...group.response, availability: "pending" } : group.response, group),
      family: group.family,
      classified: group.classified,
      requestRoute: requestRouteFor(group) || null,
      initiatorPath: requestInitiatorFor(group),
      derivedEventIds: group.events.map((event) => event.id)
    }, {
      relatedUrl: group.request.url,
      exportMode: state.maskPersonalData || state.maskSecrets
    })
  );
  const pageNetworkLinks = state.pageNetworkLinks.map((link) =>
    sanitizeOutputValue(structuredClone(link), {
      exportMode: state.maskPersonalData || state.maskSecrets
    })
  );
  const traceSources = sanitizeOutputValue(
    structuredClone(state.traceSources),
    { exportMode: state.maskPersonalData || state.maskSecrets }
  );
  // Keep Assurance's existing alias scope and the original array positions.
  // Each sGTM group is projected separately with all its logical events.
  const traceOptions = { exportMode: state.maskPersonalData || state.maskSecrets };
  const eventPositions = new Map(state.traceEvents.map((event, index) => [event.id, index]));
  const groupedPositions = new Set();
  const positionsByTransaction = state.traceTransactions.map(transaction => {
    if (transaction.kind !== "sgtm-preview") return null;
    const positions = (transaction.eventIds || []).map(id => eventPositions.get(id) ?? null);
    for (const position of positions) if (position !== null) groupedPositions.add(position);
    return positions;
  });
  const traceEvents = sanitizeOutputValue(traceEventsForOutput(
    state.traceEvents.map((event, i) => groupedPositions.has(i) ? null : event)
  ), traceOptions);
  const traceTransactions = sanitizeOutputValue(
    state.traceTransactions.map((tx, i) => positionsByTransaction[i] ? null : tx), traceOptions
  );
  state.traceTransactions.forEach((transaction, index) => {
    const positions = positionsByTransaction[index];
    if (!positions) return;
    const present = positions.filter(position => position !== null);
    const rawEvents = present.map(position => state.traceEvents[position]);
    const displayed = sgtmTraceForOutput(transaction, rawEvents, traceOptions);
    traceTransactions[index] = { ...displayed.transaction, eventPositions: positions };
    present.forEach((position, i) => { traceEvents[position] = displayed.events[i]; });
    sgtmFailureSummaries?.push(sgtmFailureSummaryForOutput(transaction, rawEvents, displayed));
    sgtmSuppressionSummaries?.push(sgtmSuppressionSummaryForOutput(transaction, rawEvents, displayed));
  });
  // Here transactionId is the recorder's internal trace reference, not an
  // order ID. Only restore references to already-sanitized transaction IDs.
  const traceKeys = new Map(state.traceTransactions.map((trace, i) => [trace.id, traceTransactions[i].id]));
  const traceReferences = (rows = []) => {
    const safe = sanitizeOutputValue(structuredClone(rows), {
      exportMode: state.maskPersonalData || state.maskSecrets
    });
    rows.forEach((row, i) => {
      if (traceKeys.has(row.transactionId)) safe[i].transactionId = traceKeys.get(row.transactionId);
    });
    return safe;
  };
  const browserTraceLinks = traceReferences(state.browserTraceLinks);
  const browserTraceDiagnostics = traceReferences(state.browserTraceDiagnostics);
  return {
    format: "martech-flight-recorder-session",
    version: globalThis.chrome?.runtime?.getManifest?.().version ?? "unknown",
    personalDataMasked: state.maskPersonalData,
    secretsMasked: state.maskSecrets,
    preserveLog: state.preserveLog,
    captureDiagnostics: { pageInput: state.pageCaptureStatus, recordingRequested: state.recording },
    exportedAt: new Date().toISOString(),
    page: sanitizeOutputValue(state.page, {
      exportMode: state.maskPersonalData || state.maskSecrets
    }),
    project: sanitizeOutputValue(state.rules.project, {
      exportMode: state.maskPersonalData || state.maskSecrets
    }),
    summary: {
      ...structuredClone(state.summary),
      ...networkRequestCounts(requests, state.networkObservations),
      downstreamTransactionCount: traceTransactions.length,
      externalTraceEventCount: traceEvents.length
    },
    warnings,
    requests,
    pageNetworkLinks,
    externalTraces: {
      sources: traceSources,
      events: traceEvents,
      transactions: traceTransactions,
      browserLinks: browserTraceLinks,
      browserDiagnostics: browserTraceDiagnostics
    },
    events
  };
}

function sgtmTraceForOutput(transaction, events, options = {}) {
  // A tag may copy user_id from Event Data into an unrelated outbound key.
  // Index aliases once per group for URL strings, not once per outbound.
  const group = { transaction, events };
  const linkedValues = (events.length || transaction.inboundRequest) && (state.maskPersonalData || state.maskSecrets)
    ? collectLinkedSensitiveValues(group, state) : undefined;
  return sanitizeOutputValue(group, { ...options, linkedValues });
}

function sgtmFailureSummaryForOutput(transaction, events, displayed) {
  return sanitizeOutputValue(buildSgtmFailureSummary(transaction, events, {
    displayTransaction: displayed.transaction,
    displayEvents: displayed.events
  }));
}

function sgtmSuppressionSummaryForOutput(transaction, events, displayed = sanitizeOutputValue({ transaction, events })) {
  return sanitizeOutputValue(buildSgtmSuppressionSummary(transaction, events, {
    displayEvents: displayed.events
  }));
}

function reportHtml(data, { sgtmFailureSummaries = [], sgtmSuppressionSummaries = [], adobeIngressModels = [], adobeOutcomeModels = [], browserLinkPresentations = [], reportPositions = timelinePlacements(data.events) } = {}) {
  const eventsById = new Map(
    data.events.map((event) => [event.id, event])
  );
  const externalTraceEventsById = new Map(
    (data.externalTraces?.events || []).map((event) => [event.id, event])
  );
  const reportJson = (value) => {
    if (value === undefined) {
      return "—";
    }
    try {
      return JSON.stringify(value, null, 2) ?? "—";
    } catch {
      return String(value);
    }
  };
  const reportHitRows = hit => sgtmCoreHitRows(hit).map(({ name, label, value }) => [name, label, value]);
  const reportSgtmOutbound = (outbound, index, total, prefix, events) => {
    const request = outbound?.request || {};
    const response = outbound?.response || {};
    const tag = sgtmObservedParentTag(outbound, events);
    const logicalHits = Array.isArray(outbound?.logicalHits)
      ? outbound.logicalHits
      : [];
    const statusCode = response.statusCode ?? response.status;
    const platformLabel = outbound?.classifier?.label ||
      outbound?.platformLabel ||
      logicalHits[0]?.label ||
      "外部HTTP";
    const tagName = tag.name || tag.displayName || "タグ名を取得できません";
    const tagStatus = outbound?.tagStatus || tag.execute || tag.status || "—";
    const httpSuccess = outbound?.httpSuccess === true ||
      (outbound?.httpSuccess == null && statusCode >= 200 && statusCode < 300);
    const httpResult = statusCode == null
      ? "HTTP status未取得"
      : httpSuccess
        ? `HTTP ${statusCode} · 2xx`
        : `HTTP ${statusCode} · 非2xx`;
    const expectedStatus = outbound?.expectedStatusMatched === true
      ? "媒体期待status一致"
      : outbound?.expectedStatusMatched === false
        ? "媒体期待status外"
        : "媒体期待status判定なし";
    const successRule = outbound?.classifier?.successRule || "";
    const association = sgtmOutboundAssociationPresentation(
      outbound,
      externalTraceEventsById, events
    );
    const requestBody = request.parsedBody ?? request.body ?? null;
    const requestBodyPresentation = sgtmHttpBodyPresentation(requestBody, {
      bodyState: request.bodyState,
      kind: "Request",
      method: request.method
    });
    const hitCards = logicalHits.map((hit, hitIndex) => {
      const rows = reportHitRows(hit);
      return `
        <section class="sgtm-hit">
          <h5>${sgtmHitHeading(outbound, hitIndex, logicalHits.length)} — ${escapeHtml(hit.eventName || "event")}</h5>
          ${rows.length > 0
            ? `<table class="sgtm-hit-table"><tbody>${rows.map(([name, label, value]) => `
                <tr>
                  <th>${escapeHtml(label)}<br><code>${escapeHtml(name)}</code></th>
                  <td>${escapeHtml(reportJson(value))}</td>
                </tr>
              `).join("")}</tbody></table>`
            : "<p>共通化できるhit項目はありません。</p>"}
        </section>
      `;
    }).join("") || "<p>このRequestから共通hit項目は抽出されていません。</p>";
    return `
      <article class="sgtm-outbound-card" id="${prefix}outbound-${index}">
        <div class="sgtm-outbound-heading">
          <div>
            <span class="sgtm-kicker">出口HTTP #${index + 1} ／ 全${total}本</span>
            <h4 class="sgtm-outbound-platform">${escapeHtml(platformLabel)}</h4>
            <p class="sgtm-outbound-tag"><span>発火タグ</span><strong>${escapeHtml(tagName)}</strong></p>
          </div>
          <span class="sgtm-http-status">${escapeHtml(httpResult)}${outbound.partialFailure ? " · API部分失敗" : ""}</span>
        </div>
        <p class="sgtm-outbound-meta">
          ${tag.type ? `タグ種別 <strong>${escapeHtml(tag.type)}</strong> · ` : ""}
          実行結果 <strong>${escapeHtml(tagStatus)}</strong>
          · ${escapeHtml(expectedStatus)}${successRule ? ` <strong>(${escapeHtml(successRule)})</strong>` : ""}
        </p>
        <div class="sgtm-outbound-association">
          <span>発火元イベント名 <strong>${escapeHtml(association.eventLabel)}</strong>${sgtmOccurrenceLabel(outbound)}</span>
          ${association.reasonLabel ? `<span>理由 <strong>${escapeHtml(association.reasonLabel)}</strong></span>` : ""}
          ${association.note ? `<small>${escapeHtml(association.note)}</small>` : ""}
        </div>
        <p class="sgtm-outbound-url"><strong>HTTP:</strong> ${escapeHtml(request.method || "メソッド未取得")} ${escapeHtml(request.url || "—")}</p>
        <div class="sgtm-hit-list">${hitCards}</div>
        <details class="sgtm-payload-details">
          <summary>Query／Header／Body／Response JSON</summary>
          <div class="sgtm-payload-grid">
            <section><h5>Query</h5><pre>${escapeHtml(reportJson(request.query || {}))}</pre></section>
            <section><h5>Request Headers</h5><pre>${escapeHtml(reportJson(request.headers || {}))}</pre></section>
            <section><h5>Request Body</h5>${requestBodyPresentation.hasBody
              ? `<pre>${escapeHtml(reportJson(requestBody))}</pre>`
              : `<p>${escapeHtml(requestBodyPresentation.emptyLabel)}${Object.keys(request.query || {}).length > 0 ? " 送信パラメータはQueryにあります。" : ""}</p>`}</section>
            <section><h5>Response Header · HTTP ${escapeHtml(statusCode ?? "未取得")}</h5><pre>${escapeHtml(reportJson(response.headers || {}))}</pre>
              <h5>Response Body</h5>${renderDownstreamBody(response.parsedBody ?? response.body ?? null, { bodyState: response.bodyState, kind: "Response" })}</section>
          </div>
        </details>
      </article>
    `;
  };
  const warningRows = data.warnings.map((item) => `
    <article class="finding ${escapeHtml(item.severity)}">
      <strong>${escapeHtml(item.title)}</strong>
      <p>${escapeHtml(item.detail)}</p>
    </article>
  `).join("") || "<p>検出事項はありません。</p>";

  const relationRows = (data.pageNetworkLinks || []).map((link) => {
    const pageEvent = eventsById.get(link.pageEventId);
    const networkEvent = eventsById.get(link.networkEventId);
    const evidence = (link.evidence || [])
      .map((item) =>
        `${escapeHtml(item.label || item.code || "一致")}：${
          escapeHtml(item.detail || "")
        }`
      )
      .join("<br>");
    return `
      <tr>
        <td>${escapeHtml(pageEvent?.platformLabel || "ページ入力")}</td>
        <td><strong>${escapeHtml(pageEvent?.eventName || "event")}</strong></td>
        <td>${escapeHtml(networkEvent?.platformLabel || "HTTP")}</td>
        <td><strong>${escapeHtml(networkEvent?.eventName || "event")}</strong></td>
        <td>${escapeHtml(link.confidenceLabel || link.confidence || "—")}</td>
        <td>+${escapeHtml(link.deltaMs ?? 0)}ms</td>
        <td>${evidence || "—"}</td>
      </tr>
    `;
  }).join("") || `
    <tr><td colspan="7">十分な一致証拠がある対応はありません。</td></tr>
  `;

  const traceSourcesById = new Map(
    (data.externalTraces?.sources || []).map((source) => [source.id, source])
  );
  const linkedTraceIds = new Set(
    (data.externalTraces?.browserLinks || []).map((link) => link.transactionId)
  );
  const traceDiagnosticsById = new Map(
    (data.externalTraces?.browserDiagnostics || []).map((diagnostic) => [
      diagnostic.transactionId,
      diagnostic
    ])
  );
  const traceRows = (data.externalTraces?.transactions || []).map(
    (transaction, transactionPosition) => {
      const isSgtm = transaction.kind === "sgtm-preview";
      const statuses = (isSgtm
        ? [
            clientClaimLabel(transaction.clientClaimed),
            transaction.tagSuccessCount > 0
              ? `Tag成功 ${transaction.tagSuccessCount}`
              : "",
            transaction.tagFailureCount > 0
              ? `Tag失敗 ${transaction.tagFailureCount}`
              : "",
            transaction.destinationRejectedTagCount > 0 ? `送信抑止 ${transaction.destinationRejectedTagCount}` : "",
            transaction.httpSuccessCount > 0
              ? `HTTP 2xx ${transaction.httpSuccessCount}`
              : "",
            transaction.httpFailureCount > 0
              ? `HTTP非2xx ${transaction.httpFailureCount}`
              : "",
            transaction.partialFailureCount > 0 ? `API部分失敗 ${transaction.partialFailureCount}` : "",
            transaction.expectedStatusMismatchCount > 0
              ? `媒体期待status外 ${transaction.expectedStatusMismatchCount}`
              : "",
            transaction.outboundCount === 0 ? "outbound未観測" : ""
          ]
        : [
            transaction.hasAepDatasetRouting ? "AEP dataset route" : "",
            transaction.hasAepDatasetValidation ? "AEP XDM検証観測" : "",
            transaction.hasAepRoutingValidationMatch ? "Dataset / Flow / Schema一致" : "",
            transaction.aepValidationErrorCount > 0 ? "AEP validation error" : "",
            transaction.hasAnalyticsAcceptedHit ? "AA hit accepted" : "",
            ...analyticsDropPresentations(transaction).map((item) => item.label),
            transaction.hasAnalyticsPostProcessed ? "AA処理済み" : "",
            transaction.hasTargetDecision ? "Target decision" : "",
            transaction.hasTargetNotification
              ? `Target ${(transaction.targetNotificationTypes || []).join("/") || "proposition"}通知`
              : "",
            transaction.hasPropositionEvent && !transaction.hasTargetNotification
              ? `Proposition ${(transaction.propositionEventTypes || []).join("/") || "event"}観測`
              : "",
            transaction.hasTargetA4tPayload ? "A4T payload" : "",
            transaction.hasTargetExchange && !transaction.hasTargetA4tPayload
              ? "Target exchange"
              : "",
            transaction.hasTargetTrace ? "Target trace" : "",
            targetReportingExchangePresentation(transaction)?.label || "",
            targetNotEnabledPresentation(transaction)?.label || ""
          ]).filter(Boolean);
      const browserLink = (data.externalTraces?.browserLinks || []).find(
        (link) => link.transactionId === transaction.id
      );
      const browserDiagnostic = traceDiagnosticsById.get(transaction.id);
      return `
        <tr>
          <td>${escapeHtml(formatTime(transaction.timestamp))}</td>
          <td>${escapeHtml(traceSourcesById.get(transaction.sourceId)?.fileName || (isSgtm ? "sGTM Preview JSON" : "Assurance JSON"))}</td>
          <td><code>${escapeHtml(transaction.requestKey || "—")}</code></td>
          <td>${escapeHtml(statuses.join(" · ") || (isSgtm ? "sGTM処理" : "Edge処理"))}</td>
          <td>${escapeHtml(isSgtm ? (transaction.outboundPlatformLabels || transaction.outboundPlatforms || []).join(", ") || "—" : (transaction.reportSuites || []).join(", ") || "—")}</td>
          <td>${escapeHtml(isSgtm ? (transaction.eventNames || [transaction.eventName]).filter(Boolean).join(" / ") || "—" : (transaction.datasetIds || []).join(", ") || "—")}</td>
          <td>${browserLinkPresentations[transactionPosition] != null
            ? escapeHtml(browserLinkPresentations[transactionPosition])
            : linkedTraceIds.has(transaction.id)
            ? escapeHtml(browserLink?.relationType === "sgtm-inbound-http" ? "受信HTTP完全一致" : "requestId／XDM _id一致")
            : escapeHtml(browserDiagnostic?.label || "未リンク")}</td>
        </tr>
      `;
    }
  ).join("") || `
    <tr><td colspan="7">Downstream traceは読み込まれていません。</td></tr>
  `;

  const sgtmDetailCards = (data.externalTraces?.transactions || [])
    .filter((transaction) => transaction.kind === "sgtm-preview")
    .map((transaction, transactionPosition) => {
      const events = Array.isArray(transaction.eventPositions)
        ? transaction.eventPositions.map(i => Number.isInteger(i) ? data.externalTraces.events[i] : null).filter(Boolean)
        : (transaction.eventIds || []).map(id => externalTraceEventsById.get(id)).filter(Boolean);
      const event = events[0];
      const outboundRequests = Array.isArray(transaction.outboundRequests)
        ? transaction.outboundRequests
        : Array.isArray(event?.payload?.outboundRequests)
          ? event.payload.outboundRequests
          : [];
      const inboundRequest = transaction.inboundRequest ||
        event?.payload?.inboundRequest || {};
      const inboundResponse = transaction.inboundResponse ||
        event?.payload?.inboundResponse || {};
      const firingLinks = sgtmFiringLinksByEvent(events, outboundRequests);
      const prefix = `report-sgtm-${transactionPosition}-`;
      const eventNames = events.map((item) =>
        item.eventName || item.name || "event"
      );
      const sourceName = traceSourcesById.get(transaction.sourceId)?.fileName ||
        "sGTM Preview JSON";
      return `
        <article class="sgtm-transaction-card">
          <header class="sgtm-transaction-heading">
            <div>
              <span class="sgtm-kicker">${escapeHtml(sourceName)}</span>
              <h3>${escapeHtml(eventNames.join(" / ") || transaction.eventName || "event")}</h3>
              <p><code>${escapeHtml(transaction.requestKey || "—")}</code> · ${escapeHtml(formatTime(transaction.timestamp))} · ${events.length} logical event${events.length === 1 ? "" : "s"}</p>
            </div>
            <strong>${outboundRequests.length} outbound</strong>
          </header>
          ${renderSgtmFailureSummary(sgtmFailureSummaries[transactionPosition] || buildSgtmFailureSummary(transaction, events), { interactive: false, outboundRequests })}
          ${!events.length ? "<p>論理イベント未記録。HTTPの記録だけを表示します。</p>" : ""}
          <details class="sgtm-payload-details" open>
            <summary>入口 — ブラウザ等 → sGTM（${transaction.inboundMissing ? "入口Request未取得" : "実HTTP・sGTM Preview観測"}）</summary>
            <p class="trace-path-note">${escapeHtml(inboundRequest.method || "—")} ${escapeHtml(inboundRequest.url || "—")}</p>
            <div class="sgtm-payload-grid">
              <section><h5>Query</h5><pre>${escapeHtml(reportJson(inboundRequest.query || {}))}</pre>
                <h5>Request Header</h5><pre>${escapeHtml(reportJson(inboundRequest.headers || {}))}</pre>
                <h5>Request Body</h5>${renderDownstreamBody(inboundRequest.parsedBody ?? inboundRequest.body ?? null, { bodyState: inboundRequest.bodyState, method: inboundRequest.method })}</section>
              <section><h5>Response Header · HTTP ${escapeHtml(inboundResponse.statusCode ?? "未取得")}</h5><pre>${escapeHtml(reportJson(inboundResponse.headers || {}))}</pre>
                <h5>Response Body</h5>${renderDownstreamBody(inboundResponse.parsedBody ?? inboundResponse.body ?? null, { bodyState: inboundResponse.bodyState, kind: "Response" })}</section>
            </div>
          </details>
          <h4>内部処理 — イベントごとの発火タグと送信リクエスト</h4>
          ${events.map((item, index) => `<section><h5>論理イベント ${index + 1}：${escapeHtml(item.eventName || item.name || "event")}</h5>
            ${(item.payload?.transformations || []).map(transformation => `
              <details class="sgtm-payload-details"><summary>Transformation：${escapeHtml(transformation.name || transformation.type || "Event Data差分")}</summary>
                ${renderSgtmTransformationDiff(transformation)}
              </details>`).join("")}
            ${renderSgtmTagTable(item.payload?.tags, index, firingLinks[index], outboundRequests, prefix)}
            ${firingLinks[index].unassigned.length ? `<p>タグ実行を特定できないHTTP：${renderSgtmHttpRefs(firingLinks[index].unassigned, outboundRequests, prefix)}</p>` : ""}
          </section>`).join("")}
          <details class="sgtm-payload-details">
            <summary>内部処理の詳細 — 論理イベント別のClient／Event Data／Tag</summary>
            <pre>${escapeHtml(reportJson(events.map((item) => ({
              eventName: item.eventName || item.name || "event",
              client: item.payload?.client || {},
              eventData: item.payload?.eventData || {},
              transformations: item.payload?.transformations || [],
              tags: item.payload?.tags || []
            }))))}</pre>
          </details>
          <h4>出口 — sGTM → 各媒体（実HTTP・sGTM Preview観測）</h4>
          ${renderSgtmSuppressionSummary(sgtmSuppressionSummaries[transactionPosition] || buildSgtmSuppressionSummary(transaction, events), { interactive: false })}
          ${outboundRequests.length > 0
            ? outboundRequests.map((outbound, index) =>
                reportSgtmOutbound(outbound, index, outboundRequests.length, prefix, events)
              ).join("")
            : "<p>この取引ではoutbound HTTP Requestが観測されていません。</p>"}
        </article>
      `;
    }).join("");

  const adobeDetailCards = (data.externalTraces?.transactions || [])
    .filter((transaction) => transaction.kind !== "sgtm-preview")
    .map((transaction, index) => {
      const events = (transaction.eventIds || [])
        .map((id) => externalTraceEventsById.get(id)).filter(Boolean);
      const ingress = adobeIngressModels[index] || buildAdobeIngress(transaction);
      const services = traceServiceLabels(transaction);
      const title = services.length === 1 && services[0] === "Edge処理"
        ? "AEP Edge処理" : `AEP Edge → ${services.join(" + ")}`;
      return `<article class="sgtm-transaction-card adobe-transaction-card">
        <h3>${escapeHtml(title)}</h3>
        <p>${escapeHtml(traceSourcesById.get(transaction.sourceId)?.fileName || "Assurance JSON")} · ${escapeHtml(transaction.requestKey || "—")}</p>
        ${renderAdobeIngress(ingress, { interactive: false })}
        <section class="detail-section adobe-processing-section">
          <h3>内部処理 — AEP Edgeの処理チェーン</h3>
          <span class="trace-data-source source-assurance">Assuranceの処理記録</span>
          <p>概念上の処理順であり、Adobe内部の物理HTTPではありません。</p>
          <table><thead><tr><th>時刻</th><th>段階</th><th>処理記録</th><th>内容</th></tr></thead><tbody>
            ${events.map((event) => `<tr><td>${escapeHtml(formatTime(event.timestamp))}</td><td>${escapeHtml(event.stageLabel || "—")}</td><td>${escapeHtml(event.name || "—")}</td><td>${escapeHtml(event.stageDescription || "Assuranceの処理記録")}</td></tr>`).join("")}
          </tbody></table>
        </section>
        ${renderTraceOutcomeSummary(transaction, events, adobeOutcomeModels[index], index)}
      </article>`;
    }).join("");

  const reportEventRow = (event) => `
    <tr>
      <td>${escapeHtml(timelineTimeLabel(event, reportPositions.get(event), data.events))}${reportPositions.has(event) ? `<br><small>${escapeHtml(placementDescription(event, reportPositions.get(event), state.timelineOrderMode, formatTime, placementHitName(reportPositions.get(event), data.events)))}</small>` : ""}</td>
      <td>${escapeHtml(event.platformLabel)}${event.context?.requestRoute ? `<br><strong>${escapeHtml(event.context.requestRoute.label)}</strong><br><small>${escapeHtml(event.context.requestRoute.evidence)}</small>` : ""}</td>
      <td>${escapeHtml(eventStagePresentation(event).label)}${event.platform === "adobe_analytics_appmeasurement" && eventRole(event) ? `<br>${escapeHtml(eventRole(event).label)}` : ""}${networkErrorNote(event.request)}${renderInputCallPath(event, true)}${renderAppMeasurementSource(event, true)}</td>
      <td><strong>${escapeHtml(event.eventName)}</strong>${event.context?.unpairedHar ? "<br><strong>履歴・対応未確定（この行が別の送信かは不明）</strong>" : event.context?.pendingHar ? "<br><small>完了前の履歴</small>" : ""}${event.context?.requestBodyNote ? "<br><small>" + escapeHtml(event.context.requestBodyNote) + "</small>" : ""}${event.context?.destinationNote ? "<br><small>" + escapeHtml(event.context.destinationNote) + "</small>" : ""}${event.context?.captureTruncation?.truncated ? "<br><small>取得時に一部省略（保存JSONに省略理由あり）</small>" : ""}</td>
      <td>${escapeHtml(event.value ?? "—")}</td>
      <td>${escapeHtml(event.currency || "—")}</td>
      <td>${event.warnings?.length || 0}</td>
    </tr>
  `;
  const eventRows = timelineSections(data.events, reportPositions).map(({ label, events }) =>
    (label ? `<tr><th colspan="7">${escapeHtml(label)} · ${events.length}件</th></tr>` : "") +
    events.map(reportEventRow).join("")
  ).join("");

  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MarTech Flight Recorder Report</title>
<style>
.aa-hit-stages { min-width: 0; margin: 12px 0 0; padding: 0; border: 0; }
.aa-hit-stages legend { padding: 0 0 6px; color: var(--muted, #586965); font-size: 11px; }
.aa-stage-switcher { position: relative; display: flex; flex-wrap: wrap; gap: 5px; }
.aa-stage-choice { position: absolute; top: 0; left: 0; margin: 0; width: 1px; height: 1px; clip-path: inset(50%); }
.aa-stage-choice + label { padding: 4px 10px; border: 1px solid var(--border, #a8b8b2); border-radius: 6px; color: var(--muted, #475953); font-size: 11px; cursor: pointer; }
.aa-stage-choice:checked + label { color: var(--teal, #185c4b); border-color: var(--teal-deep, #28775c); font-weight: 700; }
.aa-stage-choice:focus-visible + label { outline: 2px solid currentColor; }
.aa-stage-panel { order: 1; width: 100%; min-width: 0; }
.aa-stage-choice:not(:checked) + label + .aa-stage-panel { display: none; }
  :root{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Hiragino Sans",sans-serif;color:#172126;background:#f3f6f5}
  body{max-width:1200px;margin:0 auto;padding:32px}
  header,.card{background:#fff;border:1px solid #dfe7e4;border-radius:12px;padding:22px;margin-bottom:14px}
  h1{margin:0 0 8px;font-size:24px}h2{font-size:16px;margin:0 0 12px}p{line-height:1.65;color:#5d6b70}
  .meta{font-size:12px}.metrics{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin-top:18px}
  .metric{padding:12px;border-radius:8px;background:#f4f8f7}.metric span{display:block;color:#718087;font-size:11px}.metric strong{font-size:24px}
  .finding{padding:10px 12px;border-left:4px solid #5b9bd5;background:#f8fafb;margin:8px 0}.finding.error{border-left-color:#d85c50}.finding.warning{border-left-color:#e4a839}.finding p{margin:4px 0 0;font-size:12px}
  table{width:100%;border-collapse:collapse;font-size:12px}th,td{padding:9px;border-bottom:1px solid #e5ebE9;text-align:left}th{color:#607077}
  pre{overflow:auto;padding:14px;border-radius:8px;color:#dce8e4;background:#11191d;font-size:10px;line-height:1.5}
  .adobe-transaction-card .detail-section{margin:20px 0}.adobe-transaction-card table{table-layout:fixed}.adobe-transaction-card td,.adobe-transaction-card th,.trace-path-note{overflow-wrap:anywhere}.adobe-transaction-card pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:420px}.adobe-transaction-card details{margin-top:12px}.adobe-transaction-card summary{cursor:pointer}.trace-data-source{display:inline-block;font-size:10px;padding:3px 6px;border:1px solid currentColor;border-radius:5px}.source-http{color:#285d9f}.source-assurance{color:#7545a1}
  .sgtm-transaction-card{border:1px solid #dfe7e4;border-radius:10px;padding:16px;margin:14px 0;background:#f8fbfa}.sgtm-transaction-heading,.sgtm-outbound-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:16px}.sgtm-transaction-heading h3,.sgtm-outbound-heading h4{margin:3px 0 5px;overflow-wrap:anywhere}.sgtm-transaction-heading p,.sgtm-outbound-meta{margin:4px 0;font-size:11px}.sgtm-kicker{color:#287f68;font-size:10px;font-weight:700;text-transform:uppercase}.sgtm-outbound-card{border:1px solid #d9e4e1;border-left:4px solid #2ca785;border-radius:8px;padding:14px;margin-top:12px;background:#fff}.sgtm-http-status{white-space:nowrap;border:1px solid #b9d8cf;border-radius:999px;padding:4px 8px;color:#176a55;background:#eef8f5;font-size:10px;font-weight:700}.sgtm-hit-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px;margin-top:12px}.sgtm-hit{border:1px solid #e2ebe8;border-radius:7px;padding:10px}.sgtm-hit h5,.sgtm-payload-grid h5{margin:0 0 8px}.sgtm-hit-table th{width:38%;vertical-align:top}.sgtm-hit-table td{white-space:pre-wrap;overflow-wrap:anywhere}.sgtm-payload-details{margin-top:12px}.sgtm-payload-details summary{cursor:pointer;font-weight:700;color:#34534b}.sgtm-payload-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:10px}.sgtm-payload-grid pre{max-height:320px;white-space:pre-wrap;overflow-wrap:anywhere}@media(max-width:760px){.metrics,.sgtm-payload-grid{grid-template-columns:1fr}.sgtm-transaction-heading,.sgtm-outbound-heading{display:block}.sgtm-http-status{display:inline-block;margin-top:6px}}
  .sgtm-outbound-platform{margin:4px 0 0!important;color:#1f5f9f;font-size:18px}.sgtm-outbound-tag{display:flex;align-items:baseline;flex-wrap:wrap;gap:6px 9px;margin:8px 0 0!important}.sgtm-outbound-tag span{padding:2px 6px;border:1px solid #b9d2eb;border-radius:999px;color:#1f5f9f;background:#eef6fd;font-size:10px;font-weight:700}.sgtm-outbound-tag strong{font-size:14px;overflow-wrap:anywhere}.sgtm-outbound-association{display:flex;flex-wrap:wrap;gap:5px 14px;margin:9px 0;padding:8px;border:1px solid #dfd4ed;border-radius:6px;background:#faf7fd;font-size:11px}.sgtm-outbound-association small{flex-basis:100%;color:#6f6578}.sgtm-outbound-url{padding:8px;border:1px solid #e2e9e7;border-radius:6px;background:#f8fbfa;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10px;overflow-wrap:anywhere}.sgtm-payload-grid section>p{margin:0;padding:12px;border:1px dashed #d9e4e1;border-radius:7px;background:#f8fbfa;font-size:11px}@media(max-width:760px){.sgtm-outbound-heading{display:block}.sgtm-outbound-platform{font-size:16px}}
  .sgtm-failure-summary{margin:14px 0;padding:12px;border:1px solid #e4b6b0;border-radius:8px;background:#fff5f3}.sgtm-failure-list{display:grid;gap:10px}.sgtm-failure-card{padding:10px;border-left:3px solid #d85c50;background:#fff;overflow-wrap:anywhere;break-inside:avoid}.sgtm-failure-heading{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}.sgtm-failure-meta,.sgtm-failure-path,.sgtm-failure-observation{margin:7px 0;color:#657773;font-size:10px;line-height:1.5}.sgtm-failure-meta span{margin-right:12px}.sgtm-failure-reason{white-space:pre-wrap;font-size:11px;line-height:1.6}.sgtm-failure-codes{color:#9a493d;font-size:11px}.sgtm-failure-heading .trace-status-chip{display:inline-block;margin-left:5px;padding:2px 5px;border:1px solid #dfaca5;border-radius:4px;color:#a43d31;font-size:10px}
  .sgtm-suppression-summary{margin:14px 0;padding:12px;border:1px solid #d7b36b;border-radius:8px;background:#fffbef;break-inside:avoid}.sgtm-suppression-list{display:grid;gap:10px}.sgtm-suppression-card{padding:10px;border-left:3px solid #c7952b;background:#fff;overflow-wrap:anywhere}.sgtm-suppression-card header{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}.sgtm-suppression-card p,.sgtm-suppression-card blockquote{font-size:11px;line-height:1.6}.sgtm-suppression-card blockquote{margin:9px 0;padding:9px;background:#f7f4eb;white-space:pre-wrap}.sgtm-suppression-path{color:#657773}.sgtm-suppression-card .trace-status-chip{display:inline-block;margin-left:5px;padding:3px 6px;border:1px solid #dbbc7c;border-radius:4px;color:#88600f}.sgtm-suppression-card .trace-status-chip.processed{border-color:#91b8a3;color:#28734f}
</style>
</head>
<body>
  <header>
    <h1>MarTech Flight Recorder</h1>
    <p class="meta">${escapeHtml(data.project || "Default project")} · ${escapeHtml(data.page?.url || "")}<br>${escapeHtml(data.exportedAt)}</p>
    <div class="metrics">
      <div class="metric"><span>解析項目</span><strong>${data.summary.eventCount}</strong></div>
      <div class="metric"><span>HTTP Requests</span><strong>${data.summary.unpairedHistoryCount ? "少なくとも " : ""}${data.summary.physicalRequestCount}</strong>${data.summary.unpairedHistoryCount ? "対応未確定の履歴 " + data.summary.unpairedHistoryCount + " 行" : ""}</div>
      <div class="metric"><span>HTTP判別</span><strong>${data.summary.networkCount}</strong></div>
      <div class="metric"><span>Downstream</span><strong>${data.summary.downstreamTransactionCount || 0}</strong></div>
      <div class="metric"><span>Errors</span><strong>${data.summary.errorCount}</strong></div>
      <div class="metric"><span>Warnings</span><strong>${data.summary.warningCount}</strong></div>
    </div>
  </header>
  <section class="card"><h2>Findings</h2>${warningRows}</section>
  <section class="card">
    <h2>ページ入力 ↔ HTTP（${data.pageNetworkLinks?.length || 0}件）</h2>
    <table><thead><tr><th>Page platform</th><th>ページ入力</th><th>HTTP platform</th><th>HTTP解析項目</th><th>確度</th><th>差</th><th>一致証拠</th></tr></thead>
    <tbody>${relationRows}</tbody></table>
  </section>
  <section class="card">
    <h2>Downstream — Edge／sGTM以降（${data.summary.downstreamTransactionCount || 0}件）</h2>
    <p>Assuranceの論理処理観測と、sGTM PreviewのClient／Event Data／Tag／outbound HTTP観測です。媒体管理画面への登録や広告帰属までは証明しません。</p>
    <table><thead><tr><th>Time</th><th>Source</th><th>Request key</th><th>処理結果</th><th>宛先／Scope</th><th>Event／Dataset</th><th>ブラウザ対応</th></tr></thead>
    <tbody>${traceRows}</tbody></table>
  </section>
  ${sgtmDetailCards
    ? `<section class="card">
        <h2>sGTM outbound Request／logical hit詳細</h2>
        <p>Tag Assistant Previewで実際に観測されたoutbound HTTPと、そこから抽出した共通hit項目です。Tag結果、HTTP status、媒体の期待status判定は別々に表示します。</p>
        ${sgtmDetailCards}
      </section>`
    : ""}
  ${adobeDetailCards ? `<section class="card"><h2>Adobe — 入口／内部処理／出口</h2><p>入口のブラウザHTTPと、Assuranceの論理処理記録を区別しています。AssuranceをAdobe内部のHTTP Request／Responseとは扱いません。</p>${adobeDetailCards}</section>` : ""}
  <section class="card">
    <h2>解析タイムライン</h2>
    <p>復元分：${state.timelineOrderMode === "separate" ? "下にまとめて表示" : "推定位置に表示"}。既存Queueの取得時刻は、実行時刻ではありません。</p>
    <table><thead><tr><th>Time</th><th>Platform</th><th>観測元</th><th>解析項目</th><th>Value</th><th>Currency</th><th>Findings</th></tr></thead>
    <tbody>${eventRows}</tbody></table>
  </section>
  <section class="card"><h2>${data.personalDataMasked || data.secretsMasked ? "JSON（表示中のマスク状態を反映）" : "Raw values JSON"}</h2><pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre></section>
</body>
</html>`;
}

async function loadRules() {
  elements.rulesEditor.value = JSON.stringify(state.rules, null, 2);
  try {
    const { mfrRules } = await chrome.storage.local.get("mfrRules");
    if (mfrRules === undefined) return;
    // Keep an invalid legacy configuration editable, but never run it or
    // overwrite storage until the user explicitly saves or resets.
    elements.rulesEditor.value = JSON.stringify(mfrRules, null, 2);
    assertValidRules(mfrRules);
    state.rules = mfrRules;
  } catch (error) {
    elements.rulesStatus.textContent = `保存済みルールを適用できないため、初期ルールで検査します: ${error.message}`;
    elements.rulesStatus.className = "rules-status error";
  } finally {
    // The HTML starts locked so a delayed initial read cannot overwrite edits.
    elements.saveRulesButton.disabled = elements.resetRulesButton.disabled = false;
    elements.rulesEditor.readOnly = false;
  }
}

async function saveRules(reset) {
  if (elements.saveRulesButton.disabled) return;
  elements.saveRulesButton.disabled = elements.resetRulesButton.disabled = true;
  elements.rulesEditor.readOnly = true;
  try {
    const next = reset ? structuredClone(DEFAULT_RULES) : JSON.parse(elements.rulesEditor.value);
    assertValidRules(next);
    const formatted = JSON.stringify(next, null, 2);
    await chrome.storage.local.set({ mfrRules: next });
    state.rules = next;
    elements.rulesEditor.value = formatted;
  } catch (error) {
    elements.rulesStatus.textContent = `保存できません: ${error.message}`;
    elements.rulesStatus.className = "rules-status error";
    return;
  } finally {
    elements.saveRulesButton.disabled = elements.resetRulesButton.disabled = false;
    elements.rulesEditor.readOnly = false;
  }
  recalculate();
  elements.rulesStatus.textContent = reset ? "初期ルールへ戻しました。" : "保存しました。現在のセッションを再検査しました。";
  elements.rulesStatus.className = "rules-status success";
  if (!reset) showToast("Team rulesを保存しました。");
}

async function loadRecordingPreferences() {
  try {
    const stored = await chrome.storage.local.get(["mfrPreserveLog", "mfrDetailLinkPosition"]);
    // A click during the initial read supersedes only the setting it changed.
    if (!state.preserveLogEdited) state.preserveLog = stored.mfrPreserveLog === true;
    if (!state.detailPositionEdited) state.detailLinkPosition = stored.mfrDetailLinkPosition === "bottom" ? "bottom" : "top";
  } catch {
    // A storage failure should not prevent capturing the inspected page.
  }
  renderPreserveLogToggle();
  elements.detailLinkPosition.value = state.detailLinkPosition;
}

async function loadBufferedEvents() {
  const generation = captureGeneration;
  const capturePageId = state.capturePageId;
  state.pageReplayPending = true;
  const response = await chrome.runtime.sendMessage({
    type: "mfr:get-buffer",
    tabId
  }).catch(() => null);
  if (generation !== captureGeneration) return;
  if (response?.events?.some(event => event.frameVisitUnconfirmed && event.frameId > 0 &&
      event.eventType === "alloy-command")) {
    state.unconfirmedFrameReplay = { page: capturePageId };
    showToast("iframeの復帰が未確認のため、このページのWeb SDK入力とHTTPの照合を保留しました。", "warning");
  }
  // BFCache reuses sessionId. Only isolate a prior visit if we actually
  // saw this same document again. A different document starting in the
  // worker can precede onNavigated and is not evidence of a return.
  const latestVisit = new Map();
  if (state.preserveLog) {
    for (const { sessionId, bufferPage } of response?.events || []) {
      if (sessionId && Number.isInteger(bufferPage)) {
        latestVisit.set(sessionId, Math.max(latestVisit.get(sessionId) ?? 0, bufferPage));
      }
    }
  }
  for (const rawEvent of response?.events || []) {
    const previous = Number.isInteger(response.bufferPage) &&
      Number.isInteger(rawEvent.bufferPage) && rawEvent.bufferPage < response.bufferPage;
    if (previous && !state.preserveLog) continue;
    // A previous document restored from the worker is not evidence for
    // HTTPs captured on the page where the panel was reopened.
    const earlierVisit = previous && rawEvent.bufferPage < latestVisit.get(rawEvent.sessionId);
    ingestRawPageEvent(rawEvent, { earlierVisit, capturePageId: previous
      ? `buffer:${capturePageId}:${rawEvent.bufferPage}` : capturePageId });
  }
  const earlyUpdates = state.startupAppMeasurementUpdates;
  state.startupAppMeasurementUpdates = null;
  for (const rawEvent of earlyUpdates?.values() || []) {
    ingestRawPageEvent(rawEvent, { capturePageId });
  }
  state.pageReplayPending = false;
  if (state.rawEvents.length) scheduleRecalculate();
}

function inspectCurrentPage() {
  const pageId = state.capturePageId;
  chrome.devtools.inspectedWindow.eval(
    "({title: document.title, url: location.href})",
    (result, exceptionInfo) => {
      if (pageId !== state.capturePageId || exceptionInfo?.isException || !result) {
        return;
      }
      state.page = cloneCapturedValue({
        title: result.title || "",
        url: sanitizeUrl(result.url || "", {
          maskPersonalData: false,
          maskSecrets: false
        })
      });
      renderHeader();
    }
  );
}

// A new top document can already have sent commands when onNavigated clears
// the old capture. Keep only unconfirmed inputs for this one boundary. A URL
// match, a queued snapshot or a clock cannot claim them.
function pendingPageInputsAtNavigation() {
  if (!state.recording) return null;
  let beacons;
  const pending = state.rawEvents.filter(event => {
    const ctx = event.context;
    if (event.stage !== "page" || event.capturePageId !== state.capturePageId ||
        !ctx?.documentSessionId || !ctx.rawPageEventId || ctx.isTopFrame !== true ||
        (ctx.frameId ?? 0) !== 0 || ctx.documentSessionId === state.confirmedPageSession) return false;
    if (ctx.appMeasurementHitKey) {
      beacons ??= appMeasurementBeaconKeys(state.rawEvents, state.capturePageId);
      if (beacons.has(ctx.appMeasurementHitKey)) return false;
    }
    return true;
  });
  return pending.length ? pending : null;
}

function restoreConfirmedPageInputs(pending, sessionId) {
  const observed = new Set(state.rawEvents.filter(e => e.stage === "page" &&
    e.context.documentSessionId === sessionId && !e.context.historical)
    .map(e => e.context.queueOccurrenceId).filter(Boolean));
  const restored = pending.filter(e => e.context.documentSessionId === sessionId &&
    !(e.context.historical && observed.has(e.context.queueOccurrenceId)));
  if (!restored.length) return;
  // A passive snapshot may have arrived since the clear. Prefer the original
  // observation of that exact queue slot, never deduplicate by event name.
  const occurrences = new Set();
  const ids = new Set();
  for (const { context } of restored) {
    ids.add(context.rawPageEventId);
    state.seenRawPageEventIds.add(rawPageEventKey({ sessionId, id: context.rawPageEventId }));
    if (context.queueOccurrenceId) {
      occurrences.add(context.queueOccurrenceId);
      state.seenPageOccurrenceIds.delete(context.queueOccurrenceId);
    }
  }
  state.rawEvents = state.rawEvents.filter(e => e.stage !== "page" ||
    e.context.documentSessionId !== sessionId ||
    (!ids.has(e.context.rawPageEventId) && !occurrences.has(e.context.queueOccurrenceId)));
  addNormalizedEvents(restored.map(e => ({ ...e, capturePageId: state.capturePageId })));
}

function handleLivePageEvent(rawEvent) {
  if (!state.recording) return;
  const proof = acceptPageCaptureHeartbeat(rawEvent);
  if (proof?.firstReply && rawEvent.isTopFrame === true) {
    const { previousScope } = proof;
    const pending = state.pendingNavigationInputs;
    state.pendingNavigationInputs = null;
    // The current probe can certify a new document after its first command.
    // Never move prior commands from a previously confirmed page (e.g. BFCache).
    if (state.confirmedPageSession !== rawEvent.sessionId &&
        (previousScope === state.capturePageId - 1 || previousScope === `previous-document:${state.capturePageId}`)) {
      if (pending) restoreConfirmedPageInputs(pending, rawEvent.sessionId);
      let changed = false;
      let previousBeacons;
      for (const [index, event] of state.rawEvents.entries()) {
        if (event.stage !== "page" ||
            event.capturePageId !== previousScope || event.context.documentSessionId !== rawEvent.sessionId ||
            event.context.isTopFrame !== true || (event.context.frameId ?? 0) !== 0) continue;
        // A late proof must not separate a command from an existing Beacon.
        if (event.context.appMeasurementHitKey) {
          previousBeacons ??= appMeasurementBeaconKeys(state.rawEvents, previousScope);
          if (previousBeacons.has(event.context.appMeasurementHitKey)) continue;
        }
        state.rawEvents[index] = { ...event, capturePageId: state.capturePageId };
        changed = true;
      }
      if (changed) scheduleRecalculate();
    }
    state.confirmedPageSession = rawEvent.sessionId;
  }
  ingestRawPageEvent(rawEvent);
}

function opaqueNetworkIdentity(value) {
  const source = `${networkFingerprintSalt}\n${String(value || "")}`;
  let hashA = 0x811c9dc5;
  let hashB = 0x9e3779b9;
  for (let index = 0; index < source.length; index += 1) {
    const character = source.charCodeAt(index);
    hashA = Math.imul(hashA ^ character, 0x01000193);
    hashB = Math.imul(hashB ^ character, 0x85ebca6b);
  }
  return `${(hashA >>> 0).toString(16).padStart(8, "0")}` +
    `${(hashB >>> 0).toString(16).padStart(8, "0")}`;
}

function responseAvailabilityScore(value) {
  return {
    available: 5,
    "not-loaded": 4,
    loading: 4, // A HAR replay must not replace the same live read with "not-loaded".
    unavailable: 2,
    error: 1,
    omitted: 1
  }[String(value || "")] || 0;
}

function networkCaptureScore(capture) {
  return (Number(capture?.request?.status) > 0 ? 100_000 : 0) +
    responseAvailabilityScore(capture?.response?.availability) * 10_000 +
    (Number(capture?.request?.duration) > 0 ? 100 : 0) +
    (capture?.request?.mimeType ? 10 : 0) +
    (capture?.rawBody != null ? 1 : 0);
}

function replaceNetworkEvents(requestGroupId, events, preserveSelection = true) {
  const selected = preserveSelection && state.selectedEventId && state.rawEvents.find(event =>
    event.id === state.selectedEventId && event.context?.requestGroupId === requestGroupId);
  if (selected) {
    const same = events.filter(event => event && event.platform === selected.platform &&
      event.eventName === selected.eventName && event.destinationId === selected.destinationId &&
      event.transactionId === selected.transactionId &&
      event.context?.requestEventIndex === selected.context?.requestEventIndex);
    if (same.length === 1) state.selectedEventId = same[0].id;
  }
  const previousLength = state.rawEvents.length;
  state.rawEvents = state.rawEvents.filter((event) =>
    !(event?.stage === "network" &&
      event?.context?.requestGroupId === requestGroupId)
  );
  state.rawEvents.push(...events.filter(Boolean));
  if (state.rawEvents.length !== previousLength || events.length > 0) {
    scheduleRecalculate();
  }
}

function createNetworkContentLoader(entry) {
  if (typeof entry?.getContent !== "function") {
    return null;
  }
  const read = () => new Promise((resolve, reject) => {
    let settled = false;
    const timeoutId = window.setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error("ChromeからのResponse取得がタイムアウトしました。"));
      }
    }, 12_000);
    try {
      entry.getContent((content, encoding) => {
        if (settled) {
          return;
        }
        settled = true;
        window.clearTimeout(timeoutId);
        const runtimeError = chrome.runtime?.lastError;
        if (runtimeError) {
          reject(new Error(runtimeError.message || "Responseを取得できませんでした。"));
          return;
        }
        if (typeof content !== "string") {
          reject(new Error("ChromeからResponse本文を取得できませんでした。"));
          return;
        }
        resolve({
          content,
          encoding: String(encoding || "")
        });
      });
    } catch (error) {
      settled = true;
      window.clearTimeout(timeoutId);
      reject(error);
    }
  });
  // Assurance and the Response tab can request the same Edge body concurrently.
  // Share only the outstanding read, not a cache of private response bodies.
  let pending = null;
  return () => pending ??= read().finally(() => { pending = null; });
}

function fullEdgeIds(content, encoding) {
  if (typeof content !== "string" || content.length > 1024 * 1024 ||
      String(encoding || "").toLowerCase() === "base64") return [null];
  const ids = adobeEdgeRequestIdsFromResponse({ availability: "available", body: content }, { keepInvalid: true });
  // The same response must veto XDM fallback whether opened before or
  // after import. [null] is the linker's explicit invalid-evidence marker.
  return !ids.length && content.length > MAX_RESPONSE_PREVIEW_CHARS ? [null] : ids;
}

function retainPreviewEdgeIds(response, url, content, encoding) {
  if (response.truncated && !response.possiblePartial && isAdobeEdgeTransportUrl(url)) {
    previewEdgeIds.set(response, fullEdgeIds(content, encoding));
  }
}

async function loadResponseContent(requestGroupId) {
  const capturedRequest = state.capturedRequests.find(item => item.id === requestGroupId);
  if (!capturedRequest || capturedRequest.pendingHar ||
      capturedRequest.response?.availability !== "not-loaded") return;
  const loader = responseContentLoaders.get(requestGroupId);
  if (!loader) {
    capturedRequest.response.availability = "unavailable";
    renderRequestDetail();
    return;
  }

  // Keep the preview on its *source*. While getContent is pending the
  // projected pair may split and its public request ID may change.
  const generation = captureGeneration;
  const response = loader.preview || capturedRequest.response;
  const display = capturedRequest.response;
  const setPreview = fields => {
    Object.assign(response, fields);
    if (display !== response) Object.assign(display, fields);
  };
  responseContentLoaders.delete(requestGroupId);
  setPreview({ availability: "loading", error: "" });
  renderRequestDetail();
  try {
    const { content, encoding } = await loader();
    if (generation !== captureGeneration) return;
    setPreview(attachResponseContent(response, content, { encoding }));
    retainPreviewEdgeIds(response, capturedRequest.request.url, content, encoding);
    if (display !== response && previewEdgeIds.has(response)) previewEdgeIds.set(display, previewEdgeIds.get(response));
  } catch (error) {
    if (generation !== captureGeneration) return;
    setPreview({
      availability: "error", body: null,
      error: String(error?.message || error || "Responseを取得できませんでした。")
    });
  }
  if (loader.observation) {
    const { row } = loader.observation;
    if (row.packet.loader === loader) row.packet.loader = null;
    publishNetworkObservations(loader.observation);
    // A short read may have exposed the other observation's unused loader.
    // Follow only this row's current projection; the old ID can be reused
    // by a different row when concurrent requests become distinguishable.
    const alternate = responseContentLoaders.get(row.displayId);
    if (response.possiblePartial && alternate && alternate !== loader &&
        row.displayId === requestGroupId) {
      await loadResponseContent(row.displayId);
      if (generation !== captureGeneration) return;
    }
  }
  if (state.selectedRequestGroupId === requestGroupId && state.requestDetailMode === "response") {
    renderRequestDetail();
  }
  recalculateBrowserTraceLinks();
  renderHeader();
  renderRequests();
  renderTraces();
}

function mergeNetworkPackets(first, second) {
  if (!second) return first;
  const a = first.capture;
  const b = second.capture;
  const sameStatus = a.request.status === b.request.status && a.pendingHar === b.pendingHar;
  let delta = networkCaptureScore(b) - networkCaptureScore(a);
  if (a.pendingHar !== b.pendingHar) delta = b.pendingHar ? -1 : 1;
  else if (sameStatus) {
    delta = b.response.originalChars - a.response.originalChars || delta;
    if (a.response.originalChars === b.response.originalChars && first.inlineTail && second.inlineTail &&
        first.inlineTail.repaired !== second.inlineTail.repaired) delta = second.inlineTail.repaired ? 1 : -1;
    if (a.response.availability === "loading" && b.response.availability !== "available") delta = -1;
    if (b.response.availability === "loading" && a.response.availability !== "available") delta = 1;
  }
  const [winner, other] = delta > 0 ? [second, first] : [first, second];
  // null alone cannot distinguish an unobserved body from a confirmed
  // empty POST. Select request evidence independently of the response.
  const quality = packet => packet.capture.rawBody == null
    ? (packet.confirmedEmpty ? 1 : 0)
    : (packet.capture.requestBodyIncomplete ? 2 : 3);
  const body = quality(other) > quality(winner) ||
    (quality(other) === quality(winner) && other.textLength > winner.textLength) ? other : winner;
  const source = winner.capture;
  const fallback = other.capture;
  const request = { ...source.request };
  let response = source.response;
  let loader = winner.loader;
  if (sameStatus) {
    // Body availability and elapsed time are independent. A HAR read can
    // already contain all text while Chrome still awaits the last chunk.
    // Replayed HAR snapshots can also arrive in reverse progress order.
    const newest = first.finished !== second.finished ? (first.finished ? first : second) :
      b.request.duration > a.request.duration ? second : first;
    request.duration = newest.capture.request.duration > 0 ? newest.capture.request.duration :
      Math.max(a.request.duration, b.request.duration);
    request.mimeType ||= fallback.request.mimeType;
    const latest = newest.capture.response;
    // A short getContent result is not conclusive even when both HAR size
    // fields already show the final byte count. Keep the first preview on
    // its source so it survives a failed read from the other stream.
    if (first.finished !== second.finished && response.possiblePartial &&
        fallback.response.contentSize === response.contentSize && other.loader &&
        ["not-loaded", "loading"].includes(fallback.response.availability)) {
      response = fallback.response;
      loader = other.loader;
    }
    if (latest !== response && (latest.contentSize > response.contentSize ||
        latest.bodySize > response.bodySize || newest.capture.request.duration > source.request.duration)) {
      // Chrome supplies decoded byte counts, not the UTF-8 length of its
      // JS string. A Shift_JIS prefix can re-encode to as many bytes as
      // the full response. Prefer measured growth over that estimate.
      const grew = latest.contentSize > response.contentSize;
      const partial = response.body && (response.possiblePartial || (grew &&
        ((response.contentSize > 0 && /[^\x00-\x7F]/.test(response.body)) || response.truncated ||
          new TextEncoder().encode(response.body).length < latest.contentSize)));
      if ((!response.body || partial) && (newest.loader ||
          (latest.body && latest.originalChars >= response.originalChars))) {
        response = latest;
        loader = newest.loader;
      } else {
        const ids = previewEdgeIds.get(response);
        const bytes = librarySourceBytes.get(response);
        response = { ...response, contentSize: latest.contentSize || response.contentSize,
          bodySize: latest.bodySize || response.bodySize,
          ...(partial ? { truncated: true, possiblePartial: true } : {}) };
        if (ids && !partial) previewEdgeIds.set(response, ids);
        if (bytes != null && !partial) librarySourceBytes.set(response, bytes);
      }
    }
    // A save may precede the second read. Keep the bounded preview on
    // the projection only, never on the unused loader's source packet.
    if (first.finished !== second.finished && source.response.body && !response.body &&
        ["not-loaded", "loading"].includes(response.availability)) {
      const { body, originalChars, capturedChars } = source.response;
      response = { ...response, body, originalChars, capturedChars,
        truncated: true, possiblePartial: true };
    }
    const headers = source.response.headers.length ? source.response.headers : fallback.response.headers;
    if (!response.headers.length && headers.length) {
      const bytes = librarySourceBytes.get(response);
      const ids = previewEdgeIds.get(response);
      response = { ...response, headers };
      if (ids) previewEdgeIds.set(response, ids);
      if (bytes != null) librarySourceBytes.set(response, bytes);
    }
  }
  // A 200 in HAR can contain the only readable bytes while the eventual
  // completion is the only source of the failure. Keep both on the
  // projection; never mutate a still-ambiguous source preview.
  const networkError = a.request.networkError || b.request.networkError;
  if (networkError) {
    request.networkError = networkError;
    if (!response.networkError) {
      const bytes = librarySourceBytes.get(response);
      const ids = previewEdgeIds.get(response);
      response = { ...response, networkError };
      if (ids) previewEdgeIds.set(response, ids);
      if (bytes != null) librarySourceBytes.set(response, bytes);
      if (response.availability === "pending" || (response.availability === "empty" &&
          request.method !== "HEAD" && ![204, 205, 304].includes(request.status))) {
        response.availability = "unavailable";
      }
    }
  }
  // Matching the transport does not resolve a conflicting document scope.
  // Isolate this projection from page inputs and script indexes, regardless
  // of arrival order. Keep the completion's own initiator, not a HAR guess.
  const samePage = a.capturePageId === b.capturePageId;
  const live = first.finished ? a : b;
  return {
    capture: {
      ...body.capture, pendingHar: source.pendingHar, request, response,
      capturePageId: samePage ? a.capturePageId : `unresolved:${live.id}`,
      callerEvidence: samePage
        ? reconcileRequestCaller(a.callerEvidence, b.callerEvidence) : live.callerEvidence
    },
    events: body.events, textLength: body.textLength, confirmedEmpty: body.confirmedEmpty, loader,
    inlineTail: response.body === source.response.body ? winner.inlineTail : undefined,
    finished: first.finished || second.finished,
    retry: sameStatus && fallback.response.availability === "not-loaded" ? other.loader : null
  };
}

function publishNetworkObservations(observation) {
  const { group } = observation;
  const plan = observation.reconcile();
  const remaining = new Set(plan.map(item => item.id));
  for (const id of group.displayed.keys()) {
    if (remaining.has(id)) continue;
    group.displayed.delete(id);
    state.capturedRequests = state.capturedRequests.filter(item => item.id !== id);
    replaceNetworkEvents(id, []);
    responseContentLoaders.delete(id);
    adobeEdgeCorrelationRequestIds.delete(id);
    adobeEdgeCorrelationLoads.delete(id);
    networkRequestRevisions.delete(id);
    scheduleRecalculate();
  }
  for (const { id, row, other, unpaired, isolatePage } of plan) {
    row.displayId = id;
    if (other) other.displayId = id;
    // A second completion can undo a tentative HAR/live pairing. The
    // skipped source must then classify itself using its own getContent.
    if (!other && row.deferredLibraryRead) {
      const resume = row.deferredLibraryRead;
      row.deferredLibraryRead = null;
      Promise.resolve().then(() => resume());
    }
    const prior = group.displayed.get(id);
    if (prior && prior.primary === row.packet && prior.secondary === other?.packet && prior.isolatePage === isolatePage &&
        prior.unpaired === unpaired && prior.availability === prior.capture.response.availability &&
        row !== observation.row && other !== observation.row) continue;
    const merged = other && row.order > other.order
      ? mergeNetworkPackets(other.packet, row.packet)
      : mergeNetworkPackets(row.packet, other?.packet);
    const { capture: source, events: originals, loader, retry } = merged;
    const capture = { ...source, id, ...(unpaired ? { unpairedHar: true } : {}),
      ...(isolatePage ? { capturePageId: `unresolved:${id}` } : {}) };
    const events = originals.map(event => ({
      ...event, capturePageId: capture.capturePageId, request: { ...capture.request },
      context: { ...event.context, requestGroupId: id,
        ...(capture.pendingHar ? { pendingHar: true } : {}),
        ...(unpaired ? { unpairedHar: true } : {}) }
    }));
    const availability = capture.response.availability;
    group.displayed.set(id, { primary: row.packet, secondary: other?.packet, unpaired, isolatePage,
      capture, originals, availability });
    responseContentLoaders.delete(id);
    if (availability === "not-loaded" && loader) responseContentLoaders.set(id, loader);
    if (availability === "loading" && retry) responseContentLoaders.set(id, retry);

    const previous = prior?.capture;
    if (previous && prior.originals === originals && previous.response === capture.response &&
        previous.capturePageId === capture.capturePageId &&
        previous.callerEvidence === capture.callerEvidence && prior.unpaired === unpaired &&
        previous.request.duration === capture.request.duration &&
        previous.request.mimeType === capture.request.mimeType) {
      group.displayed.get(id).capture = previous;
      continue;
    }
    if (previous) {
      const index = state.capturedRequests.indexOf(previous);
      if (index >= 0) state.capturedRequests[index] = capture;
      replaceNetworkEvents(id, events);
      adobeEdgeCorrelationRequestIds.delete(id);
      adobeEdgeCorrelationLoads.delete(id);
    } else {
      state.capturedRequests.push(capture);
      addNormalizedEvents(events);
    }
    networkRequestRevisions.set(id, (networkRequestRevisions.get(id) || 0) + 1);
    if (!unpaired && !capture.pendingHar && events.length) requestGoogleRoutingSettings(capture, events);
    if (state.traceTransactions.length && !unpaired && !capture.pendingHar &&
        isAdobeEdgeTransportUrl(capture.request.url) && availability === "not-loaded") {
      Promise.resolve().then(() => loadAdobeEdgeCorrelationIds(id)).then(() => {
        recalculateBrowserTraceLinks();
        renderHeader();
        renderRequests();
        renderTraces();
      });
    } else if (state.traceTransactions.length) {
      recalculateBrowserTraceLinks();
    }
    if (!events.length) {
      renderHeader();
      renderRequests();
    }
  }
}

function addNetworkEntry(entry, { capturePageId = state.capturePageId, snapshot = null } = {}) {
  if (!state.recording) {
    return;
  }
  const generation = captureGeneration;
  const started = Date.parse(entry.startedDateTime);
  if (!Number.isFinite(started) ||
      (capturePageId === state.capturePageId && started < state.capturePageStartedAt)) {
    // A completion may arrive after navigation. Keep the HTTP, but never
    // infer that a command on the newly loaded page sent it.
    capturePageId = `previous-document:${capturePageId}`;
  }
  const observation = reserveObservation(state.networkObservations, entry, snapshot,
    opaqueNetworkIdentity, () => `request-${Date.now()}-${++requestSequence}`);
  const { row, group } = observation;
  const requestGroupId = row.id;
  const request = entry.request || {};
  const bodyCapture = inspectRequestBody(request);
  const contentLoader = createNetworkContentLoader(entry);
  let inlinePacket;
  const finalizeEntry = ({
    responseContent = null,
    responseEncoding = ""
  } = {}) => {
    if (generation !== captureGeneration) return;
    const inlineResponseContent = entry.response?.content?.text;
    const parseOptions = {
      responseContent: responseContent ?? (typeof inlineResponseContent === "string" ? inlineResponseContent : ""),
      requestGroupId, bodyCapture
    };
    const events = safeNetworkEntries(entry, parseOptions);
    const detectedFamily = supportedNetworkFamily(entry);
    if (!events.length && !detectedFamily && !row.packet && !parseOptions.parseFailed) {
      if (!needsAdobeLibraryContent && observation.key && group.history.length + group.live.length === 1)
        state.networkObservations.delete(observation.key);
      return;
    }
    const incomplete = events.find(event => event.context?.requestBodyIncomplete)?.context;
    const conflict = events.find(event => event.context?.destinationNote)?.context;
    const note = bodyCapture.note || incomplete?.requestBodyNote;
    const response = entry.response || {};
    let responseCapture = createResponseCapture(response, {
      method: request.method,
      networkError: observation.networkError,
      partialHarBody: observation.partialHarBody,
      canLoadContent: Boolean(contentLoader)
    });
    if (responseContent !== null) {
      responseCapture = attachResponseContent(
        responseCapture,
        responseContent,
        { encoding: responseEncoding }
      );
      // HAR may supply a size only on the later entry. Retain just the byte
      // count of the full read, independent of the bounded preview.
      if (responseCapture.availability === "available") {
        librarySourceBytes.set(responseCapture, /[^\x00-\x7F]/.test(responseContent)
          ? new TextEncoder().encode(responseContent).length : responseContent.length);
      }
    }
    retainPreviewEdgeIds(responseCapture, request.url, responseContent ?? inlineResponseContent,
      responseCapture.encoding);
    const capturedRequest = {
      id: requestGroupId,
      pendingHar: observation.pendingHar,
      ...(parseOptions.parseFailed ? { parseFailed: true } : {}),
      capturePageId,
      callerEvidence: extractRequestCallerEvidence(entry),
      timestamp:
        Date.parse(entry.startedDateTime || "") ||
        Date.now(),
      request: {
        method: String(request.method || "").toUpperCase(),
        url: sanitizeUrl(String(request.url || ""), {
          maskPersonalData: false,
          maskSecrets: false
        }),
        status: Number(response.status) || 0,
        ...(observation.networkError ? { networkError: observation.networkError } : {}),
        duration: Number(entry.time) || 0,
        mimeType: response.content?.mimeType || ""
      },
      rawBody: cloneCapturedValue(bodyCapture.body),
      requestBodyFormat: sgtmBodyFormat(request.postData?.text),
      ...(bodyCapture.incomplete || incomplete ? { requestBodyIncomplete: true } : {}),
      ...(note ? { requestBodyNote: note } : {}),
      ...(conflict ? { destinationConflict: true, destinationNote: conflict.destinationNote } : {}),
      response: responseCapture,
      family: detectedFamily
        ? {
            platform: detectedFamily.platform,
            label: detectedFamily.platformLabel
          }
        : events[0]
          ? {
              platform: events[0].platform,
              label: events[0].platformLabel
            }
          : null,
      classified: events.length > 0
    };

    const loader = !capturedRequest.pendingHar && responseCapture.availability === "not-loaded"
      ? contentLoader : null;
    if (loader) {
      loader.preview = responseCapture;
      loader.observation = observation;
    }
    const packet = { capture: capturedRequest, events, loader, finished: snapshot == null,
      confirmedEmpty: request.bodySize === 0 && !capturedRequest.requestBodyIncomplete,
      textLength: request.postData?.text?.length || 0 };
    // The replacement may stand for a split code point followed by more
    // text. Only this entry's own complete read can repair the inline tail.
    const before = inlinePacket?.capture.response;
    const tail = inlinePacket?.inlineTail && responseContent?.codePointAt(before.body.length - 1);
    const repairsTail = tail > 127 && tail !== 0xFFFD && (tail < 0xD800 || tail > 0xDFFF) &&
      row.packet === inlinePacket && !responseCapture.encoding &&
      before.contentSize > 0 && before.contentSize === responseCapture.contentSize &&
      librarySourceBytes.get(responseCapture) === before.contentSize &&
      responseContent.startsWith(before.body.slice(0, -1));
    // Keep provenance on the internal packet, not in the exported body.
    if (repairsTail) packet.inlineTail = { chars: before.body.length, repaired: true };
    else if (needsAdobeLibraryContent && !responseCapture.encoding && !responseCapture.partialHarBody &&
        responseCapture.capturedChars === responseCapture.originalChars &&
        responseCapture.body?.endsWith("\uFFFD") && responseCapture.body === inlineResponseContent)
      packet.inlineTail = { chars: responseCapture.body.length, repaired: false };
    row.packet = !repairsTail && row.packet?.capture.capturePageId === capturePageId
      ? mergeNetworkPackets(row.packet, packet) : packet;
    publishNetworkObservations(observation);
    return packet;
  };

  const url = String(entry.request?.url || "");
  const needsAdobeLibraryContent =
    /(?:appmeasurement|librarycode_source|adobedtm\.com|\/at(?:\.min)?\.js(?:[?#]|$))/i
      .test(url);
  const inline = entry.response?.content;
  // Publish the physical request now. A late library read may refine
  // classification, but must not be a prerequisite for visibility/export.
  inlinePacket = finalizeEntry();
  if (!needsAdobeLibraryContent || !contentLoader) return;

  // Only the two observations of this reserved slot may share a read.
  function readLibrary(expired = null) {
    if (generation !== captureGeneration) return;
    const readKey = `${capturePageId}\n${row.displayId || requestGroupId}`;
    const pending = pendingAdobeLibraryReads.get(readKey);
    if (pending && pending !== expired) {
      // Coalesce fast replays, but let another loader try promptly if the
      // first callback stalls. Recheck both the session and the cache once.
      let resumed = false;
      const resume = () => {
        if (resumed) return;
        resumed = true;
        window.clearTimeout(timer);
        readLibrary(pending);
      };
      const timer = window.setTimeout(resume, 100);
      pending.then(resume, resume);
      return;
    }
    const prior = state.capturedRequests.find(item => item.id === (row.displayId || requestGroupId));
    if (prior && !inlinePacket?.inlineTail && prior.capturePageId === capturePageId &&
        librarySourceBytes.get(prior.response) >= Math.max(prior.response.contentSize, Number(inline?.size) || 0) &&
        !(typeof inline?.text === "string" && inline.text.length > prior.response.originalChars) &&
        (prior.request.status === Number(entry.response?.status) || observation.pendingHar)) {
      // The projection already combined metadata. Never persist a preview
      // borrowed from the other stream as evidence on this observation.
      if (!librarySourceBytes.has(row.packet?.capture.response)) row.deferredLibraryRead = readLibrary;
      return;
    }
    row.deferredLibraryRead = null;
    const read = contentLoader().then(({ content, encoding }) => {
      // A shorter callback can also arrive with a complete inline HAR body.
      // Compare only unencoded text from this very entry.
      const useInline = !encoding && !inline?.encoding && typeof inline?.text === "string" &&
        inline.text.length > content.length && inline.text.startsWith(content);
      finalizeEntry({ responseContent: useInline ? inline.text : content, responseEncoding: encoding });
    }).catch(() => finalizeEntry()).finally(() => {
      if (pendingAdobeLibraryReads.get(readKey) === read) pendingAdobeLibraryReads.delete(readKey);
    });
    pendingAdobeLibraryReads.set(readKey, read);
  }
  readLibrary();
}

// A bad analytics payload must not discard the HTTP record or block the
// rest of the snapshot. Do not include raw capture values in diagnostics.
function safeNetworkEntries(entry, options) {
  try {
    return parseNetworkEntries(entry, options);
  } catch {
    options.parseFailed = true;
    return [];
  }
}

function loadHistoricalNetworkRequests() {
  const generation = captureGeneration;
  const capturePageId = state.capturePageId;
  if (typeof chrome.devtools.network.getHAR !== "function") {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    chrome.devtools.network.getHAR((harLog) => {
      const entries = generation === captureGeneration ? harLog?.entries || [] : [];
      const snapshot = prepareNetworkSnapshot(entries, state.networkObservations, opaqueNetworkIdentity);
      // DevTools can retain several documents, even across reloads of the
      // same URL. A HAR page reference groups rows, but cannot prove which
      // document is live. Never expose Chrome's raw references in exports.
      const pageNumbers = new Map();
      const rememberPage = ref => {
        if (typeof ref === "string" && ref && !pageNumbers.has(ref))
          pageNumbers.set(ref, pageNumbers.size + 1);
      };
      if (Array.isArray(harLog?.pages)) {
        for (const page of harLog.pages) rememberPage(page?.id);
      }
      for (const entry of entries) rememberPage(entry?.pageref);
      // Without a reference, even sharing a scope with another missing
      // reference would let one document's evidence identify the other.
      let lastPageNumber = pageNumbers.size;
      let failed = 0;
      for (const entry of entries) {
        try {
          const scope = pageNumbers.size > 1
            ? `har:${capturePageId}:${pageNumbers.get(entry.pageref) ?? ++lastPageNumber}`
            : capturePageId;
          addNetworkEntry(entry, { capturePageId: scope, snapshot });
        } catch {
          failed++;
        }
      }
      resolve();
      if (failed) showToast("通信履歴のうち" + failed + "件を読み取れませんでした。Networkでも確認してください。", "error");
    });
  });
}

const MAX_ASSURANCE_FILE_BYTES = 25 * 1024 * 1024;

function webGtmLabel(label) {
  return String(sanitizeOutputValue(String(label ?? "")) ?? "");
}

function webGtmContainerIndex(id) {
  if (!id) return -1;
  const containers = webGtmUi.result?.containers || [];
  const index = containers.findIndex(container => container.containerId === id);
  return index >= 0 && !containers.slice(index + 1).some(container => container.containerId === id) ? index : -1;
}

function showWebGtmContainer(id) {
  const index = webGtmContainerIndex(id);
  if (index < 0) return;
  // Navigation only: no association to the previously viewed command, event or tag.
  Object.assign(webGtmUi, { container: index, page: 0, selected: -1, tagLimit: 50, containerOnly: true });
  webGtmControls.Search.value = "";
  switchTab("webGtm");
  renderWebGtmPreview();
  webGtmControls.Container.focus();
}

function renderWebGtmPreview() {
  const ui = webGtmControls;
  const containers = webGtmUi.result?.containers;
  ui.Content.classList.toggle("hidden", !containers?.length);
  ui.RemoveButton.classList.toggle("hidden", !containers?.length);
  if (!containers?.length) {
    ui.Container.innerHTML = ui.Events.innerHTML = ui.Detail.innerHTML = "";
    ui.Summary.textContent = ui.Range.textContent = "";
    return;
  }
  const container = containers[webGtmUi.container] || containers[0];
  const events = container.events;
  if (ui.Container.options.length !== containers.length ||
      containers.some((c, i) => ui.Container.options[i]?.textContent !== c.containerId)) {
    ui.Container.innerHTML = containers.map((c, i) => `<option value="${i}">${escapeHtml(c.containerId)}</option>`).join("");
  }
  ui.Container.value = String(webGtmUi.container);
  const excluded = webGtmUi.result.ignoredContainerCount;
  ui.Summary.textContent = `Web GTM ${containers.length}コンテナ · 選択中：${container.containerId}（プレビュー記録 ${events.length}件）` +
    (excluded ? ` · Web GTM以外の ${excluded}件は対象外` : "");
  const term = ui.Search.value.trim().toLowerCase();
  const visible = [];
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    // Names are already bounded and privacy-filtered by the preview worker.
    if (!term || e.eventName.toLowerCase().includes(term) ||
        e.tags.some(tag => tag.name.toLowerCase().includes(term))) visible.push(i);
  }
  const size = 30;
  webGtmUi.page = Math.max(0, Math.min(webGtmUi.page, Math.ceil(visible.length / size) - 1));
  const offset = webGtmUi.page * size;
  const rows = visible.slice(offset, offset + size);
  if (!rows.includes(webGtmUi.selected)) {
    webGtmUi.selected = webGtmUi.containerOnly ? -1 : rows.find(i => events[i].tags.length) ?? rows[0] ?? -1;
    webGtmUi.tagLimit = 50;
  }
  ui.Range.textContent = visible.length ? `${offset + 1}–${offset + rows.length} / ${visible.length}件` :
    (term ? "検索条件に一致するイベントがありません。" : "このコンテナのイベント記録はありません。");
  ui.Previous.disabled = webGtmUi.page === 0;
  ui.Next.disabled = offset + rows.length >= visible.length;
  const tagCount = e => e.tagInfoAvailable ? `実行記録 ${e.tags.length}件` : "タグの実行情報なし";
  ui.Events.innerHTML = rows.map(i => {
    const e = events[i];
    return `<button type="button" class="web-gtm-row" data-web-event="${i}" aria-pressed="${i === webGtmUi.selected}">
      <strong>${escapeHtml(webGtmLabel(e.eventName) || "イベント名未記録")}</strong>
      <span>${Number.isSafeInteger(e.eventId) ? `event ID ${e.eventId}` : `記録 ${i + 1}`} · ${tagCount(e)}${e.pausedCount ? ` · 一時停止 ${e.pausedCount}件` : ""}</span></button>`;
  }).join("");
  const selected = events[webGtmUi.selected];
  if (!selected) {
    ui.Detail.textContent = webGtmUi.containerOnly
      ? "同じIDのコンテナを開きました。元のページ内命令に対応するイベントは特定していません。左からプレビューの記録を選んでください。"
      : "";
    return;
  }
  const statuses = { execute_succeeded: "実行成功", execute_failed: "実行失敗", execute_pending: "実行中" };
  ui.Detail.innerHTML = `<small>Web GTM Preview · ${escapeHtml(container.containerId)}</small>
    <h3>${escapeHtml(webGtmLabel(selected.eventName) || "イベント名未記録")}</h3>
    <h4>このイベントで実行を記録したタグ</h4>` +
    (selected.tags.length
      ? `<ul class="web-gtm-tags">${selected.tags.slice(0, webGtmUi.tagLimit).map(t => `<li>
          <div><strong>${escapeHtml(webGtmLabel(t.name) || "タグ名未記録")}</strong><br><small>発火元：${escapeHtml(container.containerId)}</small></div>
          <span>${escapeHtml(statuses[t.status] || "実行を記録")}</span></li>`).join("")}</ul>` +
        (selected.tags.length > webGtmUi.tagLimit ? `<button type="button" class="button button-ghost" data-web-more>タグをさらに表示（${webGtmUi.tagLimit} / ${selected.tags.length}）</button>` : "")
      : `<p>${selected.tagInfoAvailable ? "このイベントに発火タグの実行記録はありません。" : "このイベントのタグ実行情報は記録されていません。未発火とは限りません。"}</p>`) +
    (selected.pausedCount ? `<p>一時停止の記録：${selected.pausedCount}件（発火には含みません）。</p>` : "") +
    (selected.unknownStatusCount ? `<p>判定外の状態：${selected.unknownStatusCount}件（発火には含みません）。</p>` : "") +
    '<p class="web-gtm-note">「発火元」は、このタグの実行を記録したWeb GTMコンテナです。ページ内で入力を作ったコードや、個別のHTTP送信・媒体側での受理を示すものではありません。</p>';
}

function stopWebGtmJob() {
  const worker = webGtmUi.job;
  webGtmUi.job = null;
  worker?.terminate();
  webGtmControls.CancelButton.classList.add("hidden");
}

function resetWebGtmPreview() {
  stopWebGtmJob();
  Object.assign(webGtmUi, { result: null, container: 0, page: 0, selected: -1, tagLimit: 50, containerOnly: false });
  webGtmControls.Search.value = webGtmControls.FileInput.value = "";
  webGtmControls.Status.textContent = "Webプレビューは未読込です。";
  renderWebGtmPreview();
}

function importWebGtmPreview(file) {
  if (!file) return;
  const fileSize = file.size;
  stopWebGtmJob();
  const ui = webGtmControls;
  let worker;
  function fail(message) {
    stopWebGtmJob();
    ui.Status.textContent = message + (webGtmUi.result ? " 直前のプレビューを引き続き表示しています。" : "");
  }
  try {
    worker = new Worker(new URL("./lib/web-gtm-preview-worker.js", import.meta.url), { type: "module" });
    webGtmUi.job = worker;
    ui.Status.textContent = "Webプレビューを読み込み中…";
    ui.CancelButton.classList.remove("hidden");
    worker.onmessage = ({ data }) => {
      if (webGtmUi.job !== worker) return;
      if (data.type === "progress") {
        const pct = Math.min(100, Math.round(100 * (data.bytesRead || 0) / Math.max(1, fileSize)));
        ui.Status.textContent = `Webプレビューを読み込み中… ${pct}%`;
      } else if (data.type === "done") {
        stopWebGtmJob();
        Object.assign(webGtmUi, { result: data.result, container: 0, page: 0, selected: -1, tagLimit: 50, containerOnly: false });
        ui.Container.innerHTML = "";
        ui.Search.value = "";
        renderWebGtmPreview();
        renderDetail();
        ui.Status.textContent = "読み込み完了。別のJSONを読み込むと、このプレビューを置き換えます。";
      } else if (data.type === "error") {
        fail(webGtmLabel(data.message || "Webプレビューを読み込めませんでした。"));
      }
    };
    worker.onmessageerror = () => { if (webGtmUi.job === worker) fail("Webプレビューの解析結果を受信できませんでした。"); };
    worker.onerror = event => {
      event.preventDefault();
      if (webGtmUi.job === worker) fail("Webプレビューの解析を継続できませんでした。");
    };
    worker.postMessage({ file });
  } catch {
    fail("Webプレビューの解析を開始できませんでした。");
  }
}

function cancelSgtmImport() {
  sgtmImportGeneration += 1;
  sgtmImportJob?.cancel();
}

function setSgtmImportBusy(busy) {
  sgtmImportRunning = busy;
  elements.sgtmImportStatus.classList.toggle("hidden", !busy);
  elements.importSgtmButton.disabled = busy;
  elements.traceSgtmImportButton.disabled = busy;
}

function readSgtmFileInWorker(file, { onProgress } = {}) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./lib/sgtm-import-worker.js", import.meta.url), { type: "module" });
    let finished = false;
    const finish = (error, result) => {
      if (finished) return;
      finished = true;
      worker.terminate();
      if (sgtmImportJob?.worker === worker) sgtmImportJob = null;
      if (error) reject(error); else resolve(result);
    };
    sgtmImportJob = { worker, cancel() {
      const error = new Error("sGTM JSONの読み込みを中止しました。");
      error.name = "AbortError";
      finish(error);
    } };
    worker.onmessage = ({ data }) => {
      if (data.type === "result") finish(null, data.result);
      else if (data.type === "error") finish(new Error(data.message));
      else onProgress?.(data);
    };
    worker.onerror = (event) => {
      event.preventDefault();
      finish(new Error("sGTM JSONの解析処理を開始または継続できませんでした。"));
    };
    worker.onmessageerror = () => finish(new Error("sGTM JSONの解析結果を受信できませんでした。"));
    try { worker.postMessage({ file, importedAt: Date.now() }); }
    catch (error) { finish(error); }
  });
}

function removeTraceSource(sourceId) {
  state.traceSources = state.traceSources.filter((source) =>
    source.id !== sourceId
  );
  state.traceEvents = state.traceEvents.filter((event) =>
    event.sourceId !== sourceId
  );
  state.traceTransactions = state.traceTransactions.filter((transaction) =>
    transaction.sourceId !== sourceId
  );
}

async function loadAdobeEdgeCorrelationIds(requestGroupId) {
  if (adobeEdgeCorrelationRequestIds.has(requestGroupId)) {
    return;
  }
  if (adobeEdgeCorrelationLoads.has(requestGroupId)) {
    await adobeEdgeCorrelationLoads.get(requestGroupId);
    return;
  }
  const loader = responseContentLoaders.get(requestGroupId);
  if (!loader) {
    return;
  }
  const generation = adobeEdgeCorrelationGeneration;
  const requestRevision = networkRequestRevisions.get(requestGroupId) || 0;
  const load = loader().then(({ content, encoding }) => {
    if (
      generation !== adobeEdgeCorrelationGeneration ||
      requestRevision !== networkRequestRevisions.get(requestGroupId) ||
      !state.capturedRequests.some((request) => request.id === requestGroupId)
    ) {
      return;
    }
    const requestIds = fullEdgeIds(content, encoding);
    adobeEdgeCorrelationRequestIds.set(requestGroupId, requestIds);
  }).catch(() => {
    if (
      generation === adobeEdgeCorrelationGeneration &&
      requestRevision === networkRequestRevisions.get(requestGroupId)
    ) {
      adobeEdgeCorrelationRequestIds.set(requestGroupId, []);
    }
  }).finally(() => {
    if (adobeEdgeCorrelationLoads.get(requestGroupId) === load) {
      adobeEdgeCorrelationLoads.delete(requestGroupId);
    }
  });
  adobeEdgeCorrelationLoads.set(requestGroupId, load);
  await load;
}

function loadAdobeEdgeResponseIdsForTraceLinking() {
  const pendingRequestIds = state.capturedRequests
    .filter((request) =>
      isAdobeEdgeTransportUrl(request?.request?.url) &&
      request.response?.availability === "not-loaded" &&
      !adobeEdgeCorrelationRequestIds.has(request.id) && responseContentLoaders.has(request.id)
    )
    .map((request) => request.id);
  if (!pendingRequestIds.length) return null;
  return Promise.allSettled(
    pendingRequestIds.map((requestId) =>
      loadAdobeEdgeCorrelationIds(requestId)
    )
  );
}

async function importAssuranceFiles(fileList) {
  const generation = captureGeneration;
  const files = [...(fileList || [])];
  if (files.length === 0) {
    return;
  }

  let importedCount = 0;
  let importedTransactionCount = 0;
  const errors = [];
  let firstImportedTransactionId = "";
  const pendingResults = [];
  for (const file of files) {
    try {
      if (file.size > MAX_ASSURANCE_FILE_BYTES) {
        throw new Error("25 MiBを超えるファイルは読み込めません。");
      }
      const contents = await file.text();
      if (generation !== captureGeneration) return;
      const document = JSON.parse(contents);
      const result = normalizeAssuranceDocument(document, {
        fileName: file.name,
        importedAt: Date.now()
      });
      pendingResults.push(result);
      firstImportedTransactionId ||= result.transactions[0]?.id || "";
      importedCount += 1;
      importedTransactionCount += result.transactions.length;
    } catch (error) {
      if (generation !== captureGeneration) return;
      errors.push(`${file.name}: ${String(error?.message || error)}`);
    }
  }

  // Keep exports and the visible panel on the previous complete snapshot
  // until all selected files have been read, including any failed files.
  for (const result of pendingResults) {
    removeTraceSource(result.source.id);
    state.traceSources.push(result.source);
    state.traceEvents.push(...result.events);
    state.traceTransactions.push(...result.transactions);
  }
  state.traceSources.sort((left, right) =>
    left.importedAt - right.importedAt ||
    left.fileName.localeCompare(right.fileName)
  );
  state.traceTransactions.sort((left, right) =>
    left.timestamp - right.timestamp || left.id.localeCompare(right.id)
  );
  if (firstImportedTransactionId) {
    state.selectedTraceTransactionId = firstImportedTransactionId;
  }

  if (importedCount > 0) {
    const pendingIds = loadAdobeEdgeResponseIdsForTraceLinking();
    if (pendingIds) {
      // Publish the entire batch with stale links invalidated before
      // yielding to the UI (including Save) during private Edge reads.
      recalculateBrowserTraceLinks();
      renderHeader();
      renderRequests();
      renderTraces();
      await pendingIds;
      if (generation !== captureGeneration) return;
    }
    recalculateBrowserTraceLinks();
    renderHeader();
    switchTab("traces");
    showToast(
      `${importedCount}ファイル、${importedTransactionCount}件のEdge取引を読み込みました。`
    );
  }
  if (errors.length > 0) {
    showToast(
      importedCount > 0
        ? `${errors.length}ファイルは読み込めませんでした。`
        : errors[0],
      "error"
    );
  }
}

async function importSgtmFiles(fileList) {
  const files = [...(fileList || [])];
  if (files.length === 0 || sgtmImportRunning) {
    return;
  }

  const generation = ++sgtmImportGeneration;
  setSgtmImportBusy(true);
  let importedCount = 0;
  let importedTransactionCount = 0;
  const errors = [];
  let firstImportedTransactionId = "";
  const pendingResults = [];
  try {
    for (const [fileIndex, file] of files.entries()) {
      try {
        const fileLabel = String(sanitizeOutputValue(file.name));
        const prefix = `sGTM ${fileIndex + 1}/${files.length} — ${fileLabel}`;
        elements.sgtmImportStatusText.textContent = `${prefix} を読み込み中…`;
        const result = await readSgtmFileInWorker(file, {
          onProgress(progress) {
            const percent = Math.min(100, Math.round((progress.bytesRead || 0) / Math.max(file.size, 1) * 100));
            elements.sgtmImportStatusText.textContent = progress.type === "normalizing"
              ? `${prefix} — 必要なデータを解析中…`
              : `${prefix} — 読み込み ${percent}%`;
          }
        });
        if (generation !== sgtmImportGeneration) return;
        pendingResults.push(result);
        firstImportedTransactionId ||= result.transactions[0]?.id || "";
        importedCount += 1;
        importedTransactionCount += result.transactions.length;
      } catch (error) {
        if (generation !== sgtmImportGeneration || error?.name === "AbortError") return;
        errors.push(`${file.name}: ${String(error?.message || error)}`);
      }
    }

    for (const result of pendingResults) {
      removeTraceSource(result.source.id);
      state.traceSources.push(result.source);
      state.traceEvents.push(...result.events);
      state.traceTransactions.push(...result.transactions);
    }
    state.traceSources.sort((left, right) =>
      left.importedAt - right.importedAt ||
      left.fileName.localeCompare(right.fileName)
    );
    state.traceTransactions.sort((left, right) =>
      left.timestamp - right.timestamp || left.id.localeCompare(right.id)
    );
    if (firstImportedTransactionId) {
      state.selectedTraceTransactionId = firstImportedTransactionId;
    }

    if (importedCount > 0) {
      recalculateBrowserTraceLinks();
      renderHeader();
      switchTab("traces");
      showToast(
        `${importedCount}ファイル、${importedTransactionCount}件のsGTM取引を読み込みました。`
      );
    }
    if (errors.length > 0) {
      showToast(
        importedCount > 0
          ? `${errors.length}ファイルは読み込めませんでした。`
          : errors[0],
        "error"
      );
    }
  } finally {
    setSgtmImportBusy(false);
  }
}

chrome.devtools.network.onRequestFinished.addListener((entry) => {
  addNetworkEntry(entry);
});

chrome.devtools.network.onNavigated.addListener((url) => {
  cancelGoogleRoutingProbes();
  const pending = state.preserveLog ? null : pendingPageInputsAtNavigation();
  state.capturePageId += 1;
  state.capturePageStartedAt = Date.now();
  state.clearBeforeActivation = false;
  if (!state.preserveLog) {
    clearSession({ notify: false, navigation: true });
    state.pendingNavigationInputs = pending;
  } else {
    state.pendingNavigationInputs = null;
    // Queue slots already include the document, frame, instance and generation.
    // A new document can report a slot on both sides of onNavigated.
    state.seenLivePageFingerprintCounts.clear();
    state.matchedHistoricalPageFingerprintCounts.clear();
    state.seenLegacyHistoricalFingerprints.clear();
  }
  state.page.url = sanitizeUrl(url, {
    maskPersonalData: false,
    maskSecrets: false
  });
  state.page.title = "";
  setPageCaptureStatus(state.recording ? "pending" : "paused");
  // Restore desired state after a worker restart, under the current panel lease.
  void setRecording(state.recording);
  renderHeader();
  window.setTimeout(inspectCurrentPage, 250);
});

for (const button of document.querySelectorAll(".tab-button")) {
  button.addEventListener("click", () => switchTab(button.dataset.tab));
}

elements.detailLinkPosition.addEventListener("change", async () => {
  state.detailPositionEdited = true;
  state.detailLinkPosition = elements.detailLinkPosition.value === "bottom" ? "bottom" : "top";
  for (const root of [elements.eventDetail, elements.requestDetail, elements.traceDetail]) {
    const nav = root.querySelector(".detail-navigation");
    if (nav) placeDetailNavigation(root, nav);
  }
  try {
    await chrome.storage.local.set({ mfrDetailLinkPosition: state.detailLinkPosition });
  } catch {
    showToast("移動リンクの位置はこのパネルだけに反映されます。", "error");
  }
});

elements.timelineOrderMode.addEventListener("change", () => {
  state.timelineOrderMode = elements.timelineOrderMode.value === "separate" ? "separate" : "estimated";
  renderTimeline();
  renderDetail();
});

for (const control of [
  elements.searchInput,
  elements.platformFilter,
  elements.stageFilter,
  elements.issuesOnlyFilter
]) {
  // Search is already up to date on input. Rendering again on blur would replace
  // the row between mousedown and click, swallowing the user's selection.
  control.addEventListener(control === elements.searchInput ? "input" : "change", () => {
    renderTimeline();
    renderDetail();
  });
}

for (const control of [
  elements.knowledgeSearchInput,
  elements.knowledgeGroupFilter,
  elements.knowledgeRoleFilter
]) {
  control.addEventListener("input", renderKnowledge);
  control.addEventListener("change", renderKnowledge);
}

elements.knowledgeList.addEventListener("click", event => {
  const button = event.target.closest("[data-timeline-rule]");
  if (button) filterTimelineByRule(button.dataset.timelineRule);
});
elements.warningList.addEventListener("click", event => {
  const button = event.target.closest("[data-finding-event]");
  if (button) revealTimelineEvent(button.dataset.findingEvent);
});
elements.requestList.addEventListener("click", event => {
  const row = event.target.closest("[data-request-group-id]");
  if (!row) return;
  state.selectedRequestGroupId = row.dataset.requestGroupId;
  state.requestDetailMode = "request";
  state.requestContentMode = "organized";
  renderRequests();
});
elements.requestSearchInput.addEventListener("input", renderRequests);
elements.traceList.addEventListener("click", event => {
  const row = event.target.closest("[data-trace-transaction-id]");
  if (!row) return;
  state.selectedTraceTransactionId = row.dataset.traceTransactionId;
  renderTraces();
});
elements.traceSearchInput.addEventListener("input", renderTraces);

webGtmControls.ImportButton.addEventListener("click", () => webGtmControls.FileInput.click());
webGtmControls.FileInput.addEventListener("change", () => {
  const file = webGtmControls.FileInput.files?.[0];
  webGtmControls.FileInput.value = "";
  importWebGtmPreview(file);
});
webGtmControls.CancelButton.addEventListener("click", () => {
  stopWebGtmJob();
  webGtmControls.Status.textContent = "Webプレビューの読み込みを中止しました。";
});
webGtmControls.RemoveButton.addEventListener("click", () => {
  resetWebGtmPreview();
  renderDetail();
});
webGtmControls.Container.addEventListener("change", () => {
  webGtmUi.container = Number(webGtmControls.Container.value);
  webGtmUi.containerOnly = false;
  webGtmUi.page = 0;
  webGtmUi.selected = -1;
  renderWebGtmPreview();
});
webGtmControls.Search.addEventListener("input", () => {
  webGtmUi.page = 0;
  renderWebGtmPreview();
});
for (const [button, delta] of [[webGtmControls.Previous, -1], [webGtmControls.Next, 1]]) {
  button.addEventListener("click", () => {
    webGtmUi.page += delta;
    renderWebGtmPreview();
    webGtmControls.Events.parentElement.scrollTop = 0;
  });
}
webGtmControls.Events.addEventListener("click", event => {
  const row = event.target.closest("[data-web-event]");
  if (!row) return;
  webGtmUi.containerOnly = false;
  webGtmUi.selected = Number(row.dataset.webEvent);
  webGtmUi.tagLimit = 50;
  renderWebGtmPreview();
  webGtmControls.Detail.scrollTop = 0;
  webGtmControls.Events.querySelector('[aria-pressed="true"]')?.focus({ preventScroll: true });
});
webGtmControls.Detail.addEventListener("click", event => {
  if (!event.target.closest("[data-web-more]")) return;
  webGtmUi.tagLimit += 50;
  renderWebGtmPreview();
});

for (const button of [
  elements.importAssuranceButton,
  elements.traceImportButton
]) {
  button.addEventListener("click", () => {
    elements.assuranceFileInput.value = "";
    elements.assuranceFileInput.click();
  });
}

for (const button of [
  elements.importSgtmButton,
  elements.traceSgtmImportButton
]) {
  button.addEventListener("click", () => {
    elements.sgtmFileInput.value = "";
    elements.sgtmFileInput.click();
  });
}

elements.assuranceFileInput.addEventListener("change", async () => {
  const files = elements.assuranceFileInput.files;
  await importAssuranceFiles(files);
  elements.assuranceFileInput.value = "";
});

elements.sgtmFileInput.addEventListener("change", async () => {
  const files = elements.sgtmFileInput.files;
  await importSgtmFiles(files);
  elements.sgtmFileInput.value = "";
});

elements.clearDetectionRuleFilter.addEventListener("click", () => {
  state.timelineRuleFilter = "";
  renderRuleFilterStatus();
  renderTimeline();
  renderDetail();
});

elements.toggleRecordingButton.addEventListener("click", () => {
  const nextRecording = !state.recording;
  setRecording(nextRecording);
  showToast(nextRecording ? "記録を再開しました。" : "記録を一時停止しました。");
});

elements.toggleMaskButton.addEventListener("click", () => {
  state.maskPersonalData = !state.maskPersonalData;
  resetRenderedRecords({ keepActiveDetail: true });
  renderWebGtmPreview();
  render();
  showToast(
    state.maskPersonalData
      ? "個人値・識別子をマスク表示します。"
      : "個人値・識別子をそのまま表示します。"
  );
});

elements.toggleSecretsButton.addEventListener("click", () => {
  state.maskSecrets = !state.maskSecrets;
  resetRenderedRecords({ keepActiveDetail: true });
  renderWebGtmPreview();
  render();
  showToast(
    state.maskSecrets
      ? "APIキー・token・Authorization・password等をマスク表示します。"
      : "Secret候補をそのまま表示します。"
  );
});

elements.togglePreserveLogButton.addEventListener("click", async () => {
  state.preserveLogEdited = true;
  state.preserveLog = !state.preserveLog;
  renderPreserveLogToggle();
  try {
    await chrome.storage.local.set({ mfrPreserveLog: state.preserveLog });
  } catch {
    showToast("このパネルでは切り替えましたが、ログ保持設定を保存できませんでした。", "error");
  }
});

elements.reloadButton.addEventListener("click", async () => {
  await setRecording(true);
  chrome.devtools.inspectedWindow.reload({});
  showToast(state.preserveLog
    ? "ページを再読込しました。ログを残して記録を追加します。"
    : "ページを再読込しました。ページ移動時に記録をクリアします。");
});

elements.clearButton.addEventListener("click", () => clearSession());
elements.dismissSaveReminder.addEventListener("click", () => {
  state.saveReminderDismissed = true;
  renderSaveReminder();
});
elements.cancelSgtmImportButton.addEventListener("click", () => {
  cancelSgtmImport();
  showToast("sGTM JSONの読み込みを中止しました。");
});

elements.exportJsonButton.addEventListener("click", () => {
  const data = buildExportData();
  downloadBlob(
    `martech-flight-recorder-${Date.now()}.json`,
    JSON.stringify(data, null, 2),
    "application/json"
  );
  showToast(
    state.maskPersonalData || state.maskSecrets
      ? "現在の2種類のマスク状態でJSONを書き出しました。"
      : "個人値・Secretとも表示したJSONを書き出しました。"
  );
});

elements.exportHtmlButton.addEventListener("click", () => {
  const sgtmFailureSummaries = [];
  const sgtmSuppressionSummaries = [];
  const data = buildExportData({ sgtmFailureSummaries, sgtmSuppressionSummaries });
  const adobeIngressModels = state.traceTransactions
    .filter((transaction) => transaction.kind !== "sgtm-preview")
    .map((transaction) => adobeIngressForOutput(transaction, {
      exportMode: state.maskPersonalData || state.maskSecrets
    }).ingress);
  // Preserve private in-memory correlation keys for deduplication; never put
  // those keys in the report or re-match independently masked identifiers.
  const adobeOutcomeModels = state.traceTransactions
    .filter((transaction) => transaction.kind !== "sgtm-preview")
    .map((transaction) => traceOutcomeModel(transaction, sanitizeOutputValue(
      traceEventsForTransaction(transaction, state.traceEvents),
      { exportMode: state.maskPersonalData || state.maskSecrets }
    )));
  let adobePosition = 0;
  const browserLinkPresentations = state.traceTransactions.map((transaction) => {
    if (transaction.kind !== "sgtm-preview") {
      const ingress = adobeIngressModels[adobePosition++];
      return ingress.available ? "requestId／XDM _id一致" : ingress.state === "ambiguous" ? "対応が曖昧" : "未リンク／Request未取得";
    }
    return browserTraceLinkForTransaction(transaction.id)
      ? "受信HTTP完全一致"
      : browserTraceDiagnosticForTransaction(transaction.id)?.label || "未リンク";
  });
  downloadBlob(
    `martech-flight-recorder-${Date.now()}.html`,
    reportHtml(data, { sgtmFailureSummaries, sgtmSuppressionSummaries, adobeIngressModels, adobeOutcomeModels, browserLinkPresentations,
      reportPositions: reportTimelinePlacements(state.validatedEvents, data.events) }),
    "text/html"
  );
  showToast(
    state.maskPersonalData || state.maskSecrets
      ? "現在の2種類のマスク状態でHTMLレポートを書き出しました。"
      : "個人値・Secretとも表示したHTMLレポートを書き出しました。"
  );
});

elements.saveRulesButton.addEventListener("click", () => saveRules(false));
elements.resetRulesButton.addEventListener("click", () => saveRules(true));

window.addEventListener("unload", () => {
  window.clearTimeout(pageCaptureWatchdog);
  panelConnection.dispose();
});

// A manual clear or non-preserved navigation also cancels startup reads
// that haven't started yet. Live listeners above continue to capture.
const startupGeneration = captureGeneration;
await loadRecordingPreferences();
await loadRules();
// A pause clicked during either storage read must survive initialization.
await setRecording(state.recording);
inspectCurrentPage();
if (startupGeneration === captureGeneration) await loadBufferedEvents();
if (startupGeneration === captureGeneration) await loadHistoricalNetworkRequests();
recalculate();
