const tabBuffers = new Map();
// A tab can navigate while no panel is connected. Remember the top
// document boundary even then; an iframe starting is not a navigation.
const bufferDocuments = new Map();
const activeTabs = new Set();
const panelOwners = new Map();
const MAX_BUFFERED_EVENTS = 1200;
const FRAME_CHECK_LIMIT_MS = 500;

function getBuffer(tabId) {
  if (!tabBuffers.has(tabId)) {
    tabBuffers.set(tabId, []);
  }
  return tabBuffers.get(tabId);
}

// A reopened panel can request the buffer while a child is still replying.
// Wait only during this handshake; a frame that has gone away must not
// block replay. Expiry never assigns a visit without confirmation.
function checkRestoredFrames(tabId, current) {
  const pending = new Set();
  for (const visit of current.byDocument.values()) {
    if (visit.restoreSequence && visit.page === current.page - 1) pending.add(visit);
  }
  if (!pending.size) return;
  current.pendingFrames = pending;
  current.frameCheck = new Promise(resolve => {
    const timer = setTimeout(finish, FRAME_CHECK_LIMIT_MS);
    function finish() {
      clearTimeout(timer);
      current.confirmFrame = null;
      resolve();
    }
    current.confirmFrame = () => {
      if (!pending.size) finish();
    };
  });
  // Cross-process children may already have announced their return.
  // Ask the active bridges, not the set of past owners of a frameId.
  try {
    Promise.resolve(chrome.tabs.sendMessage(tabId, {
      type: "mfr:check-restored-frames", topDocumentId: current.id, bufferPage: current.page
    })).catch(() => {});
  } catch {
    // A disappearing tab must not interrupt the normal bridge reply.
  }
}

function registerDocument({ tab, documentId, frameId }, restoreSequence) {
  let current = bufferDocuments.get(tab.id);
  const byDocument = current?.byDocument ?? new Map();
  const restored = Number.isSafeInteger(restoreSequence) && restoreSequence > 0;
  if (frameId === 0 && (!documentId || current?.id !== documentId)) {
    current = { id: documentId, page: (current?.page ?? 0) + 1, byDocument };
    bufferDocuments.set(tab.id, current);
    if (restored && documentId) checkRestoredFrames(tab.id, current);
  } else if (!current && restored) {
    // A restarted worker can hear a restored child before any top frame.
    current = { page: 0, byDocument };
    bufferDocuments.set(tab.id, current);
  }
  if (!documentId || !current) return;
  byDocument.delete(documentId);
  byDocument.set(documentId, { page: current.page, restoreSequence: frameId > 0 && restored ? restoreSequence : 0 });
  if (byDocument.size > MAX_BUFFERED_EVENTS) byDocument.delete(byDocument.keys().next().value);
}

function pushBufferedEvent(tabId, event, sender) {
  const buffer = getBuffer(tabId);
  const current = bufferDocuments.get(tabId);
  // The old bridge may finish delivering after the next document starts.
  // Only a previously identified document can override receipt order.
  // Keep the visit object, not a lookup by documentId at replay time:
  // only events between a child's return and its parent's can be pending.
  const visit = current?.byDocument.get(sender.documentId) ?? { page: current?.page ?? 0 };
  buffer.push({ event, visit });
  if (buffer.length > MAX_BUFFERED_EVENTS) {
    buffer.splice(0, buffer.length - MAX_BUFFERED_EVENTS);
  }
}

function forwardToOwningPanel(event) {
  const owner = panelOwners.get(event.tabId);
  if (!owner) return;
  // Reply on the inspected tab's port, including for an incognito panel.
  // A runtime broadcast is neither tab-scoped nor reliable across contexts.
  try {
    owner.port.postMessage({
      type: "mfr:page-event-forwarded",
      tabId: event.tabId,
      panelSessionId: owner.panelSessionId,
      event
    });
  } catch {
    // Disconnect may already be in flight. Keep the buffered event for
    // the next panel; never fall back to broadcasting the page payload.
  }
}

function panelSessionId(value) {
  return typeof value === "string" ? value.trim() : "";
}

function normalizeCaptureProbeId(value) {
  return typeof value === "string" && /^[A-Za-z0-9:_-]{1,128}$/.test(value)
    ? value
    : "";
}

function signalRecording(tabId, active, captureProbeId = "") {
  try {
    return Promise.resolve(chrome.tabs.sendMessage(tabId, {
      type: "mfr:recording-state",
      active,
      captureProbeId: active ? normalizeCaptureProbeId(captureProbeId) : ""
    })).then(() => true, () => false);
  } catch {
    return Promise.resolve(false);
  }
}

function stopRecording(tabId) {
  activeTabs.delete(tabId);
  const owner = panelOwners.get(tabId);
  if (owner) owner.captureProbeId = "";
  try {
    Promise.resolve(chrome.action.setBadgeText({ tabId, text: "" })).catch(() => {});
  } catch {
    // A tab can already have disappeared when its panel disconnects.
  }
  return signalRecording(tabId, false);
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "mfr:panel-lifecycle") {
    return;
  }

  let registration = null;
  let disconnected = false;
  port.onMessage.addListener((message) => {
    if (disconnected || message?.type !== "mfr:panel-open" ||
        !Number.isInteger(message.tabId)) return;
    const sessionId = panelSessionId(message.panelSessionId);
    if (!sessionId) return;
    if (registration && registration.tabId !== message.tabId &&
        panelOwners.get(registration.tabId) === registration) {
      panelOwners.delete(registration.tabId);
      stopRecording(registration.tabId);
    }
    registration = { port, tabId: message.tabId, panelSessionId: sessionId, captureProbeId: "" };
    panelOwners.set(message.tabId, registration);
    // Panel/runtime message channels have independent delivery ordering. The
    // panel waits for this acknowledgement before changing recording state.
    try {
      port.postMessage({
        type: "mfr:panel-ready", ok: true,
        tabId: message.tabId, panelSessionId: sessionId
      });
    } catch {
      if (panelOwners.get(message.tabId) === registration) {
        panelOwners.delete(message.tabId);
        stopRecording(message.tabId);
      }
    }
  });
  port.onDisconnect.addListener(() => {
    disconnected = true;
    if (!registration || panelOwners.get(registration.tabId) !== registration) return;
    panelOwners.delete(registration.tabId);
    stopRecording(registration.tabId);
  });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") {
    return false;
  }

  if (message.type === "mfr:bridge-started" && sender.tab?.id != null) {
    registerDocument(sender, message.restoreSequence);
    const active = activeTabs.has(sender.tab.id);
    sendResponse({
      ok: true,
      active,
      // A document_start bridge can arrive after the initial tab delivery
      // failed. It must answer the current check, not an earlier document's.
      captureProbeId: active
        ? normalizeCaptureProbeId(panelOwners.get(sender.tab.id)?.captureProbeId)
        : ""
    });
    return false;
  }

  if (message.type === "mfr:restored-frame" && sender.tab?.id != null) {
    const current = bufferDocuments.get(sender.tab.id);
    const visit = current?.byDocument.get(sender.documentId);
    // Only a matching return in the same tab and the immediately preceding
    // registration window can move. Delayed replies cannot move older visits.
    if (sender.frameId > 0 && current?.id && current.id === message.topDocumentId &&
        current.page === message.bufferPage && visit?.page === current.page - 1 &&
        visit.restoreSequence && visit.restoreSequence === message.restoreSequence) {
      visit.page = current.page;
      visit.restoreSequence = 0;
      current.pendingFrames?.delete(visit);
      current.confirmFrame?.();
    }
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "mfr:frame-left" && sender.tab?.id != null) {
    const current = bufferDocuments.get(sender.tab.id);
    const visit = current?.byDocument.get(sender.documentId);
    if (sender.frameId > 0 && visit && visit.page === current.page &&
        visit.restoreSequence === message.restoreSequence) visit.restoreSequence = 0;
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "mfr:set-recording" && Number.isInteger(message.tabId)) {
    const owner = panelOwners.get(message.tabId);
    const sessionId = panelSessionId(message.panelSessionId);
    if ((owner && owner.panelSessionId !== sessionId) || (!owner && sessionId)) {
      sendResponse({
        ok: false, stale: true,
        reason: owner ? "stale-panel-session" : "panel-not-registered"
      });
      return false;
    }
    const active = Boolean(message.active);
    const captureProbeId = active ? normalizeCaptureProbeId(message.captureProbeId) : "";
    if (owner) owner.captureProbeId = captureProbeId;
    if (active) {
      activeTabs.add(message.tabId);
    }
    const delivery = active ? signalRecording(message.tabId, true, captureProbeId) : stopRecording(message.tabId);
    delivery.then((bridgeAvailable) => {
      if (panelOwners.get(message.tabId) !== owner) {
        sendResponse({ ok: false, stale: true, reason: "stale-panel-session" });
        return;
      }
      sendResponse({ ok: true, active: activeTabs.has(message.tabId), bridgeAvailable });
    });
    return true;
  }

  if (
    message.type === "mfr:page-event" &&
    sender.tab?.id != null &&
    activeTabs.has(sender.tab.id)
  ) {
    const event = {
      ...message.event,
      tabId: sender.tab.id,
      frameId: sender.frameId ?? 0,
      receivedAt: Date.now()
    };

    pushBufferedEvent(sender.tab.id, event, sender);
    forwardToOwningPanel(event);
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "mfr:get-buffer" && Number.isInteger(message.tabId)) {
    const current = bufferDocuments.get(message.tabId);
    const buffer = getBuffer(message.tabId);
    const pending = current?.pendingFrames;
    const wait = current?.confirmFrame && buffer.some(({ visit }) => pending.has(visit));
    // Snapshot membership at request time, before new live inputs can evict
    // an entry. Keep visit references for the outstanding confirmations.
    const entries = wait ? buffer.slice() : buffer;
    const reply = () => sendResponse({
      ok: true, bufferPage: current?.page ?? 0,
      events: tabBuffers.get(message.tabId) === buffer
        ? entries.map(({ event, visit }) => ({
          ...event, bufferPage: visit.page, frameVisitUnconfirmed: Boolean(pending?.has(visit))
        })) : []
    });
    if (wait) {
      current.frameCheck.then(reply);
      return true;
    }
    reply();
    return false;
  }

  if (message.type === "mfr:clear-buffer" && Number.isInteger(message.tabId)) {
    tabBuffers.set(message.tabId, []);
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "mfr:set-badge" && Number.isInteger(message.tabId)) {
    const count = Number(message.warningCount) || 0;
    chrome.action.setBadgeBackgroundColor({
      tabId: message.tabId,
      color: count > 0 ? "#ef6a5b" : "#2fb889"
    });
    chrome.action.setBadgeText({
      tabId: message.tabId,
      text: count > 0 ? String(Math.min(count, 99)) : ""
    });
    sendResponse({ ok: true });
    return false;
  }

  return false;
});

chrome.tabs?.onRemoved?.addListener((tabId) => {
  tabBuffers.delete(tabId);
  bufferDocuments.delete(tabId);
  activeTabs.delete(tabId);
  panelOwners.delete(tabId);
});
