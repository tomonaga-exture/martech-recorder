const tabBuffers = new Map();
const activeTabs = new Set();
const panelOwners = new Map();
const MAX_BUFFERED_EVENTS = 1200;

function getBuffer(tabId) {
  if (!tabBuffers.has(tabId)) {
    tabBuffers.set(tabId, []);
  }
  return tabBuffers.get(tabId);
}

function pushBufferedEvent(tabId, event) {
  const buffer = getBuffer(tabId);
  buffer.push(event);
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

    pushBufferedEvent(sender.tab.id, event);
    forwardToOwningPanel(event);
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "mfr:get-buffer" && Number.isInteger(message.tabId)) {
    sendResponse({
      ok: true,
      events: [...getBuffer(message.tabId)]
    });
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
  activeTabs.delete(tabId);
  panelOwners.delete(tabId);
});
