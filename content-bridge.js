(() => {
  const SOURCE = "martech-flight-recorder";
  let recordingControlGeneration = 0;
  let restoreSequence = 0;
  let restored = false;

  function normalizeCaptureProbeId(value) {
    return typeof value === "string" && /^[A-Za-z0-9:_-]{1,128}$/.test(value)
      ? value
      : "";
  }

  function signalPage(active, captureProbeId = "") {
    window.postMessage({
      source: SOURCE,
      direction: "extension-to-page",
      type: "mfr:recording-state",
      active: Boolean(active),
      captureProbeId: active ? normalizeCaptureProbeId(captureProbeId) : ""
    }, "*");
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window) {
      return;
    }

    const message = event.data;
    if (
      !message ||
      message.source !== SOURCE ||
      message.direction !== "page-to-extension"
    ) {
      return;
    }

    chrome.runtime.sendMessage({
      type: "mfr:page-event",
      event: {
        ...message.event,
        bridgeUrl: String(location.href || ""),
        bridgeTimestamp: Date.now()
      }
    }).catch(() => {
      // 拡張機能の再読み込み直後など、コンテキストが無効な場合は無視する。
    });
  });

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === "mfr:check-restored-frames" && restored && window !== window.top) {
      // This handshake stays in the isolated extension world. Neither the
      // page nor a queued event can claim membership of a restored visit.
      chrome.runtime.sendMessage({
        type: "mfr:restored-frame", topDocumentId: message.topDocumentId,
        bufferPage: message.bufferPage, restoreSequence
      }).catch(() => {});
    }
    if (message?.type === "mfr:recording-state") {
      recordingControlGeneration += 1;
      signalPage(message.active, message.captureProbeId);
      sendResponse({ ok: true });
    }
  });

  function announceDocument() {
    const generation = ++recordingControlGeneration;
    function applyState(response) {
      if (generation !== recordingControlGeneration) return;
      signalPage(response?.active, response?.captureProbeId);
    }
    try {
      chrome.runtime.sendMessage({ type: "mfr:bridge-started", restoreSequence })
        .then(applyState, () => applyState());
    } catch {
      // No recording lease is confirmed if the worker is unreachable.
      applyState();
    }
  }

  // BFCache restores the same bridge without rerunning document_start.
  // Re-register before forwarding new inputs; a late input alone must
  // never change the worker's idea of which document is current.
  window.addEventListener("pagehide", (event) => {
    if (!event.isTrusted) return;
    if (restored && window !== window.top) {
      // A frame that already left is not a child-first return on the next page.
      try {
        chrome.runtime.sendMessage({ type: "mfr:frame-left", restoreSequence }).catch(() => {});
      } catch {
        // The extension may have been reloaded while this page was open.
      }
    }
    restored = false;
  }, true);
  window.addEventListener("pageshow", (event) => {
    if (!event.isTrusted || !event.persisted) return;
    restored = true;
    restoreSequence++;
    announceDocument();
  }, true);
  announceDocument();
})();
