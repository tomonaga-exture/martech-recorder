(() => {
  const SOURCE = "martech-flight-recorder";
  let recordingControlGeneration = 0;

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
    if (message?.type === "mfr:recording-state") {
      recordingControlGeneration += 1;
      signalPage(message.active, message.captureProbeId);
      sendResponse({ ok: true });
    }
  });

  const startupControlGeneration = recordingControlGeneration;
  chrome.runtime.sendMessage({
    type: "mfr:bridge-started"
  }).then((response) => {
    if (startupControlGeneration !== recordingControlGeneration) return;
    signalPage(response?.active, response?.captureProbeId);
  }).catch(() => {
    if (startupControlGeneration !== recordingControlGeneration) return;
    signalPage(false);
  });
})();
