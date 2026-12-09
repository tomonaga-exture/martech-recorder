// A panel owns a per-tab recording lease. A previous panel may disconnect or
// finish unloading after its replacement has already started recording.
function normalizeCaptureProbeId(value) {
  return typeof value === "string" && /^[A-Za-z0-9:_-]{1,128}$/.test(value)
    ? value
    : "";
}

export function createPanelConnection({ runtime, tabId, sessionId, onPageEvent = () => {}, onDisconnected = () => {}, timeoutMs = 2000 }) {
  let port = null;
  let ready = null;
  let disposed = false;

  function connect() {
    if (disposed) return Promise.reject(new Error("Panel connection closed"));
    if (ready) return ready;
    const current = runtime.connect({ name: "mfr:panel-lifecycle" });
    port = current;
    let timer;
    let registered = false;
    ready = new Promise((resolve, reject) => {
      timer = setTimeout(() => {
        if (port === current) { ready = null; port = null; }
        try { current.disconnect?.(); } catch { /* The context may be invalid. */ }
        reject(new Error("Panel registration timed out"));
      }, timeoutMs);
      current.onMessage.addListener((message) => {
        if (disposed || port !== current || message?.tabId !== tabId ||
            message.panelSessionId !== sessionId) return;
        if (message.type === "mfr:panel-ready" && message.ok === true) {
          registered = true;
          clearTimeout(timer);
          resolve();
        } else if (registered && message.type === "mfr:page-event-forwarded" &&
            message.event && typeof message.event === "object" && !Array.isArray(message.event)) {
          onPageEvent(message.event);
        }
      });
      current.onDisconnect.addListener(() => {
        clearTimeout(timer);
        if (port === current) {
          ready = null;
          port = null;
          if (!disposed) onDisconnected();
        }
        reject(new Error("Panel connection disconnected"));
      });
      current.postMessage({ type: "mfr:panel-open", tabId, panelSessionId: sessionId });
    });
    const attempt = ready;
    // Synchronous listener/postMessage failures must not poison every retry.
    attempt.catch(() => {
      clearTimeout(timer);
      if (port === current) {
        ready = null;
        port = null;
        try { current.disconnect?.(); } catch { /* The context may be invalid. */ }
      }
    });
    return attempt;
  }

  return {
    async setRecording(active, captureProbeId = "") {
      await connect();
      return runtime.sendMessage({
        type: "mfr:set-recording", tabId, active: Boolean(active), panelSessionId: sessionId,
        captureProbeId: active ? normalizeCaptureProbeId(captureProbeId) : ""
      });
    },
    dispose() {
      disposed = true;
      // The background's owner guard makes a delayed old-panel stop harmless.
      try {
        Promise.resolve(runtime.sendMessage({ type: "mfr:set-recording", tabId, active: false, panelSessionId: sessionId, captureProbeId: "" })).catch(() => {});
      } catch { /* Unloading an invalid extension context is already stopped. */ }
      try { port?.disconnect?.(); } catch { /* The context may be invalid. */ }
      port = null;
      ready = null;
    }
  };
}
