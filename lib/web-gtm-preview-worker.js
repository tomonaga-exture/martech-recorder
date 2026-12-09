import { readWebGtmPreviewFile } from "./web-gtm-preview.js";

self.onmessage = async ({ data }) => {
  try {
    const result = await readWebGtmPreviewFile(data.file, {
      onProgress: ({ bytesRead, totalBytes }) => self.postMessage({ type: "progress", bytesRead, totalBytes })
    });
    self.postMessage({ type: "done", result });
  } catch (error) {
    self.postMessage({ type: "error", message: String(error?.message || "Web GTM Preview JSONを解析できませんでした。") });
  }
};
