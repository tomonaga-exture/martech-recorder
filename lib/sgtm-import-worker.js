import { readSgtmPreviewFile } from "./sgtm-file-reader.js";
import { normalizeSgtmPreviewDocument } from "./sgtm-import.js";

self.onmessage = async ({ data }) => {
  try {
    const document = await readSgtmPreviewFile(data.file, {
      onProgress: (progress) => self.postMessage({ type: "progress", ...progress })
    });
    self.postMessage({ type: "normalizing" });
    const result = normalizeSgtmPreviewDocument(document, {
      fileName: data.file.name,
      importedAt: data.importedAt
    });
    self.postMessage({ type: "result", result });
  } catch (error) {
    // Do not echo malformed JSON excerpts or import payload values to the panel.
    self.postMessage({ type: "error", message: String(error?.message || "sGTM JSONを解析できませんでした。") });
  }
};
