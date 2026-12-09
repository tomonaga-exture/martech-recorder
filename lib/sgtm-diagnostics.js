// Associations are fixed during import. Read display text only from the same
// positions in the fully masked tree; never rejoin masked names or event IDs.
export function buildSgtmSuppressionSummary(transaction = {}, events = [], {
  displayEvents = events
} = {}) {
  const items = [];
  let count = 0;
  const selectedIds = new Set(Array.isArray(transaction.eventIds) ? transaction.eventIds : []);
  for (const [eventPosition, event] of (Array.isArray(events) ? events : []).entries()) {
    if (selectedIds.size && !selectedIds.has(event?.id)) continue;
    const tags = Array.isArray(event?.payload?.tags) ? event.payload.tags : [];
    for (const [tagPosition, tag] of tags.entries()) {
      if (!tag || typeof tag !== "object") continue;
      if (tag.destinationRejected !== true) continue;
      const originalDiagnostics = Array.isArray(tag.executionDiagnostics) ? tag.executionDiagnostics : [];
      const diagnostics = originalDiagnostics.filter((item) => item?.destinationRejected === true);
      if (!diagnostics.length) continue;
      count += 1;
      if (items.length >= 200) continue;
      const displayedEvent = displayEvents?.[eventPosition];
      const displayedTag = displayedEvent?.payload?.tags?.[tagPosition];
      const displayedDiagnostics = displayedTag?.executionDiagnostics || [];
      const positions = originalDiagnostics.flatMap((item, index) => item?.destinationRejected === true ? [index] : []);
      items.push({
        eventPosition, tagPosition,
        eventName: String(displayedEvent?.eventName || displayedEvent?.name || "イベント名未取得").slice(0, 300),
        tagName: String(displayedTag?.name || displayedTag?.displayName || "タグ名未取得").slice(0, 300),
        tagSuccess: tag.success === true,
        tagFailed: tag.success === false,
        reasons: positions.map((index) => ({
          reason: String(displayedDiagnostics[index]?.reason || "拒否理由の表示値を取得できません").slice(0, 800),
          evidencePaths: (displayedDiagnostics[index]?.evidencePaths || []).slice(0, 16).map((path) => String(path).slice(0, 400))
        }))
      });
    }
  }
  const outboundCount = Array.isArray(transaction.outboundRequests) ? transaction.outboundRequests.length : Number(transaction.outboundCount) || 0;
  return { count, items, omittedCount: count - items.length, outboundCount };
}
