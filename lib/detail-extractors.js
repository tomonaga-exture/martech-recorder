function isNonEmptyValue(value) {
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (value && typeof value === "object") {
    return Object.keys(value).length > 0;
  }
  return value != null && value !== "";
}

function pathWithPrefix(prefix, suffix) {
  return prefix ? `${prefix}.${suffix}` : suffix;
}

function adobeEventRoot(event) {
  const payload = event?.payload;
  if (!payload || typeof payload !== "object") {
    return {
      path: "",
      value: null
    };
  }
  if (payload.event && typeof payload.event === "object") {
    return {
      path: "event",
      value: payload.event
    };
  }
  if (
    Array.isArray(payload.body?.events) &&
    Number.isInteger(event.context?.adobeEventIndex) &&
    payload.body.events[event.context.adobeEventIndex]
  ) {
    return {
      path: `body.events[${event.context.adobeEventIndex}]`,
      value: payload.body.events[event.context.adobeEventIndex]
    };
  }
  if (payload.body && typeof payload.body === "object") {
    return {
      path: "body",
      value: payload.body
    };
  }
  return {
    path: "",
    value: payload
  };
}

function firstNonEmpty(candidates) {
  return candidates.find((candidate) =>
    isNonEmptyValue(candidate.value)
  ) || null;
}

export function extractAdobeSignalSections(event) {
  if (event?.platform !== "adobe_web_sdk") {
    return [];
  }

  const payload = event.payload || {};
  const root = adobeEventRoot(event);
  const eventQuery = payload.event?.query;
  const requestQueryCandidates = [
    {
      path: "requestContext.query",
      value: payload.requestContext?.query
    },
    {
      path: "body.query",
      value: payload.body?.query
    }
  ];
  const sections = [];

  const addSection = ({
    key,
    label,
    candidate,
    scope = "event"
  }) => {
    if (
      !candidate ||
      !isNonEmptyValue(candidate.value)
    ) {
      return;
    }
    sections.push({
      key,
      label,
      path: candidate.path,
      scope,
      value: candidate.value
    });
  };

  addSection({
    key: "analytics",
    label: "AA形式データ",
    candidate: {
      path: pathWithPrefix(root.path, "data.__adobe.analytics"),
      value: root.value?.data?.__adobe?.analytics
    }
  });
  addSection({
    key: "target",
    label: "Target用データ",
    candidate: {
      path: pathWithPrefix(root.path, "data.__adobe.target"),
      value: root.value?.data?.__adobe?.target
    }
  });

  const personalizationCandidate = firstNonEmpty([
    {
      path: "event.query.personalization",
      value: eventQuery?.personalization,
      scope: "event"
    },
    ...requestQueryCandidates.map((candidate) => ({
      path: `${candidate.path}.personalization`,
      value: candidate.value?.personalization,
      scope: "request"
    }))
  ]);
  addSection({
    key: "personalization",
    label: "パーソナライズ照会",
    candidate: personalizationCandidate,
    scope: personalizationCandidate?.scope
  });

  addSection({
    key: "xdm",
    label: "XDM",
    candidate: {
      path: pathWithPrefix(root.path, "xdm"),
      value: root.value?.xdm
    }
  });

  const identityCandidate = firstNonEmpty([
    {
      path: "event.query.identity",
      value: eventQuery?.identity,
      scope: "event"
    },
    ...requestQueryCandidates.map((candidate) => ({
      path: `${candidate.path}.identity`,
      value: candidate.value?.identity,
      scope: "request"
    }))
  ]);
  addSection({
    key: "identity",
    label: "Identity照会",
    candidate: identityCandidate,
    scope: identityCandidate?.scope
  });

  return sections;
}

function knowledgeLookup(knowledge) {
  if (knowledge instanceof Map) {
    return knowledge;
  }
  return new Map(
    (Array.isArray(knowledge) ? knowledge : [])
      .map((rule) => [rule.id, rule])
  );
}

export function buildRequestMeaningSummaries(
  events,
  knowledge = []
) {
  const rulesById = knowledgeLookup(knowledge);
  const seen = new Set();
  const summaries = [];

  for (const event of Array.isArray(events) ? events : []) {
    const detection = event?.context?.detection || {};
    const transportRoleLabel = event?.context?.transportRoleLabel || "";
    const roleLabel = transportRoleLabel || detection.roleLabel || "";
    const role = transportRoleLabel
      ? "transport"
      : detection.role || "detected";
    const eventName = String(event?.eventName || "");
    const destinationId = String(event?.destinationId || "");
    const rule = rulesById.get(detection.ruleId);
    const title = String(rule?.title || eventName);
    const originLabel =
      detection.ruleId === "adobe.appmeasurement-tags-extension-file"
        ? "Tags経由"
        : "";
    const provenance = String(
      event?.context?.assetProvenanceLabel || ""
    );
    const key = [
      originLabel,
      role,
      roleLabel,
      eventName,
      destinationId,
      title,
      provenance
    ].join("\u0000");
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    summaries.push({
      eventId: String(event?.id || ""),
      originLabel,
      role,
      roleLabel,
      eventName,
      destinationId,
      title,
      provenance
    });
  }

  return summaries;
}
