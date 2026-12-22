import { normalizeGtmCallerIds } from "./gtm-caller.js";
import { normalizeAdobeCallerKeys, verifiedAdobeCallerAssetKey } from "./adobe-tags-caller.js";
import {
  coerceNumber,
  findValue,
  inspectAttributionSignals,
  makeId,
  inspectRequestBody,
  redactAndInspect,
  safeJsonParse,
  sanitizeUrl,
  toPlainObject
} from "./utils.js";
import {
  PURCHASE_EVENT_PATTERN as PURCHASE_PATTERN,
  appMeasurementBeacon,
  declaredValue,
  detectionContext,
  hasAnalyticsPurchase,
  matchDetectionRule,
  matchPageCommandRule,
  pageInputRoleDetection
} from "./detection-rules.js";
import {
  buildAlloyPageInputCall,
  buildDirectPageInputCall,
  buildPageInputCall
} from "./page-call.js";

const GOOGLE_HOST_PATTERN = /(?:google-analytics\.com|googletagmanager\.com|googleadservices\.com|doubleclick\.net|googlesyndication\.com)$/i;

const PLATFORM_LABELS = {
  ga4: "GA4",
  universal_analytics: "Universal Analytics",
  google_ads: "Google Ads",
  floodlight: "Floodlight",
  gtm: "GTM / Google tag",
  meta: "Meta",
  tiktok: "TikTok",
  yahoo_ads: "Yahoo!広告",
  yahoo_search: "Yahoo検索広告",
  yahoo_display_legacy: "YDA旧",
  yahoo_legacy_tag: "Yahoo検索／YDA旧 共通タグ",
  yahoo_behavior: "Yahoo行動データ",
  line: "LINE Tag",
  line_legacy: "LINE旧",
  line_yahoo_tag: "LINEヤフー新計測タグ",
  adobe_analytics: "Adobe Analytics",
  adobe_analytics_appmeasurement: "Adobe Analytics — AppMeasurement",
  adobe_web_sdk: "Adobe Web SDK / AEP Edge",
  adobe_target: "Adobe Target",
  adobe_target_atjs_1: "Adobe Target — at.js 1.x",
  adobe_target_atjs_2: "Adobe Target — at.js 2.x",
  adobe_target_atjs_unknown: "Adobe Target — at.js（バージョン未確認）",
  adobe_data_collection: "Adobe Data Collection",
  karte: "KARTE",
  generic: "ページ内入力"
};

export function platformLabel(platform) {
  return PLATFORM_LABELS[platform] || platform || "Unknown";
}

const ADOBE_EDGE_HOST = /(?:^|\.)edge\.adobedc\.net\.?$/;

export function isAdobeEdgeTransportUrl(value) {
  try {
    const url = new URL(String(value || ""));
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return false;
    // Custom collection domains use the same path, but a lookalike Adobe
    // host is not evidence for a custom endpoint.
    if (url.hostname.includes("edge.adobedc.net") && !ADOBE_EDGE_HOST.test(url.hostname)) return false;
    return /^\/(?:ee|edge)\/(?:[^/]+\/)?v\d+\/(?:interact|collect)\/?$/i.test(
      url.pathname
    );
  } catch {
    return false;
  }
}

export function supportedNetworkFamily(entry) {
  let url;
  try {
    url = new URL(String(entry?.request?.url || ""));
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  const path = url.pathname.toLowerCase();
  let platform = "";

  if (
    (host === "127.0.0.1" || host === "localhost") &&
    path.startsWith("/__mfr__/")
  ) {
    platform = path.split("/")[2] || "generic";
  } else if (/(?:^|\.)google-analytics\.com$/.test(host)) {
    platform = path === "/analytics.js"
      ? "universal_analytics"
      : "ga4";
  } else if (/(?:^|\.)googletagmanager\.com$/.test(host)) {
    const googleId = String(url.searchParams.get("id") || "");
    platform = path.endsWith("/gtm.js")
      ? "gtm"
      : /^AW-/i.test(googleId)
        ? "google_ads"
        : /^DC-/i.test(googleId)
          ? "floodlight"
          : /^G-/i.test(googleId)
            ? "ga4"
            : "gtm";
  } else if (
    /(?:^|\.)(?:googleadservices\.com|doubleclick\.net|googlesyndication\.com)$/.test(host)
  ) {
    platform = "google_ads";
  } else if (/(?:^|\.)facebook\.net$/.test(host)) {
    platform = "meta";
  } else if (/(?:^|\.)facebook\.com$/.test(host) && path === "/tr/") {
    platform = "meta";
  } else if (
    /(?:^|\.)(?:tiktok\.com|tiktokv\.com|tiktokcdn\.com)$/.test(host)
  ) {
    platform = "tiktok";
  } else if (host === "tag.flvcdn.net") {
    platform = "line_yahoo_tag";
  } else if (
    (host === "apm.yahoo.co.jp" || host === "am.yahoo.co.jp") &&
    path.startsWith("/tags/")
  ) {
    platform = "line_yahoo_tag";
  } else if (host === "apm.yahoo.co.jp" || host === "am.yahoo.co.jp") {
    platform = "yahoo_display_legacy";
  } else if (host === "b98.yahoo.co.jp" || host === "b99.yahoo.co.jp") {
    platform = "yahoo_search";
  } else if (host === "b0.yahoo.co.jp") {
    platform = "yahoo_behavior";
  } else if (/(?:^|\.)yimg\.jp$/.test(host)) {
    platform = "yahoo_legacy_tag";
  } else if (host === "tr.line.me" || host === "d.line-cdn.net") {
    platform = "line_legacy";
  } else if (ADOBE_EDGE_HOST.test(host)) {
    platform = "adobe_web_sdk";
  } else if (path.startsWith("/b/ss/")) {
    platform = "adobe_analytics_appmeasurement";
  } else if (/^\/m2\/[^/]+\/mbox\/json\/?$/i.test(path)) {
    platform = "adobe_target_atjs_1";
  } else if (
    /^\/rest\/v1\/delivery\/?$/i.test(path) &&
    /(?:^|\.)tt\.omtrdc\.net$/.test(host)
  ) {
    platform = "adobe_target_atjs_2";
  } else if (
    /(?:^|\.)(?:adobedtm\.com|omtrdc\.net|demdex\.net)$/.test(host)
  ) {
    platform = "adobe_data_collection";
  } else if (
    /(?:^|\.)(?:karte\.io|kartecdn\.com|karte\.tech)$/.test(host)
  ) {
    platform = "karte";
  }

  return platform
    ? {
        platform,
        platformLabel: platformLabel(platform)
      }
    : null;
}

function inspectCapturedPayload(payload) {
  return redactAndInspect(payload, {
    maskPersonalData: false,
    maskSecrets: false,
    truncateCollections: false,
    truncateStrings: false
  });
}

function requestParts(entry, { responseContent = "", bodyCapture } = {}) {
  const request = entry?.request || {};
  const rawUrl = sanitizeUrl(request.url || "", {
    maskPersonalData: false,
    maskSecrets: false
  });
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    url = new URL("https://invalid.local/");
  }

  const query = toPlainObject(url.searchParams);
  const observed = bodyCapture || inspectRequestBody(request);
  const { body } = observed;
  return {
    request,
    bodyCapture: observed,
    rawUrl,
    url,
    host: url.hostname.toLowerCase(),
    path: url.pathname.toLowerCase(),
    query,
    body,
    responseContent: String(
      responseContent ||
      entry?.response?.content?.text ||
      ""
    ),
    payload: {
      query,
      ...(body != null ? { body } : {})
    }
  };
}

function pathParameter(pathname, name) {
  const match = pathname.match(new RegExp(`(?:^|;)${name}=([^;/?]+)`, "i"));
  if (!match) return "";
  try {
    return decodeURIComponent(match[1]);
  } catch {
    // Preserve the original URL, never use malformed bytes as a destination.
    return "";
  }
}

function adobeDataCollectionAsset(parts) {
  const isAdobeHostedAsset =
    /(?:^|\.)assets\.adobedtm\.com$/i.test(parts.host);
  if (!isAdobeHostedAsset) {
    return null;
  }

  const source = parts.responseContent;
  const isTagsRuntime =
    /window\._satellite\.container\s*=/.test(source) ||
    /\bturbineVersion\s*:\s*["'][^"']+["']/.test(source) ||
    /@adobe\/reactor-/i.test(source);
  const isContainerPath =
    /(?:^|\/)(?:satelliteLib-[^/]+|launch-[^/]+)(?:\.min)?\.js$/i
      .test(parts.path);
  const isExtensionLibraryCodeFile =
    /(?:^|\/)[^/]+-libraryCode(?:_source)?(?:\.min)?\.js$/i
      .test(parts.path);
  const ruleComponentMatch = parts.url.pathname.match(
    /(?:^|\/)(RC[0-9a-f]{32})-source(?:\.min)?\.js$/i
  );

  if (ruleComponentMatch) {
    const isRegisteredRuleSource =
      /_satellite\.__registerScript\s*\(\s*["'][^"']*RC[0-9a-f]{32}-source(?:\.min)?\.js["']/i
        .test(source);
    return {
      kind: isRegisteredRuleSource
        ? "rule-custom-code"
        : "rule-component-source",
      runtime: "tags",
      ruleComponentId: ruleComponentMatch[1],
      provenance: isRegisteredRuleSource
        ? "adobe-tags-rule-custom-code"
        : "adobe-tags-rule-component-source-unverified",
      provenanceLabel: isRegisteredRuleSource
        ? "Adobe Data Collection TagsのCore Custom Code Action（外部source）"
        : "Adobe Tags Rule Componentの外部source（用途未確定）"
    };
  }

  if (isExtensionLibraryCodeFile) {
    return {
      kind: "extension-configuration-file",
      runtime: "tags",
      provenance: "adobe-tags-extension-file-transform",
      provenanceLabel:
        "Adobe Tags extension configurationのfile transform（libraryCode）"
    };
  }

  if (isTagsRuntime || isContainerPath) {
    return {
      kind: "container",
      runtime: isTagsRuntime ? "tags" : "unverified",
      provenance: isTagsRuntime
        ? "adobe-tags-container"
        : "adobe-tags-or-dtm-container",
      provenanceLabel: isTagsRuntime
        ? "Adobe Data Collection Tags（旧称Launch）のコンテナ"
        : "Adobe Tags／旧DTMのコンテナ候補"
    };
  }

  return {
    kind: "asset",
    runtime: "unverified",
    provenance: "adobe-data-collection-asset",
    provenanceLabel: "Adobe配信ドメイン上の用途未特定アセット"
  };
}

function extractEmbeddedAdobeLibraries(source) {
  const components = new Map();
  const addComponent = (component) => {
    const key = `${component.platform}:${component.version || "unknown"}`;
    if (!components.has(key)) {
      components.set(key, component);
    }
  };

  const appMeasurementVersions = [
    ...source.matchAll(
      /AppMeasurement for JavaScript version:\s*([0-9.]+)/gi
    )
  ].map((match) => match[1]);
  const appMeasurementCodeVersion = source.match(
    /function\s+AppMeasurement\s*\([^)]*\)\s*\{[^]{0,300}?\b\w+\.version\s*=\s*["']([0-9.]+)["']/i
  )?.[1];
  if (appMeasurementCodeVersion) {
    appMeasurementVersions.push(appMeasurementCodeVersion);
  }
  if (
    appMeasurementVersions.length === 0 &&
    /\bfunction\s+AppMeasurement\s*\(/.test(source)
  ) {
    appMeasurementVersions.push("");
  }
  for (const version of new Set(appMeasurementVersions)) {
    addComponent({
      platform: "adobe_analytics_appmeasurement",
      label: platformLabel("adobe_analytics_appmeasurement"),
      component: "AppMeasurement",
      version,
      observation: "レスポンス内のコードを検出",
      executionStatus: "実行・ビーコン送信は未確認"
    });
  }

  const atVersions = [
    ...source.matchAll(
      /\bat\.js\s+([12]\.\d+(?:\.\d+)*)\s*(?:\||(?:\\n|\r|\n))/gi
    )
  ].map((match) => match[1]);
  for (const version of new Set(atVersions)) {
    const platform = version.startsWith("1.")
      ? "adobe_target_atjs_1"
      : "adobe_target_atjs_2";
    addComponent({
      platform,
      label: platformLabel(platform),
      component: "at.js",
      version,
      observation: "レスポンス内のコードを検出",
      executionStatus: "実行・Target配信は未確認"
    });
  }

  const hasWebSdkExtensionRegistry =
    /["']adobe-alloy["']\s*:\s*\{\s*displayName\s*:\s*["']Adobe Experience Platform Web SDK["']/i
      .test(source);
  const hasBundledWebSdkModule =
    /["']adobe-alloy\/dist\/lib\/(?:actions\/sendEvent|instanceManager)\/index\.js["']/i
      .test(source);
  if (hasWebSdkExtensionRegistry && hasBundledWebSdkModule) {
    const version = source.match(
      /["']https:\/\/ns\.adobe\.com\/experience\/alloy["']\s*,\s*[A-Za-z_$][\w$]*\s*=\s*["'](\d+\.\d+\.\d+)["']/i
    )?.[1] || "";
    addComponent({
      platform: "adobe_web_sdk",
      label: platformLabel("adobe_web_sdk"),
      component: "Web SDK",
      version,
      observation: "レスポンス内のTags extension registryとmoduleを検出",
      executionStatus: "実行・Edge送信は未確認"
    });
  }

  return [...components.values()];
}

function adobeDataCollectionClassification(parts) {
  const asset = adobeDataCollectionAsset(parts);
  if (!asset || asset.kind === "extension-configuration-file") {
    return null;
  }

  if (asset.kind === "container") {
    const isTags = asset.runtime === "tags";
    const runtimeVersion = parts.responseContent.match(
      /\bturbineVersion\s*:\s*["']([^"']+)["']/i
    )?.[1] || "";
    return {
      platform: "adobe_data_collection",
      platformLabel: isTags
        ? "Adobe Data Collection — Tags"
        : "Adobe Data Collection — Tags / DTM",
      category: "configuration",
      eventName: isTags
        ? "tags-library-load"
        : "tag-management-library-load",
      isPurchaseLike: false,
      runtimeVersion,
      assetProvenance: asset.provenance,
      assetProvenanceLabel: asset.provenanceLabel,
      embeddedLibraries: extractEmbeddedAdobeLibraries(parts.responseContent),
      detection: detectionContext(
        isTags
          ? "adobe.tags-container-library"
          : "adobe.tag-management-container-unverified",
        parts
      )
    };
  }

  if (asset.kind === "rule-custom-code") {
    return {
      platform: "adobe_data_collection",
      platformLabel: "Adobe Data Collection — Tags",
      category: "configuration",
      eventName: "rule-custom-code-load",
      isPurchaseLike: false,
      duplicateEligible: false,
      ruleComponentId: asset.ruleComponentId,
      assetProvenance: asset.provenance,
      assetProvenanceLabel: asset.provenanceLabel,
      detection: detectionContext(
        "adobe.tags-rule-custom-code",
        parts
      )
    };
  }

  if (asset.kind === "rule-component-source") {
    return {
      platform: "adobe_data_collection",
      platformLabel: "Adobe Data Collection — Tags",
      category: "configuration",
      eventName: "rule-component-source-load",
      isPurchaseLike: false,
      duplicateEligible: false,
      ruleComponentId: asset.ruleComponentId,
      assetProvenance: asset.provenance,
      assetProvenanceLabel: asset.provenanceLabel,
      detection: detectionContext(
        "adobe.tags-rule-component-source-unverified",
        parts
      )
    };
  }

  return {
    platform: "adobe_data_collection",
    platformLabel: "Adobe配信Asset",
    category: "configuration",
    eventName: "adobe-hosted-asset-load",
    isPurchaseLike: false,
    assetProvenance: asset.provenance,
    assetProvenanceLabel: asset.provenanceLabel,
    detection: detectionContext("adobe.data-collection-asset", parts)
  };
}

function adobeLibraryClassifications(parts) {
  const adobeAsset = adobeDataCollectionAsset(parts);
  if (
    adobeAsset?.kind === "container" ||
    adobeAsset?.kind === "rule-custom-code" ||
    adobeAsset?.kind === "rule-component-source"
  ) {
    return [];
  }

  const classifications = [];
  const source = parts.responseContent;
  const appMeasurementVersion =
    source.match(/AppMeasurement for JavaScript version:\s*([0-9.]+)/i)?.[1] ||
    source.match(
      /function\s+AppMeasurement\s*\([^)]*\)\s*\{[^]{0,300}?\b\w+\.version\s*=\s*["']([0-9.]+)["']/i
    )?.[1] ||
    source.match(/\bversion\s*=\s*["']([0-9.]+)["'][^]{0,300}\bs_c\b/i)?.[1] ||
    "";
  const isAppMeasurement =
    Boolean(appMeasurementVersion) ||
    /\bfunction\s+AppMeasurement\s*\(/.test(source) ||
    /(?:^|\/)appmeasurement(?:\.min)?\.js$/i.test(parts.path);

  if (isAppMeasurement) {
    classifications.push({
      platform: "adobe_analytics_appmeasurement",
      category: "configuration",
      eventName: "appmeasurement-library-load",
      libraryVersion: appMeasurementVersion,
      isPurchaseLike: false,
      assetProvenance: adobeAsset?.provenance || "",
      assetProvenanceLabel: adobeAsset?.provenanceLabel || "",
      detection: detectionContext(
        adobeAsset?.kind === "extension-configuration-file"
          ? "adobe.appmeasurement-tags-extension-file"
          : "adobe.appmeasurement-library",
        parts
      )
    });
  }

  const atVersion =
    source.match(/\bat\.js\s+([12]\.\d+(?:\.\d+)*)\s*\|/i)?.[1] ||
    "";
  const isAtJs =
    Boolean(atVersion) ||
    /(?:^|\/)at(?:\.min)?\.js$/i.test(parts.path);
  if (isAtJs) {
    const platform = atVersion.startsWith("1.")
      ? "adobe_target_atjs_1"
      : atVersion.startsWith("2.")
        ? "adobe_target_atjs_2"
        : "adobe_target_atjs_unknown";
    classifications.push({
      platform,
      category: "configuration",
      eventName: "at.js-library-load",
      libraryVersion: atVersion,
      isPurchaseLike: false,
      assetProvenance: adobeAsset?.provenance || "",
      assetProvenanceLabel: adobeAsset?.provenanceLabel || "",
      detection: atVersion.startsWith("1.")
        ? detectionContext("adobe.atjs-1-library", parts)
        : atVersion.startsWith("2.")
          ? detectionContext("adobe.atjs-2-library", parts)
          : detectionContext("adobe.atjs-unverified", parts)
    });
  }

  return classifications;
}

function adobeLibraryClassification(parts) {
  return adobeLibraryClassifications(parts)[0] || null;
}

function appMeasurementVersionFromPath(pathname) {
  return pathname.match(
    /\/b\/ss\/[^/]+\/(?:5\.)?(?:1|10)\/JS-([0-9.]+)(?:T)?(?:-[^/]+)?\//i
  )?.[1] || "";
}

function parseStructuredKarteValue(value) {
  if (Array.isArray(value)) {
    return value.map(parseStructuredKarteValue);
  }
  if (typeof value !== "string") {
    return value;
  }
  const parsed = safeJsonParse(value);
  return parsed && typeof parsed === "object"
    ? parsed
    : value;
}

function karteEndpointEventName(parts) {
  return parts.path.endsWith("/updatecustomer")
    ? "customer-update"
    : parts.path.endsWith("/chat")
      ? "chat-request"
      : parts.path.endsWith("/event")
        ? "event"
        : parts.url.pathname.split("/").filter(Boolean).at(-1) ||
          "karte-request";
}

function karteScriptEventName(parts) {
  const path = parts.path.toLowerCase();
  if (path.includes("/__edge_plugins/")) {
    return "edge-plugin-load";
  }
  if (/\/chatv\d*\/[^/]*edgeplugin[^/]*\.(?:cjs|js|mjs)$/i.test(path)) {
    return "chat-plugin-load";
  }
  if (/(?:^|\/)[^/]*edge[-_.]?plugin[^/]*\.(?:cjs|js|mjs)$/i.test(path)) {
    return "edge-plugin-load";
  }
  if (/\/libs\/tracker\.[^/]+\.(?:cjs|js|mjs)$/i.test(path)) {
    return "shared-library-load";
  }
  if (
    path.includes("/actionjs/") ||
    path.includes("/action/")
  ) {
    return "action-script-load";
  }
  if (/(?:^|\/)edge(?:[.-][^/]*)?\.(?:cjs|js|mjs)$/i.test(path)) {
    return "edge-runtime-load";
  }
  return "script-load";
}

function classifyKarteRequest(parts) {
  const method = String(parts.request.method || "").toUpperCase();
  const isAssetFetch = method === "GET" || method === "HEAD";

  if (
    isAssetFetch &&
    /(?:^|\/)[^/]+\.(?:cjs|js|mjs)$/i.test(parts.path)
  ) {
    return {
      platform: "karte",
      category: "configuration",
      eventName: karteScriptEventName(parts),
      isPurchaseLike: false,
      duplicateEligible: false
    };
  }

  if (
    isAssetFetch &&
    /(?:^|\/)[^/]+\.json$/i.test(parts.path)
  ) {
    return {
      platform: "karte",
      category: "configuration",
      eventName: "settings-load",
      isPurchaseLike: false,
      duplicateEligible: false
    };
  }

  if (
    /\.(?:aac|avif|bmp|css|gif|ico|jpe?g|map|mp3|mp4|mpeg|oga|ogg|ogv|otf|png|svg|ttf|wasm|wav|webm|webmanifest|webp|woff2?)$/i
      .test(parts.path)
  ) {
    return null;
  }

  const expandedPayload = {
    query: Object.fromEntries(
      Object.entries(parts.query).map(([key, value]) => [
        key,
        parseStructuredKarteValue(value)
      ])
    ),
    ...(parts.body != null
      ? {
          body: parts.body
        }
      : {})
  };
  const explicitEventName = findValue(expandedPayload, [
    "event_name",
    "eventName",
    "event",
    "method"
  ]);
  const fallbackEventName = karteEndpointEventName(parts);

  return {
    platform: "karte",
    category: "personalization",
    eventName: String(explicitEventName || fallbackEventName),
    batchEventFallback: fallbackEventName,
    isPurchaseLike: false
  };
}

function atJs2DeliveryName({ query, body }) {
  const notifications = body?.notifications;
  if (Array.isArray(notifications) && notifications.some(isNonEmptyObject)) {
    // This row represents the whole request, not just the first notification.
    if (isNonEmptyObject(body.execute) || isNonEmptyObject(body.prefetch)) {
      return "target-delivery";
    }
    const type = notifications[0]?.type;
    return (type === "display" || type === "click") &&
        notifications.every((entry) => entry?.type === type)
      ? `target-notification-${type}`
      : "target-notification";
  }

  // Never stringify a structured mbox or promote names from arbitrary parameters.
  return [query.viewName, query.mbox, body?.viewName, body?.mbox].find(
    (name) => typeof name === "string" && name.trim() && name.trim() !== "[object Object]"
  ) || "target-delivery";
}

function classifyNetwork(parts) {
  const { host, path, query, payload } = parts;
  const tid = String(declaredValue([query, parts.body, parts.body?.request], ["tid", "measurement_id"]) || "");

  if (
    (host === "127.0.0.1" || host === "localhost") &&
    path.startsWith("/__mfr__/")
  ) {
    const platform = path.split("/")[2] || "generic";
    const supportedPlatforms = new Set([
      "ga4",
      "universal_analytics",
      "google_ads",
      "floodlight",
      "meta",
      "tiktok",
      "yahoo_ads",
      "yahoo_search",
      "yahoo_display_legacy",
      "yahoo_legacy_tag",
      "yahoo_behavior",
      "line",
      "line_legacy",
      "line_yahoo_tag",
      "adobe_analytics",
      "adobe_analytics_appmeasurement",
      "adobe_web_sdk",
      "adobe_target",
      "adobe_target_atjs_1",
      "adobe_target_atjs_2",
      "adobe_target_atjs_unknown",
      "karte"
    ]);
    if (supportedPlatforms.has(platform)) {
      return {
        platform,
        category: [
          "google_ads",
          "floodlight",
          "meta",
          "tiktok",
          "yahoo_ads",
          "yahoo_search",
          "yahoo_display_legacy",
          "yahoo_legacy_tag",
          "yahoo_behavior",
          "line",
          "line_legacy",
          "line_yahoo_tag"
        ].includes(platform)
          ? "advertising"
          : platform.startsWith("adobe_target") || platform === "karte"
            ? "personalization"
            : "analytics",
        eventName: String(findValue(payload, ["event", "event_name", "en"]) || "event"),
        simulated: true
      };
    }
  }

  const specializedDetection = matchDetectionRule(parts);
  if (specializedDetection) {
    return specializedDetection;
  }

  if (path.endsWith("/gtm.js")) {
    return {
      platform: "gtm",
      category: "configuration",
      eventName: "container-load",
      isPurchaseLike: false
    };
  }

  if (path.endsWith("/gtag/js") || path.includes("/gtag/destination")) {
    const googleId = String(query.id || "");
    const isDestination = path.includes("/gtag/destination");
    const platform = /^AW-/i.test(googleId)
      ? "google_ads"
      : /^DC-/i.test(googleId)
        ? "floodlight"
        : /^G-/i.test(googleId)
          ? "ga4"
          : "gtm";
    return {
      platform,
      category: "configuration",
      eventName: isDestination
        ? "destination-library-load"
        : "google-tag-library-load",
      isPurchaseLike: false
    };
  }

  if (
    /\/g\/collect\/?$/i.test(path) ||
    /\/collect\/?$/i.test(path) && /^(?:G|GT)-/i.test(tid)
  ) {
    if (/^AW-/i.test(tid)) {
      return {
        platform: "google_ads",
        category: "advertising",
        eventName: String(findValue(payload, ["en", "event_name"]) || "ads-event"),
        isPurchaseLike: PURCHASE_PATTERN.test(
          String(findValue(payload, ["en", "event_name"]) || "")
        )
      };
    }
    return {
      platform: "ga4",
      category: "analytics",
      eventName: String(findValue(payload, ["en", "event_name"]) || "event"),
      viaCustomEndpoint: !GOOGLE_HOST_PATTERN.test(host)
    };
  }

  if (
    host.includes("googleadservices.com") &&
    (
      path.endsWith("/conversion.js") ||
      path.endsWith("/conversion_async.js")
    )
  ) {
    return {
      platform: "google_ads",
      category: "configuration",
      eventName: path.endsWith("/conversion_async.js")
        ? "conversion-runtime-load"
        : "conversion-library-load",
      isPurchaseLike: false
    };
  }

  if (host === "ad.doubleclick.net" && path.startsWith("/activity")) {
    return {
      platform: "floodlight",
      category: "advertising",
      eventName: "floodlight-activity",
      isPurchaseLike: false
    };
  }

  if (
    (
      host.includes("googleadservices.com") ||
      host.includes("doubleclick.net") ||
      host.includes("googlesyndication.com") ||
      host.includes("google.com")
    ) &&
    /\/ccm\/(?:s\/)?collect\/?$/i.test(path)
  ) {
    const eventName = String(
      findValue(payload, ["en", "event", "event_name"]) || "ads-collection"
    );
    return {
      platform: "google_ads",
      category: "advertising",
      eventName,
      isPurchaseLike: PURCHASE_PATTERN.test(eventName),
      duplicateEligible: eventName !== "ads-collection"
    };
  }

  if (/^AW-/i.test(tid)) {
    const explicitName = String(
      findValue(payload, ["en", "event", "event_name"]) || ""
    );
    return {
      platform: "google_ads",
      category: "advertising",
      eventName: explicitName || "ads-event",
      isPurchaseLike: PURCHASE_PATTERN.test(explicitName)
    };
  }

  if (
    (
      host.includes("googleadservices.com") ||
      host.includes("doubleclick.net") ||
      host.includes("googlesyndication.com") ||
      host.includes("google.com")
    ) &&
    (
      path.includes("/pagead/conversion/") ||
      path.includes("/pagead/1p-conversion/") ||
      path.includes("/pagead/viewthroughconversion/")
    )
  ) {
    const explicitName = String(
      findValue(payload, ["en", "event", "event_name"]) || ""
    );
    const isViewThrough = path.includes("/viewthroughconversion");
    const eventName = explicitName ||
      (isViewThrough ? "view-through-hit" : "conversion-hit");
    return {
      platform: "google_ads",
      category: "advertising",
      eventName,
      isPurchaseLike: explicitName
        ? PURCHASE_PATTERN.test(explicitName)
        : false
    };
  }

  const adobeDataCollectionAssetClassification =
    adobeDataCollectionClassification(parts);
  if (adobeDataCollectionAssetClassification) {
    return adobeDataCollectionAssetClassification;
  }

  const adobeLibrary = adobeLibraryClassification(parts);
  if (adobeLibrary) {
    return adobeLibrary;
  }

  if (
    ADOBE_EDGE_HOST.test(host) ||
    isAdobeEdgeTransportUrl(parts.rawUrl)
  ) {
    return {
      platform: "adobe_web_sdk",
      category: "analytics",
      eventName: String(
        findValue(payload, ["eventType", "xdm.eventType"]) ||
        findValue(parts.body?.events?.[0], ["eventType"]) ||
        "sendEvent"
      ),
      viaCustomEndpoint: !ADOBE_EDGE_HOST.test(host)
    };
  }

  if (path.startsWith("/b/ss/")) {
    return {
      platform: "adobe_analytics_appmeasurement",
      category: "analytics",
      libraryVersion: appMeasurementVersionFromPath(parts.url.pathname),
      ...appMeasurementBeacon(parts)
    };
  }

  const isTargetHost = /(?:^|\.)tt\.omtrdc\.net$/i.test(host);
  const hasAtJs2Signature =
    isTargetHost ||
    Boolean(
      query.client &&
      (
        query.version ||
        query.sessionId ||
        findValue(parts.body, [
          "requestId",
          "execute",
          "prefetch",
          "notifications"
        ])
      )
    );
  if (
    /^\/rest\/v1\/delivery\/?$/i.test(path) &&
    hasAtJs2Signature
  ) {
    return {
      platform: "adobe_target_atjs_2",
      category: "personalization",
      eventName: atJs2DeliveryName(parts),
      libraryVersion: String(query.version || ""),
      detection: detectionContext("adobe.atjs-2-delivery", parts)
    };
  }

  if (
    /^\/m2\/[^/]+\/mbox\/json\/?$/i.test(path) &&
    (
      isTargetHost ||
      Boolean(query.mboxVersion || query.mbox)
    )
  ) {
    return {
      platform: "adobe_target_atjs_1",
      category: "personalization",
      eventName: String(findValue(payload, ["mbox"]) || "target-delivery"),
      libraryVersion: String(query.mboxVersion || ""),
      detection: detectionContext("adobe.atjs-1-delivery", parts)
    };
  }

  if (
    host.includes("assets.adobedtm.com") ||
    path.includes("/launch-")
  ) {
    return {
      platform: "adobe_data_collection",
      platformLabel: "Adobe Data Collection",
      category: "configuration",
      eventName: "library-load",
      detection: detectionContext("adobe.data-collection-asset", parts)
    };
  }

  if (
    /(?:^|\.)(?:karte\.io|kartecdn\.com|karte\.tech)$/i.test(host)
  ) {
    return classifyKarteRequest(parts);
  }

  return null;
}

// Match only SDK routing fields. A suffix such as data.customerDatastreamId
// is application data, not a route. null = present but ambiguous/malformed.
function sdkDestination(...fields) {
  const present = fields.filter(field => field !== undefined);
  if (!present.length) return "";
  const [id] = present;
  return present.length === 1 && typeof id === "string" && id.trim() && id === id.trim() ? id : null;
}

function edgeDestination(query) {
  return sdkDestination(query.configId, query.datastreamId, query.edgeConfigId);
}

function extractDestination(platform, parts) {
  const { payload, path, query } = parts;
  const originalPath = parts.url.pathname;
  if (platform === "adobe_web_sdk") return edgeDestination(query) ?? "";

  if (platform === "karte") {
    const structuredQuery = Object.fromEntries(
      Object.entries(query).map(([key, value]) => [
        key,
        parseStructuredKarteValue(value)
      ])
    );
    const karteKey = findValue({
      query: structuredQuery,
      body: parts.body
    }, [
      "api_key",
      "apiKey",
      "app_key",
      "appKey"
    ]);
    if (karteKey != null && String(karteKey) !== "") {
      return String(karteKey);
    }

    const firstPathSegment = originalPath.split("/").find(Boolean) || "";
    if (/^[a-f0-9]{32}$/i.test(firstPathSegment)) {
      return firstPathSegment;
    }
  }

  if (platform === "tiktok") {
    const pixelCode = parts.body?.pixel?.code || query.sdkid;
    if (pixelCode != null && String(pixelCode) !== "") {
      return String(pixelCode);
    }
  }
  if (platform === "line_yahoo_tag") {
    return originalPath.match(/\/tags\/([^/]+)\/events\//i)?.[1] || "";
  }
  if (platform === "line_legacy") {
    return String(query.t_id || query.tid || "");
  }
  if (platform === "yahoo_display_legacy") {
    return String(query.yahoo_ydn_conv_io || query.p || "");
  }
  if (platform === "yahoo_search") {
    return originalPath.match(/\/pagead\/conversion\/([^/]+)/i)?.[1] || "";
  }
  if (platform === "floodlight") {
    return String(
      query.id ||
      pathParameter(originalPath, "src") ||
      ""
    );
  }
  if (platform === "adobe_target_atjs_1") {
    return originalPath.match(/\/m2\/([^/]+)\/mbox\/json/i)?.[1] || "";
  }
  if (platform === "adobe_target_atjs_2") {
    return String(query.client || "");
  }

  const candidatesByPlatform = {
    ga4: ["tid", "measurement_id", "id"],
    universal_analytics: ["tid"],
    google_ads: ["tid", "send_to", "conversion_id", "google_conversion_id", "id"],
    floodlight: ["src", "id"],
    meta: ["id", "pixel_id", "pixelId"],
    tiktok: ["pixel_code", "pixelCode", "pixel_id"],
    yahoo_ads: ["conversion_id", "yahoo_ydn_conv_io", "yahoo_conversion_id"],
    yahoo_search: ["conversion_id", "yahoo_conversion_id"],
    yahoo_display_legacy: ["yahoo_ydn_conv_io", "p"],
    line_yahoo_tag: ["tag_id", "tagId"],
    line_legacy: ["t_id", "tid"],
    line: ["tag_id", "tagId", "tid"],
    adobe_analytics: ["rsid", "reportSuiteId"],
    adobe_analytics_appmeasurement: ["rsid", "reportSuiteId"],
    adobe_target_atjs_1: ["client", "clientCode"],
    adobe_target_atjs_2: ["client", "clientCode"],
    karte: ["api_key", "apiKey", "app_key", "appKey"]
  };
  const found = findValue(payload, candidatesByPlatform[platform] || []);
  if (found != null && String(found) !== "") {
    return String(found);
  }

  if (platform === "google_ads") {
    return originalPath.match(
      /\/(?:conversion|1p-conversion|viewthroughconversion)\/([^/]+)/i
    )?.[1] || "";
  }
  if (
    platform === "adobe_analytics" ||
    platform === "adobe_analytics_appmeasurement"
  ) {
    return path.match(/\/b\/ss\/([^/]+)/i)?.[1] || "";
  }
  return "";
}

const EVENT_FIELDS = {
  transactionId: ["transaction_id", "transactionId", "order_id", "orderId", "purchaseID", "purchaseId", "x-order-id"],
  eventId: ["event_id", "eventId", "eventID", "_event_id"],
  value: ["value", "revenue", "priceTotal", "conversion_value", "gv"],
  currency: ["currency", "currency_code", "currencyCode", "cu"]
};

const GA4_FIELDS = {
  transactionId: ["ep.transaction_id", "epn.transaction_id", "transaction_id"],
  eventId: ["ep.event_id", "epn.event_id", "event_id"],
  value: ["epn.value", "ep.value", "value"],
  currency: ["cu", "ep.currency", "currency"]
};

const GA4_PARAMETERS = {
  transactionId: ["transaction_id"], eventId: ["event_id"],
  value: ["value"], currency: ["currency"]
};

const XDM_ORDER_FIELDS = {
  transactionId: ["purchaseID"], eventId: [],
  value: ["priceTotal"], currency: ["currencyCode"]
};

function commonFields(records, keys = EVENT_FIELDS) {
  const read = names => declaredValue(records, names);
  const transactionId = read(keys.transactionId);
  const eventId = read(keys.eventId);
  const rawValue = read(keys.value);
  const currency = read(keys.currency);

  return {
    transactionId: transactionId == null ? "" : String(transactionId),
    eventId: eventId == null ? "" : String(eventId),
    rawValue,
    value: coerceNumber(rawValue),
    currency: typeof currency === "string" ? currency.toUpperCase() : ""
  };
}

function networkFields({ platform, simulated }, parts, event, requestEventIndex) {
  const { query, body } = parts;
  const records = [query, body];
  if (simulated) return commonFields(records);
  if (platform === "ga4") {
    if (/\/mp\/collect\/?$/.test(parts.path)) {
      return commonFields([event?.params], GA4_PARAMETERS);
    }
    return commonFields(records, GA4_FIELDS);
  }
  if (platform === "google_ads") {
    return commonFields(records, {
      transactionId: [...GA4_FIELDS.transactionId, "transactionId", "order_id", "oid"],
      eventId: [...GA4_FIELDS.eventId, "eventId", "eid"],
      value: [...GA4_FIELDS.value, "conversion_value"],
      currency: [...GA4_FIELDS.currency, "currency_code"]
    });
  }
  if (platform === "meta") {
    return commonFields([...records, body?.cd, body?.custom_data], {
      transactionId: ["cd[order_id]", "cd[transaction_id]", "order_id", "transaction_id"],
      eventId: ["eid", "event_id"],
      value: ["cd[value]", "value"], currency: ["cd[currency]", "currency"]
    });
  }
  if (platform === "tiktok") return commonFields([...records, body?.properties]);
  if (platform === "adobe_web_sdk") return commonFields([event?.xdm?.commerce?.order], XDM_ORDER_FIELDS);
  if (platform === "karte") {
    return requestEventIndex == null ? commonFields([...records, body?.values]) : commonFields([event, event?.values]);
  }
  if (platform === "line_legacy" && query.e === "cv") {
    return commonFields(records, {
      transactionId: ["d7"], eventId: ["event_id"], value: ["d10"], currency: ["d5"]
    });
  }
  if (platform === "line_yahoo_tag") {
    return commonFields(records, { ...EVENT_FIELDS, transactionId: ["txid", "transaction_id"] });
  }
  if (platform === "yahoo_search") {
    return commonFields(records, { ...EVENT_FIELDS, transactionId: ["y_ssa_oid", "transaction_id"] });
  }
  if (platform === "yahoo_display_legacy") {
    return commonFields(records, {
      ...EVENT_FIELDS, transactionId: ["yahoo_ydn_conv_transaction_id", "transaction_id"],
      value: ["yahoo_ydn_conv_amount", "yahoo_ydn_conv_value", "value"]
    });
  }
  return commonFields(records);
}

function isNonEmptyObject(value) {
  return Boolean(
    value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length > 0
  );
}

function extractKarteVisitorId(parts, capturedPayload) {
  const structuredQuery = Object.fromEntries(
    Object.entries(parts.query).map(([key, value]) => [
      key,
      parseStructuredKarteValue(value)
    ])
  );
  const visitorId = findValue({
    payload: capturedPayload,
    request: {
      query: structuredQuery,
      body: parts.body
    }
  }, [
    "visitor_id",
    "visitorId"
  ]);
  return visitorId == null ? "" : String(visitorId);
}

function adobeEventName(eventContent, signals) {
  const xdmEventType = eventContent?.xdm?.eventType;
  if (xdmEventType) {
    return String(xdmEventType);
  }

  const analytics = eventContent?.data?.__adobe?.analytics;
  if (analytics?.linkType || analytics?.linkName || analytics?.linkURL) {
    return "Adobe Analytics link event";
  }
  if (hasAnalyticsPurchase(analytics?.events)) {
    return "Adobe Analytics purchase";
  }
  if (isNonEmptyObject(analytics)) {
    return "Adobe Analytics page view";
  }
  if (signals.hasPersonalizationQuery) {
    return "personalization request";
  }
  if (signals.hasTargetData) {
    return "Adobe Target data";
  }
  if (signals.hasXdm) {
    return "XDM event";
  }
  if (signals.hasIdentityQuery) {
    return "identity request";
  }
  return "sendEvent";
}

function inspectAdobeWebSdk(parts, eventContent) {
  const adobeData = eventContent?.data?.__adobe;
  const personalizationQuery =
    eventContent?.query?.personalization ||
    parts.body?.query?.personalization;
  const identityQuery =
    eventContent?.query?.identity ||
    parts.body?.query?.identity;
  const hasAnalyticsData = isNonEmptyObject(adobeData?.analytics);
  const hasTargetData = isNonEmptyObject(adobeData?.target);
  const hasPersonalizationQuery = isNonEmptyObject(personalizationQuery);
  const hasIdentityQuery = isNonEmptyObject(identityQuery);
  const hasXdm = isNonEmptyObject(eventContent?.xdm);

  const services = [];
  if (hasAnalyticsData) {
    services.push("AA形式データ");
  }
  if (hasTargetData) {
    services.push("Target用データ");
  }
  if (hasPersonalizationQuery) {
    services.push("パーソナライズ照会");
  }
  if (hasXdm) {
    services.push("XDM");
  }
  if (hasIdentityQuery) {
    services.push("Identity照会");
  }

  const primaryLabels = services.filter((label) => label !== "Identity照会");
  const profileLabel = primaryLabels.length > 0
    ? primaryLabels.join(" + ")
    : hasIdentityQuery
      ? "Identity照会"
      : "汎用";

  return {
    hasAnalyticsData,
    hasTargetData,
    hasPersonalizationQuery,
    hasIdentityQuery,
    hasXdm,
    services,
    profileLabel,
    eventName: adobeEventName(eventContent, {
      hasAnalyticsData,
      hasTargetData,
      hasPersonalizationQuery,
      hasIdentityQuery,
      hasXdm
    })
  };
}

function createNetworkEvent(entry, parts, classification, {
  fieldsPayload = parts.payload,
  capturedPayloadOverride,
  adobe = null,
  adobeEventIndex = null,
  requestEventIndex = null,
  requestEventCount = 0,
  requestGroupId = makeId("request")
} = {}) {
  const capturedPayload = capturedPayloadOverride ??
    (adobeEventIndex == null
      ? parts.payload
      : {
          event: fieldsPayload,
          requestContext: {
            ...(parts.body?.query ? { query: parts.body.query } : {}),
            ...(parts.body?.meta ? { meta: parts.body.meta } : {})
          }
        });
  const attributionSignals = inspectAttributionSignals(capturedPayload);
  const inspected = inspectCapturedPayload(capturedPayload);
  const fields = networkFields(classification, parts, fieldsPayload, requestEventIndex);
  const collect = ["google.ga4-collect", "google.ads-ga4-collect"].includes(classification.detection?.ruleId);
  const collectId = collect ? declaredValue([parts.query, parts.body, parts.body?.request],
    /\/mp\/collect\/?$/.test(parts.path) ? ["measurement_id", "firebase_app_id", "tid"] : ["tid", "measurement_id"]
  ) : undefined;
  const destinationConflict = collectId !== undefined &&
    (typeof collectId !== "string" || !collectId.trim() || collectId !== collectId.trim());
  const visitorId = classification.platform === "karte"
    ? extractKarteVisitorId(parts, capturedPayload)
    : "";
  const timestamp = Date.parse(entry.startedDateTime || "") || Date.now();
  const status = Number(entry.response?.status) || 0;
  const method = String(parts.request.method || "").toUpperCase();
  const callerAssetKey = classification.platform === "adobe_data_collection" &&
    method === "GET" && status >= 200 && status < 300
    ? verifiedAdobeCallerAssetKey(parts.rawUrl, parts.responseContent, classification.assetProvenance) : "";
  const baseEventName = adobe?.eventName || classification.eventName;
  const isPreflight = method === "OPTIONS";
  const isMetadataRequest = method === "HEAD";
  const eventName = isPreflight
    ? "cors-preflight"
    : isMetadataRequest
      ? "metadata-check"
      : baseEventName;
  const platformName = adobe
    ? `Adobe Web SDK → ${adobe.profileLabel}`
    : classification.platformLabel || platformLabel(classification.platform);

  return {
    id: makeId("network"),
    timestamp,
    stage: "network",
    source: method,
    platform: classification.platform,
    platformLabel: platformName,
    category: isPreflight || isMetadataRequest
      ? "transport"
      : adobe?.hasPersonalizationQuery &&
          !adobe.hasAnalyticsData &&
          !adobe.hasXdm
        ? "personalization"
        : classification.category,
    eventName,
    destinationId: collect ? (destinationConflict ? "" : collectId ?? "")
      : classification.destinationId ?? extractDestination(classification.platform, parts),
    ...(classification.platform === "karte"
      ? {
          visitorId
        }
      : {}),
    ...fields,
    isPurchaseLike: isPreflight || isMetadataRequest
      ? false
      : classification.isPurchaseLike ??
        (PURCHASE_PATTERN.test(eventName) || (adobe != null && eventName === "Adobe Analytics purchase")),
    attributionSignals,
    piiFindings: inspected.findings,
    payload: inspected.value,
    request: {
      method,
      url: sanitizeUrl(parts.rawUrl, {
        maskPersonalData: false,
        maskSecrets: false
      }),
      status,
      duration: Number(entry.time) || 0,
      mimeType: entry.response?.content?.mimeType || ""
    },
    context: {
      viaCustomEndpoint: Boolean(classification.viaCustomEndpoint),
      simulated: Boolean(classification.simulated),
      duplicateEligible:
        !isPreflight &&
        !isMetadataRequest &&
        classification.duplicateEligible !== false,
      libraryVersion: classification.libraryVersion || "",
      runtimeVersion: classification.runtimeVersion || "",
      ...(callerAssetKey ? { adobeCallerAssetKey: callerAssetKey } : {}),
      requestGroupId,
      ...(parts.bodyCapture?.incomplete
        ? { requestBodyIncomplete: true, requestBodyNote: parts.bodyCapture.note } : {}),
      ...(destinationConflict ? {
        destinationConflict: true,
        destinationNote: "送信先IDが重複・不正または不一致のため、送信先の特定と自動照合を保留します。"
      } : {}),
      host: parts.url.hostname,
      path: parts.url.pathname,
      ...(classification.assetProvenance
        ? {
            assetProvenance: classification.assetProvenance,
            assetProvenanceLabel: classification.assetProvenanceLabel || ""
          }
        : {}),
      ...(classification.embeddedLibraries?.length
        ? {
            embeddedLibraries: classification.embeddedLibraries
          }
        : {}),
      ...(classification.ruleComponentId
        ? {
            ruleComponentId: classification.ruleComponentId
          }
        : {}),
      ...(adobe && method === "POST" && isAdobeEdgeTransportUrl(parts.rawUrl)
        ? { transportRole: "edge-request", transportRoleLabel: "Edgeへの送信" }
        : {}),
      ...(isPreflight
        ? {
            transportRole: "preflight",
            transportRoleLabel: "Preflight",
            preflightFor: baseEventName
          }
        : {}),
      ...(isMetadataRequest
        ? {
            transportRole: "metadata",
            transportRoleLabel: "HEAD",
            metadataFor: baseEventName
          }
        : {}),
      ...(classification.detection
        ? {
            detection: classification.detection
          }
        : {}),
      ...(requestEventIndex == null
        ? {}
        : {
            requestEventIndex,
            requestEventCount
          }),
      ...(adobe
        ? {
            adobeServices: adobe.services,
            adobeProfile: adobe.profileLabel,
            adobeEventIndex,
            adobeHasAnalyticsData: adobe.hasAnalyticsData,
            adobeHasTargetData: adobe.hasTargetData,
            adobeHasPersonalizationQuery: adobe.hasPersonalizationQuery,
            adobeHasIdentityQuery: adobe.hasIdentityQuery,
            adobeHasXdm: adobe.hasXdm,
            ...(edgeDestination(parts.query) === null ? { destinationConflict: true } : {}),
            adobeCjaStatus: adobe.hasXdm
              ? "XDMは確認済み。AEPデータセットやCJAへの配送先はdatastream側の設定なので、ブラウザのPayloadだけでは確定できません。"
              : ""
          }
        : {})
    },
    warnings: []
  };
}

export function parseNetworkEntries(entry, options = {}) {
  const parts = requestParts(entry, options);
  const adobeLibraries = adobeLibraryClassifications(parts);
  if (adobeLibraries.length > 1) {
    const requestGroupId = options.requestGroupId || makeId("request");
    return adobeLibraries.map((classification) =>
      createNetworkEvent(entry, parts, classification, {
        requestGroupId
      })
    );
  }
  const classification = classifyNetwork(parts);
  if (!classification) {
    return [];
  }
  const requestGroupId = options.requestGroupId || makeId("request");

  const rows = parts.bodyCapture.batch;
  if (rows && ["ga4", "google_ads"].includes(classification.platform) && String(parts.request.method).toUpperCase() === "POST") {
    return rows.map((body, requestEventIndex) => {
      const payload = { query: parts.query, body };
      const row = { ...parts, body, payload };
      return createNetworkEvent(entry, row, {
        ...classifyNetwork(row),
        eventName: body.en,
        isPurchaseLike: PURCHASE_PATTERN.test(body.en)
      }, {
        requestEventIndex,
        requestEventCount: rows.length,
        requestGroupId
      });
    });
  }

  if (classification.platform === "ga4" && /\/mp\/collect\/?$/.test(parts.path) &&
      String(parts.request.method).toUpperCase() === "POST" && Array.isArray(parts.body?.events)) {
    const { events, ...body } = parts.body;
    return events.map((event, requestEventIndex) => createNetworkEvent(entry, parts, {
      ...classification,
      eventName: typeof event?.name === "string" && event.name.trim() ? event.name : "event"
    }, {
      fieldsPayload: event,
      capturedPayloadOverride: { event, requestContext: { query: parts.query, body } },
      requestEventIndex,
      requestEventCount: events.length,
      requestGroupId
    }));
  }

  if (
    classification.platform === "karte" &&
    Array.isArray(parts.body?.events) &&
    parts.body.events.length > 0
  ) {
    const {
      events: _requestEvents,
      ...requestContext
    } = parts.body;
    // Shared identifiers may come from the envelope, never a sibling event.
    const sharedParts = { ...parts, body: requestContext, payload: { query: parts.query, body: requestContext } };
    return parts.body.events.map((eventContent, index) =>
      createNetworkEvent(entry, sharedParts, {
        ...classification,
        eventName: String(
          declaredValue([eventContent], [
            "event_name",
            "eventName",
            "event"
          ]) || classification.batchEventFallback || "event"
        )
      }, {
        fieldsPayload: eventContent,
        capturedPayloadOverride: {
          event: eventContent,
          requestContext: {
            ...requestContext,
            query: parts.query
          }
        },
        requestEventIndex: index,
        requestEventCount: parts.body.events.length,
        requestGroupId
      })
    );
  }

  if (classification.platform !== "adobe_web_sdk") {
    return [
      createNetworkEvent(entry, parts, classification, {
        requestGroupId
      })
    ];
  }

  const requestEvents = Array.isArray(parts.body?.events)
    ? parts.body.events
    : [];
  if (requestEvents.length === 0) {
    const adobe = inspectAdobeWebSdk(parts, null);
    return [
      createNetworkEvent(entry, parts, classification, {
        fieldsPayload: parts.body || parts.payload,
        adobe,
        requestGroupId
      })
    ];
  }

  return requestEvents.map((eventContent, index) => {
    const adobe = inspectAdobeWebSdk(parts, eventContent);
    return createNetworkEvent(entry, parts, classification, {
      fieldsPayload: eventContent,
      adobe,
      adobeEventIndex: index,
      requestGroupId
    });
  });
}

export function parseNetworkEntry(entry, options = {}) {
  return parseNetworkEntries(entry, options)[0] || null;
}

function normalizeQueueItem(queueName, item, timestamp, metadata = {}) {
  const events = [];
  const {
    sourceItemKind = "",
    sourceOverride = "",
    pageInputCall: inheritedPageInputCall = null,
    ...contextMetadata
  } = metadata;
  const pageInputCall = inheritedPageInputCall || buildPageInputCall(
    queueName,
    item,
    {
      itemKind: sourceItemKind,
      historical: contextMetadata.historical
    }
  );
  const inputRole = pageInputRoleDetection(queueName, item);
  const base = {
    timestamp,
    stage: "page",
    source: sourceOverride || queueName,
    request: null,
    context: {
      ...contextMetadata,
      pageInputCall,
      ...(inputRole ? { detection: inputRole } : {})
    },
    warnings: []
  };

  if (
    Array.isArray(item) &&
    item.length === 1 &&
    item[0] &&
    typeof item[0] === "object" &&
    !Array.isArray(item[0]) &&
    (queueName === "lyDataLayer" || queueName === "yjDataLayer")
  ) {
    return normalizeQueueItem(queueName, item[0], timestamp, {
      ...contextMetadata,
      pageInputCall
    });
  }

  if (Array.isArray(item)) {
    const [command, argument] = item;
    const options = item.length >= 3 ? item[2] : {};
    const extra = item.length >= 4 ? item[3] : {};

    if (queueName === "fbq.queue") {
      const commandName = String(command || "");
      const platform = "meta";
      const classification = matchPageCommandRule(base.source, item);
      const category = classification?.category || "advertising";
      const isSinglePixelEvent = command === "trackSingle" || command === "trackSingleCustom";
      const normalizedEventName = classification?.eventName || String(argument || commandName);
      const payload = isSinglePixelEvent
        ? {
            command: commandName,
            pixelId: classification.destinationId,
            event: options,
            parameters: extra,
            options: item[4] || {}
          }
        : {
            command: commandName,
            event: argument,
            options,
            extra
          };
      const detection = classification?.detection;
      const inspected = inspectCapturedPayload(payload);
      events.push({
        id: makeId("page"),
        ...base,
        context: detection ? { ...base.context, detection } : base.context,
        platform,
        platformLabel: platformLabel(platform),
        category,
        eventName: normalizedEventName,
        destinationId: classification?.destinationId || "",
        ...commonFields(isSinglePixelEvent ? [payload.parameters, payload.options] : [options, extra]),
        isPurchaseLike: PURCHASE_PATTERN.test(normalizedEventName),
        attributionSignals: inspectAttributionSignals(payload),
        piiFindings: inspected.findings,
        payload: inspected.value
      });
      return events;
    }

    if (queueName === "ttq") {
      const commandName = String(command || "");
      const isLoad = commandName === "load";
      const isTrack = commandName === "track";
      const isPage = commandName === "page";
      const category = isLoad || commandName === "identify"
        ? "configuration"
        : "advertising";
      const payload = {
        command: commandName,
        argument,
        options,
        extra
      };
      const normalizedEventName = isLoad
        ? "pixel-load-command"
        : isTrack
          ? `event-command:${String(argument || "event")}`
          : isPage
            ? "page-view-command"
            : `${commandName || "queue"}-command`;
      const inspected = inspectCapturedPayload(payload);
      events.push({
        id: makeId("page"),
        ...base,
        platform: "tiktok",
        platformLabel: platformLabel("tiktok"),
        category,
        eventName: normalizedEventName,
        destinationId: isLoad ? String(argument || "") : (pageInputCall?.pixelId || ""),
        ...commonFields(isPage ? [argument, options] : [options, extra]),
        isPurchaseLike: PURCHASE_PATTERN.test(String(argument || "")),
        attributionSignals: inspectAttributionSignals(payload),
        piiFindings: inspected.findings,
        payload: inspected.value
      });
      return events;
    }

    if (queueName === "_ltq") {
      const commandName = String(command || "").toLowerCase();
      const subtype = String(argument || "").toLowerCase();
      const isInit = commandName === "init";
      const eventName = isInit
        ? "base-tag-init"
        : commandName === "send"
          ? {
              pv: "page-view-command",
              pageview: "page-view-command",
              cv: "conversion-command",
              conversion: "conversion-command",
              ev: "custom-event-command",
              event: "custom-event-command",
              sc: "click-id-sync-command",
              si: "ad-id-sync-command"
            }[subtype] || `send-command:${subtype || "unknown"}`
          : `${commandName || "queue"}-command`;
      let payload;
      let tagIds = [];
      if (isInit) {
        payload = {
          command: commandName,
          ...(item.length >= 2 ? { config: item[1] } : {})
        };
      } else if (commandName === "send") {
        const sendArguments = item.slice(2);
        let hasTagIdsArgument = false;
        if (Array.isArray(sendArguments.at(-1))) {
          hasTagIdsArgument = true;
          tagIds = sendArguments.pop();
        }
        payload = {
          command: commandName,
          ...(item.length >= 2 ? { eventType: item[1] } : {}),
          ...(sendArguments.length >= 1
            ? { eventData: sendArguments[0] }
            : {}),
          ...(sendArguments.length >= 2
            ? { additionalArguments: sendArguments.slice(1) }
            : {}),
          ...(hasTagIdsArgument ? { tagIds } : {})
        };
      } else if (commandName === "set") {
        const setArguments = item.slice(1);
        let hasTagIdsArgument = false;
        if (Array.isArray(setArguments.at(-1))) {
          hasTagIdsArgument = true;
          tagIds = setArguments.pop();
        }
        payload = {
          command: commandName,
          ...(setArguments.length >= 1 ? { setting: setArguments[0] } : {}),
          ...(setArguments.length >= 2 ? { value: setArguments[1] } : {}),
          ...(setArguments.length >= 3
            ? { additionalArguments: setArguments.slice(2) }
            : {}),
          ...(hasTagIdsArgument ? { tagIds } : {})
        };
      } else {
        payload = {
          command: commandName,
          ...(item.length > 1 ? { arguments: item.slice(1) } : {})
        };
      }
      const inspected = inspectCapturedPayload(payload);
      events.push({
        id: makeId("page"),
        ...base,
        platform: "line_legacy",
        platformLabel: platformLabel("line_legacy"),
        category: isInit ? "configuration" : "advertising",
        eventName,
        destinationId: String(
          isInit
            ? findValue(payload.config, ["tagId", "t_id", "tid"]) || ""
            : tagIds[0] || ""
        ),
        ...commonFields([payload.eventData]),
        isPurchaseLike: PURCHASE_PATTERN.test(subtype) ||
          PURCHASE_PATTERN.test(String(findValue(payload.eventData, ["type", "event"]) || "")),
        attributionSignals: inspectAttributionSignals(payload),
        piiFindings: inspected.findings,
        payload: inspected.value
      });
      return events;
    }

    if (queueName === "dataLayer" && command === "consent") {
      const payload = {
        action: argument,
        state: options
      };
      const inspected = inspectCapturedPayload(payload);
      events.push({
        id: makeId("consent"),
        ...base,
        platform: "gtm",
        platformLabel: platformLabel("gtm"),
        category: "consent",
        eventName: `consent ${argument || "update"}`,
        destinationId: "",
        transactionId: "",
        eventId: "",
        rawValue: null,
        value: null,
        currency: "",
        isPurchaseLike: false,
        attributionSignals: [],
        piiFindings: inspected.findings,
        payload: inspected.value,
        consentState: options && typeof options === "object" ? options : {}
      });
      return events;
    }

    if (queueName === "dataLayer" && command === "config") {
      const destinationId = String(argument || "");
      const platform = /^AW-/i.test(destinationId)
        ? "google_ads"
        : /^DC-/i.test(destinationId)
          ? "floodlight"
          : /^G-/i.test(destinationId)
            ? "ga4"
            : "gtm";
      const configPayload = {
        command: "config",
        destination_id: destinationId,
        parameters: options ?? {}
      };
      const inspected = inspectCapturedPayload(configPayload);
      events.push({
        id: makeId("config"),
        ...base,
        platform,
        platformLabel: platformLabel(platform),
        category: "configuration",
        eventName: "config",
        destinationId,
        ...commonFields([options]),
        isPurchaseLike: false,
        attributionSignals: inspectAttributionSignals(options),
        piiFindings: inspected.findings,
        payload: inspected.value
      });
      return events;
    }

    if (queueName === "dataLayer" && command === "event") {
      const destination = options?.send_to || "";
      const targets = (Array.isArray(destination) ? destination : [destination])
        .flatMap(target => String(target).split(",")).map(target => target.trim());
      const families = new Set(targets.map(target => /^G-/i.test(target) ? "ga4"
        : /^AW-/i.test(target) ? "google_ads" : /^DC-/i.test(target) ? "floodlight" : "gtm"));
      const platform = families.size === 1 ? [...families][0] : "gtm";
      const inspected = inspectCapturedPayload(options);
      events.push({
        id: makeId("page"),
        ...base,
        platform,
        platformLabel: platformLabel(platform),
        category: platform === "google_ads" || platform === "floodlight" ? "advertising" : "analytics",
        eventName: String(argument || "event"),
        destinationId: String(destination),
        ...commonFields([options], platform === "ga4" ? GA4_PARAMETERS : EVENT_FIELDS),
        isPurchaseLike: PURCHASE_PATTERN.test(String(argument || "")),
        attributionSignals: inspectAttributionSignals(options),
        piiFindings: inspected.findings,
        payload: inspected.value
      });
      return events;
    }

    const inspected = inspectCapturedPayload(item);
    const platform = queueName === "dataLayer" && inputRole ? "gtm" : queueName.includes("lt") ? "line_legacy" : "generic";
    events.push({
      id: makeId("page"),
      ...base,
      platform,
      platformLabel: platformLabel(platform),
      category: platform === "gtm" ? "configuration" : platform === "line_legacy" ? "advertising" : "page",
      eventName: String(command || queueName),
      destinationId: "",
      ...commonFields([]),
      isPurchaseLike: PURCHASE_PATTERN.test(String(command || "")),
      attributionSignals: inspectAttributionSignals(item),
      piiFindings: inspected.findings,
      payload: inspected.value
    });
    return events;
  }

  if (item && typeof item === "object") {
    let eventName = String(
      item.event ||
      item.event_name ||
      item.eventType ||
      item.type ||
      "data-layer-update"
    );
    let platform = "generic";
    let category = "page";
    const pageClassification = matchPageCommandRule(queueName, item);
    if (pageClassification) {
      platform = pageClassification.platform;
      category = pageClassification.category;
      eventName = pageClassification.eventName;
    } else if (queueName === "adobeDataLayer") {
      platform = "adobe_data_collection";
      category = "analytics";
    } else if (queueName === "lyDataLayer") {
      platform = "line_yahoo_tag";
      category = "advertising";
      const type = String(item.type || "").toLowerCase();
      if (type === "init") {
        category = "configuration";
        eventName = "base-tag-init";
      } else if (type === "event") {
        const lineYahooEvent = String(
          item.eventType ||
          item.event ||
          item.event_name ||
          "event"
        );
        eventName = `event-command:${lineYahooEvent}`;
      }
    } else if (queueName === "yjDataLayer") {
      const type = String(item.type || "").toLowerCase();
      const yahooQueueType = {
        yss_conversion: {
          platform: "yahoo_search",
          category: "advertising",
          eventName: "conversion-command"
        },
        yss_retargeting: {
          platform: "yahoo_search",
          category: "advertising",
          eventName: "site-retargeting-command"
        },
        yjad_conversion: {
          platform: "yahoo_display_legacy",
          category: "advertising",
          eventName: "conversion-command"
        },
        yjad_retargeting: {
          platform: "yahoo_display_legacy",
          category: "advertising",
          eventName: "site-retargeting-command"
        },
        ycl_cookie: {
          platform: "yahoo_legacy_tag",
          category: "configuration",
          eventName: "conversion-assist-storage-config"
        }
      }[type];
      platform = yahooQueueType?.platform || "yahoo_legacy_tag";
      category = yahooQueueType?.category || "page";
      eventName = yahooQueueType?.eventName || eventName;
    } else if (queueName === "_ltq") {
      platform = "line_legacy";
      category = "advertising";
    } else if (queueName === "dataLayer") {
      platform = "gtm";
      category = "page";
    }
    const inspected = inspectCapturedPayload(item);
    const destinationCandidates = queueName === "yjDataLayer"
      ? [
          "yahoo_conversion_id",
          "yahoo_ss_retargeting_id",
          "yahoo_retargeting_id",
          "yahoo_ydn_conv_io",
          "p",
          "tag_id"
        ]
      : [
          "send_to",
          "destinationId",
          "tagId",
          "tag_id",
          "t_id",
          "tid"
        ];
    events.push({
      id: makeId("page"),
      ...base,
      platform,
      platformLabel: platformLabel(platform),
      category,
      eventName,
      destinationId: pageClassification?.destinationId ??
        String(findValue(item, destinationCandidates) || ""),
      ...commonFields([item, item.ecommerce, item.config], {
        ...EVENT_FIELDS,
        transactionId: [...EVENT_FIELDS.transactionId, "yahoo_ssa_order_id", "yahoo_ydn_conv_transaction_id"],
        value: [...EVENT_FIELDS.value, "yahoo_conversion_value", "yahoo_ydn_conv_amount", "yahoo_ydn_conv_value"]
      }),
      isPurchaseLike: pageClassification?.isPurchaseLike ?? PURCHASE_PATTERN.test(eventName),
      attributionSignals: inspectAttributionSignals(item),
      piiFindings: inspected.findings,
      payload: inspected.value,
      context: {
        ...base.context,
        ...(pageClassification?.detection
          ? {
              detection: pageClassification.detection
            }
          : {}),
        ...(pageClassification
          ? {
              accountScope: pageClassification.accountScope,
              accountScopeLabel: pageClassification.accountScopeLabel
            }
          : {})
      }
    });
  }

  return events;
}

function livePageContext(rawEvent) {
  const captureOptions = { maskPersonalData: false, maskSecrets: false };
  return {
    pageUrl: sanitizeUrl(rawEvent.pageUrl, captureOptions),
    frameUrl: sanitizeUrl(rawEvent.frameUrl, captureOptions),
    frameId: rawEvent.frameId,
    isTopFrame: rawEvent.isTopFrame,
    documentSessionId: rawEvent.sessionId || "",
    rawPageEventId: rawEvent.id || "",
    historical: false
  };
}

function normalizeAppMeasurementEvent(rawEvent, call) {
  const { account, version, variables, origins, prepared, hitKey } = rawEvent.payload;
  const platform = "adobe_analytics_appmeasurement";
  const source = "appmeasurement";
  // The SDK state and any pre-track observation are not arguments to the call.
  // Keep the internal hit key out of the payload and the reconstructed code.
  const inspected = inspectCapturedPayload({
    apiName: call.callee,
    arguments: call.arguments,
    account: typeof account === "string" ? account : "",
    version: typeof version === "string" ? version : "",
    variables,
    origins,
    ...(prepared && typeof prepared === "object" && !Array.isArray(prepared) ? { prepared } : {})
  });
  const payload = inspected.value;
  return {
    id: makeId("page"),
    timestamp: rawEvent.timestamp || Date.now(),
    stage: "page",
    source,
    platform,
    platformLabel: platformLabel(platform),
    category: "analytics",
    eventName: `${call.callee}()`,
    destinationId: payload.account,
    // A link name or a contextData.value is not a purchase or a monetary amount.
    ...commonFields([]),
    isPurchaseLike: false,
    attributionSignals: inspectAttributionSignals(payload),
    piiFindings: inspected.findings,
    payload,
    request: null,
    context: {
      ...livePageContext(rawEvent),
      libraryVersion: payload.version,
      pageInputCall: { ...call, arguments: payload.arguments },
      ...(["document", "same-origin"].includes(rawEvent.payload.directPageCaller)
        ? { directPageCaller: rawEvent.payload.directPageCaller } : {}),
      detection: ["s.track", "s.t"].includes(call.callee) &&
          (rawEvent.payload.preparation === "uncertain-track" || rawEvent.payload.uncertainTrack === true)
        ? detectionContext("page.appmeasurement.uncertain-track", { operation: call.callee.slice(2) })
        : pageInputRoleDetection(source, [call.callee.slice(2)]),
      ...(["queued", "multiple", "invalid", "conflict", "reentered", "no-hit", "unsupported", "uncertain-track"].includes(rawEvent.payload.preparation)
        ? { appMeasurementPreparation: rawEvent.payload.preparation } : {}),
      ...(typeof hitKey === "string" && hitKey ? { appMeasurementHitKey: hitKey } : {})
    },
    warnings: []
  };
}

// Only a previously observed, queued top-frame command can be completed.
// A late notification is not a new input and cannot resurrect a cleared one.
export function applyAppMeasurementPreparation(events, raw, capturePageId) {
  const { commandId, preparation, prepared, hitKey } = raw.payload || {};
  if (!raw.sessionId || !commandId || raw.isTopFrame !== true || (raw.frameId ?? 0) !== 0) return false;
  const index = events.findIndex(event =>
    event.stage === "page" && event.source === "appmeasurement" &&
    event.capturePageId === capturePageId &&
    event.context.documentSessionId === raw.sessionId && event.context.rawPageEventId === commandId
  );
  if (index === -1) return false;
  const event = events[index];
  const context = { ...event.context };
  const payload = { ...event.payload };
  const status = context.appMeasurementPreparation;
  if (context.isTopFrame !== true || (context.frameId ?? 0) !== 0 ||
      context.historical !== false || context.captureTruncation?.truncated ||
      !["queued", "deferred"].includes(status)) return false;

  if (status === "deferred" || preparation === "conflict") {
    // A second callback for this exact command invalidates the first result.
    delete context.appMeasurementHitKey;
    delete payload.prepared;
    context.appMeasurementPreparation = "conflict";
  } else if (raw.captureTruncation?.truncated || preparation || !prepared ||
      typeof prepared !== "object" || Array.isArray(prepared) ||
      typeof hitKey !== "string" || !hitKey || hitKey.length > 12000) {
    context.appMeasurementPreparation = ["multiple", "no-hit", "reentered", "unsupported"].includes(preparation) ? preparation : "invalid";
  } else {
    const values = { matches: {} };
    const keys = ["pageURL", "referrer"].filter(key => prepared[key] !== undefined);
    if (!keys.length || keys.some(key => typeof prepared[key] !== "string" || !prepared[key] || prepared[key].length > 12000)) {
      context.appMeasurementPreparation = "invalid";
    } else {
      for (const key of keys) {
        values[key] = prepared[key];
        values.matches[key] = prepared.matches?.[key] === true;
      }
      const inspected = inspectCapturedPayload(values);
      context.appMeasurementPreparation = "deferred";
      context.appMeasurementHitKey = hitKey;
      payload.prepared = inspected.value;
      events[index] = { ...event, payload, context,
        piiFindings: [...event.piiFindings, ...inspected.findings] };
      return true;
    }
  }
  events[index] = { ...event, payload, context };
  return true;
}

function normalizeAlloyEvent(rawEvent) {
  const payload = rawEvent.payload || {};
  const details = payload.details || payload;
  const commandName = String(
    details.commandName ||
    details.command ||
    rawEvent.eventType.replace("alloy-", "")
  );
  const inspected = inspectCapturedPayload(details);
  const pageInputCall = buildAlloyPageInputCall(rawEvent);
  const inputRole = pageInputCall ? pageInputRoleDetection("alloy-monitor", [commandName]) : null;
  const options = details.options;
  const destination = sdkDestination(
    details.datastreamId, details.edgeConfigId, options?.datastreamId, options?.edgeConfigId,
    options?.edgeConfigOverrides?.datastreamId, options?.edgeConfigOverrides?.edgeConfigId,
    options?.datastreamConfigOverride?.datastreamId
  );
  return {
    id: makeId("alloy"),
    timestamp: rawEvent.timestamp || Date.now(),
    stage: "page",
    source: "alloy-monitor",
    platform: "adobe_web_sdk",
    platformLabel: platformLabel("adobe_web_sdk"),
    category: commandName === "configure" ? "configuration" : "analytics",
    eventName: commandName,
    destinationId: destination ?? "",
    ...commonFields([options?.xdm?.commerce?.order], XDM_ORDER_FIELDS),
    isPurchaseLike: PURCHASE_PATTERN.test(commandName),
    attributionSignals: inspectAttributionSignals(details),
    piiFindings: inspected.findings,
    payload: inspected.value,
    request: null,
    context: {
      ...livePageContext(rawEvent),
      ...(destination === null ? { destinationConflict: true } : {}),
      ...(pageInputCall ? { pageInputCall } : {}),
      ...(inputRole ? { detection: inputRole } : {})
    },
    warnings: []
  };
}

function queueOccurrenceId({
  documentSessionId,
  frameId,
  queueName,
  queueInstanceId = "",
  queueGeneration = 0,
  itemKind = "item",
  index
}) {
  const instanceScope = queueInstanceId
    ? `|${queueInstanceId}|generation:${Number.isInteger(queueGeneration) && queueGeneration >= 0 ? queueGeneration : 0}`
    : "";
  return `${documentSessionId}|${frameId ?? 0}|${queueName}${instanceScope}|${itemKind}:${index}`;
}

function parsePageEventInputs(rawEvent) {
  if (!rawEvent || typeof rawEvent !== "object") {
    return [];
  }

  if (rawEvent.eventType === "alloy-command") {
    return [normalizeAlloyEvent(rawEvent)];
  }
  if (rawEvent.eventType?.startsWith("alloy-")) {
    return [];
  }

  if (rawEvent.eventType === "api-call") {
    const apiName = rawEvent.payload?.apiName;
    const pageInputCall = buildDirectPageInputCall(apiName, rawEvent.payload?.arguments, {
      pixelId: rawEvent.payload?.pixelId
    });
    if (!pageInputCall) {
      return [];
    }
    if (apiName.startsWith("s.")) {
      return [normalizeAppMeasurementEvent(rawEvent, pageInputCall)];
    }
    const args = pageInputCall.arguments;
    return normalizeQueueItem(
      apiName === "fbq" ? "fbq.queue" : apiName.startsWith("ttq.") ? "ttq" : "_ltq",
      apiName.startsWith("ttq.") ? [apiName.slice(4), ...args] : args,
      rawEvent.timestamp || Date.now(),
      {
        ...livePageContext(rawEvent),
        sourceItemKind: "arguments",
        sourceOverride: apiName,
        pageInputCall
      }
    );
  }

  if (rawEvent.eventType === "queue-push") {
    const queueName = rawEvent.payload?.queueName || "queue";
    const items = rawEvent.payload?.items || [];
    const itemKinds = rawEvent.payload?.itemKinds || [];
    const documentSessionId =
      rawEvent.sessionId ||
      rawEvent.pageUrl ||
      "unknown-document";
    const queueStartIndex = Number.isInteger(
      rawEvent.payload?.queueStartIndex
    ) && rawEvent.payload.queueStartIndex >= 0
      ? rawEvent.payload.queueStartIndex
      : null;
    const queueInstanceId = String(
      rawEvent.payload?.queueInstanceId || ""
    );
    const queueGeneration = rawEvent.payload?.queueGeneration;
    return items.flatMap((item, index) =>
      normalizeQueueItem(queueName, item, rawEvent.timestamp || Date.now(), {
        pageUrl: sanitizeUrl(rawEvent.pageUrl, {
          maskPersonalData: false,
          maskSecrets: false
        }),
        frameUrl: sanitizeUrl(rawEvent.frameUrl, {
          maskPersonalData: false,
          maskSecrets: false
        }),
        frameId: rawEvent.frameId,
        isTopFrame: rawEvent.isTopFrame,
        documentSessionId,
        rawPageEventId: rawEvent.id || "",
        ...(queueStartIndex == null
          ? {}
          : {
              queueOccurrenceId: queueOccurrenceId({
                documentSessionId,
                frameId: rawEvent.frameId,
                queueName,
                queueInstanceId,
                queueGeneration,
                index: queueStartIndex + index
              })
            }),
        historical: false,
        sourceItemKind: itemKinds[index] || ""
      })
    );
  }

  if (rawEvent.eventType === "page-snapshot") {
    const payload = rawEvent.payload || {};
    const documentSessionId =
      rawEvent.sessionId ||
      rawEvent.pageUrl ||
      "unknown-document";
    // Retained entries may move after a vendor trims its queue. Only the
    // hook can establish reference identity, before values are serialized.
    function snapshotSlot(snapshot, index) {
      const id = snapshot.slotIds?.[index];
      if (typeof id === "string" && /^\d{1,12}:\d{1,12}$/.test(id)) {
        const [queueGeneration, original] = id.split(":").map(Number);
        return { queueGeneration, index: original };
      }
      const start = Number.isSafeInteger(snapshot.snapshotStartIndex) && snapshot.snapshotStartIndex >= 0
        ? snapshot.snapshotStartIndex
        : Math.max(0, Number(snapshot.length || 0) - (snapshot.items?.length || 0));
      return { queueGeneration: snapshot.queueGeneration, index: start + index };
    }
    // The limit applies to the entire snapshot. Only mark the exact slot
    // that exhausted its budget before we could read ANY of its arguments.
    const exhausted = new Set((Array.isArray(rawEvent.captureTruncation?.reasons)
      ? rawEvent.captureTruncation.reasons : [])
      .filter(reason => ["characters", "nodes"].includes(reason?.reason))
      .map(reason => reason.path));
    function omitted(item, queue, index, path) {
      const marked = rawEvent.captureTruncation?.truncated &&
        Array.isArray(queue.omittedIndices) && queue.omittedIndices.includes(index);
      return Boolean(queue.queueInstanceId && rawEvent.sessionId && (marked || exhausted.has(path)) &&
        (item === "[Capture node limit]" || (item && typeof item === "object" && !Object.keys(item).length)));
    }
    const historicalEvents = (payload.queues || []).flatMap((snapshot, queueIndex) => {
      const queueName = snapshot.queueName || "queue";
      const snapshotItems = snapshot.items || [];
      const snapshotItemKinds = snapshot.itemKinds || [];
      const entries = snapshotItems.map((item, index) => ({
        item,
        omittedInput: omitted(item, snapshot, index, `queues.[${queueIndex}].items.[${index}]`),
        itemKind: snapshotItemKinds[index] || "",
        occurrenceId: queueOccurrenceId({
          documentSessionId,
          frameId: rawEvent.frameId,
          queueName,
          queueInstanceId: String(snapshot.queueInstanceId || ""),
          ...snapshotSlot(snapshot, index)
        })
      }));
      for (const [callIndex, call] of (snapshot.calls || []).entries()) {
        const callItems = call.items || [];
        for (const [index, item] of callItems.entries()) {
          entries.push({
            omittedInput: omitted(item, call, index, `queues.[${queueIndex}].calls.[${callIndex}].items.[${index}]`),
            item: Array.isArray(item)
              ? [call.methodName, ...item]
              : [call.methodName, item],
            itemKind: "array",
            occurrenceId: queueOccurrenceId({
              documentSessionId,
              frameId: rawEvent.frameId,
              queueName,
              queueInstanceId: String(call.queueInstanceId || ""),
              itemKind: `call:${call.methodName}`,
              ...snapshotSlot(call, index)
            })
          });
        }
      }
      return entries.flatMap(({ item, itemKind, occurrenceId, omittedInput }) =>
        normalizeQueueItem(
          queueName,
          item,
          rawEvent.timestamp || Date.now(),
          {
            pageUrl: sanitizeUrl(rawEvent.pageUrl, {
              maskPersonalData: false,
              maskSecrets: false
            }),
            frameUrl: sanitizeUrl(rawEvent.frameUrl, {
              maskPersonalData: false,
              maskSecrets: false
            }),
            frameId: rawEvent.frameId,
            isTopFrame: rawEvent.isTopFrame,
            documentSessionId,
            rawPageEventId: rawEvent.id || "",
            queueOccurrenceId: occurrenceId,
            ...(omittedInput ? { omittedQueueInput: true } : {}),
            historical: true,
            sourceItemKind: itemKind
          }
        )
      );
    });
    /*
     * page-snapshotは既存キューを遡って読むための内部bootstrapであり、
     * 媒体イベントでもHTTP通信でもない。Inventory行は解析タイムラインへ出さず、
     * snapshot内で復元できたページ内Queue/API入力だけを返す。
     */
    return historicalEvents;
  }

  return [];
}

export function parsePageEvent(rawEvent) {
  const events = parsePageEventInputs(rawEvent);
  const liveInput = ["api-call", "queue-push", "alloy-command"].includes(rawEvent?.eventType);
  const callerIds = liveInput ? normalizeGtmCallerIds(rawEvent.gtmCallerIds) : [];
  const adobeKeys = liveInput ? normalizeAdobeCallerKeys(rawEvent.adobeCallerKeys) : [];
  const capturedLimits = rawEvent?.captureTruncation?.truncated === true
    ? structuredClone(rawEvent.captureTruncation) : null;
  if (!capturedLimits && !callerIds.length && !adobeKeys.length) return events;
  return events.map((event) => ({
    ...event,
    context: {
      ...event.context,
      ...(capturedLimits ? { captureTruncation: capturedLimits } : {}),
      ...(callerIds.length && event.stage === "page" && !event.context?.historical
        ? { gtmCallerIds: callerIds } : {}),
      ...(adobeKeys.length && event.stage === "page" && !event.context?.historical
        ? { adobeCallerKeys: adobeKeys } : {})
    }
  }));
}
