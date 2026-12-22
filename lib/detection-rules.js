import { findValue } from "./utils.js";

// Match event names, not a token inside a custom name such as purchase_failed.
// Recorder labels and Adobe's comma-separated events are handled at their source.
export const PURCHASE_EVENT_PATTERN =
  /^(?:purchases?|commerce\.purchases?|in_app_purchase|ecommerce_purchase|completepayment|order[_-]?completed?)$/i;

export function hasAnalyticsPurchase(events) {
  return typeof events === "string" && events.split(",").some(name => /^purchase(?:[:=].+)?$/i.test(name.trim()));
}

function readField(root, field) {
  return String(field || "")
    .split(".")
    .reduce((value, key) => value?.[key], root);
}

// Only the declared fields of this envelope belong to the hit. In particular
// an item, user property or sibling event cannot supply a missing parameter.
// undefined = absent, null = ambiguous/invalid; keep explicit "" and zero.
export function declaredValue(records, keys) {
  let result;
  for (const record of records) {
    if (!record || typeof record !== "object" || Array.isArray(record)) continue;
    for (const key of keys) {
      if (!Object.hasOwn(record, key)) continue;
      const value = record[key];
      if (typeof value !== "string" && !Number.isFinite(value)) return null;
      if (result !== undefined && result !== value) return null;
      result = value;
    }
  }
  return result;
}

function conditionObserved(parts, condition) {
  const observed = readField(parts, condition.field);
  return condition.operator === "findValueMatches"
    ? declaredValue([observed?.query, observed?.body, observed?.body?.request], condition.candidates || [])
    : observed;
}

function conditionMatches(parts, condition) {
  const observed = conditionObserved(parts, condition);
  const text = String(observed ?? "");

  switch (condition.operator) {
    case "equals":
      return text.toLowerCase() === String(condition.value).toLowerCase();
    case "startsWith":
      return text.toLowerCase().startsWith(String(condition.value).toLowerCase());
    case "endsWith":
      return text.toLowerCase().endsWith(String(condition.value).toLowerCase());
    case "includes":
      return text.toLowerCase().includes(String(condition.value).toLowerCase());
    case "matches":
      return condition.value.test(text);
    case "findValueMatches":
      return condition.value.test(text);
    case "exists":
      return observed != null && text !== "";
    default:
      return false;
  }
}

function ruleMatches(parts, rule) {
  if (rule.classifies === false) {
    return false;
  }
  const all = rule.when?.all || [];
  const any = rule.when?.any || [];
  return (
    all.every((condition) => conditionMatches(parts, condition)) &&
    (any.length === 0 || any.some((condition) => conditionMatches(parts, condition)))
  );
}

function pathCapture(parts, pattern, index = 1) {
  const captured = parts.url.pathname.match(pattern)?.[index] || "";
  try {
    return decodeURIComponent(captured);
  } catch {
    return captured;
  }
}

function eventName(parts, candidates, fallback = "event") {
  return String(declaredValue([parts.query, parts.body], candidates) || fallback);
}

function detectionEvidence(parts, rule) {
  const conditions = [
    ...(rule.when?.all || []),
    ...(rule.when?.any || []).filter((condition) =>
      conditionMatches(parts, condition)
    )
  ];
  return conditions.map((condition) => {
    const observed = conditionObserved(parts, condition);
    const isResponseBody = condition.field === "responseContent";
    return {
      condition: condition.description,
      observed: isResponseBody
        ? "レスポンス本文で一致"
        : String(observed ?? "").slice(0, 180)
    };
  });
}

const META_HOST = /(?:^|\.)facebook\.net$/i;
const META_EVENT_HOST = /(?:^|\.)facebook\.com$/i;
const TIKTOK_HOST =
  /(?:^|\.)(?:tiktok\.com|tiktokv\.com|tiktokcdn\.com)$/i;
const GOOGLE_ANALYTICS_HOST = /(?:^|\.)google-analytics\.com$/i;
const GOOGLE_TAG_MANAGER_HOST = /^www\.googletagmanager\.com$/i;
const GOOGLE_MEASUREMENT_HOST =
  /(?:google-analytics\.com|googletagmanager\.com|googleadservices\.com|doubleclick\.net|googlesyndication\.com)$/i;
const GOOGLE_AD_DELIVERY_HOST =
  /(?:googleadservices\.com|doubleclick\.net|googlesyndication\.com|google\.com)/i;

function googleTagPlatform(destinationId) {
  const id = String(destinationId || "");
  return /^AW-/i.test(id)
    ? "google_ads"
    : /^DC-/i.test(id)
      ? "floodlight"
      : /^G-/i.test(id)
        ? "ga4"
        : "gtm";
}

export const DETECTION_RULES = [
  {
    id: "google.universal-analytics-library",
    group: "google",
    groupLabel: "Google",
    platform: "universal_analytics",
    role: "library",
    roleLabel: "共通ライブラリ",
    title: "Universal Analytics — 共通ライブラリ（analytics.js）",
    timelineName: "analytics-js-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Universal Analytics（UA）のクライアントライブラリanalytics.jsを読み込みます。",
    idSource: "ライブラリ読込のためTracking IDなし",
    eventSource: "固定名 analytics-js-library-load",
    limitations:
      "この通信はanalytics.js本体の取得で、計測hitではありません。UAのhitは別の/collect?v=1等で確認します。analytics.jsはGA4のライブラリではありません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: GOOGLE_ANALYTICS_HOST,
          description: "Hostがgoogle-analytics.com配下"
        },
        {
          field: "path",
          operator: "equals",
          value: "/analytics.js",
          description: "Pathが /analytics.js と完全一致"
        },
        {
          field: "request.method",
          operator: "matches",
          value: /^(?:GET|HEAD)$/i,
          description: "MethodがGETまたはHEAD"
        }
      ]
    },
    derive() {
      return {
        eventName: "analytics-js-library-load",
        destinationId: "",
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "google.gtm-container-library",
    group: "google",
    groupLabel: "Google",
    platform: "gtm",
    role: "library",
    roleLabel: "コンテナライブラリ",
    title: "Google Tag Manager — コンテナライブラリ（gtm.js）",
    timelineName: "container-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "GTM containerのruntimeと公開済み設定を含むgtm.jsを読み込みます。",
    idSource:
      "通常はQueryのidにGTM container IDがありますが、既存分類との互換性のため送信先IDには展開しません",
    eventSource: "固定名 container-load",
    limitations:
      "ライブラリ取得だけでは個別tagの発火を意味しません。通常はgoogletagmanager.comから取得されますが、first-party配信やproxyでも同じpathを使うためPathで判別します。",
    when: {
      all: [
        {
          field: "path",
          operator: "endsWith",
          value: "/gtm.js",
          description: "Pathが /gtm.js で終了"
        }
      ]
    },
    derive() {
      return {
        eventName: "container-load",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "google.destination-library",
    group: "google",
    groupLabel: "Google",
    platform: "gtm",
    role: "library",
    roleLabel: "送信先別ライブラリ",
    title: "Google tag — 送信先別ライブラリ",
    timelineName: "destination-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Google tagがGA4、Google Ads、Floodlight等のdestination別runtimeを読み込みます。",
    idSource:
      "Queryのid prefix（G-/AW-/DC-）から実際のplatformを判別",
    eventSource: "固定名 destination-library-load",
    limitations:
      "library取得はdestinationの初期化を示しますが、eventやconversionの送信完了までは示しません。",
    when: {
      all: [
        {
          field: "path",
          operator: "includes",
          value: "/gtag/destination",
          description: "Pathに /gtag/destination を含む"
        }
      ]
    },
    derive(parts) {
      return {
        platform: googleTagPlatform(parts.query.id),
        eventName: "destination-library-load",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "google.tag-library",
    group: "google",
    groupLabel: "Google",
    platform: "gtm",
    role: "library",
    roleLabel: "共通ライブラリ",
    title: "Google tag — 共通ライブラリ（gtag.js）",
    timelineName: "google-tag-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "gtag commandを処理し、指定destinationへ配送するGoogle tag runtimeを読み込みます。",
    idSource:
      "Queryのid prefix（G-/AW-/DC-）から実際のplatformを判別",
    eventSource: "固定名 google-tag-library-load",
    limitations:
      "library取得だけではeventやconversionの送信を意味しません。複数destinationを持つ場合は追加のdestination libraryも確認します。",
    when: {
      all: [
        {
          field: "path",
          operator: "endsWith",
          value: "/gtag/js",
          description: "Pathが /gtag/js で終了"
        }
      ]
    },
    derive(parts) {
      return {
        platform: googleTagPlatform(parts.query.id),
        eventName: "google-tag-library-load",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "google.ads-ga4-collect",
    group: "google",
    groupLabel: "Google",
    platform: "google_ads",
    role: "event",
    roleLabel: "イベント送信",
    title: "Google Ads — GA4形式 /g/collect event",
    timelineName: "ads-event",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "AW- destinationへ、GA4と共通の/g/collect transport形式で広告eventを送信します。",
    idSource:
      "Payload内のtidまたはmeasurement_idがAW-で始まることからGoogle Adsとして判別",
    eventSource: "Payloadのenまたはevent_name。ない場合は ads-event",
    limitations:
      "同じ/g/collectでもdestination IDがG-/GT-等ならGA4として扱います。conversion計上の可否はGoogle Ads側の設定と受理結果も必要です。",
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /\/g\/collect\/?$/i,
          description: "Pathが /g/collect または /g/collect/ で終了"
        },
        {
          field: "payload",
          operator: "findValueMatches",
          candidates: ["tid", "measurement_id"],
          value: /^AW-/i,
          description: "Payloadのtidまたはmeasurement_idがAW-で始まる"
        }
      ]
    },
    derive(parts) {
      const name = eventName(parts, ["en", "event_name"], "ads-event");
      return {
        eventName: name,
        isPurchaseLike: PURCHASE_EVENT_PATTERN.test(name)
      };
    }
  },
  {
    id: "google.ga4-collect",
    group: "google",
    groupLabel: "Google",
    platform: "ga4",
    role: "event",
    roleLabel: "イベント送信",
    title: "Google Analytics 4 — event collection",
    timelineName: "event",
    category: "analytics",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "GA4のMeasurement Protocol形式でevent parameterをcollection endpointへ送信します。",
    idSource:
      "Query・Bodyのtidまたはmeasurement_id。/mp/collectはfirebase_app_idにも対応。送信先IDが矛盾した場合は送信先を特定しません。",
    eventSource: "/g/collectはQueryまたはBodyのen／event_name、/mp/collectはBodyのevents[]ごとのname。判別できない場合は event",
    limitations:
      "HTTP送信を観測したことはGA4での最終処理・レポート反映の保証ではありません。custom endpointの場合は転送先実装も確認します。",
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /\/collect\/?$/i,
          description: "Pathが /collect または /collect/ で終了"
        }
      ],
      any: [
        {
          field: "path",
          operator: "matches",
          value: /\/(?:g|mp)\/collect\/?$/i,
          description: "Pathが /g/collect または /mp/collect で終了"
        },
        {
          field: "payload",
          operator: "findValueMatches",
          candidates: ["tid", "measurement_id"],
          value: /^(?:G|GT)-/i,
          description: "Payloadのtidまたはmeasurement_idがG-またはGT-で始まる"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: eventName(parts, ["en", "event_name"], "event"),
        viaCustomEndpoint: !GOOGLE_MEASUREMENT_HOST.test(parts.host)
      };
    }
  },
  {
    id: "google.ads-conversion-library",
    group: "google",
    groupLabel: "Google",
    platform: "google_ads",
    role: "library",
    roleLabel: "CV用ライブラリ",
    title: "Google Ads — コンバージョン用ライブラリ",
    timelineName: "conversion-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Google Ads conversion送信用のconversion.jsまたはconversion_async.jsを読み込みます。",
    idSource: "ライブラリ読込のためconversion IDなし",
    eventSource:
      "conversion_async.jsは conversion-runtime-load、それ以外は conversion-library-load",
    limitations:
      "ライブラリ取得だけではconversion送信や計上を意味しません。実送信はpagead conversion等を確認します。",
    when: {
      all: [
        {
          field: "host",
          operator: "includes",
          value: "googleadservices.com",
          description: "Hostにgoogleadservices.comを含む"
        }
      ],
      any: [
        {
          field: "path",
          operator: "endsWith",
          value: "/conversion.js",
          description: "Pathが /conversion.js で終了"
        },
        {
          field: "path",
          operator: "endsWith",
          value: "/conversion_async.js",
          description: "Pathが /conversion_async.js で終了"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: parts.path.endsWith("/conversion_async.js")
          ? "conversion-runtime-load"
          : "conversion-library-load",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "google.floodlight-activity",
    group: "google",
    groupLabel: "Google",
    platform: "floodlight",
    role: "event",
    roleLabel: "アクティビティ送信",
    title: "Floodlight — activity hit",
    timelineName: "floodlight-activity",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Campaign Manager 360のFloodlight activity endpointへhitを送信します。",
    idSource: "Path parameterのsrcからadvertiser IDを取得",
    eventSource: "固定名 floodlight-activity",
    limitations:
      "src/type/cat等でactivityを識別できますが、conversion計上・attributionの最終結果は媒体側で確認します。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "ad.doubleclick.net",
          description: "Hostがad.doubleclick.net"
        },
        {
          field: "path",
          operator: "startsWith",
          value: "/activity",
          description: "Pathが /activity で始まる"
        }
      ]
    },
    derive() {
      return {
        eventName: "floodlight-activity",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "google.conversion-linker-collect",
    group: "google",
    groupLabel: "Google",
    platform: "google_ads",
    role: "event",
    roleLabel: "Google計測補助通信",
    title: "Google計測補助通信 — /ccm/collect",
    timelineName: "ads-collection",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Googleの計測を補助する情報をcollection endpointへ送信する通信として分類します。GTMのコンバージョンリンカータグ名を示すものではありません。",
    idSource:
      "Payloadのtid等を通信内の送信先IDとして抽出します。AW-で始まる値はGoogle Adsの送信先IDで、コンバージョンリンカータグ固有のIDではありません。ない場合は空欄",
    eventSource:
      "Payloadのen、event、event_name。ない場合は ads-collection",
    limitations:
      "このendpointだけでは、独立したGTMコンバージョンリンカータグの発火やconversion eventとは断定できません。Googleタグ本体からも同系統の通信が送られます。tidsに複数IDが含まれる場合がありますが、送信先IDの抽出は従来どおりtid等を優先します。event名がない汎用collectionは重複検知対象外です。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: GOOGLE_AD_DELIVERY_HOST,
          description: "HostがGoogle Ads配信系domain"
        },
        {
          field: "path",
          operator: "matches",
          value: /\/ccm\/(?:s\/)?collect\/?$/i,
          description: "Path末尾が /ccm/collect または /ccm/s/collect（末尾の / は任意）"
        }
      ]
    },
    derive(parts) {
      const name = eventName(
        parts,
        ["en", "event", "event_name"],
        "ads-collection"
      );
      return {
        eventName: name,
        isPurchaseLike: PURCHASE_EVENT_PATTERN.test(name),
        duplicateEligible: name !== "ads-collection"
      };
    }
  },
  {
    id: "google.tag-diagnostics",
    group: "google",
    groupLabel: "Google",
    platform: "gtm",
    role: "diagnostics",
    roleLabel: "タグ診断通信",
    title: "Google tag / GTM — タグ診断通信",
    timelineName: "tag-diagnostics-telemetry",
    category: "diagnostics",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Google tagまたはGTM runtimeが、タグの配置、Consent、CSP、送信失敗等を診断するためのtelemetryを送信します。",
    idSource:
      "Queryのidからruntime／container識別子を取得。GA4のMeasurement IDや広告のconversion IDとは断定しません",
    eventSource: "固定名 tag-diagnostics-telemetry",
    limitations:
      "通常公開版runtimeでもサンプリングにより発生し、Preview専用ではありません。Previewでは発生しやすくなる場合があります。この通信はGA4イベントや広告コンバージョンの計測hitではなく、内部query parameterの意味は公開仕様として固定されていません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: GOOGLE_TAG_MANAGER_HOST,
          description: "Hostがwww.googletagmanager.com"
        },
        {
          field: "path",
          operator: "equals",
          value: "/td",
          description: "Pathが /td と完全一致"
        },
        {
          field: "query.id",
          operator: "exists",
          description: "Queryにidが存在"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "tag-diagnostics-telemetry",
        destinationId: String(parts.query.id || ""),
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "google.runtime-event-telemetry",
    group: "google",
    groupLabel: "Google",
    platform: "gtm",
    role: "diagnostics",
    roleLabel: "イベント診断通信",
    title: "Google tag / GTM — イベント実行の診断通信",
    timelineName: "event-runtime-telemetry",
    category: "diagnostics",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Google tagまたはGTM runtimeが、event／tag処理時のruntime状態を内部telemetryとして送信します。",
    idSource:
      "Queryのidからruntime／container識別子を取得。GA4のMeasurement IDや広告のconversion IDとは断定しません",
    eventSource: "Queryのt=tをevent runtime telemetryとして判別",
    limitations:
      "通常公開版runtimeにも実装されておりPreview専用ではありません。Preview版runtimeでは関連telemetryのsampling値が上がるため目立つ場合があります。この通信はGA4イベントや広告コンバージョンの計測hitではなく、内部query parameterの意味は公開仕様として固定されていません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: GOOGLE_TAG_MANAGER_HOST,
          description: "Hostがwww.googletagmanager.com"
        },
        {
          field: "path",
          operator: "equals",
          value: "/a",
          description: "Pathが /a と完全一致"
        },
        {
          field: "query.v",
          operator: "equals",
          value: "3",
          description: "Queryのvが3"
        },
        {
          field: "query.t",
          operator: "equals",
          value: "t",
          description: "Queryのtがt"
        },
        {
          field: "query.id",
          operator: "exists",
          description: "Queryにidが存在"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "event-runtime-telemetry",
        destinationId: String(parts.query.id || ""),
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "google.runtime-latency",
    group: "google",
    groupLabel: "Google",
    platform: "gtm",
    role: "diagnostics",
    roleLabel: "性能診断通信",
    title: "Google tag / GTM — 実行性能の診断通信",
    timelineName: "runtime-latency-telemetry",
    category: "diagnostics",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Google tagまたはGTM runtimeが、loader、event、tag実行等の処理時間とruntime状態を性能telemetryとして送信します。",
    idSource:
      "Queryのcid／ccidからruntime／container識別子を取得。媒体の計測送信先IDとは断定しません",
    eventSource: "固定名 runtime-latency-telemetry",
    limitations:
      "通常公開版runtimeでもサンプリングにより発生し、Preview専用ではありません。Previewでは発生しやすくなる場合があります。この通信はページビュー、GA4イベント、広告コンバージョン等の計測hitではありません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: GOOGLE_TAG_MANAGER_HOST,
          description: "Hostがwww.googletagmanager.com"
        },
        {
          field: "path",
          operator: "equals",
          value: "/a",
          description: "Pathが /a と完全一致"
        },
        {
          field: "query.v",
          operator: "equals",
          value: "3",
          description: "Queryのvが3"
        },
        {
          field: "query.t",
          operator: "equals",
          value: "l",
          description: "Queryのtがl"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "runtime-latency-telemetry",
        destinationId: String(parts.query.cid || parts.query.ccid || ""),
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "google.service-worker-diagnostics",
    group: "google",
    groupLabel: "Google",
    platform: "gtm",
    role: "diagnostics",
    roleLabel: "Service Worker診断",
    title: "Google tag — Service Worker transport diagnostics",
    timelineName: "service-worker-transport-diagnostics",
    category: "diagnostics",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Google tag runtimeが、Service Worker transportの接続状態、heartbeat、失敗等を診断するtelemetryを送信します。",
    idSource:
      "Queryのctidからruntime／container識別子を取得。媒体の計測送信先IDとは断定しません",
    eventSource: "固定名 service-worker-transport-diagnostics",
    limitations:
      "Service Workerを利用する機能で発生するruntime診断で、Preview専用ではありません。同時に複数通信があっても複数の計測hitを意味しません。Queryのfm等は内部診断情報であり、公開仕様として固定されていません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: GOOGLE_TAG_MANAGER_HOST,
          description: "Hostがwww.googletagmanager.com"
        },
        {
          field: "path",
          operator: "equals",
          value: "/a",
          description: "Pathが /a と完全一致"
        },
        {
          field: "query.t",
          operator: "equals",
          value: "s",
          description: "Queryのtがs"
        },
        {
          field: "query.ctid",
          operator: "exists",
          description: "Queryにctidが存在"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "service-worker-transport-diagnostics",
        destinationId: String(parts.query.ctid || ""),
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "meta.pixel-config",
    group: "meta",
    groupLabel: "Meta",
    platform: "meta",
    role: "pixel-specific",
    roleLabel: "Pixel別設定JS",
    title: "Pixel別設定 — signals/config/<Pixel ID>",
    timelineName: "pixel-config-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Pixel IDごとの設定、feature opt-in、plugin登録・有効化命令を含むJavaScriptを取得します。",
    idSource: "Pathの /signals/config/<ID> からPixel IDを取得",
    eventSource: "固定名 pixel-config-load",
    limitations:
      "レスポンスはJSONではなく実行されるJavaScriptです。plugin本体を同梱する場合もあります。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: META_HOST,
          description: "Hostがfacebook.net配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/signals\/config\/[^/]+\/?$/i,
          description: "Pathが /signals/config/<Pixel ID>"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "pixel-config-load",
        destinationId: pathCapture(
          parts,
          /^\/signals\/config\/([^/]+)\/?$/i
        ),
        isPurchaseLike: false
      };
    }
  },
  {
    id: "meta.plugin",
    group: "meta",
    groupLabel: "Meta",
    platform: "meta",
    role: "plugin",
    roleLabel: "追加機能ライブラリ",
    title: "追加機能ライブラリ — signals/plugins/<name>.js",
    timelineName: "plugin-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "共通ライブラリやPixel別設定にまだ存在しないpluginコードを追加取得します。",
    idSource: "Pathからplugin名を取得。Pixel IDではありません",
    eventSource: "plugin-load:<plugin名>",
    limitations:
      "pluginがconfigへ同梱済み、または別Pixelで登録済みなら、この追加通信は発生しません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: META_HOST,
          description: "Hostがfacebook.net配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/signals\/plugins\/[^/]+\.js$/i,
          description: "Pathが /signals/plugins/<name>.js"
        }
      ]
    },
    derive(parts) {
      const pluginName = pathCapture(
        parts,
        /^\/signals\/plugins\/([^/]+)\.js$/i
      );
      return {
        eventName: `plugin-load:${pluginName || "unknown"}`,
        destinationId: pluginName,
        isPurchaseLike: false
      };
    }
  },
  {
    id: "meta.common-runtime",
    group: "meta",
    groupLabel: "Meta",
    platform: "meta",
    role: "common-runtime",
    roleLabel: "共通ライブラリ",
    title: "共通ライブラリ — fbevents.js",
    timelineName: "common-runtime-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "全Pixelで共有するPixel registry、ConfigStore、PluginManager、イベント送信基盤を読み込みます。",
    idSource: "Pixel IDには依存しません",
    eventSource: "固定名 common-runtime-load",
    limitations:
      "fbq('init', ID)ごとの設定は後続のsignals/config/<ID>で取得します。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: META_HOST,
          description: "Hostがfacebook.net配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)fbevents\.js$/i,
          description: "ファイル名がfbevents.js"
        }
      ]
    },
    derive() {
      return {
        eventName: "common-runtime-load",
        destinationId: "",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "meta.event",
    group: "meta",
    groupLabel: "Meta",
    platform: "meta",
    role: "event",
    roleLabel: "イベント送信",
    title: "Pixelイベント — facebook.com/tr",
    timelineName: "Payloadのev",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "PageView、ViewContent、Purchaseなどの実イベントをPixelへ送信します。",
    idSource: "Query/bodyのidからPixel IDを取得",
    eventSource: "Query/bodyのevからイベント名を取得",
    limitations:
      "HTTP成功は、媒体管理画面での計上や広告帰属まで保証しません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: META_EVENT_HOST,
          description: "Hostがfacebook.com配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/tr\/?$/i,
          description: "Pathが /tr または /tr/"
        }
      ]
    },
    derive(parts) {
      const name = eventName(parts, ["ev", "event_name", "event"]);
      return {
        eventName: name,
        destinationId: String(declaredValue([parts.query, parts.body], ["id", "pixel_id"]) ?? ""),
        isPurchaseLike: PURCHASE_EVENT_PATTERN.test(name)
      };
    }
  },
  {
    id: "tiktok.event",
    group: "tiktok",
    groupLabel: "TikTok",
    platform: "tiktok",
    role: "event",
    roleLabel: "イベント送信",
    title: "Pixelイベント — api/v2/pixel",
    timelineName: "Payloadのevent",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "PageView、ViewContent、CompletePaymentなどの実イベントをPixelへ送信します。",
    idSource: "JSON bodyのpixel.code／context.pixel.code、またはqueryのpixel_codeからPixel IDを取得",
    eventSource: "JSON body/queryのeventからイベント名を取得",
    limitations:
      "イベント送信とevents.jsの取得は別物です。HTTP成功は媒体側の計上を保証しません。",
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /^\/api\/v2\/pixel(?:\/track)?\/?$/i,
          description: "Pathが /api/v2/pixel または /api/v2/pixel/track"
        }
      ],
      any: [
        {
          field: "host",
          operator: "matches",
          value: TIKTOK_HOST,
          description: "HostがTikTok配下"
        },
        {
          field: "body.pixel.code",
          operator: "exists",
          description: "self-host時はbody.pixel.codeが存在"
        },
        {
          field: "body.context.pixel.code",
          operator: "exists",
          description: "self-host時はbody.context.pixel.codeが存在"
        }
      ]
    },
    derive(parts) {
      const name = eventName(parts, ["event", "event_name", "eventName"]);
      return {
        eventName: name,
        destinationId: String(declaredValue([
          parts.query, parts.body,
          ...[parts.body?.pixel, parts.body?.context?.pixel]
            .filter(pixel => pixel && Object.hasOwn(pixel, "code"))
            .map(pixel => ({ pixel_code: pixel.code }))
        ], ["pixel_code", "pixelCode", "pixel_id"]) ?? ""),
        isPurchaseLike: PURCHASE_EVENT_PATTERN.test(name)
      };
    }
  },
  {
    id: "tiktok.pixel-config-loader",
    group: "tiktok",
    groupLabel: "TikTok",
    platform: "tiktok",
    role: "pixel-specific",
    roleLabel: "Pixel別設定＋本体選択",
    title: "Pixel別設定＋本体選択 — events.js",
    timelineName: "pixel-config-loader",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Pixel別info・plugins・rulesを登録し、5つのbundle選択軸からmain variantを選びます。",
    idSource: "QueryのsdkidからPixel IDを取得",
    eventSource: "固定名 pixel-config-loader",
    limitations:
      "events.jsという名前ですが、実イベント送信器ではありません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: TIKTOK_HOST,
          description: "HostがTikTok配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /\/i18n\/pixel\/events\.js$/i,
          description: "Pathが /i18n/pixel/events.js"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "pixel-config-loader",
        destinationId: String(parts.query.sdkid || ""),
        isPurchaseLike: false
      };
    }
  },
  {
    id: "tiktok.common-runtime",
    group: "tiktok",
    groupLabel: "TikTok",
    platform: "tiktok",
    role: "common-runtime",
    roleLabel: "共通ライブラリ",
    title: "共有可能な共通ライブラリ — main.<variant>.js",
    timelineName: "main-runtime-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Reporter、CookieService、plugin実行基盤、Payload構築・送信処理を持つ共通ライブラリ（main runtime）を読み込みます。",
    idSource: "Pathからbundle variantを取得。Pixel IDではありません",
    eventSource: "固定名 main-runtime-load",
    limitations:
      "全Pixelで固定の1本ではありません。events.jsが選んだ5軸の組み合わせが同じPixel間で共有可能です。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: TIKTOK_HOST,
          description: "HostがTikTok配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /\/i18n\/pixel\/static\/main(?:\.[^/]+)?\.js$/i,
          description: "Pathが /i18n/pixel/static/main.<variant>.js"
        }
      ]
    },
    derive(parts) {
      const variant = pathCapture(
        parts,
        /\/main(?:\.([^/]+))?\.js$/i
      );
      return {
        eventName: "main-runtime-load",
        destinationId: variant,
        isPurchaseLike: false
      };
    }
  },
  {
    id: "tiktok.auxiliary-script",
    group: "tiktok",
    groupLabel: "TikTok",
    platform: "tiktok",
    role: "plugin",
    roleLabel: "補助JS",
    title: "追加機能・補助script",
    timelineName: "auxiliary-script-load",
    category: "configuration",
    confidence: "medium",
    confidenceLabel: "中",
    purpose:
      "Identify、Event Builder、fallback config、Cookie APIなど、mainにない追加機能を読み込みます。",
    idSource: "Pathのファイル名またはsdkid",
    eventSource: "auxiliary-script-load:<ファイル名>",
    limitations:
      "vendor更新により補助script名は変わる可能性があります。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: TIKTOK_HOST,
          description: "HostがTikTok配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /\/i18n\/pixel\/(?:static\/identify_[^/]+\.js|eb\.js|config\.js|(?:enable|disable)_cookie(?:\.js)?)$/i,
          description: "既知の追加機能・補助script path"
        }
      ]
    },
    derive(parts) {
      const filename = parts.url.pathname.split("/").pop() || "unknown";
      return {
        eventName: `auxiliary-script-load:${filename}`,
        destinationId: String(parts.query.sdkid || filename),
        isPurchaseLike: false
      };
    }
  },
  {
    id: "tiktok.diagnostics",
    group: "tiktok",
    groupLabel: "TikTok",
    platform: "tiktok",
    role: "diagnostics",
    roleLabel: "SDK診断通信",
    title: "性能・診断テレメトリ",
    timelineName: "diagnostics",
    category: "diagnostics",
    confidence: "medium",
    confidenceLabel: "中",
    purpose: "Pixel runtimeの性能、interaction、monitorなどを送信します。",
    idSource: "通常はPixelイベントの送信先IDとして扱いません",
    eventSource: "Pathから性能／診断種別を表示",
    limitations:
      "PageViewやPurchaseなどのビジネスイベントではありません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: TIKTOK_HOST,
          description: "HostがTikTok配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /\/api\/v2\/(?:performance|interaction|monitor|pixel\/(?:perf|inter|act))(?:\/|$)/i,
          description: "Pathが既知の性能・診断endpoint"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: `diagnostics:${parts.url.pathname.split("/").filter(Boolean).pop() || "event"}`,
        destinationId: "",
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "line-yahoo.base-tag",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "line_yahoo_tag",
    role: "base-tag",
    roleLabel: "共通ライブラリ",
    title: "LINEヤフー新計測タグ — 共通ライブラリ（lytag.js）",
    timelineName: "base-tag-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "LINEヤフー新計測タグの共通ライブラリを読み込みます。",
    idSource: "この通信自体はタグIDに依存しません",
    eventSource: "固定名 base-tag-library-load",
    limitations: "個別イベントは後続の/tags/<tag ID>/events/<event>で判定します。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "tag.flvcdn.net",
          description: "Hostがtag.flvcdn.net"
        },
        {
          field: "path",
          operator: "equals",
          value: "/lytag.js",
          description: "Pathが /lytag.js"
        }
      ]
    },
    derive() {
      return {
        eventName: "base-tag-library-load",
        destinationId: "",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "line-yahoo.event",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "line_yahoo_tag",
    role: "event",
    roleLabel: "イベント送信",
    title: "LINEヤフー新計測タグ — イベント",
    timelineName: "event-hit:<event>",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "タグIDに対するイベントをLINEヤフー新計測基盤へ送信します。",
    idSource: "Pathの /tags/<tag ID>/ からタグIDを取得",
    eventSource: "Pathの /events/<event> からイベント名を取得",
    limitations:
      "イベント名は確認できますが、CV計上・オーディエンス蓄積などの用途は通信だけでは確定できません。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "apm.yahoo.co.jp",
          description: "Hostがapm.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/tags\/[^/]+\/events\/[^/]+\/?$/i,
          description: "Pathが /tags/<tag ID>/events/<event>"
        }
      ]
    },
    derive(parts) {
      const tagId = pathCapture(
        parts,
        /^\/tags\/([^/]+)\/events\/([^/]+)\/?$/i
      );
      const name = pathCapture(
        parts,
        /^\/tags\/([^/]+)\/events\/([^/]+)\/?$/i,
        2
      ) || "event";
      return {
        eventName: `event-hit:${name}`,
        destinationId: tagId,
        isPurchaseLike: PURCHASE_EVENT_PATTERN.test(name)
      };
    }
  },
  {
    id: "yahoo-search.conversion-runtime",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_search",
    role: "runtime",
    roleLabel: "CV用ライブラリ",
    title: "Yahoo検索広告 — コンバージョン用ライブラリ",
    timelineName: "conversion-runtime-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "Yahoo検索広告のコンバージョン送信用ライブラリを読み込みます。",
    idSource: "ライブラリ読込のため送信先IDなし",
    eventSource: "固定名 conversion-runtime-load",
    limitations: "ライブラリ取得だけではコンバージョン発生を意味しません。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "b98.yahoo.co.jp",
          description: "Hostがb98.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/pagead\/conversion_async\.js$/i,
          description: "Pathが /pagead/conversion_async.js"
        }
      ]
    },
    derive() {
      return {
        eventName: "conversion-runtime-load",
        destinationId: "",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "yahoo-search.conversion",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_search",
    role: "conversion",
    roleLabel: "CV送信",
    title: "Yahoo検索広告 — コンバージョン送信",
    timelineName: "conversion-hit",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "Yahoo検索広告のコンバージョンendpointへ送信します。",
    idSource: "Pathの /pagead/conversion/<ID>/ からIDを取得",
    eventSource: "固定名 conversion-hit",
    limitations:
      "通信の用途はCVですが、個々のevent nameはURLだけでは分かりません。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "b98.yahoo.co.jp",
          description: "Hostがb98.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/pagead\/conversion\/[^/]+\/?$/i,
          description: "Pathが /pagead/conversion/<ID>/"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "conversion-hit",
        destinationId: pathCapture(
          parts,
          /^\/pagead\/conversion\/([^/]+)\/?$/i
        ),
        isPurchaseLike: false
      };
    }
  },
  {
    id: "yahoo-search.ssa-conversion",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_search",
    role: "conversion",
    roleLabel: "SSA CV送信",
    title: "Yahoo検索広告 — SSAコンバージョン送信",
    timelineName: "ssa-conversion-hit",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "Yahoo検索広告のSSAコンバージョンendpointへ送信します。",
    idSource: "Pathの /pagead/sconversion/<ID>/ からIDを取得",
    eventSource: "Queryのcvtがccv_cpcなら電話CV、それ以外はSSA CV",
    limitations:
      "cvtはSSA内の種別を表します。通常の/pagead/conversion/<ID>/とは別endpointです。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "b98.yahoo.co.jp",
          description: "Hostがb98.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/pagead\/sconversion\/[^/]+\/?$/i,
          description: "Pathが /pagead/sconversion/<ID>/"
        }
      ]
    },
    derive(parts) {
      const isCall = String(parts.query.cvt || "").toLowerCase() === "ccv_cpc";
      return {
        eventName: isCall
          ? "ssa-call-conversion-hit"
          : "ssa-conversion-hit",
        destinationId: pathCapture(
          parts,
          /^\/pagead\/sconversion\/([^/]+)\/?$/i
        ),
        isPurchaseLike: false
      };
    }
  },
  {
    id: "yahoo-search.retargeting-runtime",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_search",
    role: "runtime",
    roleLabel: "リタゲ用ライブラリ",
    title: "Yahoo検索広告 — サイトリターゲティング用ライブラリ",
    timelineName: "site-retargeting-runtime-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "Yahoo検索広告のサイトリターゲティング用ライブラリを読み込みます。",
    idSource: "ライブラリ読込のため送信先IDなし",
    eventSource: "固定名 site-retargeting-runtime-load",
    limitations: "ライブラリ取得だけではリターゲティング送信を意味しません。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "b99.yahoo.co.jp",
          description: "Hostがb99.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/pagead\/conversion_async\.js$/i,
          description: "Pathが /pagead/conversion_async.js"
        }
      ]
    },
    derive() {
      return {
        eventName: "site-retargeting-runtime-load",
        destinationId: "",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "yahoo-search.retargeting",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_search",
    role: "retargeting",
    roleLabel: "リタゲ送信",
    title: "Yahoo検索広告 — サイトリターゲティング",
    timelineName: "site-retargeting-hit",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "Yahoo検索広告のサイトリターゲティングendpointへ送信します。",
    idSource: "Pathの /pagead/conversion/<ID>/ からIDを取得",
    eventSource: "固定名 site-retargeting-hit",
    limitations:
      "Pathにconversionという文字がありますが、b99はサイトリターゲティング用途として扱います。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "b99.yahoo.co.jp",
          description: "Hostがb99.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/pagead\/conversion\/[^/]+\/?$/i,
          description: "Pathが /pagead/conversion/<ID>/"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "site-retargeting-hit",
        destinationId: pathCapture(
          parts,
          /^\/pagead\/conversion\/([^/]+)\/?$/i
        ),
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "yda-legacy.conversion",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_display_legacy",
    role: "conversion",
    roleLabel: "CV送信",
    title: "YDA旧 — コンバージョン送信",
    timelineName: "conversion-hit",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "旧Yahooディスプレイ広告のコンバージョンendpointへ送信します。",
    idSource: "Queryのyahoo_ydn_conv_io等からIDを取得",
    eventSource: "固定名 conversion-hit",
    limitations: "イベントの業務上の意味はタグ設定とあわせて確認します。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: /^(?:am|apm)\.yahoo\.co\.jp$/i,
          description: "Hostがam.yahoo.co.jpまたはapm.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "equals",
          value: "/c",
          description: "Pathが /c"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "conversion-hit",
        destinationId: String(parts.query.yahoo_ydn_conv_io || ""),
        isPurchaseLike: false
      };
    }
  },
  {
    id: "yda-legacy.retargeting",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_display_legacy",
    role: "retargeting",
    roleLabel: "リタゲ送信",
    title: "YDA旧 — サイトリターゲティング",
    timelineName: "site-retargeting-hit",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "旧Yahooディスプレイ広告のサイトリターゲティングendpointへ送信します。",
    idSource: "QueryのpからIDを取得",
    eventSource: "固定名 site-retargeting-hit",
    limitations:
      "pt=conversionはページ種別です。price等があっても、この/rt/通信自体はサイトリターゲティングです。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: /^(?:am|apm)\.yahoo\.co\.jp$/i,
          description: "Hostがam.yahoo.co.jpまたはapm.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/rt\/?$/i,
          description: "Pathが /rt または /rt/"
        }
      ]
    },
    derive(parts) {
      return {
        eventName: "site-retargeting-hit",
        destinationId: String(parts.query.p || ""),
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "yahoo.shared-ytag",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_legacy_tag",
    role: "base-tag",
    roleLabel: "共通ライブラリ",
    title: "Yahoo検索／YDA旧 — 共通ライブラリ（ytag.js）",
    timelineName: "shared-base-tag-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "Yahoo検索広告とYDA旧で共通利用されるytag.jsを読み込みます。",
    idSource: "共通ローダーのため、この通信だけでは検索／YDA旧を確定しません",
    eventSource: "固定名 shared-base-tag-load",
    limitations:
      "Yahoo検索広告自体を「旧」と呼んでいるわけではありません。後続通信で用途を分けます。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: /(?:^|\.)yimg\.jp$/i,
          description: "Hostがyimg.jp配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/images\/listing\/tool\/cv\/ytag\.js$/i,
          description: "Pathが /images/listing/tool/cv/ytag.js"
        }
      ]
    },
    derive() {
      return {
        eventName: "shared-base-tag-load",
        destinationId: "",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "yahoo.behavior",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "yahoo_behavior",
    role: "event",
    roleLabel: "行動",
    title: "Yahoo行動データ候補 — b0 /b beacon",
    timelineName: "page-behavior-beacon",
    category: "advertising",
    confidence: "medium",
    confidenceLabel: "中",
    purpose: "今回確認した形式では、Yahooの閲覧・行動データ候補となるbeaconです。",
    idSource: "Query/Payloadを個別確認",
    eventSource: "固定名 page-behavior-beacon",
    limitations:
      "正式な製品名・用途は公開資料だけでは確定できません。b0.yahoo.co.jpの別pathへ一般化せず、コンバージョン送信とも区別します。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "b0.yahoo.co.jp",
          description: "Hostがb0.yahoo.co.jp"
        },
        {
          field: "path",
          operator: "equals",
          value: "/b",
          description: "Pathが /b"
        }
      ]
    },
    derive() {
      return {
        eventName: "page-behavior-beacon",
        destinationId: "",
        isPurchaseLike: false,
        duplicateEligible: false
      };
    }
  },
  {
    id: "line-legacy.runtime",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "line_legacy",
    role: "base-tag",
    roleLabel: "共通ライブラリ",
    title: "LINE旧 — 共通ライブラリ（lt.js）",
    timelineName: "lt.js-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "旧LINE Tagの共通ライブラリを読み込みます。",
    idSource: "ライブラリ読込のためタグIDなし",
    eventSource: "固定名 lt.js-library-load",
    limitations: "LINEヤフー新計測タグのlytag.jsとは別です。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: /(?:^|\.)(?:line-scdn|line-cdn)\.net$/i,
          description: "Hostがline-scdn.netまたはline-cdn.net配下"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/n\/line_tag\/public\/release\/v1\/lt\.js$/i,
          description: "Pathが /n/line_tag/public/release/v1/lt.js"
        }
      ]
    },
    derive() {
      return {
        eventName: "lt.js-library-load",
        destinationId: "",
        isPurchaseLike: false
      };
    }
  },
  {
    id: "line-legacy.event",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform: "line_legacy",
    role: "event",
    roleLabel: "イベント送信",
    title: "LINE旧 — tag.gif",
    timelineName: "eパラメータの種別",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "旧LINE Tagのpage view、conversion、custom event、ID syncを送信します。",
    idSource: "Queryのt_idからタグIDを取得",
    eventSource: "Queryのe（pv/cv/ev/sc/si）から種別を取得",
    limitations: "LINEヤフー新計測タグの/tags/.../events/...とは別です。",
    when: {
      all: [
        {
          field: "host",
          operator: "equals",
          value: "tr.line.me",
          description: "Hostがtr.line.me"
        },
        {
          field: "path",
          operator: "matches",
          value: /^\/tag\.gif$/i,
          description: "Pathが /tag.gif"
        }
      ]
    },
    derive(parts) {
      const name = {
        pv: "page-view-hit",
        cv: "conversion-hit",
        ev: "custom-event-hit",
        sc: "click-id-sync",
        si: "ad-id-sync"
      }[String(parts.query.e || "").toLowerCase()] || "tag-beacon";
      return {
        eventName: name,
        destinationId: String(parts.query.t_id || parts.query.tid || ""),
        isPurchaseLike: false,
        duplicateEligible: !/(?:sync|page-view)/i.test(name)
      };
    }
  },
  {
    id: "google.ads-tid-event",
    group: "google",
    groupLabel: "Google",
    platform: "google_ads",
    role: "event",
    roleLabel: "イベント送信",
    title: "Google Ads — AW destination event",
    timelineName: "ads-event",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "AW- destination IDを持つGoogle Ads eventをtransport endpointの種類に依存せず判別します。",
    idSource:
      "Payload内のtidまたはmeasurement_idがAW-で始まることからGoogle Adsとして判別",
    eventSource:
      "Payloadのen、event、event_name。ない場合は ads-event",
    limitations:
      "endpoint固有のroleよりAW- destinationを優先する既存分類です。CCM、conversion runtime、Floodlight等の既知endpointは先に個別判別します。",
    when: {
      all: [
        {
          field: "payload",
          operator: "findValueMatches",
          candidates: ["tid", "measurement_id"],
          value: /^AW-/i,
          description: "Payloadのtidまたはmeasurement_idがAW-で始まる"
        }
      ]
    },
    derive(parts) {
      const name = eventName(
        parts,
        ["en", "event", "event_name"],
        "ads-event"
      );
      return {
        eventName: name,
        isPurchaseLike: PURCHASE_EVENT_PATTERN.test(name)
      };
    }
  },
  {
    id: "google.ads-pagead-conversion",
    group: "google",
    groupLabel: "Google",
    platform: "google_ads",
    role: "conversion",
    roleLabel: "CVヒット送信",
    title: "Google Ads — pagead conversion hit",
    timelineName: "conversion-hit",
    category: "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Google Adsのconversion、first-party conversion、またはview-through conversion endpointへhitを送信します。",
    idSource:
      "Pathのconversion／1p-conversion／viewthroughconversion直後からconversion IDを取得",
    eventSource:
      "Payloadのen、event、event_name。ない場合はconversion-hitまたはview-through-hit",
    limitations:
      "endpointはconversion用途ですが、業務上のpurchase判定は明示event名がある場合だけ行います。媒体側の受理・計上結果までは確定できません。",
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: GOOGLE_AD_DELIVERY_HOST,
          description: "HostがGoogle Ads配信系domain"
        },
        {
          field: "path",
          operator: "matches",
          value: /\/pagead\/(?:conversion|1p-conversion|viewthroughconversion)\//i,
          description: "PathがGoogle Adsのpagead conversion endpoint"
        }
      ]
    },
    derive(parts) {
      const explicitName = eventName(
        parts,
        ["en", "event", "event_name"],
        ""
      );
      const isViewThrough = parts.path.includes("/viewthroughconversion");
      const name = explicitName ||
        (isViewThrough ? "view-through-hit" : "conversion-hit");
      return {
        eventName: name,
        isPurchaseLike: explicitName
          ? PURCHASE_EVENT_PATTERN.test(explicitName)
          : false
      };
    }
  }
];

function appMeasurementBeaconRule(kind, roleLabel, purpose, condition) {
  return {
    id: `adobe.appmeasurement-${kind}`,
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_analytics_appmeasurement",
    role: "event",
    roleLabel,
    title: `Adobe Analytics — AppMeasurement ${roleLabel}${kind === "beacon" ? "" : "（Beacon）"}`,
    timelineName: "events／pe／pageName",
    category: "analytics",
    confidence: kind === "page-view" ? "medium" : "high",
    confidenceLabel: kind === "page-view" ? "中" : "高",
    purpose,
    idSource: "rsid／reportSuiteId、なければPathの /b/ss/<Report Suite>/ から取得",
    eventSource: "events、pe、pageNameの順に各項目のQuery、Bodyを参照。なければbeacon。",
    limitations:
      "通信の形式から判別します。ページ上のメソッド呼び出しやAdobeでの集計は確認できません。カスタムeVar／eventの意味は案件仕様と照合してください。",
    classifies: false,
    when: { all: [
      { field: "path", operator: "startsWith", value: "/b/ss/", description: "Pathが /b/ss/ で始まる" },
      { field: "beaconSignal", operator: "exists", description: condition }
    ] }
  };
}

// AppMeasurement uses ordered blocks such as c.&...&.c for context data.
// A name inside a block (including pe or events) is not a hit parameter.
export function appMeasurementHitFields(entries) {
  const fields = new Map();
  const blocks = [];
  for (const [key, value] of entries) {
    if (value === "" && key.endsWith(".")) {
      blocks.push(key.slice(0, -1));
    } else if (value === "" && key.startsWith(".")) {
      if (blocks.pop() !== key.slice(1)) return null;
    } else if (!blocks.length) {
      if (!fields.has(key)) fields.set(key, []);
      fields.get(key).push(value);
    }
  }
  return blocks.length ? null : fields;
}

function appMeasurementBodyFields({ request, body }) {
  if (body == null) return new Map();
  if (typeof body !== "object" || Array.isArray(body) || Object.hasOwn(body, "_raw")) return null;
  const text = request.postData.text;
  return appMeasurementHitFields(text.trimStart().startsWith("{")
    ? Object.entries(body) : new URLSearchParams(text));
}

export function appMeasurementBeacon(parts) {
  const { path, url, request } = parts;
  const method = String(request.method || "").toUpperCase();
  const query = appMeasurementHitFields(url.searchParams);
  const body = appMeasurementBodyFields(parts);
  const bodyUnavailable = !body || (parts.body == null &&
    (request.bodySize > 0 || (method === "POST" && request.bodySize !== 0)));
  const eventName = ["events", "pe", "pageName"]
    .flatMap(key => [query?.get(key), body?.get(key)])
    .map(values => values?.filter(value => typeof value === "string").join(","))
    .find(Boolean) || "beacon";
  const detect = (kind, beaconSignal) => ({
    eventName,
    isPurchaseLike: [query, body].some(fields => fields?.get("events")?.some(hasAnalyticsPurchase)),
    detection: detectionContext(`adobe.appmeasurement-${kind}`, { path, beaconSignal },
      bodyUnavailable ? { appMeasurementBodyUnavailable: true } : {})
  });

  if (method !== "GET" && method !== "POST") return detect("beacon", "GET／POST以外");
  if (!query || !body) return detect("beacon", "Query／Bodyの項目を判別できません");
  if (parts.body == null && request.bodySize > 0) return detect("beacon", "Body未取得");

  // sendBeacon can POST a full URL without a body. Positive pe is informative;
  // missing pe is not if the POST body could simply be missing from the HAR.
  const pe = [...(query.get("pe") || []), ...(body.get("pe") || [])];
  if (pe.length) {
    if (!["lnk_o", "lnk_d", "lnk_e"].includes(pe[0]) || pe.some(value => value !== pe[0])) {
      return detect("beacon", "peが空・対象外・値の競合のいずれか");
    }
    return detect("link", `${query.has("pe") ? "Query" : "Body"}のpe=${pe[0]}`);
  }
  if (bodyUnavailable) return detect("beacon", "POSTのBody未確認");
  if (["pev1", "pev2", "pev3"].some(key => query.has(key) || body.has(key))) {
    return detect("beacon", "peなし・pev1～3あり");
  }
  for (const [source, fields] of [["Query", query], ["Body", body]]) {
    for (const key of ["pageName", "g"]) {
      if (fields.get(key)?.some(value => typeof value === "string" && value.trim())) {
        return detect("page-view", `peなし・${source}に${key}あり`);
      }
    }
  }
  return detect("beacon", "pe・ページ名・ページURLを確認できません");
}

const KNOWLEDGE_ONLY_RULES = [
  {
    id: "adobe.tags-container-library",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_data_collection",
    role: "container",
    roleLabel: "コンテナライブラリ",
    title: "Adobe Data Collection — Tagsコンテナライブラリ",
    timelineName: "tags-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Adobe Data Collection Tags（旧称Launch）のコンテナを読み込みます。rules、data elements、extension設定、SDKコードなどを含む複合ライブラリです。",
    idSource: "コンテナ自体のため媒体の送信先IDなし",
    eventSource: "固定名 tags-library-load",
    limitations:
      "本文にat.jsやAppMeasurementが含まれていても、このHTTPリソース自体を各SDKの単体ライブラリとは扱いません。内包コードの検出と、実際のdelivery／beacon送信は別に確認します。",
    classifies: false,
    when: {
      any: [
        {
          field: "responseContent",
          operator: "matches",
          value: /\b(?:turbineVersion|window\._satellite\.container)\b/i,
          description: "レスポンス本文にTags/Turbine container情報"
        },
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)launch-[^/]+(?:\.min)?\.js$/i,
          description: "ファイル名がLaunch形式"
        },
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)satelliteLib-[^/]+(?:\.min)?\.js$/i,
          description: "ファイル名がsatelliteLib形式"
        }
      ]
    }
  },
  {
    id: "adobe.tag-management-container-unverified",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_data_collection",
    role: "container",
    roleLabel: "コンテナライブラリ",
    title: "Adobe Data Collection — Tags／旧DTMコンテナ候補",
    timelineName: "tag-management-library-load",
    category: "configuration",
    confidence: "medium",
    confidenceLabel: "中",
    purpose:
      "Adobeのタグ管理コンテナらしいアセットを読み込みますが、本文を取得できずTagsと旧DTMのどちらかは確定していません。",
    idSource: "コンテナ自体のため媒体の送信先IDなし",
    eventSource: "固定名 tag-management-library-load",
    limitations:
      "assets.adobedtm.comやsatelliteLibというURL名だけでは旧DTMと断定できません。DTMからTagsへ移行後も既存embed URLが維持される場合があります。",
    classifies: false,
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)satelliteLib-[^/]+(?:\.min)?\.js$/i,
          description: "ファイル名がsatelliteLib形式"
        }
      ]
    }
  },
  {
    id: "adobe.tags-rule-custom-code",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_data_collection",
    role: "rule-code",
    roleLabel: "Rule外部Code",
    title: "Adobe Tags — Rule Custom Code（外部読込）",
    timelineName: "rule-custom-code-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Adobe Data Collection TagsのRuleが発火し、Conditionを通過した後に必要となったCore Custom Code Actionを、Core runtimeのregisterScript形式で外部ファイルから読み込みます。",
    idSource:
      "ファイル名のRC...からRule Component IDを取得",
    eventSource: "固定名 rule-custom-code-load",
    codePlacementScope:
      "Adobe Tagsのbuild処理がCore拡張のCustom Code Actionに対して決める配置です。CoreのCustom Code Event／Condition／Data Elementや、他extensionのfile transform／hostedLibFilesへ同じisExternal条件を適用するものではありません。",
    codePlacementModes: [
      {
        id: "external",
        label: "外部ファイル",
        statusLabel: "今回のHTTP判定対象",
        condition:
          "同じRuleがLibrary Loaded (Page Top)とPage Bottomのどちらも使用しない",
        buildSetting:
          "settings.isExternal === true。settings.sourceはRC...-source(.min).jsのURL",
        observation:
          "Event発火後、Conditionsを通過してCustom Code Actionへ到達した時に必要なファイルを取得します。"
      },
      {
        id: "inline",
        label: "main library内包",
        statusLabel: "比較：個別HTTPなし",
        condition:
          "同じRuleがLibrary Loaded (Page Top)またはPage Bottomを1つでも使用する。Click等の別Eventが同じRuleに混在していても内包される",
        buildSetting:
          "settings.isExternal !== true（通常はキー自体が省略）。settings.sourceはコード文字列",
        observation:
          "Custom CodeはTags main library内に直展開されるため、個別のRC HTTP Requestでは直接観測できません。"
      }
    ],
    codePlacementCaution:
      "RC通信が見つからないことだけではmain library内包と断定できません。Rule未発火、Condition不成立、同一URLの取得済み・再利用でも通信は出ません。",
    limitations:
      "この通信だけではRule名や発火Event、Conditionの内容、Custom Codeの実行完了までは取得できません。親となるTags main library内の同じRule Component IDと照合すると特定できます。同一URLはruntime内で再利用されるため、2回目以降のRule発火では通信が出ない場合があります。",
    classifies: false,
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: /(?:^|\.)assets\.adobedtm\.com$/i,
          description: "Hostがassets.adobedtm.com"
        },
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)RC[0-9a-f]{32}-source(?:\.min)?\.js$/i,
          description:
            "ファイル名がTags Rule Componentの外部source形式"
        },
        {
          field: "responseContent",
          operator: "matches",
          value:
            /_satellite\.__registerScript\s*\(\s*["'][^"']*RC[0-9a-f]{32}-source(?:\.min)?\.js["']/i,
          description:
            "レスポンス本文がCore runtimeのregisterScript形式"
        }
      ]
    }
  },
  {
    id: "adobe.tags-rule-component-source-unverified",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_data_collection",
    role: "rule-code",
    roleLabel: "Rule外部Source",
    title: "Adobe Tags — Rule Component外部Source（用途未確定）",
    timelineName: "rule-component-source-load",
    category: "configuration",
    confidence: "medium",
    confidenceLabel: "中",
    purpose:
      "RC...-source形式のRule Component別ファイルを読み込みましたが、レスポンス本文のregisterScript形式を確認できず、Core Custom Code Actionか他extensionのfile transformかを確定していません。",
    idSource:
      "ファイル名のRC...からRule Component IDを取得",
    eventSource: "固定名 rule-component-source-load",
    limitations:
      "RCはRule Component IDの接頭辞であり、URLだけではCore Custom Code Actionの保証になりません。親Tags main libraryで同じRCのmodulePath、settings.filePaths／source、isExternalを照合すると用途を確定できます。",
    classifies: false,
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: /(?:^|\.)assets\.adobedtm\.com$/i,
          description: "Hostがassets.adobedtm.com"
        },
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)RC[0-9a-f]{32}-source(?:\.min)?\.js$/i,
          description:
            "ファイル名がTags Rule Componentの外部source形式"
        }
      ]
    }
  },
  {
    id: "adobe.data-collection-asset",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_data_collection",
    role: "asset",
    roleLabel: "用途未特定",
    title: "Adobe配信Asset（用途未特定）",
    timelineName: "adobe-hosted-asset-load",
    category: "configuration",
    confidence: "medium",
    confidenceLabel: "中",
    purpose:
      "assets.adobedtm.comからJavaScriptアセットを読み込みましたが、既知のTags／旧DTMコンテナ、Rule Component外部source、判別済みextension file-transform／hostedLibFilesのどれかはURLと本文から確定していません。",
    idSource: "アセット自体のため媒体の送信先IDなし",
    eventSource: "固定名 adobe-hosted-asset-load",
    limitations:
      "Adobe Tags extensionは独自のhostedLibFilesを配信でき、旧DTM資産も同じ配信ドメインを使います。そのため未知のファイル名をRule外部Custom Codeとはみなしません。RC...-source.min.js等の既知形式は別分類します。",
    classifies: false,
    when: {
      all: [
        {
          field: "host",
          operator: "matches",
          value: /(?:^|\.)assets\.adobedtm\.com$/i,
          description: "Hostがassets.adobedtm.com"
        }
      ]
    }
  },
  {
    id: "adobe.appmeasurement-tags-extension-file",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_analytics_appmeasurement",
    role: "file-transform",
    roleLabel: "Tags経由ライブラリ",
    title: "Adobe Tags経由 — AppMeasurement（extension設定の外部file）",
    timelineName: "appmeasurement-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose:
      "Adobe Data Collection TagsのAnalytics extension configurationにあるlibraryCodeをfile transformで外部JS化した資産として、AppMeasurement本体を読み込みます。",
    idSource: "ライブラリ読込のためReport Suite IDなし",
    eventSource: "固定名 appmeasurement-library-load",
    limitations:
      "これはextension package同梱のhostedLibFilesとは別で、extension configurationの設定値からbuild時に生成されたfileです。AppMeasurement送信の実行確認は別の/b/ss/ beaconで行います。",
    classifies: false,
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)[^/]+-libraryCode(?:_source)?(?:\.min)?\.js$/i,
          description: "ファイル名がTags extension libraryCodeのfile-transform形式"
        },
        {
          field: "responseContent",
          operator: "matches",
          value: /\bfunction\s+AppMeasurement\s*\(/i,
          description: "レスポンス本文にAppMeasurement本体"
        }
      ]
    }
  },
  {
    id: "adobe.appmeasurement-library",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_analytics_appmeasurement",
    role: "library",
    roleLabel: "共通ライブラリ",
    title: "Adobe Analytics — AppMeasurementライブラリ",
    timelineName: "appmeasurement-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "従来型Adobe AnalyticsのAppMeasurementライブラリを読み込みます。",
    idSource: "ライブラリ読込のためReport Suite IDなし",
    eventSource: "固定名 appmeasurement-library-load",
    limitations:
      "レスポンス本文のversion header、function AppMeasurement、既知ファイル名を組み合わせて判定します。Adobe Tagsのextension configuration file-transformは配信経路を分けて表示します。",
    classifies: false,
    when: {
      any: [
        {
          field: "responseContent",
          operator: "matches",
          value: /AppMeasurement for JavaScript version:/i,
          description: "レスポンス本文にAppMeasurement version header"
        },
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)appmeasurement(?:\.min)?\.js$/i,
          description: "ファイル名がAppMeasurement.js"
        }
      ]
    }
  },
  appMeasurementBeaconRule("page-view", "ページビュー送信",
    "ページ名またはページURLを含み、リンク計測などの印がない通信をページビュー形式と推定します。",
    "GET／本文を確認できたPOST。Query・Bodyの直下にpe、pev1～3がなく、pageNameまたはgに値がある"),
  appMeasurementBeaconRule("link", "リンク計測送信",
    "リンク計測の形式です。lnk_oはカスタム、lnk_dはダウンロード、lnk_eは離脱リンクを表します。",
    "GET／POSTのQuery・Body直下のpeがlnk_o、lnk_d、lnk_eのいずれかで一致。pageNameやeventsがあってもpeを優先"),
  appMeasurementBeaconRule("beacon", "Beacon",
    "従来型Adobe Analyticsの通信先です。ページビュー送信・リンク計測送信のどちらとも判定していません。",
    "peが空・対象外（tnt等）・競合、本文の情報不足など、送信種別の判定条件を満たさない"),
  {
    id: "page.appmeasurement.uncertain-track",
    group: "adobe", groupLabel: "Adobe", platform: "adobe_analytics_appmeasurement",
    sourceKind: "page", sourceKindLabel: "ページ内入力（Queue/API）",
    role: "event-command", roleLabel: "計測命令（種別未確認）",
    title: "Adobe Analytics — AppMeasurement 計測命令（種別未確認）",
    timelineName: "s.t() / s.track()", eventSource: "t / track", idSource: "呼び出し時のs.account",
    purpose: "呼び出し時の変数または引数にリンク計測の情報がありました。",
    limitations: "s.tl()などからの内部呼び出しか、ページからの直接の命令かは判別できません。Beaconとの照合を保留します。",
    confidence: "low", confidenceLabel: "低", classifies: false,
    when: { all: [
      { field: "operation", operator: "exists", description: "t または track を観測。リンク計測の情報があり、命令種別は未確認" }
    ] }
  },
  {
    id: "adobe.atjs-1-library",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_target_atjs_1",
    role: "library",
    roleLabel: "共通ライブラリ（1.x）",
    title: "Adobe Target — at.js 1.xライブラリ",
    timelineName: "at.js-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "レスポンス本文のversion headerからat.js 1系を確定します。",
    idSource: "ライブラリ読込のためclient codeなし",
    eventSource: "固定名 at.js-library-load",
    limitations:
      "ファイル名だけでなく本文のat.js 1.x headerを使用します。Tagsコンテナ本文に内包されているだけの場合は、単体ライブラリloadではなく内包コンポーネントとして表示します。",
    classifies: false,
    when: {
      all: [
        {
          field: "responseContent",
          operator: "matches",
          value: /\bat\.js\s+1\.\d+/i,
          description: "レスポンス本文にat.js 1.x version header"
        }
      ]
    }
  },
  {
    id: "adobe.atjs-2-library",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_target_atjs_2",
    role: "library",
    roleLabel: "共通ライブラリ（2.x）",
    title: "Adobe Target — at.js 2.xライブラリ",
    timelineName: "at.js-library-load",
    category: "configuration",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "レスポンス本文のversion headerからat.js 2系を確定します。",
    idSource: "ライブラリ読込のためclient codeなし",
    eventSource: "固定名 at.js-library-load",
    limitations:
      "ファイル名だけでなく本文のat.js 2.x headerを使用します。Tagsコンテナ本文に内包されているだけの場合は、単体ライブラリloadではなく内包コンポーネントとして表示します。",
    classifies: false,
    when: {
      all: [
        {
          field: "responseContent",
          operator: "matches",
          value: /\bat\.js\s+2\.\d+/i,
          description: "レスポンス本文にat.js 2.x version header"
        }
      ]
    }
  },
  {
    id: "adobe.atjs-unverified",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_target_atjs_unknown",
    role: "library",
    roleLabel: "共通ライブラリ（版未確認）",
    title: "Adobe Target — at.js（バージョン未確認）",
    timelineName: "at.js-library-load",
    category: "configuration",
    confidence: "low",
    confidenceLabel: "低",
    purpose:
      "at.jsというファイル名は確認できたが、1.x／2.xを決める版情報を取得できなかった状態です。",
    idSource: "該当なし",
    eventSource: "ファイル名 at.js",
    limitations:
      "Targetかどうかが不明なのではなく、at.jsの1系／2系だけが未確認です。後続の/m2/.../mbox/jsonなら1系、/rest/v1/deliveryなら2系と判断できます。",
    classifies: false,
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /(?:^|\/)at(?:\.min)?\.js$/i,
          description: "ファイル名はat.js"
        }
      ]
    }
  },
  {
    id: "adobe.atjs-1-delivery",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_target_atjs_1",
    role: "delivery",
    roleLabel: "at.js 1",
    title: "Adobe Target — at.js 1.x delivery",
    timelineName: "target-delivery",
    category: "personalization",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "at.js 1系のTarget deliveryリクエストです。",
    idSource: "Pathの/m2/<client>/からclient codeを取得",
    eventSource: "mbox名",
    limitations: "mboxVersionも版判定に利用します。",
    classifies: false,
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /^\/m2\/[^/]+\/mbox\/json\/?$/i,
          description: "Pathが /m2/<client>/mbox/json"
        }
      ]
    }
  },
  {
    id: "adobe.atjs-2-delivery",
    group: "adobe",
    groupLabel: "Adobe",
    platform: "adobe_target_atjs_2",
    role: "delivery",
    roleLabel: "at.js 2",
    title: "Adobe Target — at.js 2.x delivery",
    timelineName: "target-delivery",
    category: "personalization",
    confidence: "high",
    confidenceLabel: "高",
    purpose: "at.js 2系のTarget Delivery APIリクエストです。",
    idSource: "Queryのclientからclient codeを取得",
    eventSource: "Bodyのnotificationsが通知を示し、全件のtypeがdisplay／clickのいずれかで一致すれば種別も表示。通知以外はQuery／Body直下の文字列viewName／mbox、なければtarget-delivery。",
    limitations: "通知とexecute／prefetchが同居する場合は通信全体をtarget-deliveryと表示します。HTTP 204だけで通知・表示・クリックとは判定しません。",
    classifies: false,
    when: {
      all: [
        {
          field: "path",
          operator: "matches",
          value: /^\/rest\/v1\/delivery\/?$/i,
          description: "Pathが /rest/v1/delivery"
        }
      ]
    }
  }
];

function pageCommandDefinition({
  id,
  queueName,
  type,
  platform,
  role,
  roleLabel,
  title,
  timelineName,
  category = "advertising",
  confidence = "high",
  confidenceLabel = "高",
  purpose,
  destinationFields = [],
  idSource,
  eventSource,
  limitations,
  accountScope = destinationFields.length > 0 ? "destination" : "global",
  accountScopeLabel = destinationFields.length > 0
    ? "送信先ID別"
    : "共通設定（この命令にアカウントIDなし）",
  relatedRuleId = ""
}) {
  return {
    id,
    sourceKind: "page",
    sourceKindLabel: "ページ内入力（Queue/API）",
    group: "yahoo-line",
    groupLabel: "Yahoo・LINEヤフー",
    platform,
    role,
    roleLabel,
    title,
    timelineName: typeof timelineName === "function"
      ? "Payloadからイベント名を取得"
      : timelineName,
    category,
    confidence,
    confidenceLabel,
    purpose,
    idSource,
    eventSource,
    limitations,
    accountScope,
    accountScopeLabel,
    relatedRuleId,
    when: {
      all: [
        {
          field: "queueName",
          operator: "equals",
          value: queueName,
          description: `Sourceが${queueName}`
        },
        {
          field: "payload.type",
          operator: "equals",
          value: type,
          description: `Payloadのtypeが${type}`
        }
      ]
    },
    derive(parts) {
      const name = typeof timelineName === "function"
        ? timelineName(parts.payload)
        : timelineName;
      return {
        eventName: name,
        destinationId: destinationFields.length > 0
          ? String(findValue(parts.payload, destinationFields) || "")
          : "",
        accountScope,
        accountScopeLabel,
        isPurchaseLike: PURCHASE_EVENT_PATTERN.test(platform === "line_yahoo_tag"
          ? name.replace(/^event-command:/, "") : name)
      };
    }
  };
}

function metaPageCommandDefinition(initialization) {
  const command = initialization ? "init" : "track / trackCustom / trackSingle / trackSingleCustom";
  return {
    id: initialization ? "page.meta.init" : "page.meta.track",
    sourceKind: "page",
    sourceKindLabel: "ページ内入力（Queue/API）",
    group: "meta",
    groupLabel: "Meta",
    platform: "meta",
    role: initialization ? "base-tag" : "event-command",
    roleLabel: initialization ? "初期化命令" : "イベント命令",
    title: initialization ? "Meta Pixel — 初期化命令" : "Meta Pixel — ページからのイベント命令",
    timelineName: initialization ? "pixel-init" : "fbqに渡されたイベント名",
    category: initialization ? "configuration" : "advertising",
    confidence: "high",
    confidenceLabel: "高",
    purpose: initialization ? "ページからPixel IDの初期化命令を観測しました。" : "ページからMeta Pixelへ渡されたイベント命令を観測しました。",
    idSource: initialization ? "initの第2引数" : "trackSingle系のみ第2引数。track / trackCustomに送信先IDは指定されません。",
    eventSource: initialization ? "固定名 pixel-init" : "track / trackCustomの第2引数、trackSingle / trackSingleCustomの第3引数",
    limitations: "命令の観測はHTTP送信の証拠ではありません。実際の送信はfacebook.com/trの通信で確認します。",
    when: {
      all: [
        { field: "queueName", operator: "matches", value: /^fbq(?:\.queue)?$/, description: "観測元がfbqまたはfbq.queue" },
        { field: "payload.0", operator: "matches", value: initialization ? /^init$/ : /^(?:track|trackCustom|trackSingle|trackSingleCustom)$/, description: `第1引数が ${command}` }
      ]
    },
    derive({ payload }) {
      const single = payload[0] === "trackSingle" || payload[0] === "trackSingleCustom";
      return {
        eventName: initialization ? "pixel-init" : String((single ? payload[2] : payload[1]) || payload[0]),
        destinationId: initialization || single ? String(payload[1] || "") : "",
        accountScope: initialization || single ? "destination" : "unspecified",
        accountScopeLabel: initialization || single ? "送信先ID別" : "この命令にPixel IDの指定なし"
      };
    }
  };
}

export const PAGE_COMMAND_RULES = [
  metaPageCommandDefinition(true),
  metaPageCommandDefinition(false),
  pageCommandDefinition({
    id: "page.line-yahoo.init",
    queueName: "lyDataLayer",
    type: "init",
    platform: "line_yahoo_tag",
    role: "base-tag",
    roleLabel: "初期化命令",
    title: "LINEヤフー新計測タグ — 初期化命令",
    timelineName: "base-tag-init",
    category: "configuration",
    purpose: "ページがLINEヤフー新計測タグへタグID付きの初期化命令を渡しました。",
    destinationFields: ["tagId"],
    idSource: "PayloadのtagIdからタグIDを取得",
    eventSource: "固定名 base-tag-init",
    limitations: "ページ内Queue/API入力の観測であり、HTTP通信の発生や成功は別途Requestsで確認します。"
  }),
  pageCommandDefinition({
    id: "page.line-yahoo.event",
    queueName: "lyDataLayer",
    type: "event",
    platform: "line_yahoo_tag",
    role: "event-command",
    roleLabel: "イベント命令",
    title: "LINEヤフー新計測タグ — イベント命令",
    timelineName: (payload) =>
      `event-command:${String(
        findValue(payload, ["eventType", "event", "event_name"]) || "event"
      )}`,
    purpose: "ページがLINEヤフー新計測タグへタグID付きのイベント命令を渡しました。",
    destinationFields: ["tagId"],
    idSource: "PayloadのtagIdからタグIDを取得",
    eventSource: "PayloadのeventType等からイベント名を取得",
    limitations: "ページ内Queue/API入力の観測であり、HTTP通信の発生や成功は別途Requestsで確認します。",
    relatedRuleId: "line-yahoo.event"
  }),
  pageCommandDefinition({
    id: "page.yahoo.storage-config",
    queueName: "yjDataLayer",
    type: "ycl_cookie",
    platform: "yahoo_legacy_tag",
    role: "storage-config",
    roleLabel: "共通設定",
    title: "Yahoo検索／YDA旧 — クリックID保存設定",
    timelineName: "click-id-storage-config",
    category: "configuration",
    purpose:
      "Yahoo検索広告とYDA旧で共通のytagへ、Cookie／localStorageのクリックID保存方針を渡しました。",
    idSource: "共通設定のためアカウントIDを持ちません",
    eventSource: "Payloadのtype=ycl_cookie",
    limitations:
      "ycl_use_non_cookie_storage等は保存方法の設定です。特定のYahoo広告アカウントへの命令ではありません。"
  }),
  pageCommandDefinition({
    id: "page.yahoo.cookie-extended",
    queueName: "yjDataLayer",
    type: "ycl_cookie_extended",
    platform: "yahoo_legacy_tag",
    role: "storage-config",
    roleLabel: "旧拡張",
    title: "Yahoo検索／YDA旧 — ycl_cookie_extended命令",
    timelineName: "ycl-cookie-extended-command",
    category: "configuration",
    confidence: "low",
    confidenceLabel: "低",
    purpose: "yjDataLayerへの旧形式の拡張命令投入を観測しました。",
    idSource: "この命令自体はアカウントIDを持ちません",
    eventSource: "Payloadのtype=ycl_cookie_extended",
    limitations:
      "保存した現行ytag.jsでは処理分岐を確認できません。キュー投入は確認できますが、実際に処理されたかは未確認です。"
  }),
  pageCommandDefinition({
    id: "page.yahoo.yda-conversion",
    queueName: "yjDataLayer",
    type: "yjad_conversion",
    platform: "yahoo_display_legacy",
    role: "conversion",
    roleLabel: "CV命令",
    title: "YDA旧 — コンバージョン命令",
    timelineName: "conversion-command",
    purpose: "ページが共通ytagへYDA旧のコンバージョン命令を渡しました。",
    destinationFields: ["yahoo_ydn_conv_io"],
    idSource: "Payloadのconfig.yahoo_ydn_conv_io等から送信先IDを取得",
    eventSource: "Payloadのtype=yjad_conversion",
    limitations: "実通信はam.yahoo.co.jp／apm.yahoo.co.jpの/cをRequestsで確認します。",
    relatedRuleId: "yda-legacy.conversion"
  }),
  pageCommandDefinition({
    id: "page.yahoo.yda-retargeting",
    queueName: "yjDataLayer",
    type: "yjad_retargeting",
    platform: "yahoo_display_legacy",
    role: "retargeting",
    roleLabel: "リタゲ命令",
    title: "YDA旧 — サイトリターゲティング命令",
    timelineName: "site-retargeting-command",
    purpose: "ページが共通ytagへYDA旧のサイトリターゲティング命令を渡しました。",
    destinationFields: ["yahoo_retargeting_id"],
    idSource: "Payloadのconfig.yahoo_retargeting_id等から送信先IDを取得",
    eventSource: "Payloadのtype=yjad_retargeting",
    limitations: "Payloadだけでページ内Queue/API入力を分類します。実通信は/rtをRequestsで別に確認します。",
    relatedRuleId: "yda-legacy.retargeting"
  }),
  pageCommandDefinition({
    id: "page.yahoo.ysa-conversion",
    queueName: "yjDataLayer",
    type: "yss_conversion",
    platform: "yahoo_search",
    role: "conversion",
    roleLabel: "CV命令",
    title: "Yahoo検索広告 — コンバージョン命令",
    timelineName: "conversion-command",
    purpose: "ページが共通ytagへYahoo検索広告のコンバージョン命令を渡しました。",
    destinationFields: ["yahoo_conversion_id"],
    idSource: "Payloadのconfig.yahoo_conversion_id等から送信先IDを取得",
    eventSource: "Payloadのtype=yss_conversion",
    limitations: "実通信はb98.yahoo.co.jpの/pagead/conversion/<ID>/をRequestsで確認します。",
    relatedRuleId: "yahoo-search.conversion"
  }),
  pageCommandDefinition({
    id: "page.yahoo.ysa-call-conversion",
    queueName: "yjDataLayer",
    type: "yss_call_conversion",
    platform: "yahoo_search",
    role: "conversion",
    roleLabel: "電話CV命令",
    title: "Yahoo検索広告 — 電話コンバージョン命令",
    timelineName: "call-conversion-command",
    purpose: "ページが共通ytagへYahoo検索広告の電話コンバージョン命令を渡しました。",
    destinationFields: ["yahoo_conversion_id"],
    idSource: "Payloadのconfig.yahoo_conversion_id等から送信先IDを取得",
    eventSource: "Payloadのtype=yss_call_conversion",
    limitations: "ページ内Queue/API入力の観測であり、HTTP通信の発生や成功は別途Requestsで確認します。"
  }),
  pageCommandDefinition({
    id: "page.yahoo.ysa-retargeting",
    queueName: "yjDataLayer",
    type: "yss_retargeting",
    platform: "yahoo_search",
    role: "retargeting",
    roleLabel: "リタゲ命令",
    title: "Yahoo検索広告 — サイトリターゲティング命令",
    timelineName: "site-retargeting-command",
    purpose: "ページが共通ytagへYahoo検索広告のサイトリターゲティング命令を渡しました。",
    destinationFields: ["yahoo_ss_retargeting_id"],
    idSource: "Payloadのconfig.yahoo_ss_retargeting_id等から送信先IDを取得",
    eventSource: "Payloadのtype=yss_retargeting",
    limitations: "実通信はb99.yahoo.co.jpの/pagead/conversion/<ID>/をRequestsで確認します。",
    relatedRuleId: "yahoo-search.retargeting"
  }),
  pageCommandDefinition({
    id: "page.yahoo.ysa-ssa-conversion",
    queueName: "yjDataLayer",
    type: "yss_ssa_conversion",
    platform: "yahoo_search",
    role: "conversion",
    roleLabel: "SSA CV命令",
    title: "Yahoo検索広告 — SSAコンバージョン命令",
    timelineName: "ssa-conversion-command",
    purpose: "ページが共通ytagへYahoo検索広告のSSAコンバージョン命令を渡しました。",
    destinationFields: ["yahoo_conversion_id"],
    idSource: "Payloadのconfig.yahoo_conversion_id等から送信先IDを取得",
    eventSource: "Payloadのtype=yss_ssa_conversion",
    limitations: "実通信はb98.yahoo.co.jpの/pagead/sconversion/<ID>/をRequestsで確認します。",
    relatedRuleId: "yahoo-search.ssa-conversion"
  }),
  pageCommandDefinition({
    id: "page.yahoo.ysa-ssa-call-conversion",
    queueName: "yjDataLayer",
    type: "yss_ssa_call_conversion",
    platform: "yahoo_search",
    role: "conversion",
    roleLabel: "SSA電話CV命令",
    title: "Yahoo検索広告 — SSA電話コンバージョン命令",
    timelineName: "ssa-call-conversion-command",
    purpose: "ページが共通ytagへYahoo検索広告のSSA電話コンバージョン命令を渡しました。",
    destinationFields: ["yahoo_conversion_id"],
    idSource: "Payloadのconfig.yahoo_conversion_id等から送信先IDを取得",
    eventSource: "Payloadのtype=yss_ssa_call_conversion",
    limitations: "実通信はb98.yahoo.co.jpの/pagead/sconversion/<ID>/をRequestsで確認します。",
    relatedRuleId: "yahoo-search.ssa-conversion"
  })
];

// These rules describe observed page inputs only. An object pushed to the data
// layer is not the same observation as a gtag event, even if both say purchase.
const INPUT_FAMILIES = {
  dataLayer:       ["google", "Google", "gtm", "Google tag / dataLayer"],
  adobeDataLayer:  ["adobe", "Adobe", "adobe_data_collection", "Adobe Client Data Layer"],
  appmeasurement:  ["adobe", "Adobe", "adobe_analytics_appmeasurement", "Adobe Analytics — AppMeasurement"],
  ttq:             ["tiktok", "TikTok", "tiktok", "TikTok Pixel"],
  _ltq:            ["yahoo-line", "Yahoo・LINEヤフー", "line_legacy", "LINE旧"],
  "alloy-monitor": ["adobe", "Adobe", "adobe_web_sdk", "Adobe Web SDK"]
};
// id, observed family, supported operations, UI role, badge
const INPUT_ROLES = [
  ["page.gtag.event", "dataLayer", ["event"], "event-command", "イベント命令"],
  ["page.gtag.config", "dataLayer", ["config", "set"], "storage-config", "設定命令"],
  ["page.gtag.consent", "dataLayer", ["consent"], "storage-config", "同意設定"],
  ["page.gtag.init", "dataLayer", ["js"], "base-tag", "初期化命令"],
  ["page.gtag.get", "dataLayer", ["get"], "storage-config", "取得命令"],
  ["page.google.data-layer", "dataLayer", [null], "data-layer-input", "データ層入力"],
  ["page.adobe.data-layer", "adobeDataLayer", [null], "data-layer-input", "データ層入力"],
  ["page.appmeasurement.page-view", "appmeasurement", ["t", "track"], "event-command", "ページビュー命令"],
  ["page.appmeasurement.link", "appmeasurement", ["tl", "trackLink"], "event-command", "リンク計測命令"],
  ["page.tiktok.track", "ttq", ["page", "track"], "event-command", "イベント命令"],
  ["page.tiktok.load", "ttq", ["load"], "base-tag", "初期化命令"],
  ["page.tiktok.identify", "ttq", ["identify"], "storage-config", "識別情報の設定"],
  ["page.line.init", "_ltq", ["init"], "base-tag", "初期化命令"],
  ["page.line.send-event", "_ltq", ["send pv", "send pageview", "send ev", "send event"], "event-command", "イベント命令"],
  ["page.line.send-cv", "_ltq", ["send cv", "send conversion"], "conversion", "CV命令"],
  ["page.line.sync", "_ltq", ["send sc", "send si"], "storage-config", "ID同期命令"],
  ["page.line.set", "_ltq", ["set"], "storage-config", "設定命令"],
  ["page.alloy.send-event", "alloy-monitor", ["sendEvent"], "event-command", "イベント命令"],
  ["page.alloy.configure", "alloy-monitor", ["configure"], "storage-config", "設定命令"]
];

const INPUT_ROLE_LOOKUP = new Map();
const INPUT_ROLE_KNOWLEDGE = INPUT_ROLES.map(([id, family, operations, role, roleLabel]) => {
  const [group, groupLabel, platform, label] = INPUT_FAMILIES[family];
  if (!INPUT_ROLE_LOOKUP.has(family)) INPUT_ROLE_LOOKUP.set(family, new Map());
  for (const op of operations) INPUT_ROLE_LOOKUP.get(family).set(op, id);
  const objectInput = operations[0] === null;
  const operationLabel = objectInput ? "push(オブジェクト)" : operations.join(" / ");
  return {
    id, group, groupLabel, platform, role, roleLabel,
    sourceKind: "page", sourceKindLabel: "ページ内入力（Queue/API）",
    title: `${label} — ${roleLabel}（${operationLabel}）`,
    purpose: objectInput ? "ページがデータ層にオブジェクトを渡しました。タグへのイベント送信命令ではありません。" : `${label}への${roleLabel}を観測しました。`,
    confidence: "high", confidenceLabel: "高",
    timelineName: "観測した入力から判別", eventSource: operationLabel,
    idSource: family === "appmeasurement"
      ? "呼び出し時に観測できたインスタンスのaccount（s.account）。実際の送信先はRequestsで別途確認します。"
      : "送信先IDの指定を含む場合のみ命令に記録した値を使用",
    limitations: "実際のHTTP通信や媒体での処理を表すものではありません。",
    when: { all: [
      { field: "family", operator: "equals", value: family, description: `観測したQueue/APIの種類が${label}` },
      { field: "operation", operator: "exists", description: objectInput ? "オブジェクト入力" : `命令が ${operationLabel}` }
    ] }
  };
});

export function pageInputRoleDetection(family, input) {
  const rules = INPUT_ROLE_LOOKUP.get(family);
  if (!rules || input === null || typeof input !== "object") return null;
  let operation = null; // An object push; never match the literal command 'push(オブジェクト)'.
  if (Array.isArray(input)) {
    if (typeof input[0] !== "string") return null;
    operation = input[0];
    if (family === "_ltq") {
      if (operation.includes(" ")) return null;
      if (operation === "send") {
        if (typeof input[1] !== "string") return null;
        operation += ` ${input[1]}`;
      }
    }
  }
  const id = rules.get(operation);
  return id ? detectionContext(id, { family, operation: operation ?? "push(オブジェクト)" }) : null;
}

const ALL_KNOWLEDGE_RULES = [
  ...DETECTION_RULES,
  ...KNOWLEDGE_ONLY_RULES,
  ...PAGE_COMMAND_RULES,
  ...INPUT_ROLE_KNOWLEDGE
];

export const DETECTION_KNOWLEDGE = ALL_KNOWLEDGE_RULES.map((rule) => ({
  id: rule.id,
  sourceKind: rule.sourceKind || "network",
  sourceKindLabel: rule.sourceKindLabel || "HTTPから判別",
  group: rule.group,
  groupLabel: rule.groupLabel,
  platform: rule.platform,
  role: rule.role,
  roleLabel: rule.roleLabel,
  title: rule.title,
  timelineName: rule.timelineName,
  category: rule.category,
  confidence: rule.confidence,
  confidenceLabel: rule.confidenceLabel,
  purpose: rule.purpose,
  idSource: rule.idSource,
  eventSource: rule.eventSource,
  limitations: rule.limitations,
  codePlacementScope: rule.codePlacementScope || "",
  codePlacementModes: rule.codePlacementModes || [],
  codePlacementCaution: rule.codePlacementCaution || "",
  relatedRuleId: rule.relatedRuleId || "",
  conditions: [
    ...(rule.when?.all || []),
    ...(rule.when?.any || [])
  ].map((condition) => condition.description)
}));

export function matchPageCommandRule(queueName, payload) {
  if ((queueName === "fbq.queue" || queueName === "fbq") &&
      (!Array.isArray(payload) || typeof payload[0] !== "string")) return null;
  const parts = {
    queueName,
    payload
  };
  const rule = PAGE_COMMAND_RULES.find((candidate) =>
    ruleMatches(parts, candidate)
  );
  if (!rule) {
    return null;
  }
  const derived = rule.derive?.(parts) || {};
  return {
    platform: rule.platform,
    category: rule.category,
    eventName: rule.timelineName,
    accountScope: rule.accountScope || "destination",
    accountScopeLabel: rule.accountScopeLabel || "送信先ID別",
    ...derived,
    detection: detectionContext(rule.id, parts)
  };
}

export function matchDetectionRule(parts) {
  const rule = DETECTION_RULES.find((candidate) =>
    ruleMatches(parts, candidate)
  );
  if (!rule) {
    return null;
  }
  const derived = rule.derive?.(parts) || {};
  return {
    platform: rule.platform,
    category: rule.category,
    eventName: rule.timelineName,
    ...derived,
    detection: detectionContext(rule.id, parts)
  };
}

export function detectionContext(ruleId, parts, overrides = {}) {
  const rule = ALL_KNOWLEDGE_RULES.find((candidate) =>
    candidate.id === ruleId
  );
  if (!rule) {
    return null;
  }
  return {
    ruleId: rule.id,
    sourceKind: rule.sourceKind || "network",
    sourceKindLabel: rule.sourceKindLabel || "HTTPから判別",
    role: rule.role,
    roleLabel: rule.roleLabel,
    confidence: rule.confidence,
    confidenceLabel: rule.confidenceLabel,
    evidence: parts ? detectionEvidence(parts, rule) : [],
    ...overrides
  };
}
