// Only public container identifiers leave the page hook. Treat bridge data as
// untrusted too: never copy a purported URL, stack, tag name or extra field.
export function normalizeGtmCallerIds(value) {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.slice(0, 8).filter(id =>
    typeof id === "string" && id.length <= 36 && /^GTM-[A-Z0-9]{1,32}$/.test(id)
  ))];
}

export function gtmCallerPresentation(event) {
  if (event?.stage !== "page") return null;
  const recovered = event.context?.historical === true;
  const appMeasurement = !recovered && event.source === "appmeasurement";
  const ids = recovered ? [] : normalizeGtmCallerIds(event.context?.gtmCallerIds);
  const adobeEvidence = !recovered && Array.isArray(event.context?.adobeTagsCallerEvidence)
    ? event.context.adobeTagsCallerEvidence.filter(item => item?.kind === "container" || item?.kind === "rule") : [];
  if (ids.length || adobeEvidence.length) {
    const sources = [...ids];
    const input = event.source === "dataLayer" ? "dataLayer.push" : "この入力";
    const evidence = [];
    if (ids.length) {
      const files = ids.map(id => `gtm.js?id=${id}`).join("、");
      evidence.push(`${input}が呼ばれた瞬間の実行履歴に、Google配信の ${files} がありました。`);
    }
    if (adobeEvidence.length) {
      sources.push("Adobe Tags");
      const kinds = [...new Set(adobeEvidence.map(item => item.kind === "container" ? "Tags本体"
        : /^RC[0-9a-f]{32}$/.test(item.componentId || "") ? `外部ルールコード：${item.componentId}` : "外部ルールコード"))];
      evidence.push(`${ids.length ? "同じ実行履歴" : input + "が呼ばれた瞬間の実行履歴"}に、このページのHTTP応答本文で確認したAdobe TagsのJSがありました（${kinds.join("、")}）。`);
    }
    if (ids.length + adobeEvidence.length > 1) evidence.push("複数のファイルが経路に見えています。表示順は呼び出し順を示しません。");
    if (appMeasurement) {
      evidence.push("命令の呼び出し経路です。ライブラリの配信元や、変数を設定したコードとは別です。");
      return { ids, hasCandidate: true, label: sources.join(" / ") + "経由", evidence: evidence.join(" ") };
    }
    evidence.push("途中の関数から呼ぶ場合もあるため、命令を直接書いたファイルまでは特定していません。どのコンテナが入力を受け取ったか、どのタグが発火・送信したかは別の情報です。");
    return {
      ids, hasCandidate: true, label: `入力の呼び出し経路：${sources.join(" / ")}`, evidence: evidence.join(" ")
    };
  }
  if (appMeasurement && event.context?.directPageCaller === "document") {
    return {
      ids, hasCandidate: true, label: "ページ内コード（直書き候補）",
      evidence: "命令を直接呼んだコードのURLがページのURLと一致しました。後から挿入されたコードでも同じ記録になるため、HTMLへの直書きとは断定できません。"
    };
  }
  if (appMeasurement && event.context?.directPageCaller === "same-origin") {
    return {
      ids, hasCandidate: true, label: "同一オリジンのJS",
      evidence: "ページと同じオリジンの別URLから命令が呼ばれました。このJSを読み込んだのがサイト自身かタグ管理ツールかは不明です。"
    };
  }
  return {
    ids, hasCandidate: false, label: "入力の呼び出し経路：不明",
    evidence: recovered ? "既存Queueから後で取得した入力のため、実行当時の呼び出し元は復元できません。"
      : "この記録には、Web GTMまたはAdobe Tagsを呼び出し経路として示せる根拠がありません。ページ直書きとは限りません。"
  };
}
