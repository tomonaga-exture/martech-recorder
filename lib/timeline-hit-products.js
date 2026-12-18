import { inspectJsonBody } from "./utils.js";

// A JSON string inside a form field has not passed the request body's
// duplicate-key and number-precision checks. Never use a lossy parse.
export function wireData(value) {
  if (typeof value !== "string") return value;
  const parsed = inspectJsonBody(value);
  return parsed?.incomplete ? null : parsed?.body;
}

// Product data can disprove a candidate, never select one of several sends.
// Inspect the ordered list, including blank positions in Yahoo's CSV columns.
export function productField(family, name, wire, key) {
  if (family === "line_yahoo_tag" || (family === "yahoo_display_legacy" && name === "retargeting")) {
    return wire ? ["item", "cat", "price", "quantity"].includes(key) :
      key === (family === "line_yahoo_tag" ? "items" : "yahoo_retargeting_items");
  }
  if (family === "google") return key === "items" || (wire && /^pr\d+$/.test(key));
  return (family === "meta" || family === "tiktok") && ["content_ids", "content_id", "contents"].includes(key);
}

// Normalize decimal zeros without rounding long IDs or amounts via Number().
export function amount(value) {
  if (typeof value === "number" && (!Number.isFinite(value) ||
      (Number.isInteger(value) && !Number.isSafeInteger(value)))) return null;
  if (typeof value !== "string" && typeof value !== "number") return null;
  const match = /^(-?)(\d+)(?:\.(\d+))?$/.exec(String(value));
  if (!match) return null;
  const decimal = (match[3] || "").replace(/0+$/, "");
  return match[1] + match[2].replace(/^0+(?=\d)/, "") + (decimal ? "." + decimal : "");
}

function yahooRows(fields) {
  const rows = [];
  for (const [field, value] of fields) {
    if (typeof value !== "string") return null;
    const list = value.split(",");
    if (rows.length && list.length !== rows.length) return null;
    list.forEach((v, index) => { (rows[index] ??= {})[field] = v; });
  }
  return rows;
}

// gtag escapes a literal '~' as '~~'. Reject duplicate fields, gaps and
// repeated prN keys instead of picking one item or trusting its first ID.
function googleRows(fields) {
  const rows = [];
  for (let index = 1; index <= fields.size; index++) {
    const value = fields.get("pr" + index);
    if (typeof value !== "string" || value.includes("\0")) return null;
    const row = Object.create(null);
    for (const token of value.replaceAll("~~", "\0").split("~")) {
      const key = token.slice(0, 2);
      if (key.length !== 2 || Object.hasOwn(row, key)) return null;
      row[key] = token.slice(2).replaceAll("\0", "~");
    }
    rows.push(row);
  }
  return rows;
}

function productRows(family, wire, fields) {
  if (wire && family === "google") return googleRows(fields);
  if (wire && (family === "line_yahoo_tag" || family === "yahoo_display_legacy")) return yahooRows(fields);
  // More than one representation (e.g. content_ids and contents) is
  // ambiguous. Do not allow one to hide a conflict in the other.
  if (fields.size !== 1) return null;
  const [[key, value]] = fields;
  if (key === "content_id") return [{ content_id: value }];
  const rows = wire ? wireData(value) : value;
  if (!Array.isArray(rows)) return null;
  return key === "content_ids" ? rows.map(content_id => ({ content_id })) : rows;
}

// Captured gtag item fields: [prN token, ...legacy command aliases].
// Generate both schemas together so that their comparison order cannot drift.
const googleItems = {
  item_id: ["id", "id"], item_name: ["nm", "name"], item_brand: ["br", "brand"],
  item_category: ["ca"], item_category2: ["c2"], item_category3: ["c3"],
  item_category4: ["c4"], item_category5: ["c5"], item_variant: ["va", "variant"],
  price: ["pr"], quantity: ["qt"], coupon: ["cp"], item_list_name: ["ln", "list_name", "list"],
  index: ["lp", "list_position", "position"], item_list_id: ["li"], discount: ["ds"],
  affiliation: ["af"], promotion_id: ["pi"], promotion_name: ["pn"],
  creative_name: ["cn", "creative"], creative_slot: ["cs"], location_id: ["lo"]
};
const googleSchema = wire => Object.fromEntries(Object.entries(googleItems).map(([field, [token, ...aliases]]) =>
  [field === "item_id" ? "id" : field, wire ? [token] : [field, ...aliases]]));
const googleCommand = googleSchema(false), googleWire = googleSchema(true);

// Do not interpret another provider's field name as this tag's product ID.
function itemKeys(family, wire) {
  if (family === "google") return wire ? googleWire : googleCommand;
  if (family === "meta" || family === "tiktok") {
    return { id: ["id", "content_id"], type: ["content_type"], name: ["content_name"], category: ["content_category"],
      price: ["price", "item_price"], quantity: ["quantity"] };
  }
  const legacy = family === "yahoo_display_legacy";
  return { id: [wire ? "item" : legacy ? "item_id" : "itemId"],
    category: [wire ? "cat" : legacy ? "category_id" : "categoryId"], price: ["price"], quantity: ["quantity"] };
}

// Empty evidence is distinct from malformed evidence (null). Compare IDs
// as strings so leading zeros survive; never flatten rows with delimiters.
export function productEvidence(family, wire, fields) {
  if (!fields.size) return "";
  const rows = productRows(family, wire, fields);
  if (!rows) return null;
  const items = [];
  const schema = Object.entries(itemKeys(family, wire));
  const yahoo = family === "line_yahoo_tag" || family === "yahoo_display_legacy";
  for (const row of rows) {
    if (!row || typeof row !== "object" || Array.isArray(row)) return null;
    const item = {};
    for (const [field, keys] of schema) {
      for (const key of keys) {
        if (!Object.hasOwn(row, key) || row[key] === "") continue;
        if (Object.hasOwn(item, field)) return null;
        const value = row[key];
        if (field === "price" || field === "quantity" || field === "discount") {
          item[field] = amount(value);
          if (item[field] === null) return null;
        } else {
          if (!Number.isSafeInteger(value) && (typeof value !== "string" || !value.trim() ||
              /^\[|[\x00-\x1f]/.test(value) || (yahoo && value.includes(",")))) return null;
          item[field] = String(value);
        }
      }
    }
    if (!item.id && !(yahoo && item.category)) {
      // A blank legacy retargeting template sends empty item/cat/price/quantity.
      if (family === "yahoo_display_legacy" && rows.length === 1 &&
          Object.values(row).every(value => value === "")) return "";
      return null;
    }
    items.push(item);
  }
  return items.length ? JSON.stringify(items) : "";
}
