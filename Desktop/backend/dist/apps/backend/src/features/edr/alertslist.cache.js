"use strict";
// Lightweight in-memory cache to show Alerts List immediately after triage
// This is a temporary, best-effort cache and will be replaced by ClickHouse data when available.
Object.defineProperty(exports, "__esModule", { value: true });
exports.addAlertsListItem = addAlertsListItem;
exports.latestAlertsList = latestAlertsList;
const MAX_ITEMS = 200;
let buffer = [];
function dedupeAndTrim() {
    const map = new Map();
    // Keep the latest item for each id
    for (const item of buffer.sort((a, b) => b.ts - a.ts)) {
        if (!map.has(item.id))
            map.set(item.id, item);
    }
    buffer = Array.from(map.values()).sort((a, b) => b.ts - a.ts).slice(0, MAX_ITEMS);
}
function addAlertsListItem(item) {
    const base = { ...item };
    if (base.analyst === undefined || base.analyst === null)
        base.analyst = '—';
    const withTs = { ...base, ts: typeof item.ts === 'number' ? item.ts : Date.now() };
    buffer.unshift(withTs);
    dedupeAndTrim();
}
function latestAlertsList(limit = 50) {
    if (!limit || limit <= 0)
        return [];
    return buffer.slice(0, Math.min(limit, buffer.length));
}
//# sourceMappingURL=alertslist.cache.js.map