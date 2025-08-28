// Lightweight in-memory cache to show Alerts List immediately after triage
// This is a temporary, best-effort cache and will be replaced by ClickHouse data when available.

export type AlertsListItem = {
  id: string; // alert id
  alpha_id?: string;
  source: string; // vendor or vendor/product
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | string;
  status: string;
  analyst: string;
  recommendation: string;
  ts: number; // milliseconds epoch
};

const MAX_ITEMS = 200;
let buffer: AlertsListItem[] = [];

function dedupeAndTrim() {
  const map = new Map<string, AlertsListItem>();
  // Keep the latest item for each id
  for (const item of buffer.sort((a,b) => b.ts - a.ts)) {
    if (!map.has(item.id)) map.set(item.id, item);
  }
  buffer = Array.from(map.values()).sort((a,b) => b.ts - a.ts).slice(0, MAX_ITEMS);
}

export function addAlertsListItem(item: Omit<AlertsListItem, 'ts'> & Partial<Pick<AlertsListItem, 'ts'>>) {
  const base: any = { ...item };
  if (base.analyst === undefined || base.analyst === null) base.analyst = '—';
  const withTs: AlertsListItem = { ...base, ts: typeof item.ts === 'number' ? item.ts : Date.now() } as AlertsListItem;
  buffer.unshift(withTs);
  dedupeAndTrim();
}

export function latestAlertsList(limit = 50): AlertsListItem[] {
  if (!limit || limit <= 0) return [];
  return buffer.slice(0, Math.min(limit, buffer.length));
}
