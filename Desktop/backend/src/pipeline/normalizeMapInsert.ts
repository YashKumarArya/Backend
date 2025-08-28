import { normalizeEDRPayload } from '../common/edr-normalizer';
// Load .env early (side-effect) so CLICKHOUSE_* envs are available in this module
import '../config';
import { mapOCSFToClickhouseV6 } from './ocsfToClickhouseMapper';
import * as chConfig from '../libs/clickhouse';

async function getFetch() {
	if (typeof fetch !== 'undefined') return (globalThis as any).fetch.bind(globalThis);
		try {
			// @ts-ignore optional dependency
			const nf: any = await import('node-fetch');
			return (nf && (nf.default || nf)) as any;
		} catch {
			throw new Error('fetch is not available in this runtime; provide global fetch or install node-fetch');
		}
}

export async function normalizeMapInsertV6(payload: any) {
	const normalized = normalizeEDRPayload(payload);
	const rows = normalized.map(mapOCSFToClickhouseV6);

	const fetchFn = await getFetch();
	const body = rows.map((r) => JSON.stringify(r)).join('\n');
	const sql = `INSERT INTO soc.edr_alerts_ocsf_v6 FORMAT JSONEachRow\n${body}`;

			const cfg: any = (chConfig as any).default || chConfig;
			const res = await fetchFn(cfg.url, {
		method: 'POST',
		headers: (() => {
			const h: any = { 'Content-Type': 'text/plain' };
							if ((cfg as any).user && (cfg as any).password) {
								const token = Buffer.from(`${(cfg as any).user}:${(cfg as any).password}`).toString('base64');
				h.Authorization = `Basic ${token}`;
			}
			return h;
		})(),
		body: sql,
	});
	if (!res.ok) {
		const text = await res.text();
		throw new Error(`ClickHouse insert v6 failed ${res.status}: ${text}`);
	}
	return { inserted: rows.length };
}

export default { normalizeMapInsertV6 };
