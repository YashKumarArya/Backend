import { setInterval } from 'timers';
import { ingestionRepo } from '../features/ingestion/ingestion.repo';
import { normalizationRepo } from '../features/normalization/normalization.repo';
import { normalizeHybrid } from '../common/normalizer.hybrid';
import { normalizeMapInsertV6 } from '../pipeline/normalizeMapInsert';
import * as chCfg from '../libs/clickhouse';

// Kafka consumer worker for normalization (stub)
export async function startNormalizeWorker() {
  const useV6 = process.env.NORMALIZE_V6 === '1';
  const cfg: any = (chCfg as any).default || chCfg;
  if (useV6) {
    console.log('Starting normalize worker (mode=v6) → table=soc.edr_alerts_ocsf_v6 @', cfg?.url || '(unset)');
  } else {
    console.log('Starting normalize worker (mode=legacy)');
  }

  async function poll() {
    try {
  const items = await ingestionRepo.listUnprocessed();
      for (const it of items) {
        try {
          if (useV6) {
            // Normalize + map + insert into ClickHouse v6
            await normalizeMapInsertV6(it.payload);
            await normalizationRepo.save(it.id, { status: 'inserted_v6', rows: 1 });
            await ingestionRepo.markProcessed(it.id);
    console.log('[v6] Normalized+Inserted', it.id);
          } else {
            // Legacy in-memory normalization using hybrid mapper
            const normalized = normalizeHybrid(it.payload, { logUnmappedFields: false });
            await normalizationRepo.save(it.id, normalized);
            await ingestionRepo.markProcessed(it.id);
    console.log('[legacy] Normalized', it.id);
          }
        } catch (err) {
      console.error('normalize error for', it.id, err);
        }
      }
    } catch (err) {
      console.error('normalize poll error', err);
    }
  }

  // poll every 5s
  await poll();
  setInterval(poll, 5_000);
}
