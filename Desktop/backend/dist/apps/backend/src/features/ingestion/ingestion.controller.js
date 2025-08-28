"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.postRawAlert = postRawAlert;
exports.getRawUploadUrl = getRawUploadUrl;
const ingestion_repo_1 = require("./ingestion.repo");
const minio_1 = require("../../libs/minio");
const webhook_1 = require("../../libs/webhook");
const insert_raw_1 = require("../../libs/clickhouse/insert_raw");
const normalization_service_1 = require("../normalization/normalization.service");
let isRunningNormalizationAll = false;
async function postRawAlert(req, res) {
    const alert = req.body;
    // if (!alert || !alert.id) {
    //   return res.status(400).json({ error: 'missing id' });
    // }
    // Insert into ClickHouse raw table and obtain canonical alpha_id (may generate one)
    let alphaId;
    try {
        alphaId = await (0, insert_raw_1.insertAlertsRaw)(alert);
        // attach alpha_id to alert so subsequent flows use canonical id
        if (!alert.alpha_id)
            alert.alpha_id = alphaId;
    }
    catch (err) {
        console.error('insertAlertsRaw failed', err?.message || err);
        // continue: we'll still save raw locally and mark as failed for retries
    }
    const rec = await ingestion_repo_1.ingestionRepo.saveRaw(alert);
    // Quick guard: ensure saveRaw returned a record
    if (!rec) {
        return res.status(500).json({ ok: false, error: 'failed to save raw alert' });
    }
    // Kick off normalization for this record and for any other ingested alerts.
    // This runs in background and is best-effort (does not block the HTTP response).
    if (!isRunningNormalizationAll) {
        isRunningNormalizationAll = true;
        (async () => {
            try {
                try {
                    await normalization_service_1.normalizationService.normalize(rec.id, rec.payload);
                }
                catch (e) {
                    console.error('failed to normalize current record', rec.id, e);
                }
                // Normalize all alerts that have been ingested (best-effort backlog processing)
                for (const v of ingestion_repo_1.ingestionRepo._store.values()) {
                    try {
                        await normalization_service_1.normalizationService.normalize(v.id, v.payload);
                    }
                    catch (e) {
                        console.error('normalize failed for', v.id, e);
                    }
                }
            }
            finally {
                isRunningNormalizationAll = false;
            }
        })().catch((e) => console.error('background normalization failed', e));
    }
    // Do not perform an immediate EDR/OCSF insert here to avoid duplicate rows.
    // The normalization service/worker will perform the canonical insert into
    // `soc.edr_alerts_ocsf_v6` once normalization completes.
    // Best-effort: notify outbound webhook of raw ingestion (do not block response).
    try {
        await (0, webhook_1.sendRawWebhook)(alert);
    }
    catch (e) { /* swallow */ }
    // Respond with the saved record and canonical alpha_id so callers can continue.
    return res.status(201).json({ ok: true, id: alert.id, alpha_id: alert.alpha_id || alphaId, rec });
}
async function getRawUploadUrl(req, res) {
    const key = `raw/${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const url = await (0, minio_1.getPresignedUrl)(key);
    res.json({ url, key });
}
//# sourceMappingURL=ingestion.controller.js.map