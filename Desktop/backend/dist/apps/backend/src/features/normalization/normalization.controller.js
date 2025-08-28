"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.postNormalized = postNormalized;
exports.triggerNormalize = triggerNormalize;
exports.testCoverageV6 = testCoverageV6;
const normalization_service_1 = require("./normalization.service");
const ingestion_repo_1 = require("../ingestion/ingestion.repo");
const insert_edr_1 = require("../../libs/clickhouse/insert_edr");
const webhook_1 = require("../../libs/webhook");
const edr_normalizer_1 = require("../../common/edr-normalizer");
const ocsfToClickhouseMapper_1 = require("../../pipeline/ocsfToClickhouseMapper");
const normalizeMapInsert_1 = require("../../pipeline/normalizeMapInsert");
function mapToEDRPayload(orig, id, providedAlpha) {
    const o = orig || {};
    const alpha = providedAlpha || o.alpha_id || o.alphaId || id;
    const ingested = o.ingested_at || o.ingestedAt || new Date().toISOString();
    return {
        alpha_id: alpha,
        raw_object_key: o.raw_object_key || o.rawObjectKey || o.raw || '',
        source_vendor: o.source_vendor || o.vendor || o.source?.vendor || '',
        source_product: o.source_product || o.product || o.source?.product || '',
        ingested_at: ingested,
        identified_at: o.identified_at || o.identifiedAt || o.threat?.detected_time || undefined,
        originator_process: o.process?.name || o.originator_process || '',
        malicious_process_arguments: o.process?.cmd?.args || o.malicious_process_arguments || '',
        process_user: o.actor?.process?.user?.name || o.process_user || '',
        is_fileless: o.process?.isFileless ?? o.is_fileless ?? 0,
        file_path: o.file?.path || o.file_path || '',
        file_size: o.file?.size || o.file_size || 0,
        file_extension: o.file?.extension || o.file_extension || '',
        file_verification_type: o.file?.verification?.type || o.file_verification_type || '',
        file_signature_certificate_status: o.file?.signature?.certificate?.status || o.file_signature_certificate_status || '',
        sha1: o.file?.hashes?.sha1 || o.sha1 || '',
        sha256: o.file?.hashes?.sha256 || o.sha256 || '',
        md5: o.file?.hashes?.md5 || o.md5 || '',
        indicators: Array.isArray(o.threat?.indicators) ? o.threat.indicators : (o.indicators ? [o.indicators] : []),
        behavioral_indicators: Array.isArray(o.threat?.behavior?.observed) ? o.threat.behavior.observed : (o.behavioral_indicators ? o.behavioral_indicators : []),
        confidence_level: o.threat?.confidence ?? o.confidence_level ?? 0,
        classification: o.threat?.classification || o.classification || '',
        mitigation_status: o.remediation?.status || o.mitigation_status || '',
        incident_status: o.incident?.status || o.incident_status || '',
        analyst_verdict: o.threat?.verdict || o.analyst_verdict || '',
        threat_id: o.threat?.id || o.threat_id || '',
        threat_name: o.threat?.name || o.threat_name || '',
        detection_type: o.threat?.detection?.type || o.detection_type || '',
        agent_os_type: o.device?.os?.type || o.agent_os_type || '',
        agent_mitigation_mode: o.device?.agents?.[0]?.state || o.agent_mitigation_mode || '',
        agent_network_status: o.device?.network?.status || o.agent_network_status || '',
        agent_is_active: o.device?.agents?.[0]?.is_active ?? o.agent_is_active ?? 0,
        agent_domain: o.device?.domain || o.agent_domain || '',
        agent_computer_name: o.device?.hostname || o.agent_computer_name || '',
        agent_ipv4: Array.isArray(o.device?.ipv4_addresses) ? o.device.ipv4_addresses[0] : o.device?.ipv4_addresses || o.agent_ipv4 || '0.0.0.0',
        agent_version: o.device?.agents?.[0]?.version || o.agent_version || '',
        agent_last_logged_in_user_name: o.actor?.user?.name || o.agent_last_logged_in_user_name || '',
        agent_machine_type: o.agentMachineType || o.agent_machine_type || '',
        // if caller supplied numeric version keep it, otherwise derive from ingested_at
        version: typeof o.version === 'number' ? o.version : Math.floor(new Date(ingested).getTime() / 1000)
    };
}
async function postNormalized(req, res) {
    const id = req.params.id;
    const body = req.body;
    if (!id)
        return res.status(400).json({ error: 'missing id' });
    // allow direct POST of normalized payload
    const result = await normalization_service_1.normalizationService.normalize(id, body, req.query.source);
    // If caller provided an alpha_id (in body or query) attempt to persist to EDR table
    const providedAlpha = body?.alpha_id || body?.alphaId || req.query.alpha_id || req.query.alphaId;
    if (providedAlpha) {
        const orig = (body && typeof body === 'object') ? body : (result && result.original ? result.original : result);
        const edrPayload = mapToEDRPayload(orig, id, providedAlpha);
        try {
            await (0, insert_edr_1.insertEDR)(edrPayload);
        }
        catch (e) {
            console.error('insertEDR failed for alpha_id', providedAlpha, e?.message || e);
            // do not fail the normalization API; caller can retry or inspect logs
        }
        // best-effort: notify external system of normalized payload
        try {
            await (0, webhook_1.sendNormalizedWebhook)({ id, alpha_id: providedAlpha, normalized: result });
        }
        catch (e) { /* swallow */ }
    }
    res.json({ ok: true, id, result });
}
async function triggerNormalize(req, res) {
    const id = req.params.id;
    if (!id)
        return res.status(400).json({ error: 'missing id' });
    // get raw from ingestion store and normalize
    const raw = await ingestion_repo_1.ingestionRepo.get(id);
    if (!raw)
        return res.status(404).json({ error: 'raw not found' });
    const result = await normalization_service_1.normalizationService.normalize(id, raw, req.query.source);
    res.status(202).json({ triggered: true, id, result });
}
// POST /api/normalization/coverage/v6
// Body: raw alert JSON
// Returns: how many ClickHouse v6 columns are populated after normalization/mapping
async function testCoverageV6(req, res) {
    try {
        const raw = req.body || {};
        // 1) Normalize to OCSF-like object (use enhanced normalizer path)
        const normalizedItems = (0, edr_normalizer_1.normalizeEDRPayload)(raw);
        const ocsf = normalizedItems[0] || {};
        // 2) Map to CH v6 row (in-memory only; no insert)
        const row = (0, ocsfToClickhouseMapper_1.mapOCSFToClickhouseV6)(ocsf);
        // 3) Compute coverage: count non-empty fields
        const isEmptyVal = (v) => v === undefined || v === null || (typeof v === 'string' && v.trim() === '');
        const isEmptyArr = (v) => Array.isArray(v) && v.length === 0;
        const entries = Object.entries(row);
        const populated = entries.filter(([_, v]) => !(isEmptyVal(v) || isEmptyArr(v))).length;
        const total = entries.length;
        const coverage = total > 0 ? Math.round((populated / total) * 100) : 0;
        // 4) Also return a simple breakdown of populated vs empty keys
        const populated_keys = [];
        const empty_keys = [];
        for (const [k, v] of entries) {
            if (isEmptyVal(v) || isEmptyArr(v))
                empty_keys.push(k);
            else
                populated_keys.push(k);
        }
        // Optional insert trigger: ?insert=1 or body.insert=true
        let insertResult = null;
        const doInsert = String(req.query.insert || '').trim() === '1' || raw.insert === true;
        if (doInsert) {
            try {
                insertResult = await (0, normalizeMapInsert_1.normalizeMapInsertV6)(raw);
            }
            catch (e) {
                insertResult = { ok: false, error: e?.message || String(e) };
            }
        }
        return res.json({
            ok: true,
            totals: { total_fields: total, populated_fields: populated, empty_fields: total - populated, coverage_percent: coverage },
            sample: {
                populated_keys: populated_keys.slice(0, 50),
                empty_keys: empty_keys.slice(0, 50)
            },
            insert: doInsert ? insertResult : undefined
        });
    }
    catch (e) {
        console.error('testCoverageV6 failed:', e?.message || e);
        return res.status(500).json({ ok: false, error: e?.message || String(e) });
    }
}
//# sourceMappingURL=normalization.controller.js.map