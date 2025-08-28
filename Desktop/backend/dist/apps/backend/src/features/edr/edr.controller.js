"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.flatten = flatten;
exports.fetchRowsByAlphaId = fetchRowsByAlphaId;
exports.mapRowToOCSF = mapRowToOCSF;
exports.getOCSF = getOCSF;
exports.getOCSFFlat = getOCSFFlat;
exports.getAlertsSourceList = getAlertsSourceList;
exports.getNoiseStats = getNoiseStats;
exports.getTopMitre = getTopMitre;
exports.getConfusion = getConfusion;
exports.getTimeMetrics = getTimeMetrics;
exports.getTotalAlerts = getTotalAlerts;
exports.getDashboardResults = getDashboardResults;
exports.getResultsStream = getResultsStream;
exports.getAlertsList = getAlertsList;
const database_mapping_1 = require("../../common/database-mapping");
const query_1 = __importDefault(require("../../libs/clickhouse/query"));
const alertslist_cache_1 = require("./alertslist.cache");
function flatten(obj, out = {}, prefix = '') {
    if (obj === null || obj === undefined)
        return out;
    if (typeof obj !== 'object' || obj instanceof Date) {
        out[prefix] = obj;
        return out;
    }
    if (Array.isArray(obj)) {
        obj.forEach((v, i) => {
            const key = prefix ? `${prefix}[${i}]` : `[${i}]`;
            flatten(v, out, key);
        });
        return out;
    }
    Object.entries(obj).forEach(([k, v]) => {
        const key = prefix ? `${prefix}.${k}` : k;
        flatten(v, out, key);
    });
    return out;
}
const DEV_SAMPLE_OCSF = {
    threat: {
        detected_time: '2025-08-21T11:42:05Z',
        id: '2261508184229652674',
        name: 'PUA/WinService',
        confidence: 87,
        classification: 'Security Finding',
        verdict: 'true_positive',
        detection: { type: 'realtime' },
        indicators: ['pua', 'service_install'],
        behavior: { observed: ['persistence_attempt'] }
    },
    process: {
        name: 'svchost.exe',
        cmd: { args: 'svchost.exe -k netsvcs' },
        isFileless: false
    },
    actor: {
        process: { user: { name: 'NT AUTHORITY\\SYSTEM' } },
        user: { name: 'corp\\svc-soc' }
    },
    file: {
        path: 'C:\\Windows\\System32\\svchost.exe',
        size: 1575525,
        extension: 'exe',
        verification: { type: 'sha256RSA' },
        signature: { certificate: { status: 'valid' } },
        hashes: {
            sha1: '356bb3a34e5ef3b3fdb4f1e03e44375befa8a3eb',
            sha256: '9d49eb24851eed0d549b23af2e1912bfb8f3c8fa84c52dd0c41724610abcd123',
            md5: '4bc006c9f27a997212c89955c1f0b8f5'
        },
        analysis: { depth: 3, entropy: 6.72 }
    },
    remediation: { status: 'not_mitigated' },
    incident: { status: 'unresolved' },
    device: {
        os: { type: 'windows' },
        domain: 'CORP',
        hostname: 'WIN-SOC-SRV01',
        ipv4_addresses: ['10.10.10.25'],
        agents: [{ state: 'protect', is_active: true, version: '23.4.1' }],
        network: { status: 'connected' }
    }
};
// List of columns defined in scripts/clickhouse/ddl_edr_ocsf.sql
const TABLE_COLUMNS = [
    'alpha_id', 'raw_object_key', 'source_vendor', 'source_product', 'ingested_at', 'identified_at',
    'originator_process', 'malicious_process_arguments', 'process_user', 'is_fileless',
    'file_path', 'file_size', 'file_extension', 'file_verification_type', 'file_signature_certificate_status',
    'sha1', 'sha256', 'md5', 'file_depth', 'file_entropy',
    'indicators', 'behavioral_indicators', 'confidence_level', 'classification', 'mitigation_status', 'incident_status', 'analyst_verdict', 'threat_id', 'threat_name', 'detection_type',
    'agent_os_type', 'agent_mitigation_mode', 'agent_network_status', 'agent_is_active', 'agent_domain', 'agent_computer_name', 'agent_ipv4', 'agent_version', 'agent_last_logged_in_user_name', 'agent_machine_type', 'version'
];
// Map table columns to OCSF flattened paths
const COLUMN_TO_OCSF_PATH = {
    alpha_id: 'meta.alpha_id',
    raw_object_key: 'meta.raw_object_key',
    source_vendor: 'meta.source_vendor',
    source_product: 'meta.source_product',
    ingested_at: 'meta.ingested_at',
    identified_at: 'meta.identified_at',
    originator_process: 'process.name',
    malicious_process_arguments: 'process.cmd.args',
    process_user: 'actor.process.user.name',
    is_fileless: 'process.isFileless',
    file_path: 'file.path',
    file_size: 'file.size',
    file_extension: 'file.extension',
    file_verification_type: 'file.verification.type',
    file_signature_certificate_status: 'file.signature.certificate.status',
    sha1: 'file.hashes.sha1',
    sha256: 'file.hashes.sha256',
    md5: 'file.hashes.md5',
    file_depth: 'file.analysis.depth',
    file_entropy: 'file.analysis.entropy',
    indicators: 'threat.indicators',
    behavioral_indicators: 'threat.behavior.observed',
    confidence_level: 'threat.confidence',
    classification: 'threat.classification',
    mitigation_status: 'remediation.status',
    incident_status: 'incident.status',
    analyst_verdict: 'threat.verdict',
    threat_id: 'threat.id',
    threat_name: 'threat.name',
    detection_type: 'threat.detection.type',
    agent_os_type: 'device.os.type',
    agent_mitigation_mode: 'device.agents[0].state',
    agent_network_status: 'device.network.status',
    agent_is_active: 'device.agents[0].is_active',
    agent_domain: 'device.domain',
    agent_computer_name: 'device.hostname',
    agent_ipv4: 'device.ipv4_addresses[0]',
    agent_version: 'device.agents[0].version',
    agent_last_logged_in_user_name: 'actor.user.name',
    agent_machine_type: 'device.agent_machine_type'
};
async function fetchRowsByAlphaId(alphaId) {
    const sql = `SELECT * FROM soc.edr_alerts_ocsf_v6 WHERE alpha_id = '${alphaId}' FORMAT JSONEachRow`;
    try {
        const rows = await query_1.default.querySQL(sql);
        if (!rows || rows.length === 0)
            return [];
        return rows;
    }
    catch (err) {
        console.error('ClickHouse query failed:', err && err.message ? err.message : err);
        if (process.env.NODE_ENV !== 'production')
            return [DEV_SAMPLE_OCSF];
        return [];
    }
}
function mapRowToOCSF(row) {
    if (!row)
        return null;
    // Check if this is a v6 row (has new array fields) or legacy row
    const isV6Row = row.device_ipv4_addresses_arr || row.enrichments_json_arr || row.enrichments_arr || row.malware_arr;
    if (isV6Row) {
        // Use the new Python-aligned mapping for v6 rows
        console.log('[OCSF] Using v6 Python-aligned mapping for database row');
        return (0, database_mapping_1.mapDatabaseRowToOCSF)(row);
    }
    // Legacy mapping for backward compatibility
    console.log('[OCSF] Using legacy mapping for database row');
    // Build enrichments from parallel arrays (legacy format)
    const eNames = row.enrichments_data_name || [];
    const eTypes = row.enrichments_data_type || [];
    const eClass = row.enrichments_data_classification || [];
    const eConf = row.enrichments_data_confidence || [];
    const eRisk = row.enrichments_data_risk_score || [];
    const eSev = row.enrichments_data_severity || [];
    const eSize = row.enrichments_data_size || [];
    const eRes = row.enrichments_data_resource || [];
    const eMal = row.enrichments_data_malicious || [];
    const eSusp = row.enrichments_data_suspicious || [];
    const ePos = row.enrichments_data_positives || [];
    const eTot = row.enrichments_data_total || [];
    const eScan = row.enrichments_data_scan_time || [];
    const eFirst = row.enrichments_data_first_seen_time || [];
    const sCT = row.enrichments_data_stats_confirmed_timeout || [];
    const sFail = row.enrichments_data_stats_failure || [];
    const sHarm = row.enrichments_data_stats_harmless || [];
    const sMal = row.enrichments_data_stats_malicious || [];
    const sSusp = row.enrichments_data_stats_suspicious || [];
    const sTout = row.enrichments_data_stats_timeout || [];
    const sUnd = row.enrichments_data_stats_undetected || [];
    const sUnsp = row.enrichments_data_stats_unsupported || [];
    const eLen = Math.max(eNames.length, eTypes.length, eClass.length, eConf.length, eRisk.length, eSev.length, eSize.length, eRes.length, eMal.length, eSusp.length, ePos.length, eTot.length, eScan.length, eFirst.length, sCT.length, sFail.length, sHarm.length, sMal.length, sSusp.length, sTout.length, sUnd.length, sUnsp.length);
    const enrichments = [];
    for (let i = 0; i < eLen; i++) {
        const data = {
            name: eNames[i],
            type: eTypes[i],
            classification: eClass[i],
            confidence: eConf[i],
            risk_score: eRisk[i],
            severity: eSev[i],
            size: eSize[i],
            resource: eRes[i],
            malicious: eMal[i],
            suspicious: eSusp[i],
            positives: ePos[i],
            total: eTot[i],
            scan_time: eScan[i],
            first_seen_time: eFirst[i],
            stats: {
                confirmed_timeout: sCT[i],
                failure: sFail[i],
                harmless: sHarm[i],
                malicious: sMal[i],
                suspicious: sSusp[i],
                timeout: sTout[i],
                undetected: sUnd[i],
                unsupported: sUnsp[i]
            }
        };
        // include only if at least one value exists
        if (Object.values(data).some((v) => v !== undefined && v !== null && v !== '')) {
            enrichments.push({ data });
        }
    }
    // Malware reconstruction (aggregate into a single object with arrays)
    const malware = [];
    const mNames = Array.isArray(row.malware_names) ? row.malware_names : [];
    const mCls = Array.isArray(row.malware_classification_ids) ? row.malware_classification_ids : [];
    if (mNames.length || mCls.length) {
        malware.push({ name: mNames, classification_ids: mCls });
    }
    // Device interfaces and groups
    const iface = {
        name: Array.isArray(row.device_interface_names) && row.device_interface_names.length > 0 ? row.device_interface_names[0] : (row.device_interface_names ? String(row.device_interface_names) : undefined),
        ip: Array.isArray(row.device_interface_ips) && row.device_interface_ips.length > 0 ? row.device_interface_ips[0] : (row.device_interface_ips ? String(row.device_interface_ips) : undefined),
        mac: Array.isArray(row.device_interface_macs) && row.device_interface_macs.length > 0 ? row.device_interface_macs[0] : (row.device_interface_macs ? String(row.device_interface_macs) : undefined)
    };
    const gNames = Array.isArray(row.device_group_names) ? row.device_group_names : [];
    const gUids = Array.isArray(row.device_group_uids) ? row.device_group_uids : [];
    const gLen = Math.max(gNames.length, gUids.length);
    const groups = [];
    for (let i = 0; i < gLen; i++)
        groups.push({ name: gNames[i], uid: gUids[i] });
    const ipv4s = Array.isArray(row.device_ipv4_addresses)
        ? row.device_ipv4_addresses.map((x) => String(x))
        : (row.agent_ipv4 ? [String(row.agent_ipv4)] : []);
    const featureName = row.metadata_product_feature_name || '';
    const featureKeys = Array.isArray(row.metadata_product_feature_name_keys) ? row.metadata_product_feature_name_keys : [];
    const featureTitles = Array.isArray(row.metadata_product_feature_name_titles) ? row.metadata_product_feature_name_titles : [];
    const featurePairs = [];
    for (let i = 0; i < Math.max(featureKeys.length, featureTitles.length); i++) {
        if (featureKeys[i] !== undefined || featureTitles[i] !== undefined) {
            featurePairs.push({ key: featureKeys[i], title: featureTitles[i] });
        }
    }
    const ocsf = {
        time: row.event_time || undefined,
        threat: {
            detected_time: row.identified_at || row.ingested_at || undefined,
            id: row.threat_id || row.alert_id || row.event_id || '',
            name: row.threat_name || '',
            confidence: row.confidence_level ?? undefined,
            classification: row.classification || '',
            verdict: row.analyst_verdict || '',
            detection: { type: row.detection_type || undefined },
            indicators: Array.isArray(row.indicators) ? row.indicators : (row.indicators ? [row.indicators] : []),
            behavior: { observed: Array.isArray(row.behavioral_indicators) ? row.behavioral_indicators : (row.behavioral_indicators ? [row.behavioral_indicators] : []) }
        },
        process: {
            name: row.originator_process || '',
            cmd: { args: row.malicious_process_arguments || '' },
            isFileless: !!row.is_fileless
        },
        actor: {
            process: { user: { name: row.process_user || '', domain: row.process_user_domain || undefined } },
            user: { name: row.actor_user_name || '' }
        },
        file: {
            name: row.file_name || undefined,
            uid: row.file_uid || undefined,
            path: row.file_path || '',
            size: row.file_size ?? undefined,
            extension: row.file_extension || '',
            extension_type: row.file_extension_type || undefined,
            verification: { type: row.file_verification_type || '' },
            signature: { certificate: { status: row.file_signature_certificate_status || '', issuer: row.file_signature_certificate_issuer || undefined } },
            hashes: {
                sha1: row.sha1 || '',
                sha256: row.sha256 || '',
                md5: row.md5 || ''
            },
            analysis: { depth: row.file_depth ?? undefined, entropy: row.file_entropy ?? undefined },
            reputation: { score: row.file_reputation_score ?? undefined }
        },
        remediation: {
            status: row.mitigation_status || '',
            uid: row.remediation_uid || undefined,
            desc: row.remediation_desc || undefined,
            result: row.remediation_result || undefined,
            start_time: row.remediation_start_time || undefined,
            end_time: row.remediation_end_time || undefined
        },
        incident: { status: row.incident_status || '', desc: row.incident_desc || undefined },
        device: {
            os: { type: row.agent_os_type || '', name: row.device_os_name || undefined, build: row.device_os_build || undefined },
            type: row.device_type || undefined,
            uuid: row.device_uuid || undefined,
            domain: row.agent_domain || row.device_domain || '',
            hostname: row.agent_computer_name || row.device_hostname || '',
            ipv4_addresses: ipv4s,
            agents: [{ state: row.agent_state || '', is_active: !!row.agent_is_active, version: row.agent_version || '' }],
            network: { status: row.device_network_status || '' },
            interface: iface,
            groups,
            location: { desc: row.device_location_desc || undefined, uid: row.device_location_uid || undefined }
        },
        malware,
        enrichments,
        metadata: {
            product: {
                name: Array.isArray(row.metadata_product_name) ? row.metadata_product_name : (row.metadata_product_name ? [String(row.metadata_product_name)] : []),
                feature: {
                    name: featurePairs.length > 0 ? featurePairs : featureName || undefined,
                    version: row.metadata_product_feature_version || ''
                }
            }
        },
        meta: {
            ingested_at: row.ingested_at,
            identified_at: row.identified_at,
            source_vendor: row.source_vendor,
            source_product: row.source_product,
            raw_object_key: row.raw_object_key,
            alpha_id: row.alpha_id,
            alert_id: row.alert_id
        },
        // also expose scores used in gating
        gnn_score: { false_positive: row.gnn_score_false_positive ?? undefined },
        ml_score: { false_positive: row.ml_score_false_positive ?? undefined },
        rule_base_score: { false_positive: row.rule_base_score_false_positive ?? undefined },
        severity_id: row.severity_id ?? undefined
    };
    function pruneEmpty(obj) {
        if (obj === null || obj === undefined)
            return undefined;
        if (typeof obj !== 'object' || obj instanceof Date)
            return obj;
        if (Array.isArray(obj)) {
            const a = obj.map(pruneEmpty).filter((v) => v !== undefined && !(Array.isArray(v) && v.length === 0));
            return a.length === 0 ? undefined : a;
        }
        const out = {};
        Object.entries(obj).forEach(([k, v]) => {
            const p = pruneEmpty(v);
            if (p !== undefined && !(typeof p === 'string' && p === ''))
                out[k] = p;
        });
        return Object.keys(out).length === 0 ? undefined : out;
    }
    return pruneEmpty(ocsf) || {};
}
async function getOCSF(req, res) {
    const alphaId = req.params.alphaId;
    if (!alphaId)
        return res.status(400).json({ error: 'alphaId required' });
    const rows = await fetchRowsByAlphaId(alphaId);
    if (!rows || rows.length === 0)
        return res.status(404).json({ error: 'OCSF not found' });
    const results = rows.map((r) => mapRowToOCSF(r));
    return res.json({ payload: { ocsf: results }, routes_count: results.length });
}
async function getOCSFFlat(req, res) {
    const alphaId = req.params.alphaId;
    if (!alphaId)
        return res.status(400).json({ error: 'alphaId required' });
    const rows = await fetchRowsByAlphaId(alphaId);
    if (!rows || rows.length === 0)
        return res.status(404).json({ error: 'OCSF not found' });
    const allowedPaths = new Set(Object.values(COLUMN_TO_OCSF_PATH));
    const flatList = rows.map((r) => {
        const ocsf = mapRowToOCSF(r);
        const flat = flatten(ocsf);
        const prefixed = {};
        // include only allowed OCSF paths in the flat response (keep original key format)
        for (const p of allowedPaths) {
            if (flat[p] !== undefined)
                prefixed[p] = flat[p];
        }
        return prefixed;
    });
    return res.json({ payload: { ocsf: flatList }, routes_count: flatList.length });
}
async function getAlertsSourceList(req, res) {
    try {
        const sql = `SELECT threat_id, source_vendor FROM soc.edr_alerts_ocsf_v6 LIMIT 100 FORMAT JSONEachRow`;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        const list = (rows || []).map((r) => ({ alert_id: r.threat_id || '', source: r.source_vendor || '' })).filter((x) => x.alert_id || x.source);
        if (!list || list.length === 0) {
            // Try in-memory cache first
            const cached = (0, alertslist_cache_1.latestAlertsList)(100).map((c) => ({ alert_id: c.id, source: c.source })).filter((x) => x.alert_id && x.source);
            if (cached.length > 0)
                return res.json({ ok: true, data: cached });
            // fallback sample payload
            const sample = [
                { alert_id: 'ALERT-0001', source: 'SentinalOne' },
                { alert_id: 'ALERT-0002', source: 'CrowdStrike' },
                { alert_id: 'ALERT-0003', source: 'Checkpoint' },
                { alert_id: 'ALERT-0004', source: 'PaloAlto' },
                { alert_id: 'ALERT-0005', source: 'Fortinet' },
                { alert_id: 'ALERT-0006', source: 'Proofpoint' },
                { alert_id: 'ALERT-0007', source: 'Azure' },
                { alert_id: 'ALERT-0008', source: 'Okta' },
                { alert_id: 'ALERT-0009', source: 'Aws' },
                { alert_id: 'ALERT-0010', source: 'Gcp' },
                { alert_id: 'ALERT-0011', source: 'SentinalOne' },
                { alert_id: 'ALERT-0012', source: 'CrowdStrike' },
                { alert_id: 'ALERT-0013', source: 'Checkpoint' },
                { alert_id: 'ALERT-0014', source: 'PaloAlto' },
                { alert_id: 'ALERT-0015', source: 'Fortinet' },
                { alert_id: 'ALERT-0016', source: 'Proofpoint' },
                { alert_id: 'ALERT-0017', source: 'Azure' },
                { alert_id: 'ALERT-0018', source: 'Okta' },
                { alert_id: 'ALERT-0019', source: 'Aws' },
                { alert_id: 'ALERT-0020', source: 'Gcp' },
                { alert_id: 'ALERT-0021', source: 'SentinalOne' },
                { alert_id: 'ALERT-0022', source: 'CrowdStrike' },
                { alert_id: 'ALERT-0023', source: 'Checkpoint' },
                { alert_id: 'ALERT-0024', source: 'PaloAlto' }
            ];
            return res.json({ ok: true, data: sample });
        }
        return res.json({ ok: true, data: list });
    }
    catch (err) {
        console.error('failed to query alert sources', err?.message || err);
        // Try cache on error
        try {
            const cached = (0, alertslist_cache_1.latestAlertsList)(100).map((c) => ({ alert_id: c.id, source: c.source })).filter((x) => x.alert_id && x.source);
            if (cached.length > 0)
                return res.status(200).json({ ok: true, data: cached });
        }
        catch { }
        return res.status(500).json({ ok: false, error: String(err?.message || err) });
    }
}
// ===== New Analytics Endpoints =====
// AI HANDLED (tp+fp) VS ESCALATE (escalated-human)
async function getNoiseStats(req, res) {
    try {
        const sql = `
      SELECT
        countIf(
          lowerUTF8(COALESCE(supervisor_verdict,'')) IN ('escalate','escalated-human','escalated','human','needs analyst','needs_analyst')
          OR (
            supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) IN ('escalate','escalated-human','escalated','human')
          )
          OR (supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) LIKE '%escalate%')
        ) AS escalate,
        count() - countIf(
          lowerUTF8(COALESCE(supervisor_verdict,'')) IN ('escalate','escalated-human','escalated','human','needs analyst','needs_analyst')
          OR (
            supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) IN ('escalate','escalated-human','escalated','human')
          )
          OR (supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) LIKE '%escalate%')
        ) AS model_handled
      FROM soc.alert_model_scores_wide
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        if (rows && rows[0]) {
            return res.json({ ok: true, data: { model_handled: Number(rows[0].model_handled) || 0, escalate: Number(rows[0].escalate) || 0 } });
        }
        // fallback dummy
        return res.json({ ok: true, data: { model_handled: 18, escalate: 2 } });
    }
    catch (err) {
        console.error('getNoiseStats failed', err?.message || err);
        return res.json({ ok: true, data: { model_handled: 18, escalate: 2 } });
    }
}
// TOP 3 MITRE TECHNIQUES
async function getTopMitre(req, res) {
    // Basic mapping for common technique IDs to names
    const MITRE_NAMES = {
        T1055: 'Process Injection',
        T1562: 'Impair Defenses',
        T1059: 'Command & Scripting Interpreter',
        T1047: 'Windows Management Instrumentation',
        T1027: 'Obfuscated/Compressed Files and Information',
        T1105: 'Ingress Tool Transfer'
    };
    try {
        const sql = `
      WITH tids AS (
        SELECT arrayJoin(arrayFilter(x -> match(x, 'T[0-9]{4}'), indicators)) AS tid
  FROM soc.edr_alerts_ocsf_v6
      )
      SELECT tid AS mitre_id, count() AS count
      FROM tids
      GROUP BY tid
      ORDER BY count DESC
      LIMIT 3
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        if (rows && rows.length > 0) {
            const data = rows.map((r) => ({ mitre_name: MITRE_NAMES[r.mitre_id] || r.mitre_id, mitre_id: r.mitre_id, count: Number(r.count) || 0 }));
            return res.json({ ok: true, data });
        }
        // fallback dummy
        return res.json({ ok: true, data: [
                { mitre_name: 'Process Injection', mitre_id: 'T1055', count: 41 },
                { mitre_name: 'Impair Defenses', mitre_id: 'T1562', count: 18 },
                { mitre_name: 'Command & Scripting Interpreter', mitre_id: 'T1059', count: 15 }
            ] });
    }
    catch (err) {
        console.error('getTopMitre failed', err?.message || err);
        return res.json({ ok: true, data: [
                { mitre_name: 'Process Injection', mitre_id: 'T1055', count: 41 },
                { mitre_name: 'Impair Defenses', mitre_id: 'T1562', count: 18 },
                { mitre_name: 'Command & Scripting Interpreter', mitre_id: 'T1059', count: 15 }
            ] });
    }
}
// Confusion Matrix (best-effort from stored verdict labels)
async function getConfusion(req, res) {
    try {
        const sql = `
      SELECT
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'true_positive') AS true_positive,
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'false_positive') AS false_positive,
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'true_negative') AS true_negative,
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'false_negative') AS false_negative
      FROM soc.alert_model_scores_wide
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        if (rows && rows[0]) {
            const r = rows[0];
            return res.json({ ok: true, data: {
                    true_positive: Number(r.true_positive) || 0,
                    false_positive: Number(r.false_positive) || 0,
                    true_negative: Number(r.true_negative) || 0,
                    false_negative: Number(r.false_negative) || 0
                } });
        }
        // fallback dummy
        return res.json({ ok: true, data: { true_positive: 12, false_positive: 122, true_negative: 32, false_negative: 40 } });
    }
    catch (err) {
        console.error('getConfusion failed', err?.message || err);
        return res.json({ ok: true, data: { true_positive: 12, false_positive: 122, true_negative: 32, false_negative: 40 } });
    }
}
// Time Metrics
async function getTimeMetrics(req, res) {
    try {
        const sql = `
      SELECT
        toInt32(avg( dateDiff('second', ingested_at, identified_at) )) AS invest_mean_time,
        toInt32(120) AS response_mean_time,
        toInt32(10800) AS time_saved
  FROM soc.edr_alerts_ocsf_v6
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        let invest = (rows && rows[0] && Number(rows[0].invest_mean_time)) || 3600; // seconds
        let responseMean = 120; // seconds
        let timeSaved = 10800; // seconds
        return res.json({ ok: true, data: { invest_mean_time: invest, response_mean_time: responseMean, time_saved: timeSaved } });
    }
    catch (err) {
        console.error('getTimeMetrics failed', err?.message || err);
        return res.json({ ok: true, data: { invest_mean_time: 3600, response_mean_time: 120, time_saved: 10800 } });
    }
}
// Total Alerts Count
async function getTotalAlerts(req, res) {
    try {
        const sql = `
      SELECT count() AS alerts_count
  FROM soc.edr_alerts_ocsf_v6
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        if (rows && rows[0]) {
            return res.json({ ok: true, data: { alerts_count: Number(rows[0].alerts_count) || 0 } });
        }
        return res.json({ ok: true, data: { alerts_count: 200 } });
    }
    catch (err) {
        console.error('getTotalAlerts failed', err?.message || err);
        return res.json({ ok: true, data: { alerts_count: 200 } });
    }
}
// Aggregated Dashboard Results (one call for all widgets)
async function getDashboardResults(req, res) {
    try {
        const sqlNoise = `
      SELECT
        countIf(
          lowerUTF8(COALESCE(supervisor_verdict,'')) IN ('escalate','escalated-human','escalated','human','needs analyst','needs_analyst')
          OR (
            supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) IN ('escalate','escalated-human','escalated','human')
          )
          OR (supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) LIKE '%escalate%')
        ) AS escalate,
        count() - countIf(
          lowerUTF8(COALESCE(supervisor_verdict,'')) IN ('escalate','escalated-human','escalated','human','needs analyst','needs_analyst')
          OR (
            supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) IN ('escalate','escalated-human','escalated','human')
          )
          OR (supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) LIKE '%escalate%')
        ) AS model_handled
      FROM soc.alert_model_scores_wide
      FORMAT JSONEachRow`;
        const sqlMitre = `
      WITH tids AS (
        SELECT arrayJoin(arrayFilter(x -> match(x, 'T[0-9]{4}'), indicators)) AS tid
  FROM soc.edr_alerts_ocsf_v6
      )
      SELECT tid AS mitre_id, count() AS count
      FROM tids
      GROUP BY tid
      ORDER BY count DESC
      LIMIT 3
      FORMAT JSONEachRow`;
        const sqlConf = `
      SELECT
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'true_positive') AS true_positive,
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'false_positive') AS false_positive,
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'true_negative') AS true_negative,
        countIf(lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) = 'false_negative') AS false_negative
      FROM soc.alert_model_scores_wide
      FORMAT JSONEachRow`;
        const sqlTime = `
      SELECT
        toInt32OrNull(avg( dateDiff('second', ingested_at, identified_at) )) AS invest_mean_time,
        toInt32(120) AS response_mean_time,
        toInt32(10800) AS time_saved
  FROM soc.edr_alerts_ocsf_v6
      FORMAT JSONEachRow`;
        const sqlTotal = `SELECT count() AS alerts_count FROM soc.edr_alerts_ocsf_v6 FORMAT JSONEachRow`;
        const sqlAlerts = `
      SELECT
        o.threat_id AS id,
        o.source_vendor AS source,
        o.threat_name AS title,
        o.confidence_level AS confidence,
        o.classification AS classification,
        o.incident_status AS incident_status,
        o.ingested_at AS ingested_at,
        w.summary AS recommendation
  FROM soc.edr_alerts_ocsf_v6 AS o
      LEFT JOIN soc.alert_model_scores_wide AS w ON w.alpha_id = o.alpha_id
      ORDER BY o.ingested_at DESC NULLS LAST
      LIMIT 20
      FORMAT JSONEachRow`;
        const [noiseRows, mitreRows, confRows, timeRows, totalRows, alertsRows] = await Promise.all([
            query_1.default.querySQL(sqlNoise).catch(() => []),
            query_1.default.querySQL(sqlMitre).catch(() => []),
            query_1.default.querySQL(sqlConf).catch(() => []),
            query_1.default.querySQL(sqlTime).catch(() => []),
            query_1.default.querySQL(sqlTotal).catch(() => []),
            query_1.default.querySQL(sqlAlerts).catch(() => [])
        ]);
        const noise = noiseRows && noiseRows[0] ? { model_handled: Number(noiseRows[0].model_handled) || 0, escalate: Number(noiseRows[0].escalate) || 0 } : { model_handled: 18, escalate: 2 };
        const MITRE_NAMES = { T1055: 'Process Injection', T1562: 'Impair Defenses', T1059: 'Command & Scripting Interpreter', T1047: 'Windows Management Instrumentation', T1027: 'Obfuscated/Compressed Files and Information', T1105: 'Ingress Tool Transfer' };
        const mitre = (mitreRows || []).map((r) => ({ mitre_name: MITRE_NAMES[r.mitre_id] || r.mitre_id, mitre_id: r.mitre_id, count: Number(r.count) || 0 }));
        const confusion = confRows && confRows[0] ? {
            true_positive: Number(confRows[0].true_positive) || 0,
            false_positive: Number(confRows[0].false_positive) || 0,
            true_negative: Number(confRows[0].true_negative) || 0,
            false_negative: Number(confRows[0].false_negative) || 0
        } : { true_positive: 12, false_positive: 122, true_negative: 32, false_negative: 40 };
        const timemetrics = timeRows && timeRows[0] ? {
            invest_mean_time: Number(timeRows[0].invest_mean_time) || 3600,
            response_mean_time: Number(timeRows[0].response_mean_time) || 120,
            time_saved: Number(timeRows[0].time_saved) || 10800
        } : { invest_mean_time: 3600, response_mean_time: 120, time_saved: 10800 };
        const totalalerts = totalRows && totalRows[0] ? { alerts_count: Number(totalRows[0].alerts_count) || 0 } : { alerts_count: 200 };
        const alertslist = (alertsRows || []).map((r) => {
            const sev = typeof r.confidence === 'number' ? (r.confidence >= 80 ? 'Critical' : r.confidence >= 60 ? 'High' : r.confidence >= 40 ? 'Medium' : 'Low') : 'Low';
            const status = r.incident_status || 'Active';
            return {
                id: r.id || '',
                source: r.source || '',
                title: r.title || '',
                severity: sev,
                status,
                analyst: '—',
                recommendation: r.recommendation || 'Review related processes and network activity.'
            };
        });
        return res.json({ ok: true, data: { noise, mitre, confusion, timemetrics, totalalerts, alertslist } });
    }
    catch (err) {
        console.error('getDashboardResults failed', err?.message || err);
        return res.json({ ok: true, data: {
                noise: { model_handled: 18, escalate: 2 },
                mitre: [
                    { mitre_name: 'Process Injection', mitre_id: 'T1055', count: 41 },
                    { mitre_name: 'Impair Defenses', mitre_id: 'T1562', count: 18 },
                    { mitre_name: 'Command & Scripting Interpreter', mitre_id: 'T1059', count: 15 }
                ],
                confusion: { true_positive: 12, false_positive: 122, true_negative: 32, false_negative: 40 },
                timemetrics: { invest_mean_time: 3600, response_mean_time: 120, time_saved: 10800 },
                totalalerts: { alerts_count: 200 },
                alertslist: [
                    { id: 'ALT-2024-001', source: 'Network', title: 'Suspicious Network Traffic Detected', severity: 'Critical', status: 'Active', analyst: 'Sarah Chen', recommendation: 'Isolate hosts and inspect outbound traffic patterns.' }
                ]
            } });
    }
}
// Results Stream for pulses: [{ alert_id, result }], where result in ('tp','fp','esc')
async function getResultsStream(req, res) {
    try {
        const sql = `
      SELECT
        alert_id,
        CASE
          WHEN (
            lowerUTF8(COALESCE(supervisor_verdict,'')) IN ('escalate','escalated-human','escalated','human','needs analyst','needs_analyst')
            OR (supervisor_verdict = '' AND lowerUTF8(COALESCE(rule_verdict,'')) LIKE '%escalate%')
            OR lowerUTF8(COALESCE(rule_verdict,'')) IN ('escalate','escalated-human','escalated','human')
          ) THEN 'esc'
          WHEN lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) IN ('true_positive','tp') THEN 'tp'
          WHEN lowerUTF8(COALESCE(supervisor_verdict, rule_verdict, '')) IN ('false_positive','fp','true_negative','tn','benign') THEN 'fp'
          ELSE 'fp'
        END AS result
      FROM soc.alert_model_scores_wide
      WHERE alert_id IS NOT NULL AND alert_id != ''
      ORDER BY ts DESC
      LIMIT 100
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        const data = (rows || []).map((r) => ({ alert_id: String(r.alert_id), result: String(r.result) }));
        if (!data || data.length === 0) {
            // fallback demo data with specific results
            return res.json({ ok: true, data: [
                    { alert_id: 'ALERT-0001', result: 'tp' },
                    { alert_id: 'ALERT-0002', result: 'fp' },
                    { alert_id: 'ALERT-0003', result: 'esc' },
                    { alert_id: 'ALERT-0004', result: 'tp' },
                    { alert_id: 'ALERT-0005', result: 'fp' },
                    { alert_id: 'ALERT-0006', result: 'fp' },
                    { alert_id: 'ALERT-0007', result: 'tp' },
                    { alert_id: 'ALERT-0008', result: 'fp' },
                    { alert_id: 'ALERT-0009', result: 'esc' },
                    { alert_id: 'ALERT-0010', result: 'fp' },
                    { alert_id: 'ALERT-0011', result: 'fp' },
                    { alert_id: 'ALERT-0012', result: 'esc' },
                    { alert_id: 'ALERT-0013', result: 'tp' },
                    { alert_id: 'ALERT-0014', result: 'fp' },
                    { alert_id: 'ALERT-0015', result: 'tp' },
                    { alert_id: 'ALERT-0016', result: 'tp' },
                    { alert_id: 'ALERT-0017', result: 'fp' },
                    { alert_id: 'ALERT-0018', result: 'tp' },
                    { alert_id: 'ALERT-0019', result: 'tp' },
                    { alert_id: 'ALERT-0020', result: 'fp' },
                    { alert_id: 'ALERT-0021', result: 'esc' },
                    { alert_id: 'ALERT-0022', result: 'tp' },
                    { alert_id: 'ALERT-0023', result: 'fp' },
                    { alert_id: 'ALERT-0024', result: 'esc' }
                ] });
        }
        return res.json({ ok: true, data });
    }
    catch (err) {
        console.error('getResultsStream failed', err?.message || err);
        return res.json({ ok: true, data: [
                { alert_id: 'ALERT-0001', result: 'tp' },
                { alert_id: 'ALERT-0002', result: 'fp' },
                { alert_id: 'ALERT-0003', result: 'esc' },
                { alert_id: 'ALERT-0004', result: 'tp' },
                { alert_id: 'ALERT-0005', result: 'fp' },
                { alert_id: 'ALERT-0006', result: 'fp' },
                { alert_id: 'ALERT-0007', result: 'tp' },
                { alert_id: 'ALERT-0008', result: 'fp' },
                { alert_id: 'ALERT-0009', result: 'esc' }
            ] });
    }
}
// Alerts List
async function getAlertsList(req, res) {
    try {
        const sql = `
      SELECT
        o.alpha_id AS alpha_id,
        o.threat_id AS id,
        o.source_vendor AS source_vendor,
        o.source_product AS source_product,
        o.threat_name AS title,
        o.confidence_level AS confidence,
        o.classification AS classification,
        o.incident_status AS incident_status,
        o.ingested_at AS ingested_at,
        w.summary AS recommendation
  FROM soc.edr_alerts_ocsf_v6 AS o
      LEFT JOIN soc.alert_model_scores_wide AS w ON w.alpha_id = o.alpha_id
      ORDER BY o.ingested_at DESC NULLS LAST
      LIMIT 50
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        const data = (rows || []).map((r) => {
            const sev = typeof r.confidence === 'number' ? (r.confidence >= 80 ? 'Critical' : r.confidence >= 60 ? 'High' : r.confidence >= 40 ? 'Medium' : 'Low') : 'Low';
            const status = r.incident_status || 'Active';
            const source = [r.source_vendor, r.source_product].filter(Boolean).join(' / ') || r.source_vendor || r.source_product || '';
            return {
                id: r.id || '',
                alpha_id: r.alpha_id || '',
                source,
                title: r.title || '',
                severity: sev,
                status,
                analyst: '—',
                recommendation: r.recommendation || 'Review related processes and network activity.'
            };
        });
        // if CH empty, fall back to cache
        if (!data || data.length === 0) {
            const cached = (0, alertslist_cache_1.latestAlertsList)(50);
            if (cached.length > 0)
                return res.json({ ok: true, data: cached.map(({ ts, ...rest }) => rest) });
        }
        // fallback if still empty
        if (!data || data.length === 0) {
            return res.json({ ok: true, data: [
                    {
                        id: 'ALT-2024-001',
                        alpha_id: 'ALPHA-001',
                        source: 'Network / IDS',
                        title: 'Suspicious Network Traffic Detected',
                        severity: 'Critical',
                        status: 'Active',
                        analyst: 'Sarah Chen',
                        recommendation: 'Isolate hosts and inspect outbound traffic patterns.'
                    }
                ] });
        }
        return res.json({ ok: true, data });
    }
    catch (err) {
        console.error('getAlertsList failed', err?.message || err);
        // On error, try cache
        try {
            const cached = (0, alertslist_cache_1.latestAlertsList)(50);
            if (cached.length > 0)
                return res.json({ ok: true, data: cached.map(({ ts, ...rest }) => rest) });
        }
        catch { }
        return res.json({ ok: true, data: [
                {
                    id: 'ALT-2024-001',
                    alpha_id: 'ALPHA-001',
                    source: 'Network / IDS',
                    title: 'Suspicious Network Traffic Detected',
                    severity: 'Critical',
                    status: 'Active',
                    analyst: 'Sarah Chen',
                    recommendation: 'Isolate hosts and inspect outbound traffic patterns.'
                }
            ] });
    }
}
//# sourceMappingURL=edr.controller.js.map