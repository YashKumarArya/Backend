"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.insertNormalized = insertNormalized;
exports.insertDLQ = insertDLQ;
const index_1 = __importDefault(require("./index"));
const MAX_BATCH = 100;
const DEFAULT_RETRIES = 3;
function sleep(ms) {
    return new Promise((res) => setTimeout(res, ms));
}
async function getFetch() {
    if (typeof fetch !== 'undefined') {
        // use global fetch (Node 18+ or browser)
        return globalThis.fetch.bind(globalThis);
    }
    try {
        // dynamic import so dependency is optional during dev
        // @ts-ignore: optional dependency may not be installed in all environments
        const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
        return (nf && (nf.default || nf));
    }
    catch (err) {
        throw new Error('fetch is not available. Please run on Node 18+ or install node-fetch');
    }
}
async function postSQL(sql, body, retries = DEFAULT_RETRIES) {
    const fetchFn = await getFetch();
    try {
        const headers = { 'Content-Type': 'text/plain' };
        if (index_1.default.user && index_1.default.password) {
            const token = Buffer.from(`${index_1.default.user}:${index_1.default.password}`).toString('base64');
            headers.Authorization = `Basic ${token}`;
        }
        // If a body is provided it contains the row payloads; we must send the SQL followed by the body
        const bodyText = body ? `${sql}\n${body}\n` : `${sql}\n`;
        const res = await fetchFn(index_1.default.url, {
            method: 'POST',
            headers,
            body: bodyText
        });
        if (!res.ok) {
            const txt = await res.text();
            const err = new Error(`ClickHouse error ${res.status}: ${txt}`);
            // simple retry logic for 5xx
            if (res.status >= 500 && retries > 0) {
                await sleep(2 ** (DEFAULT_RETRIES - retries) * 200);
                return postSQL(sql, body, retries - 1);
            }
            throw err;
        }
        return true;
    }
    catch (err) {
        if (retries > 0) {
            await sleep(200 * (DEFAULT_RETRIES - retries + 1));
            return postSQL(sql, body, retries - 1);
        }
        throw err;
    }
}
// Helper: safely get nested properties using path array or dot string
function getPath(obj, path, def = undefined) {
    if (!obj)
        return def;
    const parts = Array.isArray(path) ? path : path.split('.');
    let cur = obj;
    for (const p of parts) {
        if (cur == null)
            return def;
        cur = cur[p];
    }
    return cur === undefined ? def : cur;
}
function normalizeTimestamp(val) {
    if (!val)
        return null;
    const d = new Date(val);
    if (isNaN(d.getTime()))
        return null;
    return d.toISOString();
}
// Coercion helpers to avoid sending JSON nulls to non-Nullable columns
function toStr(v, def = '') { return (v === null || v === undefined) ? def : String(v); }
function toLCStr(v, def = '') { return toStr(v, def); }
function toUInt(v, def = 0) { const n = Number(v); return Number.isFinite(n) && n >= 0 ? Math.floor(n) : def; }
function toInt(v, def = 0) { const n = Number(v); return Number.isFinite(n) ? Math.floor(n) : def; }
function toFloat(v, def = 0) { const n = Number(v); return Number.isFinite(n) ? n : def; }
function toBool01(v, def = 0) {
    if (typeof v === 'boolean')
        return v ? 1 : 0;
    if (v === 1 || v === '1' || v === 'true' || v === 'True')
        return 1;
    if (v === 0 || v === '0' || v === 'false' || v === 'False')
        return 0;
    return def;
}
function toISOorNow(v) { return normalizeTimestamp(v) || new Date().toISOString(); }
function toISOorEmpty(v) { return normalizeTimestamp(v) || new Date(0).toISOString(); }
function arrStr(v) { return Array.isArray(v) ? v.map((x) => toStr(x)).filter((s) => s.length > 0) : (v ? [toStr(v)] : []); }
function arrUInt(v) { return Array.isArray(v) ? v.map((x) => toUInt(x)).filter((n) => Number.isFinite(n)) : []; }
function arrFloat(v) { return Array.isArray(v) ? v.map((x) => toFloat(x)).filter((n) => Number.isFinite(n)) : []; }
async function insertNormalized(rows) {
    if (!rows || rows.length === 0)
        return 0;
    // Rows are already processed by fieldsToClickHouseRow, just need to format for ClickHouse
    const payloads = rows.map((row) => {
        // Ensure all required fields have defaults and proper types
        return {
            // Identity
            alpha_id: String(row.alpha_id || ''),
            alert_id: String(row.alert_id || ''),
            event_id: String(row.event_id || ''),
            threat_id: String(row.threat_id || ''),
            canonical_id: String(row.canonical_id || row.alpha_id || ''),
            raw_object_key: String(row.raw_object_key || ''),
            // Source/Vendor
            source_vendor: String(row.source_vendor || ''),
            source_product: String(row.source_product || ''),
            // Time fields
            ingested_at: row.ingested_at || new Date().toISOString(),
            event_time: row.event_time || new Date().toISOString(),
            identified_at: row.identified_at || new Date().toISOString(),
            // Process/Actor
            originator_process: String(row.originator_process || ''),
            malicious_process_arguments: String(row.malicious_process_arguments || ''),
            process_user: String(row.process_user || ''),
            process_user_domain: String(row.process_user_domain || ''),
            actor_user_name: String(row.actor_user_name || ''),
            is_fileless: row.is_fileless ? 1 : 0,
            // File
            file_name: String(row.file_name || ''),
            file_path: String(row.file_path || ''),
            file_size: Number(row.file_size || 0),
            file_extension: String(row.file_extension || ''),
            file_uid: String(row.file_uid || ''),
            sha1: String(row.sha1 || ''),
            sha256: String(row.sha256 || ''),
            md5: String(row.md5 || ''),
            file_depth: Number(row.file_depth || 0),
            file_entropy: Number(row.file_entropy || 0),
            // File verification
            file_verification_type: String(row.file_verification_type || ''),
            file_signature_certificate_status: String(row.file_signature_certificate_status || ''),
            file_signature_certificate_issuer: String(row.file_signature_certificate_issuer || ''),
            is_valid_certificate: row.is_valid_certificate ? 1 : 0,
            file_reputation_score: Number(row.file_reputation_score || 0),
            // Network
            source_ip: row.source_ip || '0.0.0.0',
            dest_ip: row.dest_ip || '0.0.0.0',
            source_port: Number(row.source_port || 0),
            dest_port: Number(row.dest_port || 0),
            // Device
            device_hostname: String(row.device_hostname || row.agent_computer_name || ''),
            device_domain: String(row.device_domain || ''),
            device_uuid: String(row.device_uuid || ''),
            device_os_type: String(row.device_os_type || row.agent_os_type || ''),
            device_os_name: String(row.device_os_name || ''),
            device_os_build: String(row.device_os_build || ''),
            device_type: String(row.device_type || ''),
            device_ipv4_addresses: Array.isArray(row.device_ipv4_addresses) ?
                row.device_ipv4_addresses.map((ip) => String(ip)).filter(Boolean) : [],
            // Agent
            agent_version: String(row.agent_version || ''),
            agent_is_active: row.agent_is_active ? 1 : 0,
            agent_mitigation_mode: String(row.agent_mitigation_mode || ''),
            agent_network_status: String(row.agent_network_status || ''),
            agent_machine_type: String(row.agent_machine_type || ''),
            // Device grouping/location
            device_group_names: Array.isArray(row.device_group_names) ? row.device_group_names : [],
            device_group_uids: Array.isArray(row.device_group_uids) ? row.device_group_uids : [],
            device_location_desc: String(row.device_location_desc || ''),
            device_location_uid: String(row.device_location_uid || ''),
            device_interface_names: Array.isArray(row.device_interface_names) ? row.device_interface_names : [],
            device_interface_ips: Array.isArray(row.device_interface_ips) ? row.device_interface_ips : [],
            device_interface_macs: Array.isArray(row.device_interface_macs) ? row.device_interface_macs : [],
            // Threat/Detection
            severity_id: Number(row.severity_id || 0),
            severity_name: String(row.severity_name || ''),
            confidence_level: Number(row.confidence_level || 0),
            classification: String(row.classification || ''),
            threat_name: String(row.threat_name || ''),
            detection_type: String(row.detection_type || ''),
            analyst_verdict: String(row.analyst_verdict || ''),
            threat_id_canonical: String(row.threat_id_canonical || row.canonical_id || ''),
            indicators: Array.isArray(row.indicators) ? row.indicators : [],
            behavioral_indicators: Array.isArray(row.behavioral_indicators) ? row.behavioral_indicators : [],
            // Email
            email_from: String(row.email_from || ''),
            email_to: String(row.email_to || ''),
            email_subject: String(row.email_subject || ''),
            // URLs
            url: String(row.url || ''),
            // Incident/Remediation
            incident_status: String(row.incident_status || ''),
            incident_desc: String(row.incident_desc || ''),
            mitigation_status: String(row.mitigation_status || ''),
            remediation_uid: String(row.remediation_uid || ''),
            remediation_desc: String(row.remediation_desc || ''),
            remediation_result: String(row.remediation_result || ''),
            remediation_start_time: row.remediation_start_time || new Date(0).toISOString(),
            remediation_end_time: row.remediation_end_time || new Date(0).toISOString(),
            // ML Scores
            gnn_score_false_positive: Number(row.gnn_score_false_positive || 0),
            ml_score_false_positive: Number(row.ml_score_false_positive || 0),
            rule_base_score_false_positive: Number(row.rule_base_score_false_positive || 0),
            // Malware
            malware_names: Array.isArray(row.malware_names) ? row.malware_names : [],
            malware_classification_ids: Array.isArray(row.malware_classification_ids) ? row.malware_classification_ids : [],
            // Enrichments (use empty arrays for now - can be populated later)
            enrichments_data_name: [],
            enrichments_data_type: [],
            enrichments_data_classification: [],
            enrichments_data_confidence: [],
            enrichments_data_risk_score: [],
            enrichments_data_severity: [],
            enrichments_data_size: [],
            enrichments_data_resource: [],
            enrichments_data_malicious: [],
            enrichments_data_suspicious: [],
            enrichments_data_positives: [],
            enrichments_data_total: [],
            enrichments_data_scan_time: [],
            enrichments_data_first_seen_time: [],
            enrichments_data_stats_confirmed_timeout: [],
            enrichments_data_stats_failure: [],
            enrichments_data_stats_harmless: [],
            enrichments_data_stats_malicious: [],
            enrichments_data_stats_suspicious: [],
            enrichments_data_stats_timeout: [],
            enrichments_data_stats_undetected: [],
            enrichments_data_stats_unsupported: [],
            // Metadata
            metadata_product_feature_name: String(row.metadata_product_feature_name || ''),
            metadata_product_feature_name_keys: Array.isArray(row.metadata_product_feature_name_keys) ? row.metadata_product_feature_name_keys : [],
            metadata_product_feature_name_titles: Array.isArray(row.metadata_product_feature_name_titles) ? row.metadata_product_feature_name_titles : [],
            metadata_product_feature_version: String(row.metadata_product_feature_version || ''),
            metadata_product_name: Array.isArray(row.metadata_product_name) ? row.metadata_product_name : [],
            // Store normalized object as JSON string
            normalized: typeof row.normalized === 'string' ? row.normalized : JSON.stringify(row.normalized || {}),
            // Version for upserts
            version: row.version || Math.floor(Date.now() / 1000)
        };
    });
    // chunk rows
    const chunks = [];
    for (let i = 0; i < payloads.length; i += MAX_BATCH) {
        chunks.push(payloads.slice(i, i + MAX_BATCH));
    }
    for (const chunk of chunks) {
        const sql = `INSERT INTO soc.edr_alerts_ocsf_v6 FORMAT JSONEachRow`;
        const body = chunk.map((r) => JSON.stringify(r)).join('\n');
        await postSQL(sql, body);
    }
    return rows.length;
}
/**
 * Insert rows into the DLQ table. Each row should be an object with keys matching the DLQ DDL.
 * The function will stringify normalized payloads where necessary.
 */
async function insertDLQ(rows, errorMessage) {
    if (!rows || rows.length === 0)
        return 0;
    const payloads = rows.map((r) => {
        const n = r.normalized || {};
        const host_id = getPath(n, ['actor', 'host', 'id'], getPath(r, 'host_id', null));
        return {
            alpha_id: r.alpha_id || null,
            alert_id: r.alert_id || null,
            vendor: r.vendor || null,
            product: r.product || null,
            normalized: typeof r.normalized === 'string' ? r.normalized : JSON.stringify(r.normalized || {}),
            host_id,
            error_message: errorMessage || r.error_message || null,
            attempts: r.attempts ?? 1,
            last_error_at: r.last_error_at ?? new Date().toISOString()
        };
    });
    // chunk and post
    const chunks = [];
    for (let i = 0; i < payloads.length; i += MAX_BATCH) {
        chunks.push(payloads.slice(i, i + MAX_BATCH));
    }
    for (const chunk of chunks) {
        const sql = `INSERT INTO soc.alerts_normalized_dlq FORMAT JSONEachRow`;
        const body = chunk.map((r) => JSON.stringify(r)).join('\n');
        await postSQL(sql, body);
    }
    return rows.length;
}
exports.default = { insertNormalized, insertDLQ };
//# sourceMappingURL=client.js.map