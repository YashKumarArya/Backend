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
Object.defineProperty(exports, "__esModule", { value: true });
exports.normalizationService = void 0;
const normalizer_hybrid_1 = require("../../common/normalizer.hybrid");
const database_mapping_1 = require("../../common/database-mapping");
const normalization_repo_1 = require("./normalization.repo");
const normalizeMapInsert_1 = require("../../pipeline/normalizeMapInsert");
const insert_model_scores_1 = require("../../libs/clickhouse/insert_model_scores");
const field_extractor_1 = require("../../common/field-extractor");
// In-process dedupe for triage wide inserts to avoid duplicate rows when
// normalize() is called multiple times for the same alert in quick succession.
const triageDedup = new Set();
// Summary API call counter to prevent loops - tracks calls per alpha_id
const summaryApiCounter = new Map();
// Data aggregation for wide table inserts - collect all data for an alert before inserting
const wideTableDataAggregator = new Map();
// Helper function to aggregate data for wide table insertion
function aggregateWideTableData(alphaId, data) {
    const existing = wideTableDataAggregator.get(alphaId) || {
        alpha_id: alphaId,
        alert_id: data.alert_id || alphaId,
        ts: new Date().toISOString().replace('T', ' ').replace('Z', '')
    };
    // Merge new data with existing
    Object.keys(data).forEach(key => {
        if (data[key] !== undefined && data[key] !== null) {
            existing[key] = data[key];
        }
    });
    wideTableDataAggregator.set(alphaId, existing);
    console.log(`[PIPELINE] Aggregated data for alpha_id ${alphaId}:`, Object.keys(existing));
}
// Helper function to flush aggregated data to ClickHouse
async function flushAggregatedData(alphaId) {
    const data = wideTableDataAggregator.get(alphaId);
    if (data) {
        try {
            await (0, insert_model_scores_1.insertTriageWide)([data]);
            wideTableDataAggregator.delete(alphaId);
            console.log(`[PIPELINE] Successfully flushed aggregated data for alpha_id: ${alphaId}`);
            return true;
        }
        catch (e) {
            console.error(`[PIPELINE] Failed to flush aggregated data for alpha_id ${alphaId}:`, e);
            return false;
        }
    }
    return false;
}
// Helper function to check and increment summary API counter
function canCallSummaryApi(alphaId) {
    const currentCount = summaryApiCounter.get(alphaId) || 0;
    if (currentCount >= 1) {
        console.log(`[PIPELINE] Summary API already called ${currentCount} times for alphaId: ${alphaId}. Skipping to prevent loop.`);
        return false;
    }
    summaryApiCounter.set(alphaId, currentCount + 1);
    console.log(`[PIPELINE] Summary API call count incremented to ${currentCount + 1} for alphaId: ${alphaId}`);
    return true;
}
// Helper function to handle summary response and terminate process
async function handleSummaryResponseAndTerminate(summaryResponse, triagePayload, stepName, normalized) {
    console.log(`[PIPELINE] ${stepName}: SUMMARY Response (TERMINATING AFTER THIS):\n` + JSON.stringify(summaryResponse, null, 2));
    // Aggregate the summary response instead of immediate insertion
    try {
        console.log(`[PIPELINE] ${stepName}: Aggregating summary for alpha_id:`, String(triagePayload.alpha_id || ''));
        // Extract executive summary if available
        let processedSummary = '';
        try {
            if (typeof summaryResponse === 'object' && summaryResponse) {
                const response = summaryResponse;
                if (response.summary?.executive_summary) {
                    processedSummary = response.summary.executive_summary;
                }
                else if (response.executive_summary) {
                    processedSummary = response.executive_summary;
                }
                else {
                    processedSummary = JSON.stringify(summaryResponse);
                }
            }
            else if (typeof summaryResponse === 'string') {
                const match = summaryResponse.match(/"executive_summary":"([^"]+)"/);
                if (match && match[1]) {
                    processedSummary = match[1];
                }
                else {
                    processedSummary = summaryResponse;
                }
            }
        }
        catch (e) {
            console.warn(`[PIPELINE] ${stepName}: Failed to extract executive summary, using raw response`);
            processedSummary = typeof summaryResponse === 'string' ? summaryResponse : JSON.stringify(summaryResponse);
        }
        const summaryData = {
            alpha_id: String(triagePayload.alpha_id || ''),
            alert_id: String(triagePayload.id || ''),
            summary: processedSummary
        };
        aggregateWideTableData(String(triagePayload.alpha_id || ''), summaryData);
        console.log(`[PIPELINE] ${stepName}: Summary data aggregated`);
    }
    catch (e) {
        console.error(`[PIPELINE] ${stepName}: Failed to aggregate summary:`, e);
    }
    console.log(`[PIPELINE] ${stepName}: First summary API call completed - TERMINATING PROCESS to prevent loops`);
    console.log('[PIPELINE] TERMINATION: Process ended successfully after first summary API call');
    // Throw a special termination exception to exit the main function
    const terminationResult = { terminated: true, result: normalized, stepName };
    throw terminationResult;
}
exports.normalizationService = {
    async normalize(id, raw, sourceType, options = {}) {
        // Removed unused buildTriageJson helper to avoid unused local errors
        // If this alert id has already been normalized and saved, skip reprocessing
        // unless caller explicitly requests a forced re-run via options.force.
        const prior = await normalization_repo_1.normalizationRepo.get(id);
        if (prior && !options?.force) {
            // already normalized — return cached normalized object
            console.log('[PIPELINE] Step 1: Alert already normalized, returning cached result');
            return prior.normalized;
        }
        // Save raw alert to ClickHouse alerts_raw (only if not already processed)
        try {
            // Check if raw alert already exists to prevent duplicates
            const chQuery = (await Promise.resolve().then(() => __importStar(require('../../libs/clickhouse/query')))).default;
            const alphaId = raw?.alpha_id || raw?.alphaId || id;
            const existingRaw = await chQuery.querySQL(`SELECT alpha_id FROM soc.alerts_raw WHERE alpha_id = '${alphaId}' LIMIT 1 FORMAT JSONEachRow`);
            if (!existingRaw || existingRaw.length === 0) {
                const { insertAlertsRaw } = await Promise.resolve().then(() => __importStar(require('../../libs/clickhouse/insert_raw')));
                console.log('[PIPELINE] Step 1: Ingest raw → alerts_raw: begin');
                await insertAlertsRaw(raw || { id });
                console.log('[PIPELINE] Step 1: Ingest raw → alerts_raw: ok');
            }
            else {
                console.log('[PIPELINE] Step 1: Raw alert already exists, skipping insert to prevent duplicate');
            }
        }
        catch (e) {
            console.warn('alerts_raw insert failed (non-fatal):', e?.message || e);
        }
        // Legacy normalization for compatibility
        const normalized = (0, normalizer_hybrid_1.normalizeHybrid)(raw, { logUnmappedFields: false }, sourceType);
        console.log('[PIPELINE] Step 2: Normalize → OCSF: ok');
        // Prepare original object for fallbacks
        const orig = raw || normalized.original || {};
        // Generate alpha_id for this alert
        const alphaId = orig?.alpha_id || orig?.alphaId || id;
        // Step 2A: Use Python-aligned EDR normalizer for consistent OCSF mapping
        console.log('[PIPELINE] Step 2A: Python-aligned EDR normalization: begin');
        const pythonNormalizedItems = (0, database_mapping_1.normalizeEDRPayload)(raw);
        const pythonNormalized = pythonNormalizedItems[0] || {};
        console.log('[PIPELINE] Step 2A: Python-aligned normalization → OCSF: ok');
        // Step 2B: Convert to database row format using Python mappings
        const dbRow = (0, database_mapping_1.rawAlertToDatabaseRow)(raw, alphaId, sourceType || 'EDR');
        console.log('[PIPELINE] Step 2B: Database row conversion: ok', {
            canonical_id: dbRow.canonical_id,
            source_vendor: dbRow.source_vendor,
            threat_name: dbRow.threat_name,
            file_name: dbRow.file_name,
            classification: dbRow.classification,
            confidence_level: dbRow.confidence_level
        });
        // Initialize summary API counter for this alphaId (reset on each ingestion)
        summaryApiCounter.set(alphaId, 0);
        console.log('[PIPELINE] Summary API counter initialized for alphaId:', alphaId);
        // Clear any existing deduplication entries for this alert to allow fresh processing
        const keysToRemove = Array.from(triageDedup).filter(key => key.includes(alphaId));
        keysToRemove.forEach(key => triageDedup.delete(key));
        if (keysToRemove.length > 0) {
            console.log('[PIPELINE] Cleared existing deduplication entries for fresh processing:', keysToRemove.length);
        }
        // Clean up old entries from counter map (keep only last 1000 entries to prevent memory leaks)
        if (summaryApiCounter.size > 1000) {
            const entries = Array.from(summaryApiCounter.entries());
            const entriesToDelete = entries.slice(0, entries.length - 1000);
            entriesToDelete.forEach(([key]) => summaryApiCounter.delete(key));
            console.log('[PIPELINE] Cleaned up', entriesToDelete.length, 'old summary counter entries');
        }
        // Extract fields using the new field extractor for better consistency
        const extractedFields = (0, field_extractor_1.extractFields)(raw, normalized, alphaId, { sourceType });
        console.log('[PIPELINE] Step 2: Fields extracted', {
            canonical_id: extractedFields.canonical_id,
            source_vendor: extractedFields.source_vendor,
            threat_name: extractedFields.threat_name,
            sha1: extractedFields.sha1,
            file_reputation_score: extractedFields.file_reputation_score,
            actor_user: extractedFields.actor_user,
            file_name: extractedFields.file_name
        });
        // Execute main pipeline with termination handling
        try {
            // Step 2C: Python-aligned normalization completed - using existing v5 table
            console.log('[PIPELINE] Step 2C: Python-aligned OCSF normalization completed, using v5 table integration');
            // Step 2C: Merge Python-aligned data with legacy extracted fields for comprehensive payload
            console.log('[PIPELINE] Step 2C: Merging Python-aligned data with legacy fields for comprehensive payload');
            // Create comprehensive row by merging both data sources
            const legacyRow = (0, field_extractor_1.fieldsToClickHouseRow)(extractedFields, normalized);
            // Merge strategy: Python-aligned data takes priority, legacy data fills gaps
            const row = {
                // Core identity (Python-aligned priority)
                alpha_id: dbRow.alpha_id || legacyRow.alpha_id || alphaId,
                canonical_id: dbRow.canonical_id || legacyRow.canonical_id,
                version: dbRow.version || legacyRow.version || 1,
                ingested_at: dbRow.ingested_at || legacyRow.ingested_at || new Date().toISOString(),
                source_vendor: dbRow.source_vendor || legacyRow.vendor || extractedFields.source_vendor || 'EDR',
                alert_id: dbRow.alert_id || legacyRow.alert_id || extractedFields.alert_id || id,
                // File fields (Python-aligned priority, legacy fallback)
                file_name: dbRow.file_name || legacyRow.file_name || extractedFields.file_name,
                file_path: dbRow.file_path || legacyRow.file_path || extractedFields.file_path,
                file_size: dbRow.file_size || legacyRow.file_size || extractedFields.file_size || 0,
                sha1: dbRow.file_sha1 || legacyRow.sha1 || extractedFields.sha1,
                sha256: dbRow.file_sha256 || legacyRow.sha256 || extractedFields.sha256,
                md5: dbRow.file_md5 || legacyRow.md5 || extractedFields.md5,
                file_extension: dbRow.file_extension || legacyRow.file_extension || extractedFields.file_extension,
                file_extension_type: dbRow.file_extension_type || legacyRow.file_extension_type || extractedFields.file_extension_type,
                file_reputation_score: dbRow.file_reputation_score || legacyRow.file_reputation_score || extractedFields.file_reputation_score,
                is_valid_certificate: dbRow.is_valid_certificate !== undefined ? dbRow.is_valid_certificate : (legacyRow.is_valid_certificate || 0),
                // Threat fields (Python-aligned priority - these are the most important!)
                threat_name: dbRow.threat_name || legacyRow.threat_name || extractedFields.threat_name,
                threat_id: dbRow.threat_id || legacyRow.threat_id || extractedFields.threat_id,
                classification: dbRow.classification || legacyRow.classification || extractedFields.classification,
                confidence_level: dbRow.confidence_level || legacyRow.confidence_level || extractedFields.confidence_level,
                threat_confidence: dbRow.threat_confidence || legacyRow.confidence_level || 0,
                analyst_verdict: dbRow.analyst_verdict || legacyRow.analyst_verdict || extractedFields.analyst_verdict,
                // Process fields (merged)
                originator_process: dbRow.originator_process || legacyRow.originator_process || extractedFields.process_name,
                is_fileless: dbRow.is_fileless !== undefined ? dbRow.is_fileless : (legacyRow.is_fileless || extractedFields.is_fileless || 0),
                process_is_fileless: dbRow.process_is_fileless !== undefined ? dbRow.process_is_fileless : (legacyRow.is_fileless || extractedFields.is_fileless || 0),
                // Device fields (merged)
                device_hostname: dbRow.device_hostname || legacyRow.device_hostname || extractedFields.device_hostname,
                device_os_type: dbRow.device_os_type || legacyRow.device_os_type || extractedFields.device_os_type,
                device_os_name: dbRow.device_os_name || legacyRow.device_os_name || extractedFields.device_os_name,
                device_os_build: dbRow.device_os_build || legacyRow.device_os_build || extractedFields.device_os_build,
                device_type: dbRow.device_type || legacyRow.device_type || extractedFields.device_type,
                device_domain: dbRow.device_domain || legacyRow.device_domain || extractedFields.device_domain,
                device_uuid: dbRow.device_uuid || legacyRow.device_uuid || extractedFields.device_uuid,
                // User fields (merged)
                actor_process_user_name: dbRow.actor_process_user_name || legacyRow.actor_process_user_name || extractedFields.actor_user,
                actor_user_name: dbRow.actor_user_name || legacyRow.actor_user_name || extractedFields.actor_user,
                // Network fields (legacy data is often more complete here)
                device_network_status: legacyRow.device_network_status || extractedFields.device_network_status,
                device_interface_names: legacyRow.device_interface_names || extractedFields.device_interface_names || [],
                device_interface_ips: legacyRow.device_interface_ips || extractedFields.device_interface_ips || [],
                device_interface_macs: legacyRow.device_interface_macs || extractedFields.device_interface_macs || [],
                device_ipv4_addresses: legacyRow.device_ipv4_addresses || extractedFields.device_ipv4_addresses || [],
                // Location fields (merged)
                device_location_desc: legacyRow.device_location_desc || extractedFields.device_location_desc,
                device_location_uid: legacyRow.device_location_uid || extractedFields.device_location_uid,
                device_group_names: legacyRow.device_group_names || extractedFields.device_group_names || [],
                device_group_uids: legacyRow.device_group_uids || extractedFields.device_group_uids || [],
                // Agent fields (merged)
                agent_state: legacyRow.agent_state || extractedFields.agent_state,
                agent_is_active: legacyRow.agent_is_active !== undefined ? legacyRow.agent_is_active : extractedFields.agent_is_active,
                // Remediation fields (merged)
                remediation_status: dbRow.remediation_status || legacyRow.remediation_status || extractedFields.mitigation_status,
                remediation_desc: dbRow.remediation_desc || legacyRow.remediation_desc || extractedFields.remediation_desc,
                remediation_result: dbRow.remediation_result || legacyRow.remediation_result || extractedFields.remediation_result,
                remediation_start_time: dbRow.remediation_start_time || legacyRow.remediation_start_time || extractedFields.remediation_start_time,
                remediation_end_time: dbRow.remediation_end_time || legacyRow.remediation_end_time || extractedFields.remediation_end_time,
                remediation_uid: dbRow.remediation_uid || legacyRow.remediation_uid || extractedFields.remediation_uid,
                // Incident fields (merged)
                incident_status: dbRow.incident_status || legacyRow.incident_status || extractedFields.incident_status,
                incident_desc: dbRow.incident_desc || legacyRow.incident_desc || extractedFields.incident_status,
                // Time fields (merged)
                event_time: dbRow.event_time || legacyRow.timestamp || extractedFields.event_time || new Date().toISOString(),
                timestamp: dbRow.event_time || legacyRow.timestamp || extractedFields.event_time || new Date().toISOString(),
                // Severity (merged)
                severity_id: dbRow.severity_id || legacyRow.severity_id || extractedFields.severity_id || 0,
                severity_name: legacyRow.severity_name || extractedFields.severity_name || 'Info',
                // Additional legacy fields that might be missing from Python alignment
                source_ip: legacyRow.source_ip || extractedFields.source_ip,
                dest_ip: legacyRow.dest_ip || extractedFields.dest_ip,
                detection_type: legacyRow.detection_type || extractedFields.detection_type,
                email_from: legacyRow.email_from || extractedFields.email_from,
                email_to: legacyRow.email_to || extractedFields.email_to,
                url: legacyRow.url || extractedFields.url,
                // Compatibility fields
                vendor: dbRow.source_vendor || legacyRow.vendor || extractedFields.source_vendor || 'EDR',
                product: legacyRow.product || extractedFields.source_product || 'EDR'
            };
            console.log('[PIPELINE] Step 2C: Comprehensive payload created using Python+Legacy merge', {
                python_aligned_fields: {
                    threat_name: dbRow.threat_name,
                    classification: dbRow.classification,
                    confidence_level: dbRow.confidence_level,
                    analyst_verdict: dbRow.analyst_verdict
                },
                legacy_fields: {
                    device_network_status: legacyRow.device_network_status,
                    device_interface_count: legacyRow.device_interface_names?.length || 0,
                    severity_name: legacyRow.severity_name,
                    additional_fields: Object.keys(legacyRow).length
                },
                final_merged_values: {
                    threat_name: row.threat_name,
                    classification: row.classification,
                    confidence_level: row.confidence_level,
                    analyst_verdict: row.analyst_verdict,
                    file_name: row.file_name,
                    device_hostname: row.device_hostname,
                    network_status: row.device_network_status
                }
            });
            console.log('[PIPELINE] Step 2: Insert OCSF → soc.edr_alerts_ocsf_v6 (v6 orchestrator): begin', { alpha_id: row.alpha_id });
            await (0, normalizeMapInsert_1.normalizeMapInsertV6)(orig);
            console.log('[PIPELINE] Step 2: Insert OCSF → soc.edr_alerts_ocsf_v6: ok');
            // Save normalized only after successful persistence to ClickHouse
            try {
                await normalization_repo_1.normalizationRepo.save(id, normalized);
            }
            catch (e) {
                // non-fatal: log but continue
                console.warn('normalizationRepo.save failed', e);
            }
            // Post triage payload (compact) to configured triage endpoint (best-effort)
            try {
                console.log('[PIPELINE] Step 3: Build triage payload from ClickHouse: begin', { alpha_id: alphaId });
                // Prefer building triage content from ClickHouse-populated OCSF row (nested)
                let nestedForTriage = {};
                let chRowUsed = null;
                try {
                    const chQuery = (await Promise.resolve().then(() => __importStar(require('../../libs/clickhouse/query')))).default;
                    const rows = await chQuery.querySQL(`SELECT * FROM soc.edr_alerts_ocsf_v6 WHERE alpha_id = '${alphaId}' ORDER BY ingested_at DESC NULLS LAST LIMIT 1 FORMAT JSONEachRow`);
                    console.log('[PIPELINE] Step 3: ClickHouse select by alpha_id: rows', rows && rows.length);
                    if (rows && rows[0]) {
                        chRowUsed = rows[0];
                        try {
                            const { mapRowToOCSF } = await Promise.resolve().then(() => __importStar(require('../edr/edr.controller')));
                            const mapped = mapRowToOCSF(chRowUsed);
                            if (mapped && typeof mapped === 'object')
                                nestedForTriage = mapped;
                        }
                        catch { }
                    }
                }
                catch { }
                if (chRowUsed) {
                    console.log('[PIPELINE] Step 3: mapRowToOCSF reconstructed nested OCSF');
                    console.log('[PIPELINE] Step 3: ClickHouse row sample fields:', {
                        agent_computer_name: chRowUsed.agent_computer_name,
                        device_hostname: chRowUsed.device_hostname,
                        threat_name: chRowUsed.threat_name,
                        file_name: chRowUsed.file_name,
                        sha1: chRowUsed.sha1,
                        agent_state: chRowUsed.agent_state,
                        device_network_status: chRowUsed.device_network_status,
                        device_interface_names: chRowUsed.device_interface_names,
                        device_location_desc: chRowUsed.device_location_desc,
                        remediation_desc: chRowUsed.remediation_desc,
                        file_reputation_score: chRowUsed.file_reputation_score
                    });
                }
                // If CH row not available yet, fall back to nested OCSF from the original payload
                if (!chRowUsed) {
                    console.log('[PIPELINE] Step 3: CH row not ready, fallback to normalizeHybrid result');
                    try {
                        nestedForTriage = (0, normalizer_hybrid_1.normalizeHybrid)(orig || {});
                    }
                    catch (e) {
                        nestedForTriage = orig || {};
                    }
                    // If we have extracted fields, use them to populate the ClickHouse-style row
                    // This ensures the triage payload gets the extracted data even when CH query fails
                    if (extractedFields) {
                        chRowUsed = {
                            alpha_id: extractedFields.alpha_id,
                            canonical_id: extractedFields.canonical_id,
                            severity_name: extractedFields.severity_name,
                            device_hostname: extractedFields.device_hostname,
                            agent_computer_name: extractedFields.device_hostname,
                            device_os_type: extractedFields.device_os_type,
                            device_os_name: extractedFields.device_os_name,
                            device_os_build: extractedFields.device_os_build,
                            device_type: extractedFields.device_type,
                            device_ipv4_addresses: extractedFields.device_ipv4_addresses,
                            device_network_status: extractedFields.device_network_status,
                            agent_state: extractedFields.agent_state,
                            agent_is_active: extractedFields.agent_is_active,
                            confidence_level: extractedFields.confidence_level,
                            classification: extractedFields.classification,
                            detection_type: extractedFields.detection_type,
                            analyst_verdict: extractedFields.analyst_verdict,
                            originator_process: extractedFields.process_name,
                            process_user: extractedFields.process_user,
                            file_size: extractedFields.file_size,
                            file_extension: extractedFields.file_extension,
                            file_extension_type: extractedFields.file_extension_type,
                            file_reputation_score: extractedFields.file_reputation_score,
                            source_ip: extractedFields.source_ip,
                            dest_ip: extractedFields.dest_ip,
                            incident_status: extractedFields.incident_status,
                            mitigation_status: extractedFields.mitigation_status,
                            email_from: extractedFields.email_from,
                            email_to: extractedFields.email_to,
                            url: extractedFields.url,
                            device_interface_names: extractedFields.device_interface_names,
                            device_interface_ips: extractedFields.device_interface_ips,
                            device_interface_macs: extractedFields.device_interface_macs,
                            device_location_uid: extractedFields.device_location_uid,
                            device_location_desc: extractedFields.device_location_desc,
                            device_group_names: extractedFields.device_group_names,
                            device_group_uids: extractedFields.device_group_uids,
                            remediation_uid: extractedFields.remediation_uid,
                            remediation_desc: extractedFields.remediation_desc,
                            remediation_result: extractedFields.remediation_result,
                            remediation_start_time: extractedFields.remediation_start_time,
                            remediation_end_time: extractedFields.remediation_end_time,
                            threat_name: extractedFields.threat_name,
                            file_name: extractedFields.file_name,
                            sha1: extractedFields.sha1,
                            sha256: extractedFields.sha256,
                            md5: extractedFields.md5,
                            source_vendor: extractedFields.source_vendor,
                            source_product: extractedFields.source_product
                        };
                        // Now regenerate the OCSF structure using our extracted data
                        try {
                            const { mapRowToOCSF } = await Promise.resolve().then(() => __importStar(require('../edr/edr.controller')));
                            const mapped = mapRowToOCSF(chRowUsed);
                            if (mapped && typeof mapped === 'object') {
                                nestedForTriage = mapped;
                                console.log('[PIPELINE] Step 3: Used extracted fields to create OCSF structure');
                            }
                        }
                        catch (e) {
                            console.log('[PIPELINE] Step 3: Failed to map extracted fields to OCSF:', e);
                        }
                    }
                }
                // Derive scalar snake_case fields by flattening nested OCSF internally
                let snakeScalars = {};
                try {
                    const normMod = await Promise.resolve().then(() => __importStar(require('../../common/normalizer.hybrid')));
                    const flattenFn = normMod.flatten;
                    const flat = flattenFn ? flattenFn(nestedForTriage || {}) : {};
                    const fm = await Promise.resolve().then(() => __importStar(require('../../libs/flatten_mapper')));
                    const mapFlatToSnake = fm.mapFlatToSnake;
                    snakeScalars = mapFlatToSnake ? mapFlatToSnake(flat) : {};
                }
                catch {
                    snakeScalars = {};
                }
                const triagePayload = {
                    id: String((chRowUsed && (chRowUsed.threat_id || chRowUsed.alert_id))
                        || nestedForTriage?.threat?.id
                        || orig?.threat_id
                        || orig?.alert_id
                        || orig?.id
                        || row?.alert_id
                        || id
                        || ''),
                    alpha_id: row.alpha_id,
                    // attach the nested OCSF object as the file content (ML expects OCSF JSON)
                    triage_file_content: nestedForTriage,
                    triage_file_name: (orig && (orig['file.name'] || (orig.file && orig.file.name))) || `${row.alpha_id}.json`,
                    triage_file_content_type: 'application/json',
                    // Enhanced v5 schema fields for triage
                    canonical_id: row.canonical_id || (chRowUsed && chRowUsed.canonical_id) || '',
                    severity_name: row.severity_name || (chRowUsed && chRowUsed.severity_name) || '',
                    device_hostname: (chRowUsed && chRowUsed.device_hostname) || '',
                    device_os_type: (chRowUsed && chRowUsed.device_os_type) || '',
                    device_os_name: (chRowUsed && chRowUsed.device_os_name) || '',
                    device_os_build: (chRowUsed && chRowUsed.device_os_build) || '',
                    device_type: (chRowUsed && chRowUsed.device_type) || '',
                    device_ipv4_addresses: (chRowUsed && chRowUsed.device_ipv4_addresses) || [],
                    device_network_status: (chRowUsed && chRowUsed.device_network_status) || '',
                    agent_state: (chRowUsed && chRowUsed.agent_state) || '',
                    agent_is_active: (chRowUsed && chRowUsed.agent_is_active) || false,
                    confidence_level: (chRowUsed && chRowUsed.confidence_level) || 0,
                    classification: (chRowUsed && chRowUsed.classification) || '',
                    detection_type: (chRowUsed && chRowUsed.detection_type) || '',
                    analyst_verdict: (chRowUsed && chRowUsed.analyst_verdict) || '',
                    originator_process: (chRowUsed && chRowUsed.originator_process) || '',
                    process_user: (chRowUsed && chRowUsed.process_user) || '',
                    file_size: (chRowUsed && chRowUsed.file_size) || 0,
                    file_extension: (chRowUsed && chRowUsed.file_extension) || '',
                    file_extension_type: (chRowUsed && chRowUsed.file_extension_type) || '',
                    file_reputation_score: (chRowUsed && chRowUsed.file_reputation_score) || '',
                    source_ip: (chRowUsed && chRowUsed.source_ip) || '',
                    dest_ip: (chRowUsed && chRowUsed.dest_ip) || '',
                    incident_status: (chRowUsed && chRowUsed.incident_status) || '',
                    mitigation_status: (chRowUsed && chRowUsed.mitigation_status) || '',
                    email_from: (chRowUsed && chRowUsed.email_from) || '',
                    email_to: (chRowUsed && chRowUsed.email_to) || '',
                    url: (chRowUsed && chRowUsed.url) || '',
                    // Device interface/location/groups
                    device_interface_names: (chRowUsed && chRowUsed.device_interface_names) || [],
                    device_interface_ips: (chRowUsed && chRowUsed.device_interface_ips) || [],
                    device_interface_macs: (chRowUsed && chRowUsed.device_interface_macs) || [],
                    device_location_uid: (chRowUsed && chRowUsed.device_location_uid) || '',
                    device_location_desc: (chRowUsed && chRowUsed.device_location_desc) || '',
                    device_group_names: (chRowUsed && chRowUsed.device_group_names) || [],
                    device_group_uids: (chRowUsed && chRowUsed.device_group_uids) || '',
                    // Remediation details
                    remediation_uid: (chRowUsed && chRowUsed.remediation_uid) || '',
                    remediation_desc: (chRowUsed && chRowUsed.remediation_desc) || '',
                    remediation_result: (chRowUsed && chRowUsed.remediation_result) || '',
                    remediation_start_time: (chRowUsed && chRowUsed.remediation_start_time) || '',
                    remediation_end_time: (chRowUsed && chRowUsed.remediation_end_time) || '',
                    // Legacy fields (kept for backward compatibility)
                    file: {
                        name: snakeScalars['file_name'] ?? nestedForTriage?.file?.name ?? row.file_name ?? null,
                        path: snakeScalars['file_path'] ?? nestedForTriage?.file?.path ?? orig?.file_path ?? null,
                        hashes: { sha256: snakeScalars['sha256'] ?? nestedForTriage?.file?.hashes?.sha256 ?? orig?.sha256 ?? null, sha1: snakeScalars['sha1'] ?? nestedForTriage?.file?.hashes?.sha1 ?? orig?.sha1 ?? null }
                    },
                    file_name: snakeScalars['file_name'] ?? nestedForTriage?.file?.name ?? row.file_name ?? null,
                    sha256: snakeScalars['sha256'] ?? nestedForTriage?.file?.hashes?.sha256 ?? orig?.sha256 ?? null,
                    sha1: snakeScalars['sha1'] ?? nestedForTriage?.file?.hashes?.sha1 ?? orig?.sha1 ?? null,
                    file_path: snakeScalars['file_path'] ?? nestedForTriage?.file?.path ?? orig?.file_path ?? null,
                    severity_id: snakeScalars['severity_id'] ?? nestedForTriage?.severity_id ?? orig?.severity_id ?? null,
                    threat_name: snakeScalars['threat_name'] ?? nestedForTriage?.threat?.name ?? orig?.threat_name ?? null,
                    source_vendor: (snakeScalars['source_vendor'] ?? (chRowUsed && chRowUsed.source_vendor) ?? row.vendor) ?? null,
                    source_product: (snakeScalars['source_product'] ?? (chRowUsed && chRowUsed.source_product) ?? row.product) ?? null,
                    event_time: snakeScalars['event_time'] ?? (chRowUsed && (chRowUsed.identified_at || chRowUsed.ingested_at)) ?? nestedForTriage?.time ?? row.timestamp ?? null,
                    // Include enrichments for downstream triage/UI consumers
                    enrichments: Array.isArray(nestedForTriage?.enrichments) ? nestedForTriage.enrichments : []
                };
                console.log('[PIPELINE] Step 3: Triage payload ready', { id: triagePayload.id, alpha_id: triagePayload.alpha_id, includeScalars: process.env.TRIAGE_INCLUDE_SCALARS === '1' });
                console.log('[PIPELINE] Step 3: Enhanced Triage Payload Fields:\n' + JSON.stringify({
                    enhanced_v5_fields: {
                        canonical_id: triagePayload.canonical_id,
                        severity_name: triagePayload.severity_name,
                        device_hostname: triagePayload.device_hostname,
                        device_os_type: triagePayload.device_os_type,
                        device_os_name: triagePayload.device_os_name,
                        device_os_build: triagePayload.device_os_build,
                        device_type: triagePayload.device_type,
                        device_ipv4_addresses: triagePayload.device_ipv4_addresses,
                        device_network_status: triagePayload.device_network_status,
                        agent_state: triagePayload.agent_state,
                        agent_is_active: triagePayload.agent_is_active,
                        confidence_level: triagePayload.confidence_level,
                        classification: triagePayload.classification,
                        detection_type: triagePayload.detection_type,
                        analyst_verdict: triagePayload.analyst_verdict,
                        file_extension_type: triagePayload.file_extension_type,
                        file_reputation_score: triagePayload.file_reputation_score,
                        device_interface_names: triagePayload.device_interface_names,
                        device_interface_ips: triagePayload.device_interface_ips,
                        device_interface_macs: triagePayload.device_interface_macs,
                        device_location_uid: triagePayload.device_location_uid,
                        device_location_desc: triagePayload.device_location_desc,
                        device_group_names: triagePayload.device_group_names,
                        device_group_uids: triagePayload.device_group_uids,
                        remediation_uid: triagePayload.remediation_uid,
                        remediation_desc: triagePayload.remediation_desc,
                        remediation_result: triagePayload.remediation_result,
                        remediation_start_time: triagePayload.remediation_start_time,
                        remediation_end_time: triagePayload.remediation_end_time
                    },
                    field_counts: {
                        total_enhanced_fields: 30,
                        device_fields: 11,
                        remediation_fields: 5,
                        agent_fields: 2,
                        detection_fields: 4,
                        file_fields: 2,
                        interface_fields: 3,
                        location_fields: 2,
                        group_fields: 2
                    }
                }, null, 2));
                console.log('[PIPELINE] Step 3: OCSF Structure being sent to triage:\n' + JSON.stringify({
                    structure_summary: {
                        threat: {
                            id: nestedForTriage?.threat?.id,
                            name: nestedForTriage?.threat?.name,
                            confidence: nestedForTriage?.threat?.confidence,
                            classification: nestedForTriage?.threat?.classification,
                            verdict: nestedForTriage?.threat?.verdict,
                            indicators_count: Array.isArray(nestedForTriage?.threat?.indicators) ? nestedForTriage.threat.indicators.length : 0
                        },
                        process: {
                            name: nestedForTriage?.process?.name,
                            args: nestedForTriage?.process?.cmd?.args,
                            isFileless: nestedForTriage?.process?.isFileless
                        },
                        file: {
                            name: nestedForTriage?.file?.name,
                            path: nestedForTriage?.file?.path,
                            size: nestedForTriage?.file?.size,
                            extension: nestedForTriage?.file?.extension,
                            hashes: nestedForTriage?.file?.hashes
                        },
                        device: {
                            hostname: nestedForTriage?.device?.hostname,
                            os_type: nestedForTriage?.device?.os?.type,
                            domain: nestedForTriage?.device?.domain,
                            ip_addresses: nestedForTriage?.device?.ipv4_addresses
                        },
                        actor: {
                            user: nestedForTriage?.actor?.user?.name,
                            process_user: nestedForTriage?.actor?.process?.user?.name
                        },
                        enrichments_count: Array.isArray(nestedForTriage?.enrichments) ? nestedForTriage.enrichments.length : 0,
                        malware_count: Array.isArray(nestedForTriage?.malware) ? nestedForTriage.malware.length : 0
                    },
                    total_fields_in_ocsf: Object.keys(nestedForTriage || {}).length
                }, null, 2));
                // Helpers to send create-graph with the same multipart/form-data file as triage (now nested JSON)
                async function buildGraphFormDataFromTriage(triage) {
                    const FormDataPkg = await Promise.resolve().then(() => __importStar(require('form-data')));
                    const FormData = FormDataPkg.default || FormDataPkg;
                    const fd = new FormData();
                    let fileBuffer;
                    const val = triage?.triage_file_content;
                    if (Buffer.isBuffer(val)) {
                        fileBuffer = val;
                    }
                    else if (typeof val === 'string') {
                        fileBuffer = Buffer.from(val);
                    }
                    else if (val && typeof val === 'object') {
                        fileBuffer = Buffer.from(JSON.stringify(val, null, 2));
                    }
                    else {
                        fileBuffer = Buffer.from(JSON.stringify(triage || {}));
                    }
                    let fileNameToUse = String(triage?.triage_file_name || `${String(triage?.alpha_id || id)}.json`);
                    try {
                        if (!fileNameToUse.toLowerCase().endsWith('.json')) {
                            fileNameToUse = fileNameToUse.replace(/\.[^.]+$/, '') + '.json';
                        }
                    }
                    catch { }
                    fd.append('file', fileBuffer, {
                        filename: fileNameToUse,
                        contentType: triage?.triage_file_content_type || 'application/json'
                    });
                    const includeScalars = process.env.TRIAGE_INCLUDE_SCALARS === '1';
                    if (includeScalars) {
                        // Enhanced scalar fields from v5 schema
                        const scalarFields = [
                            'id', 'alpha_id', 'canonical_id', 'file_name', 'sha256', 'sha1', 'file_path',
                            'severity_id', 'severity_name', 'threat_name', 'source_vendor', 'source_product', 'event_time',
                            'device_hostname', 'device_os_type', 'confidence_level', 'classification',
                            'detection_type', 'analyst_verdict', 'originator_process', 'process_user',
                            'file_size', 'file_extension', 'source_ip', 'dest_ip', 'incident_status',
                            'mitigation_status', 'email_from', 'email_to', 'url'
                        ];
                        for (const k of scalarFields) {
                            const v = triage[k];
                            if (v !== undefined && v !== null)
                                fd.append(k, String(v));
                        }
                    }
                    return fd;
                }
                async function submitFormData(url, fd, timeoutMs) {
                    return await new Promise((resolve, reject) => {
                        let timedOut = false;
                        let req = null;
                        const onError = (err) => {
                            if (timedOut)
                                return;
                            console.error(`[PIPELINE] HTTP Error for ${url}:`, err?.message || err);
                            reject(err);
                        };
                        try {
                            const startTime = Date.now();
                            req = fd.submit(url, (err, resp) => {
                                if (err)
                                    return onError(err);
                                const chunks = [];
                                resp.on('data', (c) => chunks.push(c));
                                resp.on('end', async () => {
                                    if (timedOut)
                                        return;
                                    const bodyText = Buffer.concat(chunks).toString('utf8');
                                    const duration = Date.now() - startTime;
                                    console.log(`[PIPELINE] HTTP Response from ${url} (${duration}ms, ${resp.statusCode}):`, bodyText.length > 1000 ? bodyText.substring(0, 1000) + '...[truncated]' : bodyText);
                                    try {
                                        const parsed = JSON.parse(bodyText);
                                        resolve(parsed);
                                    }
                                    catch (e) {
                                        resolve(bodyText);
                                    }
                                });
                            });
                        }
                        catch (e) {
                            onError(e);
                        }
                        if (timeoutMs > 0) {
                            setTimeout(() => {
                                timedOut = true;
                                onError(new Error(`Request timed out after ${timeoutMs}ms`));
                                if (req && req.abort)
                                    req.abort();
                            }, timeoutMs);
                        }
                    });
                }
                // Send create-graph request (best-effort)
                try {
                    const triageFormData = await buildGraphFormDataFromTriage(triagePayload);
                    const triageUrl = process.env.TRIAGE_URL;
                    let triageResp = null;
                    if (triageUrl) {
                        console.log('🚀 [PIPELINE] Step 4: Hitting TRIAGE API:', triageUrl);
                        console.log('[PIPELINE] Step 4: TRIAGE POST', triageUrl);
                        console.log('[PIPELINE] Step 4: TRIAGE Request Payload:\n' + JSON.stringify({
                            id: triagePayload.id,
                            alpha_id: triagePayload.alpha_id,
                            file_name: triagePayload.triage_file_name,
                            content_type: triagePayload.triage_file_content_type,
                            scalar_fields_included: process.env.TRIAGE_INCLUDE_SCALARS === '1',
                            ocsf_structure: {
                                threat: triagePayload.triage_file_content?.threat || null,
                                process: triagePayload.triage_file_content?.process || null,
                                file: triagePayload.triage_file_content?.file || null,
                                device: triagePayload.triage_file_content?.device || null,
                                actor: triagePayload.triage_file_content?.actor || null
                            }
                        }, null, 2));
                        try {
                            triageResp = await submitFormData(triageUrl, triageFormData, Number(process.env.TRIAGE_TIMEOUT_MS || 5000));
                            console.log('🎯 [PIPELINE] Step 4: TRIAGE Response (FULL):');
                            console.log('================================================');
                            console.log(JSON.stringify(triageResp, null, 2));
                            console.log('================================================');
                            console.log('[PIPELINE] Step 4: TRIAGE response summary', {
                                score: triageResp?.prediction?.risk_score ?? triageResp?.score ?? triageResp?.prediction?.confidence,
                                verdict: triageResp?.verdict ?? triageResp?.prediction?.predicted_verdict,
                                raw_response_type: typeof triageResp,
                                has_prediction: !!triageResp?.prediction,
                                prediction_keys: triageResp?.prediction ? Object.keys(triageResp.prediction) : [],
                                top_level_keys: triageResp ? Object.keys(triageResp) : []
                            });
                        }
                        catch (e) {
                            console.error('❌ [PIPELINE] Step 4: TRIAGE Error (RAW):');
                            console.error('=============================================');
                            console.error('Error object:', e);
                            console.error('Error message:', e?.message || 'No message');
                            console.error('Error stack:', e?.stack || 'No stack trace');
                            console.error('Error type:', typeof e);
                            console.error('Error stringified:', JSON.stringify(e, Object.getOwnPropertyNames(e), 2));
                            console.error('=============================================');
                            console.error('[PIPELINE] Step 4: TRIAGE Error:', e);
                        }
                    }
                    else {
                        console.warn('[PIPELINE] Step 4: TRIAGE_URL not configured, skipping triage HTTP post');
                    }
                    // Persist triage to wide table (with deduplication)
                    try {
                        // Compute triageScore safely: treat 0 as a valid score (not null)
                        const rawTriageScore = triageResp ? (triageResp.prediction?.risk_score ?? triageResp.score ?? triageResp.risk_score ?? triageResp.confidence ?? triageResp.prediction?.confidence) : null;
                        const triageScore = (rawTriageScore !== null && rawTriageScore !== undefined && rawTriageScore !== '')
                            ? Number(rawTriageScore)
                            : null;
                        const triageVerdict = String((triageResp && (triageResp.verdict ?? triageResp.prediction?.predicted_verdict)) || '').toLowerCase();
                        console.log('[PIPELINE] Step 4: Persist triage → wide', { triageScore, triageVerdict });
                        // Early risk gating/normalization of verdict (so wide uses normalized verdict)
                        const isHigh = triageScore !== null && triageScore >= 80 && triageScore <= 100;
                        const isLow = triageScore !== null && triageScore >= 0 && triageScore <= 79;
                        const isNullScore = triageScore === null || triageScore === undefined;
                        let normalizedVerdict = triageVerdict;
                        if (!normalizedVerdict || (normalizedVerdict !== 'true_positive' && normalizedVerdict !== 'false_positive')) {
                            if (isNullScore) {
                                normalizedVerdict = 'false_positive';
                            }
                            else {
                                normalizedVerdict = isHigh ? 'true_positive' : 'false_positive';
                            }
                            console.log('[PIPELINE] Step 6: Normalized empty verdict based on score', { originalVerdict: triageVerdict, normalizedVerdict, triageScore });
                        }
                        console.log('[PIPELINE] Step 6: Risk gating', { triageScore, originalVerdict: triageVerdict, normalizedVerdict, isHigh, isLow, isNullScore });
                        // Aggregate triage data using normalized verdict
                        const triageData = {
                            alpha_id: String(triagePayload.alpha_id || ''),
                            alert_id: String(triagePayload.id || ''),
                            rule_confidence: triageScore !== null ? triageScore : null,
                            rule_verdict: normalizedVerdict || '',
                            rule_meta: JSON.stringify(triageResp || {})
                        };
                        console.log('[PIPELINE] Step 4: Aggregating triage data for alpha_id:', String(triagePayload.alpha_id || ''));
                        aggregateWideTableData(String(triagePayload.alpha_id || ''), triageData);
                        // 5) Create-graph with enhanced merged payload (non-blocking)
                        const cgUrl = process.env.CREATE_GRAPH_URL;
                        if (cgUrl) {
                            console.log('🚀 [PIPELINE] Step 5: Hitting CREATE-GRAPH API with enhanced payload:', cgUrl);
                            console.log('[PIPELINE] Step 5: CREATE-GRAPH POST (fire-and-forget)', cgUrl);
                            console.log('[PIPELINE] Step 5: CREATE-GRAPH Enhanced Request Payload:\n' + JSON.stringify({
                                id: triagePayload.id,
                                alpha_id: triagePayload.alpha_id,
                                file_name: triagePayload.triage_file_name,
                                enhanced_ocsf_payload: {
                                    // Core OCSF structure
                                    threat: triagePayload.triage_file_content?.threat || {},
                                    file: triagePayload.triage_file_content?.file || {},
                                    process: triagePayload.triage_file_content?.process || {},
                                    device: triagePayload.triage_file_content?.device || {},
                                    actor: triagePayload.triage_file_content?.actor || {},
                                    remediation: triagePayload.triage_file_content?.remediation || {},
                                    incident: triagePayload.triage_file_content?.incident || {},
                                    // Enhanced fields from both sources
                                    python_aligned_data: {
                                        threat_name: dbRow.threat_name,
                                        classification: dbRow.classification,
                                        confidence_level: dbRow.confidence_level,
                                        analyst_verdict: dbRow.analyst_verdict,
                                        threat_confidence: dbRow.threat_confidence,
                                        file_sha1: dbRow.file_sha1,
                                        file_sha256: dbRow.file_sha256,
                                        file_md5: dbRow.file_md5,
                                        file_reputation_score: dbRow.file_reputation_score,
                                        is_valid_certificate: dbRow.is_valid_certificate,
                                        is_fileless: dbRow.is_fileless,
                                        device_hostname: dbRow.device_hostname,
                                        device_os_type: dbRow.device_os_type,
                                        device_type: dbRow.device_type,
                                        remediation_status: dbRow.remediation_status,
                                        remediation_desc: dbRow.remediation_desc,
                                        incident_status: dbRow.incident_status
                                    },
                                    // Legacy extracted fields for additional context
                                    legacy_extracted_data: {
                                        sha1: extractedFields.sha1,
                                        sha256: extractedFields.sha256,
                                        md5: extractedFields.md5,
                                        actor_user: extractedFields.actor_user,
                                        device_network_status: extractedFields.device_network_status,
                                        device_interface_names: extractedFields.device_interface_names,
                                        device_interface_ips: extractedFields.device_interface_ips,
                                        device_interface_macs: extractedFields.device_interface_macs,
                                        device_location_desc: extractedFields.device_location_desc,
                                        device_location_uid: extractedFields.device_location_uid,
                                        device_group_names: extractedFields.device_group_names,
                                        agent_state: extractedFields.agent_state,
                                        agent_is_active: extractedFields.agent_is_active,
                                        remediation_result: extractedFields.remediation_result,
                                        source_vendor: extractedFields.source_vendor,
                                        source_product: extractedFields.source_product
                                    },
                                    // Triage results
                                    triage_results: {
                                        risk_score: triageResp?.prediction?.risk_score,
                                        predicted_verdict: triageResp?.prediction?.predicted_verdict,
                                        metadata: triageResp?.metadata
                                    }
                                },
                                // Backward compatibility - old format
                                ocsf_summary: {
                                    threat_id: triagePayload.triage_file_content?.threat?.id,
                                    threat_name: dbRow.threat_name || triagePayload.triage_file_content?.threat?.name,
                                    confidence: dbRow.threat_confidence || triagePayload.triage_file_content?.threat?.confidence,
                                    device_hostname: dbRow.device_hostname || triagePayload.triage_file_content?.device?.hostname,
                                    file_path: triagePayload.triage_file_content?.file?.path,
                                    process_name: triagePayload.triage_file_content?.process?.name,
                                    classification: dbRow.classification,
                                    analyst_verdict: dbRow.analyst_verdict,
                                    file_sha1: dbRow.file_sha1,
                                    remediation_status: dbRow.remediation_status
                                }
                            }, null, 2));
                            try {
                                // Create enhanced form data with merged payload
                                const enhancedPayload = {
                                    ...triagePayload,
                                    triage_file_content: {
                                        ...triagePayload.triage_file_content,
                                        python_aligned: {
                                            threat_name: dbRow.threat_name,
                                            classification: dbRow.classification,
                                            confidence_level: dbRow.confidence_level,
                                            analyst_verdict: dbRow.analyst_verdict,
                                            file_hashes: {
                                                sha1: dbRow.file_sha1,
                                                sha256: dbRow.file_sha256,
                                                md5: dbRow.file_md5
                                            }
                                        },
                                        extracted_fields: extractedFields,
                                        triage_results: triageResp
                                    }
                                };
                                const fd = await buildGraphFormDataFromTriage(enhancedPayload);
                                submitFormData(cgUrl, fd, Number(process.env.CREATE_GRAPH_TIMEOUT_MS || 36000)).catch(() => { });
                            }
                            catch (e) {
                                console.error('[PIPELINE] Step 5: CREATE-GRAPH enhanced payload error:', e);
                            }
                        }
                        // 6) Risk score comparison gating - variables computed above
                        const summaryUrl = process.env.SUMMARY_URL || '';
                        const supervisorUrl = process.env.SUPERVISOR_URL || '';
                        const investigateUrl = process.env.INVESTIGATE_AGENTIC_URL || '';
                        const chQuery2 = (await Promise.resolve().then(() => __importStar(require('../../libs/clickhouse/query')))).default;
                        // SIMPLIFIED BRANCHING - Only 2 paths:
                        // Path 1: Score/verdict mismatch -> Supervisor + Complex Analysis  
                        // Path 2: Everything else -> Summary only
                        if ((isHigh && normalizedVerdict === 'false_positive') || (isLow && normalizedVerdict === 'true_positive')) {
                            console.log('[PIPELINE] Path 1: Score/verdict mismatch detected - Starting supervisor analysis');
                            let supervisorResp = null;
                            // Condition 2 → call supervisor with alert_id only
                            console.log('🚀 [PIPELINE] Step 6.2: Hitting SUPERVISOR API:', supervisorUrl || '(unset)');
                            console.log('[PIPELINE] Step 6.2: SUPERVISOR POST', supervisorUrl || '(unset)');
                            try {
                                if (supervisorUrl) {
                                    const https = require('https');
                                    const http = require('http');
                                    supervisorResp = await new Promise((resolve, reject) => {
                                        const startTime = Date.now();
                                        const parsedUrl = new URL(supervisorUrl);
                                        const isHttps = parsedUrl.protocol === 'https:';
                                        const client = isHttps ? https : http;
                                        const options = {
                                            hostname: parsedUrl.hostname,
                                            port: parsedUrl.port || (isHttps ? 443 : 80),
                                            path: parsedUrl.pathname,
                                            method: 'POST'
                                        };
                                        const req = client.request(options, (res) => {
                                            const chunks = [];
                                            res.on('data', (chunk) => chunks.push(chunk));
                                            res.on('end', () => {
                                                const bodyText = Buffer.concat(chunks).toString('utf8');
                                                const duration = Date.now() - startTime;
                                                console.log(`[PIPELINE] HTTP Response from ${parsedUrl.href} (${duration}ms, ${res.statusCode}):`, bodyText.length > 1000 ? bodyText.substring(0, 1000) + '...[truncated]' : bodyText);
                                                try {
                                                    const parsed = JSON.parse(bodyText);
                                                    resolve(parsed);
                                                }
                                                catch (e) {
                                                    resolve(bodyText);
                                                }
                                            });
                                        });
                                        req.on('error', (err) => {
                                            console.error(`[PIPELINE] HTTP Error for ${parsedUrl.href}:`, err?.message || err);
                                            reject(err);
                                        });
                                        setTimeout(() => {
                                            req.destroy();
                                            reject(new Error(`Request timed out after 20000ms`));
                                        }, 20000);
                                        req.end();
                                    });
                                }
                                console.log('[PIPELINE] Step 6.2: SUPERVISOR Response:\n' + JSON.stringify(supervisorResp, null, 2));
                                console.log('[PIPELINE] Step 6.2: SUPERVISOR response summary', {
                                    predicted_verdict: supervisorResp?.prediction?.predicted_verdict,
                                    confidence: supervisorResp?.prediction?.confidence,
                                    consolidated_score: supervisorResp?.prediction?.consolidated_score,
                                    raw_verdict: supervisorResp?.verdict,
                                    raw_confidence: supervisorResp?.confidence
                                });
                            }
                            catch (e) {
                                console.error('[PIPELINE] Step 6.2: SUPERVISOR Error:', e);
                            }
                            // Save supervisor response with EDR data extraction
                            try {
                                // Extract supervisor data from prediction object
                                const supervisorVerdict = supervisorResp?.prediction?.predicted_verdict || supervisorResp?.verdict || '';
                                const supervisorConfidence = supervisorResp?.prediction?.confidence ?? supervisorResp?.prediction?.consolidated_score ?? supervisorResp?.confidence ?? supervisorResp?.score ?? 0;
                                const supervisorScore = supervisorResp?.prediction?.consolidated_score ?? supervisorResp?.prediction?.confidence ?? supervisorResp?.score ?? 0;
                                // Extract EDR and GNN data from supervisor metadata.agent_results
                                let edrScore = 0;
                                let edrVerdict = '';
                                let edrMeta = {};
                                let gnnConfidence = 0;
                                let gnnVerdict = '';
                                let gnnMeta = {};
                                try {
                                    const agentResults = supervisorResp?.metadata?.agent_results || [];
                                    // Extract EDR data
                                    const edrResult = agentResults.find((agent) => agent.agent === 'EDR');
                                    if (edrResult) {
                                        edrScore = Number(edrResult.score) || 0;
                                        edrVerdict = String(edrResult.verdict || '').toLowerCase();
                                        edrMeta = edrResult.details || {};
                                        console.log('[PIPELINE] Step 6.2: Extracted EDR data from supervisor metadata', {
                                            edr_score: edrScore,
                                            edr_verdict: edrVerdict,
                                            edr_confidence: edrResult.confidence,
                                            edr_message: edrResult.message
                                        });
                                    }
                                    // Extract GNN data
                                    const gnnResult = agentResults.find((agent) => agent.agent === 'GNN');
                                    if (gnnResult) {
                                        gnnConfidence = Number(gnnResult.confidence) || 0;
                                        gnnVerdict = String(gnnResult.verdict || '').toLowerCase();
                                        gnnMeta = {
                                            agent: gnnResult.agent,
                                            score: gnnResult.score,
                                            verdict: gnnResult.verdict,
                                            confidence: gnnResult.confidence,
                                            probabilities: gnnResult.probabilities || {},
                                            mode: gnnResult.mode,
                                            message: gnnResult.message,
                                            details: gnnResult.details || {},
                                            success: gnnResult.success
                                        };
                                        console.log('[PIPELINE] Step 6.2: Extracted GNN data from supervisor metadata', {
                                            gnn_confidence: gnnConfidence,
                                            gnn_verdict: gnnVerdict,
                                            gnn_score: gnnResult.score,
                                            gnn_mode: gnnResult.mode,
                                            gnn_message: gnnResult.message
                                        });
                                    }
                                }
                                catch (e) {
                                    console.error('[PIPELINE] Step 6.2: Failed to extract agent data from supervisor metadata:', e);
                                }
                                // Aggregate supervisor data instead of immediate insertion
                                const supervisorData = {
                                    alpha_id: String(triagePayload.alpha_id || ''),
                                    alert_id: String(triagePayload.id || ''),
                                    supervisor_meta: JSON.stringify(supervisorResp || {}),
                                    supervisor_score: Number(supervisorScore) || 0,
                                    supervisor_verdict: (supervisorVerdict ? String(supervisorVerdict).toLowerCase() : ''),
                                    edr_score: edrScore,
                                    edr_verdict: edrVerdict,
                                    edr_meta: JSON.stringify(edrMeta),
                                    gnn_confidence: gnnConfidence,
                                    gnn_verdict: gnnVerdict,
                                    gnn_meta: JSON.stringify(gnnMeta)
                                };
                                console.log('[PIPELINE] Step 6.2: Aggregating supervisor data for alpha_id:', String(triagePayload.alpha_id || ''));
                                aggregateWideTableData(String(triagePayload.alpha_id || ''), supervisorData);
                            }
                            catch (e) {
                                console.error('insert wide (supervisor) failed', e);
                            }
                            // 7) Create-graph with enhanced payload after supervisor (non-blocking)
                            if (cgUrl) {
                                console.log('🚀 [PIPELINE] Step 7: Hitting CREATE-GRAPH API (re-run with enhanced payload):', cgUrl);
                                console.log('[PIPELINE] Step 7: CREATE-GRAPH re-run after supervisor with enhanced data', cgUrl);
                                console.log('[PIPELINE] Step 7: CREATE-GRAPH Enhanced Re-run Request Payload:\n' + JSON.stringify({
                                    id: triagePayload.id,
                                    alpha_id: triagePayload.alpha_id,
                                    reason: 'Post-supervisor update with final verdict and enhanced data',
                                    final_verdict: (supervisorResp?.prediction?.predicted_verdict || supervisorResp?.verdict || triageVerdict) || '',
                                    final_confidence: Number(supervisorResp?.prediction?.confidence ?? supervisorResp?.prediction?.consolidated_score ?? supervisorResp?.confidence ?? supervisorResp?.score ?? triageScore ?? 0),
                                    // Enhanced supervisor results (using current scope variables)
                                    supervisor_analysis: {
                                        prediction: supervisorResp?.prediction,
                                        metadata: supervisorResp?.metadata,
                                        agent_results: supervisorResp?.metadata?.agent_results || []
                                    },
                                    // Combined data sources
                                    enhanced_payload: {
                                        python_aligned: {
                                            threat_name: dbRow.threat_name,
                                            classification: dbRow.classification,
                                            analyst_verdict: dbRow.analyst_verdict,
                                            confidence_level: dbRow.confidence_level
                                        },
                                        extracted_fields: extractedFields,
                                        triage_results: triageResp,
                                        supervisor_results: supervisorResp
                                    }
                                }, null, 2));
                                try {
                                    // Rebuild nested OCSF from updated ClickHouse row so graph reflects latest verdict/confidence
                                    const rows2 = await chQuery2.querySQL(`SELECT * FROM soc.edr_alerts_ocsf_v6 WHERE alpha_id = '${alphaId}' ORDER BY ingested_at DESC NULLS LAST LIMIT 1 FORMAT JSONEachRow`);
                                    let updatedPayload = triagePayload;
                                    if (rows2 && rows2[0]) {
                                        try {
                                            const { mapRowToOCSF } = await Promise.resolve().then(() => __importStar(require('../edr/edr.controller')));
                                            const updatedOCSF = mapRowToOCSF(rows2[0]);
                                            if (updatedOCSF && typeof updatedOCSF === 'object') {
                                                updatedPayload = {
                                                    ...triagePayload,
                                                    triage_file_content: {
                                                        ...updatedOCSF,
                                                        // Enhance with supervisor data
                                                        supervisor_analysis: {
                                                            final_verdict: supervisorResp?.prediction?.predicted_verdict || supervisorResp?.verdict,
                                                            final_confidence: supervisorResp?.prediction?.confidence ?? supervisorResp?.prediction?.consolidated_score,
                                                            agent_results: supervisorResp?.metadata?.agent_results || []
                                                        },
                                                        // Include Python-aligned data
                                                        python_extracted: {
                                                            threat_name: dbRow.threat_name,
                                                            classification: dbRow.classification,
                                                            analyst_verdict: dbRow.analyst_verdict,
                                                            file_hashes: {
                                                                sha1: dbRow.file_sha1,
                                                                sha256: dbRow.file_sha256,
                                                                md5: dbRow.file_md5
                                                            }
                                                        }
                                                    }
                                                };
                                            }
                                        }
                                        catch (e) {
                                            console.error('[PIPELINE] Step 7: Error enhancing payload:', e);
                                        }
                                    }
                                    const fd2 = await buildGraphFormDataFromTriage(updatedPayload);
                                    submitFormData(cgUrl, fd2, Number(process.env.CREATE_GRAPH_TIMEOUT_MS || 36000)).catch(() => { });
                                }
                                catch (e) {
                                    console.error('[PIPELINE] Step 7: CREATE-GRAPH enhanced error:', e);
                                }
                            }
                            // Branch B: Confidence gating after Step 7 based on supervisor score
                            const supervisorConfidence = Number(supervisorResp?.prediction?.confidence ?? supervisorResp?.prediction?.consolidated_score ?? supervisorResp?.confidence ?? supervisorResp?.score ?? 0);
                            const supervisorVerdict = String(supervisorResp?.prediction?.predicted_verdict || supervisorResp?.verdict || '').toLowerCase();
                            console.log('[PIPELINE] Branch B: Post-supervisor confidence gating', { supervisorConfidence, supervisorVerdict });
                            if (supervisorConfidence < 80 && supervisorVerdict === 'true_positive') {
                                // Step 8.1: Investigate + Summary for low confidence true positives
                                console.log('[PIPELINE] Step 8.1: Low confidence true positive - Investigate + Summary');
                                if (investigateUrl) {
                                    console.log('🚀 [PIPELINE] Step 8.1: Hitting INVESTIGATE API:', `${investigateUrl}/${triagePayload.id}`);
                                    console.log('[PIPELINE] Step 8.1: INVESTIGATE POST', `${investigateUrl}/${triagePayload.id}`);
                                    try {
                                        const https = require('https');
                                        const http = require('http');
                                        const investigateResponse = await new Promise((resolve, reject) => {
                                            const startTime = Date.now();
                                            const parsedUrl = new URL(`${investigateUrl}/${triagePayload.id}`);
                                            const isHttps = parsedUrl.protocol === 'https:';
                                            const client = isHttps ? https : http;
                                            const options = {
                                                hostname: parsedUrl.hostname,
                                                port: parsedUrl.port || (isHttps ? 443 : 80),
                                                path: parsedUrl.pathname,
                                                method: 'POST'
                                            };
                                            const req = client.request(options, (res) => {
                                                const chunks = [];
                                                res.on('data', (chunk) => chunks.push(chunk));
                                                res.on('end', () => {
                                                    const bodyText = Buffer.concat(chunks).toString('utf8');
                                                    const duration = Date.now() - startTime;
                                                    console.log(`[PIPELINE] HTTP Response from ${parsedUrl.href} (${duration}ms, ${res.statusCode}):`, bodyText.length > 1000 ? bodyText.substring(0, 1000) + '...[truncated]' : bodyText);
                                                    try {
                                                        const parsed = JSON.parse(bodyText);
                                                        resolve(parsed);
                                                    }
                                                    catch (e) {
                                                        resolve(bodyText);
                                                    }
                                                });
                                            });
                                            req.on('error', (err) => {
                                                console.error(`[PIPELINE] HTTP Error for ${parsedUrl.href}:`, err?.message || err);
                                                reject(err);
                                            });
                                            setTimeout(() => {
                                                req.destroy();
                                                reject(new Error(`Request timed out after 180000ms`));
                                            }, 180000);
                                            req.end();
                                        });
                                        console.log('[PIPELINE] Step 8.1: INVESTIGATE Response:\n' + JSON.stringify(investigateResponse, null, 2));
                                        try {
                                            await (0, insert_model_scores_1.insertTriageWide)([{
                                                    alpha_id: String(triagePayload.alpha_id || ''),
                                                    alert_id: String(triagePayload.id || ''),
                                                    edr_meta: JSON.stringify(investigateResponse || {}),
                                                }]);
                                            console.log('[PIPELINE] Step 8.1: Persist investigate → wide: ok');
                                        }
                                        catch { }
                                    }
                                    catch (e) {
                                        console.error('[PIPELINE] Step 8.1: INVESTIGATE Error:', e);
                                    }
                                }
                                if (summaryUrl && canCallSummaryApi(alphaId)) {
                                    console.log('🚀 [PIPELINE] Step 8.1: Hitting SUMMARY API (low confidence):', `${summaryUrl}/${triagePayload.id}`);
                                    console.log('[PIPELINE] Step 8.1: SUMMARY POST (low confidence true positive)', `${summaryUrl}/${triagePayload.id}`);
                                    try {
                                        const https = require('https');
                                        const http = require('http');
                                        const summaryResponse = await new Promise((resolve, reject) => {
                                            const startTime = Date.now();
                                            const parsedUrl = new URL(`${summaryUrl}/${triagePayload.id}`);
                                            const isHttps = parsedUrl.protocol === 'https:';
                                            const client = isHttps ? https : http;
                                            const options = {
                                                hostname: parsedUrl.hostname,
                                                port: parsedUrl.port || (isHttps ? 443 : 80),
                                                path: parsedUrl.pathname,
                                                method: 'POST'
                                            };
                                            const req = client.request(options, (res) => {
                                                const chunks = [];
                                                res.on('data', (chunk) => chunks.push(chunk));
                                                res.on('end', () => {
                                                    const bodyText = Buffer.concat(chunks).toString('utf8');
                                                    const duration = Date.now() - startTime;
                                                    console.log(`[PIPELINE] HTTP Response from ${parsedUrl.href} (${duration}ms, ${res.statusCode}):`, bodyText.length > 1000 ? bodyText.substring(0, 1000) + '...[truncated]' : bodyText);
                                                    try {
                                                        const parsed = JSON.parse(bodyText);
                                                        resolve(parsed);
                                                    }
                                                    catch (e) {
                                                        resolve(bodyText);
                                                    }
                                                });
                                            });
                                            req.on('error', (err) => {
                                                console.error(`[PIPELINE] HTTP Error for ${parsedUrl.href}:`, err?.message || err);
                                                reject(err);
                                            });
                                            setTimeout(() => {
                                                req.destroy();
                                                reject(new Error(`Request timed out after 60000ms`));
                                            }, 60000);
                                            req.end();
                                        });
                                        await handleSummaryResponseAndTerminate(summaryResponse, triagePayload, 'Step 8.1', normalized);
                                        // Flush aggregated data after Step 8.1 completion
                                        await flushAggregatedData(String(triagePayload.alpha_id || ''));
                                    }
                                    catch (e) {
                                        console.error('[PIPELINE] Step 8.1: SUMMARY Error:', e);
                                    }
                                }
                                console.log('[PIPELINE] Branch B: Low confidence true positive flow completed - END');
                            }
                            else {
                                console.log('[PIPELINE] Branch B: No additional action for verdict/confidence combination', { supervisorConfidence, supervisorVerdict });
                            }
                            console.log('[PIPELINE] Path 1: Supervisor analysis completed - END');
                            // Flush aggregated data at end of Path 1
                            await flushAggregatedData(String(triagePayload.alpha_id || ''));
                            return normalized;
                        }
                        else {
                            // Path 2: Standard flow
                            console.log('[PIPELINE] Path 2: Standard flow', {
                                reason: isNullScore ? 'null score' : 'score/verdict alignment',
                                triageScore,
                                normalizedVerdict
                            });
                            // Call summary API with alert_id and save to model table
                            if (summaryUrl && canCallSummaryApi(alphaId)) {
                                console.log('🚀 [PIPELINE] Path 2: Calling SUMMARY API with alert_id:', alphaId);
                                try {
                                    const https = require('https');
                                    const http = require('http');
                                    const summaryResponse = await new Promise((resolve, reject) => {
                                        const startTime = Date.now();
                                        const parsedUrl = new URL(`${summaryUrl}/${alphaId}`);
                                        const isHttps = parsedUrl.protocol === 'https:';
                                        const client = isHttps ? https : http;
                                        const options = {
                                            hostname: parsedUrl.hostname,
                                            port: parsedUrl.port || (isHttps ? 443 : 80),
                                            path: parsedUrl.pathname,
                                            method: 'POST'
                                        };
                                        const req = client.request(options, (res) => {
                                            const chunks = [];
                                            res.on('data', (chunk) => chunks.push(chunk));
                                            res.on('end', () => {
                                                const bodyText = Buffer.concat(chunks).toString('utf8');
                                                const duration = Date.now() - startTime;
                                                console.log(`[PIPELINE] Path 2: Summary API Response (${duration}ms, ${res.statusCode}):`, bodyText.length > 1000 ? bodyText.substring(0, 1000) + '...[truncated]' : bodyText);
                                                try {
                                                    const parsed = JSON.parse(bodyText);
                                                    resolve(parsed);
                                                }
                                                catch (e) {
                                                    resolve(bodyText);
                                                }
                                            });
                                        });
                                        req.on('error', (err) => {
                                            console.error(`[PIPELINE] Path 2: Summary API Error:`, err?.message || err);
                                            reject(err);
                                        });
                                        setTimeout(() => {
                                            req.destroy();
                                            reject(new Error(`Path 2 Summary API request timed out after 60000ms`));
                                        }, 60000);
                                        req.end();
                                    });
                                    // Save summary to model table
                                    if (summaryResponse) {
                                        console.log('[PIPELINE] Path 2: Saving summary to model table for alert_id:', alphaId);
                                        const normalizedVerdict = String(triageResp?.verdict || '').toLowerCase();
                                        // Aggregate Path 2 summary data instead of immediate insertion
                                        console.log('[PIPELINE] Path 2: Aggregating summary data for alpha_id:', String(alphaId || ''));
                                        // Extract executive summary if available
                                        let processedSummary = '';
                                        try {
                                            if (typeof summaryResponse === 'object' && summaryResponse) {
                                                const response = summaryResponse;
                                                // Check for executive_summary in summary object
                                                if (response.summary?.executive_summary) {
                                                    processedSummary = response.summary.executive_summary;
                                                }
                                                else if (response.executive_summary) {
                                                    processedSummary = response.executive_summary;
                                                }
                                                else {
                                                    processedSummary = JSON.stringify(summaryResponse);
                                                }
                                            }
                                            else if (typeof summaryResponse === 'string') {
                                                // Try to extract executive_summary from string
                                                const match = summaryResponse.match(/"executive_summary":"([^"]+)"/);
                                                if (match && match[1]) {
                                                    processedSummary = match[1];
                                                }
                                                else {
                                                    processedSummary = summaryResponse;
                                                }
                                            }
                                        }
                                        catch (e) {
                                            console.warn('[PIPELINE] Path 2: Failed to extract executive summary, using raw response');
                                            processedSummary = typeof summaryResponse === 'string' ? summaryResponse : JSON.stringify(summaryResponse);
                                        }
                                        console.log('[PIPELINE] Path 2: Processed summary length:', processedSummary.length);
                                        const summaryData = {
                                            alpha_id: String(alphaId || ''),
                                            alert_id: String(alphaId || ''),
                                            rule_confidence: triageScore !== null ? triageScore : null,
                                            rule_verdict: normalizedVerdict || '',
                                            summary: processedSummary
                                        };
                                        aggregateWideTableData(String(alphaId || ''), summaryData);
                                    }
                                }
                                catch (e) {
                                    console.error('[PIPELINE] Path 2: Summary API call failed:', e);
                                }
                            }
                            console.log('[PIPELINE] Path 2: Standard flow completed - END');
                            // Flush aggregated data at end of Path 2
                            await flushAggregatedData(String(alphaId || ''));
                            return normalized;
                        }
                    }
                    catch (e) {
                        console.error('post-triage orchestration failed', e);
                    }
                }
                catch (e) {
                    console.error('Error building triage form data:', e);
                }
            }
            catch (e) {
                console.error('normalizationService.normalize post triage error', e);
            }
            return normalized;
        }
        catch (e) {
            // Check if this is a termination exception from summary API call
            if (e && typeof e === 'object' && e.terminated === true) {
                console.log('[PIPELINE] Termination exception caught - returning result from', e.stepName);
                // Clean up the counter entry for this alphaId since we're done
                if (alphaId && summaryApiCounter.has(alphaId)) {
                    summaryApiCounter.delete(alphaId);
                    console.log('[PIPELINE] Cleaned up summary counter for alphaId:', alphaId);
                }
                return e.result;
            }
            console.error('normalizationService.normalize error', e);
            throw e;
        }
    },
    async normalizeMany(batch, sourceType, options) {
        if (!Array.isArray(batch) || batch.length === 0)
            return [];
        const normalizedResults = [];
        const errors = [];
        // Pre-normalization: dedupe by id (in case of retries or duplicates in input)
        const dedupedBatch = Array.from(new Map(batch.map((item) => [String(item.id || ''), item])).values());
        // Parallel normalization
        await Promise.allSettled(dedupedBatch.map(async (raw) => {
            const id = String(raw.id || '');
            try {
                const normalized = await exports.normalizationService.normalize(id, raw, sourceType, options);
                normalizedResults.push(normalized);
            }
            catch (e) {
                console.error(`normalizationService.normalizeMany error normalizing id ${id}:`, e);
                errors.push({ id, error: e.message || String(e) });
            }
        }));
        return { normalized: normalizedResults, errors };
    },
    async normalizeAndInsertWide(id, raw, sourceType, options) {
        // Normalize first to ensure wide row has consistent data
        const normalized = await exports.normalizationService.normalize(id, raw, sourceType, options);
        // Ingest wide row (idempotent by alpha_id)
        const alphaId = normalized.alpha_id || id;
        try {
            const wideRow = (0, insert_model_scores_1.fromTriageToWideRow)(id, alphaId, {}, {});
            await (0, insert_model_scores_1.insertTriageWide)([wideRow]);
        }
        catch (e) {
            console.warn('insertTriageWide failed in normalizeAndInsertWide:', e);
        }
        return normalized;
    },
    async get(id) {
        // Get normalized record from repo
        return await normalization_repo_1.normalizationRepo.get(id);
    }
};
//# sourceMappingURL=normalization.service.js.map