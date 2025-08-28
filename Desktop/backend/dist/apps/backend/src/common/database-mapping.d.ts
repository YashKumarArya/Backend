/**
 * Database Mapping Service
 * Handles conversion between raw EDR alerts, OCSF format, and ClickHouse storage
 * Based on Python edrnormal.py mappings for exact compatibility
 */
import { normalizeEDRPayload, mapDatabaseRowToOCSF, OCSF_MAPPED, Json } from './edr-normalizer';
export interface DatabaseRow {
    version?: number;
    ingested_at?: Date | string;
    source_vendor?: string;
    alert_id?: string;
    event_id?: string;
    canonical_id?: string;
    alpha_id?: string;
    event_time?: Date | string;
    threat_detected_time?: Date | string;
    file_name?: string;
    file_path?: string;
    file_size?: number;
    file_extension?: string;
    file_extension_type?: string;
    file_depth?: number;
    file_uid?: string;
    file_sha256?: string;
    file_sha1?: string;
    file_md5?: string;
    file_verification_type?: string;
    is_valid_certificate?: number;
    file_signature_certificate_issuer?: string;
    file_reputation_score?: string;
    originator_process?: string;
    malicious_process_arguments?: string;
    is_fileless?: number;
    process_is_fileless?: number;
    actor_process_user_name?: string;
    actor_process_user_domain?: string;
    actor_user_name?: string;
    agent_machine_type?: string;
    device_type?: string;
    device_hostname?: string;
    device_domain?: string;
    device_uuid?: string;
    device_os_type?: string;
    device_os_name?: string;
    device_os_build?: string;
    device_network_status?: string;
    device_is_active?: number;
    device_interface_ip?: string;
    device_interface_name?: string;
    device_interface_mac?: string;
    device_location_uid?: string;
    device_location_desc?: string;
    threat_name?: string;
    threat_id?: string;
    classification?: string;
    confidence_level?: string;
    threat_confidence?: number;
    analyst_verdict?: string;
    threat_behavior_observed?: string;
    threat_detection_type?: string;
    remediation_status?: string;
    remediation_desc?: string;
    remediation_result?: string;
    remediation_start_time?: Date | string;
    remediation_end_time?: Date | string;
    remediation_uid?: string;
    incident_status?: string;
    incident_desc?: string;
    severity_id?: number;
    severity_name?: string;
    metadata_product_feature_name?: string;
    metadata_product_feature_version?: string;
    gnn_score_false_positive?: number;
    ml_score_false_positive?: number;
    rule_base_score_false_positive?: number;
    device_ipv4_addresses_arr?: string[];
    device_agents_arr?: Array<{
        version: string;
        state: string;
    }>;
    device_groups_arr?: Array<{
        uid: string;
        name: string;
    }>;
    threat_indicators_arr?: string[];
    malware_arr?: Array<{
        name: string[];
        classification_ids: string[];
    }>;
    enrichments_arr?: any[];
    enrichments_json_arr?: string[];
    metadata_product_name_arr?: string[];
}
/**
 * Convert raw EDR alert to database row format using Python-aligned mappings
 */
export declare function rawAlertToDatabaseRow(rawAlert: Json, alphaId: string, sourceVendor?: string): DatabaseRow;
/**
 * Convert database row back to OCSF format for API responses
 */
export declare function databaseRowToOCSF(row: DatabaseRow): Json;
/**
 * Batch process multiple raw alerts to database rows
 */
export declare function batchRawAlertsToDatabaseRows(rawAlerts: Json[], alphaIdGenerator: (alert: Json, index: number) => string, sourceVendor?: string): DatabaseRow[];
/**
 * Create INSERT statement for ClickHouse v6 table
 */
export declare function createInsertStatement(rows: DatabaseRow[], tableName?: string): string;
export { normalizeEDRPayload, mapDatabaseRowToOCSF, OCSF_MAPPED };
