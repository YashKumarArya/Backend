/**
 * Enhanced field extractor for security alerts
 * Provides consistent field extraction from raw alerts and OCSF normalized data
 */
export interface ExtractedFields {
    alpha_id: string;
    alert_id: string;
    event_id: string;
    threat_id: string;
    canonical_id: string;
    source_vendor: string;
    source_product: string;
    event_time: string;
    identified_at: string;
    ingested_at: string;
    process_name: string;
    process_args: string;
    process_user: string;
    process_user_domain: string;
    actor_user: string;
    is_fileless: boolean;
    file_name: string;
    file_path: string;
    file_size: number;
    file_extension: string;
    file_extension_type: string;
    file_uid: string;
    sha1: string;
    sha256: string;
    md5: string;
    file_depth: number;
    file_entropy: number;
    file_verification_type: string;
    file_signature_certificate_status: string;
    file_signature_certificate_issuer: string;
    file_reputation_score: string;
    source_ip: string;
    dest_ip: string;
    source_port: number;
    dest_port: number;
    device_hostname: string;
    device_domain: string;
    device_uuid: string;
    device_os_type: string;
    device_os_name: string;
    device_os_build: string;
    device_type: string;
    device_ipv4_addresses: string[];
    device_interface_names: string[];
    device_interface_ips: string[];
    device_interface_macs: string[];
    device_location_uid: string;
    device_location_desc: string;
    device_group_names: string[];
    device_group_uids: string[];
    agent_state: string;
    agent_is_active: boolean;
    device_network_status: string;
    severity_id: number;
    severity_name: string;
    confidence_level: number;
    classification: string;
    threat_name: string;
    detection_type: string;
    analyst_verdict: string;
    indicators: string[];
    email_from: string;
    email_to: string;
    email_subject: string;
    url: string;
    incident_status: string;
    mitigation_status: string;
    remediation_uid: string;
    remediation_desc: string;
    remediation_result: string;
    remediation_start_time: string;
    remediation_end_time: string;
    malware_names: string[];
    malware_classification_ids: string[];
    enrichments_data_name: string[];
    enrichments_data_type: string[];
    enrichments_data_classification: string[];
} /**
 * Safely get nested property with fallbacks
 */
/**
 * Main field extraction function
 */
export declare function extractFields(raw: any, normalized: any, fallbackAlphaId: string, options?: {
    sourceType?: string;
}): ExtractedFields;
/**
 * Convert extracted fields to ClickHouse insert format
 */
export declare function fieldsToClickHouseRow(fields: ExtractedFields, normalized: any): any;
