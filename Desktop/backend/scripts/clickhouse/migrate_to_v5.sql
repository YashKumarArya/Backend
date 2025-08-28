-- Migration script to update edr_alerts_ocsf table to v5 schema
-- This script will recreate the table with improved field extraction support

-- First, backup existing data if the table exists
CREATE TABLE IF NOT EXISTS soc.edr_alerts_ocsf_backup AS 
SELECT * FROM soc.edr_alerts_ocsf;

-- Drop the existing table and views
DROP VIEW IF EXISTS soc.edr_alerts_by_severity;
DROP VIEW IF EXISTS soc.edr_threat_intel_summary;
DROP TABLE IF EXISTS soc.edr_alerts_ocsf;

-- Create the new table with enhanced schema
CREATE TABLE soc.edr_alerts_ocsf
(
    -- =========== Identity / ingestion ===========
    alpha_id String                                           COMMENT 'Unique alert identifier across pipeline',
    alert_id String                                           COMMENT 'Original vendor alert ID',
    event_id String DEFAULT ''                                COMMENT 'Event ID if different from alert_id',
    threat_id String DEFAULT ''                               COMMENT 'Threat-specific ID from vendor',
    canonical_id String                                       COMMENT 'Canonical ID: coalesce(threat_id, alert_id, event_id)',
    raw_object_key String DEFAULT ''                          COMMENT 'MinIO/S3 key for raw alert storage',
    
    -- =========== Source / Vendor ===========
    source_vendor LowCardinality(String)                     COMMENT 'Alert source vendor (SentinelOne, CrowdStrike, etc)',
    source_product LowCardinality(String) DEFAULT ''         COMMENT 'Product name within vendor',
    
    -- =========== Time fields ===========
    ingested_at DateTime64(3) DEFAULT now()                  COMMENT 'When alert was ingested into our system',
    event_time DateTime DEFAULT now()                        COMMENT 'When the original event occurred',
    identified_at DateTime DEFAULT now()                     COMMENT 'When threat was first detected',

    -- =========== Process / Actor ===========
    originator_process String DEFAULT ''                     COMMENT 'Process that triggered the alert',
    malicious_process_arguments String DEFAULT ''            COMMENT 'Command line arguments',
    process_user String DEFAULT ''                           COMMENT 'User account running the process',
    process_user_domain String DEFAULT ''                    COMMENT 'Domain of process user',
    actor_user_name String DEFAULT ''                        COMMENT 'User associated with the activity',
    is_fileless UInt8 DEFAULT 0                              COMMENT '1 if fileless attack, 0 otherwise',

    -- =========== File information ===========
    file_name String DEFAULT ''                              COMMENT 'Name of file involved',
    file_path String DEFAULT ''                              COMMENT 'Full path to file',
    file_size UInt64 DEFAULT 0                               COMMENT 'File size in bytes',
    file_extension String DEFAULT ''                         COMMENT 'File extension',
    file_uid String DEFAULT ''                               COMMENT 'Unique file identifier',
    
    -- File hashes
    sha1 String DEFAULT ''                                   COMMENT 'SHA1 hash of file',
    sha256 String DEFAULT ''                                 COMMENT 'SHA256 hash of file', 
    md5 String DEFAULT ''                                    COMMENT 'MD5 hash of file',
    
    -- File analysis
    file_depth UInt32 DEFAULT 0                             COMMENT 'Analysis depth level',
    file_entropy Float64 DEFAULT 0                          COMMENT 'File entropy score',
    
    -- File reputation/verification
    file_verification_type LowCardinality(String) DEFAULT '' COMMENT 'Type of file verification performed',
    file_signature_certificate_status LowCardinality(String) DEFAULT '' COMMENT 'Certificate validation status',
    file_signature_certificate_issuer String DEFAULT ''      COMMENT 'Certificate issuer',
    is_valid_certificate UInt8 DEFAULT 0                    COMMENT '1 if certificate is valid',
    file_reputation_score Int32 DEFAULT 0                   COMMENT 'File reputation score from threat intel',

    -- =========== Network information ===========
    source_ip IPv4 DEFAULT toIPv4('0.0.0.0')               COMMENT 'Source IP address',
    dest_ip IPv4 DEFAULT toIPv4('0.0.0.0')                 COMMENT 'Destination IP address', 
    source_port UInt16 DEFAULT 0                            COMMENT 'Source port number',
    dest_port UInt16 DEFAULT 0                              COMMENT 'Destination port number',

    -- =========== Device / Host information ===========
    device_hostname String DEFAULT ''                       COMMENT 'Hostname of affected device',
    device_domain String DEFAULT ''                         COMMENT 'Domain of affected device',
    device_uuid String DEFAULT ''                           COMMENT 'Unique device identifier',
    device_os_type LowCardinality(String) DEFAULT ''        COMMENT 'Operating system type (windows, linux, etc)',
    device_os_name LowCardinality(String) DEFAULT ''        COMMENT 'Operating system name',
    device_os_build String DEFAULT ''                       COMMENT 'OS build/version info',
    device_type LowCardinality(String) DEFAULT ''           COMMENT 'Device type (server, workstation, etc)',
    device_ipv4_addresses Array(IPv4) DEFAULT []            COMMENT 'All IPv4 addresses of device',
    
    -- Agent information  
    agent_version String DEFAULT ''                         COMMENT 'Security agent version',
    agent_is_active UInt8 DEFAULT 0                         COMMENT '1 if agent is active',
    agent_mitigation_mode LowCardinality(String) DEFAULT '' COMMENT 'Agent mitigation mode/state',
    agent_network_status LowCardinality(String) DEFAULT ''  COMMENT 'Agent network connectivity status',
    agent_machine_type LowCardinality(String) DEFAULT ''    COMMENT 'Machine type from agent perspective',
    
    -- Device grouping/location
    device_group_names Array(String) DEFAULT []             COMMENT 'Device group names',
    device_group_uids Array(String) DEFAULT []              COMMENT 'Device group identifiers',
    device_location_desc String DEFAULT ''                  COMMENT 'Device location description',
    device_location_uid String DEFAULT ''                   COMMENT 'Device location identifier',
    
    -- Network interfaces
    device_interface_names Array(String) DEFAULT []         COMMENT 'Network interface names',
    device_interface_ips Array(String) DEFAULT []           COMMENT 'Network interface IPs',
    device_interface_macs Array(String) DEFAULT []          COMMENT 'Network interface MAC addresses',

    -- =========== Threat / Detection information ===========
    severity_id UInt16 DEFAULT 0                            COMMENT 'Numeric severity (0-100)',
    severity_name LowCardinality(String) DEFAULT ''         COMMENT 'Human-readable severity (Critical, High, etc)',
    confidence_level UInt8 DEFAULT 0                        COMMENT 'Detection confidence (0-100)',
    classification LowCardinality(String) DEFAULT ''        COMMENT 'Threat classification',
    threat_name String DEFAULT ''                           COMMENT 'Name/description of threat',
    detection_type LowCardinality(String) DEFAULT ''        COMMENT 'Type of detection method',
    analyst_verdict LowCardinality(String) DEFAULT ''       COMMENT 'Analyst verdict (true_positive, false_positive, etc)',
    threat_id_canonical String DEFAULT ''                   COMMENT 'Canonical threat identifier',
    
    -- Indicators and behavior
    indicators Array(String) DEFAULT []                     COMMENT 'Threat indicators (IOCs, TTPs, etc)',
    behavioral_indicators Array(String) DEFAULT []          COMMENT 'Observed behaviors',
    
    -- =========== Email information (for email security alerts) ===========
    email_from String DEFAULT ''                            COMMENT 'Email sender address',
    email_to String DEFAULT ''                              COMMENT 'Email recipient address', 
    email_subject String DEFAULT ''                         COMMENT 'Email subject line',
    
    -- =========== URLs / Web information ===========
    url String DEFAULT ''                                   COMMENT 'Associated URL if any',
    
    -- =========== Incident / Remediation ===========
    incident_status LowCardinality(String) DEFAULT ''       COMMENT 'Current incident status',
    incident_desc String DEFAULT ''                         COMMENT 'Incident description',
    mitigation_status LowCardinality(String) DEFAULT ''     COMMENT 'Remediation/mitigation status',
    remediation_uid String DEFAULT ''                       COMMENT 'Remediation action identifier',
    remediation_desc String DEFAULT ''                      COMMENT 'Description of remediation taken',
    remediation_result String DEFAULT ''                    COMMENT 'Result of remediation action',
    remediation_start_time DateTime DEFAULT toDateTime(0)   COMMENT 'When remediation started',
    remediation_end_time DateTime DEFAULT toDateTime(0)     COMMENT 'When remediation completed',

    -- =========== ML Scores / Risk Assessment ===========
    gnn_score_false_positive Float32 DEFAULT 0              COMMENT 'GNN model false positive score',
    ml_score_false_positive Float32 DEFAULT 0               COMMENT 'ML model false positive score', 
    rule_base_score_false_positive Float32 DEFAULT 0        COMMENT 'Rule-based false positive score',
    
    -- =========== Malware information ===========
    malware_names Array(String) DEFAULT []                  COMMENT 'Malware family/variant names',
    malware_classification_ids Array(String) DEFAULT []     COMMENT 'Malware classification identifiers',

    -- =========== Enrichment data (parallel arrays) ===========
    enrichments_data_name Array(String) DEFAULT []          COMMENT 'Names of enrichment sources',
    enrichments_data_type Array(String) DEFAULT []          COMMENT 'Types of enrichment data',
    enrichments_data_classification Array(String) DEFAULT [] COMMENT 'Classifications from enrichment',
    enrichments_data_confidence Array(UInt8) DEFAULT []     COMMENT 'Confidence scores from enrichment',
    enrichments_data_risk_score Array(Float32) DEFAULT []   COMMENT 'Risk scores from enrichment',
    enrichments_data_severity Array(String) DEFAULT []      COMMENT 'Severity from enrichment sources',
    enrichments_data_size Array(UInt64) DEFAULT []          COMMENT 'File sizes from enrichment',
    enrichments_data_resource Array(String) DEFAULT []      COMMENT 'Resource identifiers',
    enrichments_data_malicious Array(UInt8) DEFAULT []      COMMENT 'Malicious flags from enrichment',
    enrichments_data_suspicious Array(UInt8) DEFAULT []     COMMENT 'Suspicious flags from enrichment',
    enrichments_data_positives Array(UInt32) DEFAULT []     COMMENT 'Positive detections count',
    enrichments_data_total Array(UInt32) DEFAULT []         COMMENT 'Total scans count',
    enrichments_data_scan_time Array(DateTime) DEFAULT []   COMMENT 'Scan timestamps',
    enrichments_data_first_seen_time Array(DateTime) DEFAULT [] COMMENT 'First seen timestamps',
    
    -- Enrichment statistics (nested stats from VirusTotal, etc)
    enrichments_data_stats_confirmed_timeout Array(UInt32) DEFAULT [],
    enrichments_data_stats_failure Array(UInt32) DEFAULT [],
    enrichments_data_stats_harmless Array(UInt32) DEFAULT [],
    enrichments_data_stats_malicious Array(UInt32) DEFAULT [],
    enrichments_data_stats_suspicious Array(UInt32) DEFAULT [],
    enrichments_data_stats_timeout Array(UInt32) DEFAULT [],
    enrichments_data_stats_undetected Array(UInt32) DEFAULT [],
    enrichments_data_stats_unsupported Array(UInt32) DEFAULT [],

    -- =========== Metadata (product/feature information) ===========
    metadata_product_feature_name String DEFAULT ''         COMMENT 'Product feature name',
    metadata_product_feature_name_keys Array(String) DEFAULT [] COMMENT 'Product feature keys',
    metadata_product_feature_name_titles Array(String) DEFAULT [] COMMENT 'Product feature titles',
    metadata_product_feature_version String DEFAULT ''      COMMENT 'Product feature version',
    metadata_product_name Array(String) DEFAULT []          COMMENT 'Product names array',

    -- =========== Full normalized object storage ===========
    normalized String DEFAULT ''                            COMMENT 'Full normalized OCSF object as JSON string',

    -- =========== Upsert versioning ===========
    version UInt64 DEFAULT 0                                COMMENT 'Version for ReplacingMergeTree upserts'
)
ENGINE = ReplacingMergeTree(version)
PARTITION BY toYYYYMM(ingested_at)
ORDER BY (source_vendor, canonical_id, alpha_id)
SETTINGS index_granularity = 8192;

-- Restore data if backup table exists and has data
INSERT INTO soc.edr_alerts_ocsf 
SELECT 
    alpha_id,
    alert_id,
    event_id,
    threat_id,
    coalesce(threat_id, alert_id, event_id, alpha_id) as canonical_id,
    raw_object_key,
    source_vendor,
    source_product,
    ingested_at,
    event_time,
    identified_at,
    originator_process,
    malicious_process_arguments,
    process_user,
    process_user_domain,
    actor_user_name,
    is_fileless,
    file_name,
    file_path,
    file_size,
    file_extension,
    file_uid,
    sha1,
    sha256,
    md5,
    file_depth,
    file_entropy,
    file_verification_type,
    file_signature_certificate_status,
    file_signature_certificate_issuer,
    is_valid_certificate,
    file_reputation_score,
    toIPv4(if(agent_ipv4 != '', agent_ipv4, '0.0.0.0')) as source_ip,
    toIPv4('0.0.0.0') as dest_ip,
    0 as source_port,
    0 as dest_port,
    agent_computer_name as device_hostname,
    device_domain,
    device_uuid,
    agent_os_type as device_os_type,
    device_os_name,
    device_os_build,
    device_type,
    device_ipv4_addresses,
    agent_version,
    agent_is_active,
    agent_mitigation_mode,
    agent_network_status,
    agent_machine_type,
    device_group_names,
    device_group_uids,
    device_location_desc,
    device_location_uid,
    device_interface_names,
    device_interface_ips,
    device_interface_macs,
    severity_id,
    '' as severity_name,
    confidence_level,
    classification,
    threat_name,
    detection_type,
    analyst_verdict,
    threat_id as threat_id_canonical,
    indicators,
    behavioral_indicators,
    '' as email_from,
    '' as email_to, 
    '' as email_subject,
    '' as url,
    incident_status,
    incident_desc,
    mitigation_status,
    remediation_uid,
    remediation_desc,
    remediation_result,
    remediation_start_time,
    remediation_end_time,
    gnn_score_false_positive,
    ml_score_false_positive,
    rule_base_score_false_positive,
    malware_names,
    malware_classification_ids,
    enrichments_data_name,
    enrichments_data_type,
    enrichments_data_classification,
    enrichments_data_confidence,
    enrichments_data_risk_score,
    enrichments_data_severity,
    enrichments_data_size,
    enrichments_data_resource,
    enrichments_data_malicious,
    enrichments_data_suspicious,
    enrichments_data_positives,
    enrichments_data_total,
    enrichments_data_scan_time,
    enrichments_data_first_seen_time,
    enrichments_data_stats_confirmed_timeout,
    enrichments_data_stats_failure,
    enrichments_data_stats_harmless,
    enrichments_data_stats_malicious,
    enrichments_data_stats_suspicious,
    enrichments_data_stats_timeout,
    enrichments_data_stats_undetected,
    enrichments_data_stats_unsupported,
    metadata_product_feature_name,
    metadata_product_feature_name_keys,
    metadata_product_feature_name_titles,
    metadata_product_feature_version,
    metadata_product_name,
    '' as normalized,
    version
FROM soc.edr_alerts_ocsf_backup
WHERE EXISTS (SELECT 1 FROM soc.edr_alerts_ocsf_backup LIMIT 1);

-- Create materialized views for common queries
CREATE MATERIALIZED VIEW IF NOT EXISTS soc.edr_alerts_by_severity
ENGINE = SummingMergeTree()
ORDER BY (source_vendor, severity_name, toDate(ingested_at))
AS SELECT
    source_vendor,
    severity_name,
    toDate(ingested_at) as date,
    count() as alert_count
FROM soc.edr_alerts_ocsf
GROUP BY source_vendor, severity_name, toDate(ingested_at);

-- Create materialized view for threat intelligence 
CREATE MATERIALIZED VIEW IF NOT EXISTS soc.edr_threat_intel_summary
ENGINE = ReplacingMergeTree()
ORDER BY (sha256, sha1, md5)
AS SELECT
    sha256,
    sha1, 
    md5,
    file_name,
    threat_name,
    classification,
    max(confidence_level) as max_confidence,
    max(severity_id) as max_severity,
    count() as occurrence_count,
    max(ingested_at) as last_seen
FROM soc.edr_alerts_ocsf
WHERE sha256 != '' OR sha1 != '' OR md5 != ''
GROUP BY sha256, sha1, md5, file_name, threat_name, classification;

-- Add indexes for performance
ALTER TABLE soc.edr_alerts_ocsf ADD INDEX idx_canonical_id (canonical_id) TYPE bloom_filter(0.01) GRANULARITY 1;
ALTER TABLE soc.edr_alerts_ocsf ADD INDEX idx_indicators (indicators) TYPE bloom_filter(0.01) GRANULARITY 1;
ALTER TABLE soc.edr_alerts_ocsf ADD INDEX idx_hashes (sha256, sha1, md5) TYPE bloom_filter(0.01) GRANULARITY 1;

-- Clean up backup table (uncomment if you want to remove it after successful migration)
-- DROP TABLE IF EXISTS soc.edr_alerts_ocsf_backup;
