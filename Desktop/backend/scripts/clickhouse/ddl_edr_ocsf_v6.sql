-- ==========================================================
-- ClickHouse DDL: Enhanced EDR → OCSF (v6, Python-aligned)
-- Based on edrnormal.py mappings for exact compatibility
-- ==========================================================

CREATE DATABASE IF NOT EXISTS soc;

DROP TABLE IF EXISTS soc.edr_alerts_ocsf_v6;

CREATE TABLE soc.edr_alerts_ocsf_v6
(
    -- =========== Identity / ingestion ===========
    version UInt64 DEFAULT 0                                COMMENT 'Version for ReplacingMergeTree upserts',
    ingested_at DateTime DEFAULT now()                      COMMENT 'Ingestion timestamp',
    source_vendor LowCardinality(String) DEFAULT ''        COMMENT 'Source vendor (e.g., SentinelOne)',
    
    -- Core identity fields from Python mappings
    alert_id String                                         COMMENT 'alert.id from id',
    event_id String                                         COMMENT 'id from id',  
    canonical_id String                                     COMMENT 'Canonical alert identifier',
    alpha_id String                                         COMMENT 'Internal alpha identifier',
    
    -- =========== Time fields ===========
    event_time DateTime64(3) DEFAULT toDateTime64('1970-01-01', 3) COMMENT 'time from threatInfo.createdAt',
    threat_detected_time DateTime64(3) DEFAULT toDateTime64('1970-01-01', 3) COMMENT 'threat.detected_time from threatInfo.identifiedAt',
    
    -- =========== File fields ===========
    file_name String DEFAULT ''                            COMMENT 'file.name from threatInfo.threatName',
    file_path String DEFAULT ''                            COMMENT 'file.path from threatInfo.filePath',
    file_size UInt64 DEFAULT 0                             COMMENT 'file.size from threatInfo.fileSize',
    file_extension String DEFAULT ''                       COMMENT 'file.extension from threatInfo.fileExtensionType',
    file_extension_type String DEFAULT ''                  COMMENT 'file.extension_type from threatInfo.fileExtensionType',
    file_depth UInt32 DEFAULT 0                            COMMENT 'file.depth from threatInfo.fileDepth',
    file_uid String DEFAULT ''                             COMMENT 'file.uid from threatInfo.filePath + agentRealtimeInfo.agentUuid',
    
    -- File hashes
    file_sha256 String DEFAULT ''                          COMMENT 'file.hashes.sha256 from threatInfo.sha256',
    file_sha1 String DEFAULT ''                            COMMENT 'file.hashes.sha1 from threatInfo.sha1', 
    file_md5 String DEFAULT ''                             COMMENT 'file.hashes.md5 from threatInfo.md5',
    
    -- File verification and signature
    file_verification_type String DEFAULT ''               COMMENT 'file.verification.type from threatInfo.fileVerificationType',
    is_valid_certificate UInt8 DEFAULT 0                   COMMENT 'file.signature.certificate.status from threatInfo.isValidCertificate',
    file_signature_certificate_issuer String DEFAULT ''   COMMENT 'file.signature.certificate.issuer from threatInfo.publisherName',
    file_reputation_score String DEFAULT ''                COMMENT 'file.reputation.score from threatInfo.cloudFilesHashVerdict',
    
    -- =========== Process fields ===========
    originator_process String DEFAULT ''                   COMMENT 'process.name from threatInfo.originatorProcess',
    malicious_process_arguments String DEFAULT ''          COMMENT 'process.cmd.args from threatInfo.maliciousProcessArguments',
    is_fileless UInt8 DEFAULT 0                            COMMENT 'process.is_fileless from threatInfo.isFileless',
    process_is_fileless UInt8 DEFAULT 0                    COMMENT 'process.isFileless from threatInfo.isFileless',
    
    -- =========== Actor fields ===========
    actor_process_user_name String DEFAULT ''              COMMENT 'actor.process.user.name from threatInfo.processUser (username)',
    actor_process_user_domain String DEFAULT ''            COMMENT 'actor.process.user.domain from threatInfo.processUser (domain)',
    actor_user_name String DEFAULT ''                      COMMENT 'actor.user.name from agentDetectionInfo.agentLastLoggedInUserName',
    
    -- =========== Device fields ===========
    agent_machine_type String DEFAULT ''                   COMMENT 'agent_machine_type from agentRealtimeInfo.agentMachineType',
    device_type String DEFAULT ''                          COMMENT 'device.type from agentRealtimeInfo.agentMachineType',
    device_hostname String DEFAULT ''                      COMMENT 'device.hostname from agentRealtimeInfo.agentComputerName',
    device_domain String DEFAULT ''                        COMMENT 'device.domain from agentDetectionInfo.agentDomain',
    device_uuid String DEFAULT ''                          COMMENT 'device.uuid from agentRealtimeInfo.agentUuid',
    device_os_type String DEFAULT ''                       COMMENT 'device.os.type from agentRealtimeInfo.agentOsType',
    device_os_name String DEFAULT ''                       COMMENT 'device.os.name from agentRealtimeInfo.agentOsName',
    device_os_build String DEFAULT ''                      COMMENT 'device.os.build from agentRealtimeInfo.agentOsRevision',
    device_network_status String DEFAULT ''                COMMENT 'device.network.status from agentRealtimeInfo.agentNetworkStatus',
    device_is_active UInt8 DEFAULT 0                       COMMENT 'device.is_active from agentRealtimeInfo.agentIsActive',
    device_interface_ip String DEFAULT ''                  COMMENT 'device.interface.ip from agentDetectionInfo.externalIp',
    device_interface_name String DEFAULT ''                COMMENT 'device.interface.name from agentRealtimeInfo.networkInterfaces[].name',
    device_interface_mac String DEFAULT ''                 COMMENT 'device.interface.mac from agentRealtimeInfo.networkInterfaces[].physical',
    device_location_uid String DEFAULT ''                  COMMENT 'device.location.uid from agentDetectionInfo.siteId',
    device_location_desc String DEFAULT ''                 COMMENT 'device.location.desc from agentDetectionInfo.siteName',
    
    -- =========== Threat fields ===========
    threat_name String DEFAULT ''                          COMMENT 'threat.name from threatInfo.threatName',
    threat_id String DEFAULT ''                            COMMENT 'threat.id from threatInfo.threatId',
    classification String DEFAULT ''                       COMMENT 'threat.classification from threatInfo.classification',
    confidence_level String DEFAULT ''                     COMMENT 'threat.confidence from threatInfo.confidenceLevel',
    threat_confidence UInt8 DEFAULT 0                      COMMENT 'threat.confidence (numeric) from threatInfo.confidenceLevel',
    analyst_verdict String DEFAULT ''                      COMMENT 'threat.verdict from threatInfo.analystVerdict',
    threat_behavior_observed String DEFAULT ''             COMMENT 'threat.behavior.observed from threatInfo.behavior',
    threat_detection_type String DEFAULT ''                COMMENT 'threat.detection.type from threatInfo.detectionType',
    
    -- =========== MITRE extraction ==========
    mitre_arr Array(String) DEFAULT []                    COMMENT 'MITRE tactics/techniques extracted from indicators (e.g., T1129, Execution, Shared Modules)',
    
    -- =========== Enrichments (safe JSON strings) ==========
    enrichments_json_arr Array(String) DEFAULT []          COMMENT 'Enrichment items stored as compact JSON strings (e.g., IPs, URLs, hashes, GeoIP, VT) for stable JSONEachRow inserts',
        
    -- =========== Remediation fields ===========
    remediation_status String DEFAULT ''                   COMMENT 'remediation.status from mitigationStatus[].status',
    remediation_desc String DEFAULT ''                     COMMENT 'remediation.desc from mitigationStatus[].action',
    remediation_result String DEFAULT ''                   COMMENT 'remediation.result from whiteningOptions[]',
    remediation_start_time DateTime64(3) DEFAULT toDateTime64('1970-01-01', 3) COMMENT 'remediation.start_time from mitigationStatus[].mitigationStartedAt',
    remediation_end_time DateTime64(3) DEFAULT toDateTime64('1970-01-01', 3) COMMENT 'remediation.end_time from mitigationStatus[].mitigationEndedAt',
    remediation_uid String DEFAULT ''                      COMMENT 'remediation.uid from mitigationStatus[].reportId',
    
    -- =========== Incident fields ===========
    incident_status String DEFAULT ''                      COMMENT 'incident.status from threatInfo.incidentStatus',
    incident_desc String DEFAULT ''                        COMMENT 'incident.desc from threatInfo.incidentStatusDescription',
    
    -- =========== Severity fields ===========
    severity_id UInt32 DEFAULT 0                           COMMENT 'severity_id from threatInfo.severity',
    severity_name String DEFAULT ''                        COMMENT 'severity_name (computed)',
    
    -- =========== Metadata fields ===========
    metadata_product_feature_name String DEFAULT ''       COMMENT 'metadata.product.feature.name from threatInfo.detectionEngines[].key',
    metadata_product_feature_version String DEFAULT ''    COMMENT 'metadata.product.feature.version from threatInfo.detectionEngines[].title',
    
    -- =========== ML Scores (from enrichments) ===========
    gnn_score_false_positive Float32 DEFAULT 0             COMMENT 'gnn_score.false_positive from cp_enrichment.risk',
    ml_score_false_positive Float32 DEFAULT 0              COMMENT 'ml_score.false_positive from vt_enrichment.score',  
    rule_base_score_false_positive Float32 DEFAULT 0       COMMENT 'rule_base_score.false_positive from baseline_score',
    
    -- =========== v6 Array fields (for complex OCSF structures) ===========
    device_ipv4_addresses_arr Array(String) DEFAULT []     COMMENT 'device.ipv4_addresses from agentRealtimeInfo.networkInterfaces[].inet + agentDetectionInfo.agentIpV4',
    device_agents_arr Array(Tuple(version String, state String)) DEFAULT [] COMMENT 'device.agents from agentDetectionInfo.agentVersion + agentDetectionInfo.agentMitigationMode',
    device_groups_arr Array(Tuple(uid String, name String)) DEFAULT [] COMMENT 'device.groups from agentDetectionInfo.groupId + agentDetectionInfo.groupName',
    threat_indicators_arr Array(String) DEFAULT []         COMMENT 'threat.indicators from threatInfo.indicators',
    malware_arr Array(Tuple(name Array(String), classification_ids Array(String))) DEFAULT [] COMMENT 'malware from threatInfo.malwareName + threatInfo.malwareClassification',
    enrichments_arr Array(Tuple(data Nested(
        classification String,
        confidence Float32,
        first_seen_time String,
        malicious UInt8,
        name String,
        positives UInt32,
        resource String,
        risk_score Float32,
        scan_time String,
        severity String,
        size UInt64,
        suspicious UInt8,
        total UInt32,
        type String,
        stats Nested(
            confirmed_timeout UInt32,
            failure UInt32,
            harmless UInt32,
            malicious UInt32,
            suspicious UInt32,
            timeout UInt32,
            undetected UInt32,
            unsupported UInt32
        )
    ))) DEFAULT []                                          COMMENT 'enrichments from cp_enrichment + vt_enrichment',
    metadata_product_name_arr Array(String) DEFAULT []     COMMENT 'metadata.product.name from threatInfo.initiatedBy + threatInfo.engines'
)
ENGINE = ReplacingMergeTree(version)
PARTITION BY toYYYYMM(ingested_at)
ORDER BY (source_vendor, canonical_id, alpha_id)
SETTINGS index_granularity = 8192;

-- Create materialized views for common queries
CREATE MATERIALIZED VIEW IF NOT EXISTS soc.edr_alerts_by_severity_v6
ENGINE = SummingMergeTree()
ORDER BY (source_vendor, severity_name, date)
AS SELECT
    source_vendor,
    severity_name,
    toDate(ingested_at) as date,
    count() as alert_count,
    countIf(analyst_verdict = 'true_positive') as true_positives,
    countIf(analyst_verdict = 'false_positive') as false_positives
FROM soc.edr_alerts_ocsf_v6
GROUP BY source_vendor, severity_name, date;

CREATE MATERIALIZED VIEW IF NOT EXISTS soc.edr_threat_summary_v6
ENGINE = SummingMergeTree()
ORDER BY (classification, threat_name, date)
AS SELECT
    classification,
    threat_name,
    toDate(ingested_at) as date,
    count() as occurrences,
    avg(threat_confidence) as avg_confidence,
    countDistinct(device_hostname) as affected_devices
FROM soc.edr_alerts_ocsf_v6
WHERE classification != ''
GROUP BY classification, threat_name, date;
