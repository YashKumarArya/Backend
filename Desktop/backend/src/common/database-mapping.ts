/**
 * Database Mapping Service
 * Handles conversion between raw EDR alerts, OCSF format, and ClickHouse storage
 * Based on Python edrnormal.py mappings for exact compatibility
 */

import {
  normalizeEDRPayload,
  mapDatabaseRowToOCSF,
  unflattenDotmap,
  getNested,
  isEmpty,
  OCSF_MAPPED,
  Json
} from './edr-normalizer';

export interface DatabaseRow {
  // Identity
  version?: number;
  ingested_at?: Date | string;
  source_vendor?: string;
  alert_id?: string;
  event_id?: string;
  canonical_id?: string;
  alpha_id?: string;
  
  // Time fields
  event_time?: Date | string;
  threat_detected_time?: Date | string;
  
  // File fields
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
  
  // Process fields
  originator_process?: string;
  malicious_process_arguments?: string;
  is_fileless?: number;
  process_is_fileless?: number;
  
  // Actor fields
  actor_process_user_name?: string;
  actor_process_user_domain?: string;
  actor_user_name?: string;
  
  // Device fields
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
  
  // Threat fields
  threat_name?: string;
  threat_id?: string;
  classification?: string;
  confidence_level?: string;
  threat_confidence?: number;
  analyst_verdict?: string;
  threat_behavior_observed?: string;
  threat_detection_type?: string;
  
  // Remediation fields
  remediation_status?: string;
  remediation_desc?: string;
  remediation_result?: string;
  remediation_start_time?: Date | string;
  remediation_end_time?: Date | string;
  remediation_uid?: string;
  
  // Incident fields
  incident_status?: string;
  incident_desc?: string;
  
  // Severity fields
  severity_id?: number;
  severity_name?: string;
  
  // Metadata fields
  metadata_product_feature_name?: string;
  metadata_product_feature_version?: string;
  
  // ML Scores
  gnn_score_false_positive?: number;
  ml_score_false_positive?: number;
  rule_base_score_false_positive?: number;
  
  // Array fields
  device_ipv4_addresses_arr?: string[];
  device_agents_arr?: Array<{version: string, state: string}>;
  device_groups_arr?: Array<{uid: string, name: string}>;
  threat_indicators_arr?: string[];
  malware_arr?: Array<{name: string[], classification_ids: string[]}>;
  enrichments_arr?: any[]; // legacy/typed
  enrichments_json_arr?: string[]; // new JSON string array
  metadata_product_name_arr?: string[];
}

/**
 * Convert raw EDR alert to database row format using Python-aligned mappings
 */
export function rawAlertToDatabaseRow(rawAlert: Json, alphaId: string, sourceVendor = 'EDR'): DatabaseRow {
  // First normalize using Python-compatible logic
  const normalizedItems = normalizeEDRPayload(rawAlert);
  const normalized = normalizedItems[0] || {};
  
  // Helper function to safely extract nested values
  const getVal = (path: string, defaultVal: any = null) => getNested(normalized, path, defaultVal);
  const getStr = (path: string, defaultVal = '') => {
    const val = getVal(path);
    return isEmpty(val) ? defaultVal : String(val);
  };
  const getNum = (path: string, defaultVal = 0) => {
    const val = getVal(path);
    return isEmpty(val) ? defaultVal : Number(val) || defaultVal;
  };
  const getBool = (path: string, defaultVal = 0) => {
    const val = getVal(path);
    if (val === true) return 1;
    if (val === false) return 0;
    return defaultVal;
  };
  const getDate = (path: string) => {
    const val = getVal(path);
    if (!val) return new Date('1970-01-01');
    try {
      return new Date(val);
    } catch {
      return new Date('1970-01-01');
    }
  };

  const row: DatabaseRow = {
    version: 1,
    ingested_at: new Date(),
    source_vendor: sourceVendor,
    
    // Identity fields
    alert_id: getStr('alert.id') || getStr('id'),
    event_id: getStr('id'),
    canonical_id: getStr('id') || alphaId,
    alpha_id: alphaId,
    
    // Time fields
    event_time: getDate('time'),
    threat_detected_time: getDate('threat.detected_time'),
    
    // File fields
    file_name: getStr('file.name'),
    file_path: getStr('file.path'),
    file_size: getNum('file.size'),
    file_extension: getStr('file.extension'),
    file_extension_type: getStr('file.extension_type'),
    file_depth: getNum('file.depth'),
    file_uid: getStr('file.uid'),
    file_sha256: getStr('file.hashes.sha256'),
    file_sha1: getStr('file.hashes.sha1'),
    file_md5: getStr('file.hashes.md5'),
    file_verification_type: getStr('file.verification.type'),
    is_valid_certificate: getBool('file.signature.certificate.status'),
    file_signature_certificate_issuer: getStr('file.signature.certificate.issuer'),
    file_reputation_score: getStr('file.reputation.score'),
    
    // Process fields
    originator_process: getStr('process.name'),
    malicious_process_arguments: getStr('process.cmd.args'),
    is_fileless: getBool('process.is_fileless'),
    process_is_fileless: getBool('process.isFileless'),
    
    // Actor fields
    actor_process_user_name: getStr('actor.process.user.name'),
    actor_process_user_domain: getStr('actor.process.user.domain'),
    actor_user_name: getStr('actor.user.name'),
    
    // Device fields
    agent_machine_type: getStr('agent_machine_type'),
    device_type: getStr('device.type'),
    device_hostname: getStr('device.hostname'),
    device_domain: getStr('device.domain'),
    device_uuid: getStr('device.uuid'),
    device_os_type: getStr('device.os.type'),
    device_os_name: getStr('device.os.name'),
    device_os_build: getStr('device.os.build'),
    device_network_status: getStr('device.network.status'),
    device_is_active: getBool('device.is_active'),
    device_interface_ip: getStr('device.interface.ip'),
    device_interface_name: getStr('device.interface.name'),
    device_interface_mac: getStr('device.interface.mac'),
    device_location_uid: getStr('device.location.uid'),
    device_location_desc: getStr('device.location.desc'),
    
    // Threat fields
    threat_name: getStr('threat.name'),
    threat_id: getStr('threat.id'),
    classification: getStr('threat.classification'),
    confidence_level: getStr('confidence_level'),
    threat_confidence: getNum('threat.confidence'),
    analyst_verdict: getStr('analyst_verdict'),
    threat_behavior_observed: getStr('threat.behavior.observed'),
    threat_detection_type: getStr('threat.detection.type'),
    
    // Remediation fields
    remediation_status: getStr('remediation.status'),
    remediation_desc: getStr('remediation.desc'),
    remediation_result: getStr('remediation.result'),
    remediation_start_time: getDate('remediation.start_time'),
    remediation_end_time: getDate('remediation.end_time'),
    remediation_uid: getStr('remediation.uid'),
    
    // Incident fields
    incident_status: getStr('incident.status'),
    incident_desc: getStr('incident.desc'),
    
    // Severity fields
    severity_id: getNum('severity_id'),
    severity_name: deriveSeverityName(getNum('severity_id')),
    
    // Metadata fields
    metadata_product_feature_name: getStr('metadata.product.feature.name'),
    metadata_product_feature_version: getStr('metadata.product.feature.version'),
    
    // ML Scores
    gnn_score_false_positive: getNum('gnn_score.false_positive'),
    ml_score_false_positive: getNum('ml_score.false_positive'),
    rule_base_score_false_positive: getNum('rule_base_score.false_positive'),
    
    // Array fields
    device_ipv4_addresses_arr: ensureStringArray(getVal('device.ipv4_addresses')),
    device_agents_arr: buildDeviceAgentsArray(normalized),
    device_groups_arr: buildDeviceGroupsArray(normalized),
    threat_indicators_arr: ensureStringArray(getVal('threat.indicators')),
    malware_arr: buildMalwareArray(normalized),
  // Carry through enrichments as-is; writer may target JSON or typed columns
  enrichments_json_arr: getVal('enrichments') || [],
    metadata_product_name_arr: ensureStringArray(getVal('metadata.product.name')),
  };

  return row;
}

/**
 * Convert database row back to OCSF format for API responses
 */
export function databaseRowToOCSF(row: DatabaseRow): Json {
  return mapDatabaseRowToOCSF(row);
}

/**
 * Batch process multiple raw alerts to database rows
 */
export function batchRawAlertsToDatabaseRows(
  rawAlerts: Json[],
  alphaIdGenerator: (alert: Json, index: number) => string,
  sourceVendor = 'EDR'
): DatabaseRow[] {
  const results: DatabaseRow[] = [];
  
  for (let i = 0; i < rawAlerts.length; i++) {
    try {
      const alphaId = alphaIdGenerator(rawAlerts[i], i);
      const row = rawAlertToDatabaseRow(rawAlerts[i], alphaId, sourceVendor);
      results.push(row);
    } catch (error) {
      console.warn(`Failed to convert alert ${i} to database row:`, error);
    }
  }
  
  return results;
}

/**
 * Create INSERT statement for ClickHouse v6 table
 */
export function createInsertStatement(rows: DatabaseRow[], tableName = 'soc.edr_alerts_ocsf_v6'): string {
  if (rows.length === 0) return '';
  
  const values = rows.map(row => JSON.stringify({
    version: row.version || 1,
    ingested_at: formatDateTime(row.ingested_at),
    source_vendor: row.source_vendor || '',
    alert_id: row.alert_id || '',
    event_id: row.event_id || '',
    canonical_id: row.canonical_id || '',
    alpha_id: row.alpha_id || '',
    event_time: formatDateTime(row.event_time),
    threat_detected_time: formatDateTime(row.threat_detected_time),
    file_name: row.file_name || '',
    file_path: row.file_path || '',
    file_size: row.file_size || 0,
    file_extension: row.file_extension || '',
    file_extension_type: row.file_extension_type || '',
    file_depth: row.file_depth || 0,
    file_uid: row.file_uid || '',
    file_sha256: row.file_sha256 || '',
    file_sha1: row.file_sha1 || '',
    file_md5: row.file_md5 || '',
    file_verification_type: row.file_verification_type || '',
    is_valid_certificate: row.is_valid_certificate || 0,
    file_signature_certificate_issuer: row.file_signature_certificate_issuer || '',
    file_reputation_score: row.file_reputation_score || '',
    originator_process: row.originator_process || '',
    malicious_process_arguments: row.malicious_process_arguments || '',
    is_fileless: row.is_fileless || 0,
    process_is_fileless: row.process_is_fileless || 0,
    actor_process_user_name: row.actor_process_user_name || '',
    actor_process_user_domain: row.actor_process_user_domain || '',
    actor_user_name: row.actor_user_name || '',
    agent_machine_type: row.agent_machine_type || '',
    device_type: row.device_type || '',
    device_hostname: row.device_hostname || '',
    device_domain: row.device_domain || '',
    device_uuid: row.device_uuid || '',
    device_os_type: row.device_os_type || '',
    device_os_name: row.device_os_name || '',
    device_os_build: row.device_os_build || '',
    device_network_status: row.device_network_status || '',
    device_is_active: row.device_is_active || 0,
    device_interface_ip: row.device_interface_ip || '',
    device_interface_name: row.device_interface_name || '',
    device_interface_mac: row.device_interface_mac || '',
    device_location_uid: row.device_location_uid || '',
    device_location_desc: row.device_location_desc || '',
    threat_name: row.threat_name || '',
    threat_id: row.threat_id || '',
    classification: row.classification || '',
    confidence_level: row.confidence_level || '',
    threat_confidence: row.threat_confidence || 0,
    analyst_verdict: row.analyst_verdict || '',
    threat_behavior_observed: row.threat_behavior_observed || '',
    threat_detection_type: row.threat_detection_type || '',
    remediation_status: row.remediation_status || '',
    remediation_desc: row.remediation_desc || '',
    remediation_result: row.remediation_result || '',
    remediation_start_time: formatDateTime(row.remediation_start_time),
    remediation_end_time: formatDateTime(row.remediation_end_time),
    remediation_uid: row.remediation_uid || '',
    incident_status: row.incident_status || '',
    incident_desc: row.incident_desc || '',
    severity_id: row.severity_id || 0,
    severity_name: row.severity_name || '',
    metadata_product_feature_name: row.metadata_product_feature_name || '',
    metadata_product_feature_version: row.metadata_product_feature_version || '',
    gnn_score_false_positive: row.gnn_score_false_positive || 0,
    ml_score_false_positive: row.ml_score_false_positive || 0,
    rule_base_score_false_positive: row.rule_base_score_false_positive || 0,
    device_ipv4_addresses_arr: row.device_ipv4_addresses_arr || [],
    device_agents_arr: row.device_agents_arr || [],
    device_groups_arr: row.device_groups_arr || [],
    threat_indicators_arr: row.threat_indicators_arr || [],
    malware_arr: row.malware_arr || [],
  // Support both legacy typed and new JSON string array
  enrichments_json_arr: row.enrichments_json_arr || row.enrichments_arr || [],
    metadata_product_name_arr: row.metadata_product_name_arr || []
  }));
  
  return `INSERT INTO ${tableName} FORMAT JSONEachRow\n${values.join('\n')}`;
}

// ================= HELPER FUNCTIONS =================

function deriveSeverityName(severityId: number): string {
  const severityMap: Record<number, string> = {
    1: 'Critical',
    2: 'High', 
    3: 'Medium',
    4: 'Low',
    0: 'Unknown'
  };
  return severityMap[severityId] || 'Unknown';
}

function ensureStringArray(val: any): string[] {
  if (!val) return [];
  if (Array.isArray(val)) return val.map(String).filter(Boolean);
  if (typeof val === 'string') return [val];
  return [];
}

function buildDeviceAgentsArray(normalized: Json): Array<{version: string, state: string}> {
  const agents: Array<{version: string, state: string}> = [];
  
  // Check if we have device.agents array
  const deviceAgents = getNested(normalized, 'device.agents');
  if (Array.isArray(deviceAgents)) {
    for (const agent of deviceAgents) {
      if (typeof agent === 'object' && agent !== null) {
        agents.push({
          version: String(agent.version || ''),
          state: String(agent.state || '')
        });
      }
    }
  } else {
    // Fallback: build from individual fields
    const version = getNested(normalized, 'device.agents.version') || '';
    const state = getNested(normalized, 'device.agents.state') || '';
    if (version || state) {
      agents.push({
        version: String(version),
        state: String(state)
      });
    }
  }
  
  return agents;
}

function buildDeviceGroupsArray(normalized: Json): Array<{uid: string, name: string}> {
  const groups: Array<{uid: string, name: string}> = [];
  
  // Check if we have device.groups array
  const deviceGroups = getNested(normalized, 'device.groups');
  if (Array.isArray(deviceGroups)) {
    for (const group of deviceGroups) {
      if (typeof group === 'object' && group !== null) {
        groups.push({
          uid: String(group.uid || ''),
          name: String(group.name || '')
        });
      }
    }
  }
  
  return groups;
}

function buildMalwareArray(normalized: Json): Array<{name: string[], classification_ids: string[]}> {
  const malware: Array<{name: string[], classification_ids: string[]}> = [];
  
  const malwareData = getNested(normalized, 'malware');
  if (Array.isArray(malwareData)) {
    for (const item of malwareData) {
      if (typeof item === 'object' && item !== null) {
        malware.push({
          name: ensureStringArray(item.name),
          classification_ids: ensureStringArray(item.classification_ids)
        });
      }
    }
  }
  
  return malware;
}

function formatDateTime(val: any): string {
  if (!val) return '1970-01-01 00:00:00';
  
  try {
    const date = val instanceof Date ? val : new Date(val);
    if (isNaN(date.getTime())) return '1970-01-01 00:00:00';
    
    // Format as YYYY-MM-DD HH:mm:ss for ClickHouse
    return date.toISOString().replace('T', ' ').substring(0, 19);
  } catch {
    return '1970-01-01 00:00:00';
  }
}

export {
  normalizeEDRPayload,
  mapDatabaseRowToOCSF,
  OCSF_MAPPED
};
