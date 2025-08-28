/**
 * Enhanced field extractor for security alerts
 * Provides consistent field extraction from raw alerts and OCSF normalized data
 */

export interface ExtractedFields {
  // Identity
  alpha_id: string;
  alert_id: string;
  event_id: string;
  threat_id: string;
  canonical_id: string; // coalesce(threat_id, alert_id, event_id, id)

  // Source/Vendor
  source_vendor: string;
  source_product: string;

  // Time fields
  event_time: string;
  identified_at: string;
  ingested_at: string;

  // Process/Actor
  process_name: string;
  process_args: string;
  process_user: string;
  process_user_domain: string;
  actor_user: string;
  is_fileless: boolean;

  // File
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
  
  // File reputation/verification (v5 fields)
  file_verification_type: string;
  file_signature_certificate_status: string;
  file_signature_certificate_issuer: string;
  file_reputation_score: string;

  // Network
  source_ip: string;
  dest_ip: string;
  source_port: number;
  dest_port: number;
  
  // Device
  device_hostname: string;
  device_domain: string;
  device_uuid: string;
  device_os_type: string;
  device_os_name: string;
  device_os_build: string;
  device_type: string;
  device_ipv4_addresses: string[];
  
  // Device interface details
  device_interface_names: string[];
  device_interface_ips: string[];
  device_interface_macs: string[];
  
  // Device location
  device_location_uid: string;
  device_location_desc: string;
  
  // Device groups
  device_group_names: string[];
  device_group_uids: string[];
  
  // Agent information
  agent_state: string;
  agent_is_active: boolean;
  
  // Network status  
  device_network_status: string;

  // Threat/Detection
  severity_id: number;
  severity_name: string;
  confidence_level: number;
  classification: string;
  threat_name: string;
  detection_type: string;
  analyst_verdict: string;
  indicators: string[];

  // Email (if applicable)
  email_from: string;
  email_to: string;
  email_subject: string;
  
  // URLs
  url: string;

  // Status
  incident_status: string;
  mitigation_status: string;
  
  // Remediation details
  remediation_uid: string;
  remediation_desc: string;
  remediation_result: string;
  remediation_start_time: string;
  remediation_end_time: string;
  
  // Malware information (v5 fields)
  malware_names: string[];
  malware_classification_ids: string[];
  
  // Enrichment data (v5 fields) - basic extraction
  enrichments_data_name: string[];
  enrichments_data_type: string[];
  enrichments_data_classification: string[];
}/**
 * Safely get nested property with fallbacks
 */
function getPath(obj: any, paths: string[], defaultValue: any = null): any {
  if (!obj) return defaultValue;
  
  for (const path of paths) {
    let current = obj;
    const parts = path.split('.');
    
    for (const part of parts) {
      if (current === null || current === undefined) break;
      
      // Handle array notation like 'device.agents[0].state'
      if (part.includes('[') && part.includes(']')) {
        const [key, indexPart] = part.split('[');
        const index = parseInt(indexPart.replace(']', ''), 10);
        
        if (current[key] && Array.isArray(current[key]) && current[key][index] !== undefined) {
          current = current[key][index];
        } else {
          current = undefined;
          break;
        }
      } else {
        current = current[part];
      }
    }
    
    if (current !== undefined && current !== null && current !== '') {
      return current;
    }
  }
  
  return defaultValue;
}

/**
 * Extract IP addresses from various sources in the alert
 */
function extractIPAddresses(raw: any, normalized: any): string[] {
  const ips: string[] = [];
  
  // From normalized OCSF
  const ocsfIPs = getPath(normalized, ['device.ipv4_addresses'], []);
  if (Array.isArray(ocsfIPs)) {
    ips.push(...ocsfIPs.map(String).filter(Boolean));
  }
  
  // From raw alert (various vendor formats)
  const rawIPs = [
    getPath(raw, ['agentDetectionInfo.agentIpV4']),
    getPath(raw, ['device.ip']),
    getPath(raw, ['host.ip']),
    getPath(raw, ['endpoint.ip'])
  ].filter(Boolean);
  
  ips.push(...rawIPs.map(String));
  
  // Network interfaces
  const interfaces = getPath(raw, ['agentRealtimeInfo.networkInterfaces'], []);
  if (Array.isArray(interfaces)) {
    for (const iface of interfaces) {
      if (iface?.inet && Array.isArray(iface.inet)) {
        ips.push(...iface.inet.map(String).filter(Boolean));
      }
    }
  }
  
  // Deduplicate and filter valid IPs
  return [...new Set(ips)].filter(ip => {
    // Basic IP validation
    return /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip);
  });
}

/**
 * Extract severity information
 */
function extractSeverity(raw: any, normalized: any): { id: number; name: string } {
  const severityValue = getPath(normalized, ['severity_id']) || 
                       getPath(raw, ['severity']) || 
                       getPath(raw, ['threatInfo.severity']) ||
                       getPath(normalized, ['threat.confidence'], 0);
  
  let severityId: number;
  let severityName: string;
  
  if (typeof severityValue === 'number') {
    severityId = Math.max(0, Math.min(100, severityValue));
  } else if (typeof severityValue === 'string') {
    const severityMap: { [key: string]: number } = {
      'critical': 90,
      'high': 70,
      'medium': 50,
      'low': 30,
      'info': 10,
      'informational': 10
    };
    severityId = severityMap[severityValue.toLowerCase()] || 50;
  } else {
    severityId = 50; // default medium
  }
  
  // Convert numeric severity to name
  if (severityId >= 80) severityName = 'Critical';
  else if (severityId >= 60) severityName = 'High';
  else if (severityId >= 40) severityName = 'Medium';
  else if (severityId >= 20) severityName = 'Low';
  else severityName = 'Info';
  
  return { id: severityId, name: severityName };
}

/**
 * Extract canonical ID with proper fallback chain
 */
function extractCanonicalId(raw: any, normalized: any, fallbackId: string): string {
  const candidates = [
    getPath(normalized, ['threat.id']),
    getPath(raw, ['threatInfo.threatId', 'threat_id']),
    getPath(normalized, ['alert.id']),
    getPath(raw, ['alert.id', 'alertId', 'id']),
    getPath(normalized, ['id']),
    getPath(raw, ['event.id', 'eventId']),
    fallbackId
  ];
  
  return candidates.find(id => id && typeof id === 'string' && id.trim()) || fallbackId;
}

/**
 * Main field extraction function
 */
export function extractFields(
  raw: any, 
  normalized: any, 
  fallbackAlphaId: string,
  options: { sourceType?: string } = {}
): ExtractedFields {
  console.log('=== FIELD EXTRACTION DEBUG ===');
  console.log('Normalized structure keys:', Object.keys(normalized || {}).slice(0, 10));
  console.log('Raw structure keys:', Object.keys(raw || {}).slice(0, 10));
  
  const now = new Date().toISOString();
  const severity = extractSeverity(raw, normalized);
  const ipAddresses = extractIPAddresses(raw, normalized);
  
  // Debug key field paths before main extraction
  console.log('DEBUG - Key field extraction attempts:');
  console.log('- SHA1 from paths:', ['threatInfo.sha1', 'file.sha1', 'hash.sha1', 'file.hashes.sha1'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Actor user from paths:', ['actor.user.name', 'agentDetectionInfo.agentLastLoggedInUserName', 'user'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Device hostname from paths:', ['agentRealtimeInfo.agentComputerName', 'agentDetectionInfo.agentComputerName'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Reputation from paths:', ['file.reputation.score'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Process name from paths:', ['process.name'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Device OS from paths:', ['device.os.type', 'device.os.name', 'device.os.build'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Device type from paths:', ['device.type'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Agent state from paths:', ['device.agents[0].state'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Agent active from paths:', ['device.is_active'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Device interface from paths:', ['device.interface.name', 'device.interface.ip', 'device.interface.mac'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Device location from paths:', ['device.location.desc', 'device.location.uid'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- Remediation from paths:', ['remediation.status', 'remediation.desc', 'remediation.result'].map(p => `${p}: ${getPath(raw, [p])}`));
  console.log('- IP addresses found:', ipAddresses);
  
  // Core IDs with proper fallback chain
  const alpha_id = raw?.alpha_id || raw?.alphaId || fallbackAlphaId;
  const alert_id = getPath(normalized, ['alert.id']) || getPath(raw, ['alert.id', 'id', 'alertId']) || fallbackAlphaId;
  const event_id = getPath(normalized, ['id']) || getPath(raw, ['event.id', 'eventId']) || '';
  const threat_id = getPath(normalized, ['threat.id']) || getPath(raw, ['threatInfo.threatId', 'threat_id']) || '';
  const canonical_id = extractCanonicalId(raw, normalized, fallbackAlphaId);
  
  const extractedFields: ExtractedFields = {
    // Identity
    alpha_id,
    alert_id,
    event_id,
    threat_id,
    canonical_id,
    
    // Source/Vendor  
    source_vendor: getPath(raw, ['source_vendor', 'vendor']) || 
                  getPath(normalized, ['metadata.vendor']) || 
                  options.sourceType || 'EDR',
    source_product: getPath(raw, ['source_product', 'product']) ||
                   getPath(normalized, ['metadata.product.name.0', 'metadata.product.name']) ||
                   getPath(raw, ['metadata.product.name.0', 'agentRealtimeInfo.productName']) || '',
    
    // Time fields
    event_time: getPath(normalized, ['time']) || 
               getPath(raw, ['timestamp', 'threatInfo.createdAt']) || now,
    identified_at: getPath(normalized, ['threat.detected_time']) || 
                  getPath(raw, ['threatInfo.identifiedAt', 'identified_at']) || now,
    ingested_at: now,
    
    // Process/Actor
    process_name: getPath(normalized, ['process.name']) || 
                 getPath(raw, ['process.name', 'threatInfo.originatorProcess', 'originator_process']) || '',
    process_args: getPath(normalized, ['process.cmd.args']) || 
                 getPath(raw, ['threatInfo.maliciousProcessArguments', 'process.args', 'malicious_process_arguments']) || '',
    process_user: getPath(normalized, ['actor.process.user.name']) || 
                 getPath(raw, ['threatInfo.processUser', 'actor.process.user.name', 'user.name']) || '',
    process_user_domain: getPath(normalized, ['actor.process.user.domain']) || 
                        getPath(raw, ['actor.process.user.domain', 'threatInfo.processUserDomain', 'user.domain']) || '',
    actor_user: getPath(normalized, ['actor.user.name']) || 
               getPath(raw, ['actor.user.name', 'actor.process.user.name', 'agentDetectionInfo.agentLastLoggedInUserName', 'user']) || '',
    is_fileless: Boolean(getPath(normalized, ['process.isFileless', 'process.is_fileless']) || 
                        getPath(raw, ['process.isFileless', 'process.is_fileless', 'threatInfo.isFileless', 'is_fileless'])),
    
    // File
    file_name: getPath(normalized, ['file.name']) || 
              getPath(raw, ['threatInfo.threatName', 'file.name', 'fileName']) || '',
    file_path: getPath(normalized, ['file.path']) || 
              getPath(raw, ['threatInfo.filePath', 'file.path', 'filePath']) || '',
    file_size: Number(getPath(normalized, ['file.size']) || 
                     getPath(raw, ['threatInfo.fileSize', 'file.size']) || 0),
    file_extension: getPath(normalized, ['file.extension']) || 
                   getPath(raw, ['threatInfo.fileExtensionType', 'file.extension']) || '',
    file_extension_type: getPath(normalized, ['file.extension_type']) || 
                        getPath(raw, ['file.extension_type', 'threatInfo.fileExtensionType']) || '',
    file_uid: getPath(normalized, ['file.uid']) || 
             `${getPath(raw, ['threatInfo.filePath']) || ''}_${getPath(raw, ['agentRealtimeInfo.agentUuid']) || ''}` || '',
    sha1: getPath(normalized, ['file.hashes.sha1']) || 
         getPath(raw, ['file.hashes.sha1', 'threatInfo.sha1', 'file.sha1', 'hash.sha1']) || '',
    sha256: getPath(normalized, ['file.hashes.sha256']) || 
           getPath(raw, ['file.hashes.sha256', 'threatInfo.sha256', 'file.sha256', 'hash.sha256']) || '',
    md5: getPath(normalized, ['file.hashes.md5']) || 
        getPath(raw, ['file.hashes.md5', 'threatInfo.md5', 'file.md5', 'hash.md5']) || '',
    file_depth: Number(getPath(normalized, ['file.depth', 'file.analysis.depth']) || 
                      getPath(raw, ['threatInfo.fileDepth', 'file.depth']) || 0),
    file_entropy: Number(getPath(normalized, ['file.analysis.entropy']) || 
                        getPath(raw, ['threatInfo.fileEntropy', 'file.entropy']) || 0),
    
    // Network
    source_ip: getPath(normalized, ['src.ip', 'source.ip']) || 
              getPath(raw, ['source.ip', 'src_ip', 'network.src_ip']) || 
              ipAddresses[0] || '',
    dest_ip: getPath(normalized, ['dst.ip', 'destination.ip']) || 
            getPath(raw, ['destination.ip', 'dst_ip', 'network.dst_ip']) || '',
    source_port: Number(getPath(normalized, ['src.port', 'source.port']) || 
                       getPath(raw, ['source.port', 'src_port']) || 0),
    dest_port: Number(getPath(normalized, ['dst.port', 'destination.port']) || 
                     getPath(raw, ['destination.port', 'dst_port']) || 0),
    
    // File reputation/verification
    file_verification_type: getPath(normalized, ['file.verification.type']) || 
                           getPath(raw, ['targetFileInfo.fileVerificationType', 'file.verification.type']) || '',
    file_signature_certificate_status: getPath(normalized, ['file.signature.certificate.status']) || 
                                       getPath(raw, ['targetFileInfo.certificateStatus', 'file.certificate.status']) || '',
    file_signature_certificate_issuer: getPath(normalized, ['file.signature.certificate.issuer']) || 
                                       getPath(raw, ['targetFileInfo.certificateIssuer', 'file.certificate.issuer']) || '',
    file_reputation_score: String(getPath(normalized, ['file.reputation.score']) || 
                                   getPath(raw, ['file.reputation.score', 'targetFileInfo.reputationScore', 'file.reputation']) || 
                                   // Keep string reputation scores as-is
                                   'unknown'),
    
    // Device
    device_hostname: getPath(normalized, ['device.hostname']) || 
                    getPath(raw, ['agentRealtimeInfo.agentComputerName', 'device.hostname', 'host.name', 'agentDetectionInfo.agentComputerName']) || '',
    device_domain: getPath(normalized, ['device.domain']) || 
                  getPath(raw, ['agentDetectionInfo.agentDomain', 'device.domain', 'host.domain']) || '',
    device_uuid: getPath(normalized, ['device.uuid']) || 
                getPath(raw, ['agentRealtimeInfo.agentUuid', 'device.uuid', 'host.uuid']) || '',
    device_os_type: getPath(normalized, ['device.os.type']) || 
                   getPath(raw, ['agentRealtimeInfo.agentOsType', 'os.type']) || '',
    device_os_name: getPath(normalized, ['device.os.name']) || 
                   getPath(raw, ['device.os.name', 'agentRealtimeInfo.agentOsName', 'os.name']) || '',
    device_os_build: getPath(normalized, ['device.os.build']) || 
                     getPath(raw, ['device.os.build', 'agentRealtimeInfo.agentOsBuild', 'os.build']) || '',
    device_type: getPath(normalized, ['device.type']) || 
                getPath(raw, ['device.type', 'agentRealtimeInfo.deviceType', 'agent_machine_type']) || '',
    device_ipv4_addresses: ipAddresses,
    
    // Device interface details
    device_interface_names: [getPath(normalized, ['device.interface.name']) || 
                            getPath(raw, ['device.interface.name']) || ''].filter(Boolean),
    device_interface_ips: [getPath(normalized, ['device.interface.ip']) || 
                          getPath(raw, ['device.interface.ip']) || ''].filter(Boolean),
    device_interface_macs: [getPath(normalized, ['device.interface.mac']) || 
                           getPath(raw, ['device.interface.mac']) || ''].filter(Boolean),
    
    // Device location
    device_location_uid: getPath(normalized, ['device.location.uid']) || 
                        getPath(raw, ['device.location.uid']) || '',
    device_location_desc: getPath(normalized, ['device.location.desc']) || 
                         getPath(raw, ['device.location.desc']) || '',
    
    // Device groups
    device_group_names: Array.isArray(getPath(normalized, ['device.groups'])) ? 
                       getPath(normalized, ['device.groups']).map((g: any) => g.name).filter(Boolean) :
                       (Array.isArray(getPath(raw, ['device.groups'])) ? 
                        getPath(raw, ['device.groups']).map((g: any) => g.name).filter(Boolean) : []),
    device_group_uids: Array.isArray(getPath(normalized, ['device.groups'])) ? 
                      getPath(normalized, ['device.groups']).map((g: any) => g.uid).filter(Boolean) :
                      (Array.isArray(getPath(raw, ['device.groups'])) ? 
                       getPath(raw, ['device.groups']).map((g: any) => g.uid).filter(Boolean) : []),
    
    // Agent information
    agent_state: getPath(normalized, ['device.agents[0].state']) || 
                getPath(raw, ['device.agents[0].state', 'agentRealtimeInfo.agentState', 'agent.state']) || '',
    agent_is_active: Boolean(getPath(normalized, ['device.is_active']) || 
                            getPath(raw, ['device.is_active', 'agentRealtimeInfo.isActive', 'agent.is_active']) || false),
    
    // Network status
    device_network_status: getPath(normalized, ['device.network.status']) || 
                          getPath(raw, ['device.network.status', 'agentRealtimeInfo.networkStatus', 'network.status']) || '',
    
    // Malware information
    malware_names: Array.isArray(getPath(normalized, ['malware'])) ? 
                   getPath(normalized, ['malware']).map((m: any) => m.name).filter(Boolean) :
                   (getPath(raw, ['threatInfo.malwareName']) ? [getPath(raw, ['threatInfo.malwareName'])] : []),
    malware_classification_ids: Array.isArray(getPath(normalized, ['malware'])) ? 
                               getPath(normalized, ['malware']).map((m: any) => m.classification_ids).flat().filter(Boolean) :
                               (getPath(raw, ['threatInfo.malwareClassification']) ? [getPath(raw, ['threatInfo.malwareClassification'])] : []),
    
    // Enrichment data (basic extraction - arrays will be populated by external enrichment services)
    enrichments_data_name: Array.isArray(getPath(normalized, ['enrichments'])) ? 
                          getPath(normalized, ['enrichments']).map((e: any) => e.data?.name).filter(Boolean) : [],
    enrichments_data_type: Array.isArray(getPath(normalized, ['enrichments'])) ? 
                          getPath(normalized, ['enrichments']).map((e: any) => e.data?.type).filter(Boolean) : [],
    enrichments_data_classification: Array.isArray(getPath(normalized, ['enrichments'])) ? 
                                    getPath(normalized, ['enrichments']).map((e: any) => e.data?.classification).filter(Boolean) : [],
    
    // Threat/Detection
    severity_id: severity.id,
    severity_name: severity.name,
    confidence_level: Number(getPath(normalized, ['threat.confidence']) || 
                            getPath(raw, ['threatInfo.confidenceLevel', 'confidence']) || 0),
    classification: getPath(normalized, ['threat.classification']) || 
                   getPath(raw, ['threatInfo.classification', 'classification']) || '',
    threat_name: getPath(normalized, ['threat.name']) || 
                getPath(raw, ['threatInfo.threatName', 'threat.name']) || '',
    detection_type: getPath(normalized, ['threat.detection.type']) || 
                   getPath(raw, ['threatInfo.detectionType', 'detection.type']) || '',
    analyst_verdict: getPath(normalized, ['threat.verdict']) || 
                    getPath(raw, ['threatInfo.analystVerdict', 'verdict']) || '',
    indicators: Array.isArray(getPath(normalized, ['threat.indicators'])) ? 
               getPath(normalized, ['threat.indicators']) : 
               (getPath(raw, ['threatInfo.indicators']) ? [getPath(raw, ['threatInfo.indicators'])] : []),
    
    // Email
    email_from: getPath(normalized, ['email.sender', 'email.from']) || 
               getPath(raw, ['email.from', 'email.sender']) || '',
    email_to: getPath(normalized, ['email.recipient', 'email.to']) || 
             getPath(raw, ['email.to', 'email.recipient']) || '',
    email_subject: getPath(normalized, ['email.subject']) || 
                  getPath(raw, ['email.subject']) || '',
    
    // URLs
    url: getPath(normalized, ['event.url']) || 
        getPath(raw, ['url', 'event.url']) || '',
    
    // Status
    incident_status: getPath(normalized, ['incident.status']) || 
                    getPath(raw, ['threatInfo.incidentStatus', 'incident.status']) || '',
    mitigation_status: getPath(normalized, ['remediation.status']) || 
                      getPath(raw, ['mitigationStatus.0.status', 'mitigation.status']) || '',
    
    // Remediation details
    remediation_uid: getPath(normalized, ['remediation.uid']) || 
                    getPath(raw, ['remediation.uid']) || '',
    remediation_desc: getPath(normalized, ['remediation.desc']) || 
                     getPath(raw, ['remediation.desc']) || '',
    remediation_result: getPath(normalized, ['remediation.result']) || 
                       getPath(raw, ['remediation.result']) || '',
    remediation_start_time: getPath(normalized, ['remediation.start_time']) || 
                           getPath(raw, ['remediation.start_time']) || '',
    remediation_end_time: getPath(normalized, ['remediation.end_time']) || 
                         getPath(raw, ['remediation.end_time']) || ''
  };
  
  // Debug output showing what was actually extracted
  console.log('DEBUG - Final extracted field values:');
  console.log('- sha1:', extractedFields.sha1);
  console.log('- actor_user:', extractedFields.actor_user);
  console.log('- device_hostname:', extractedFields.device_hostname);
  console.log('- file_reputation_score:', extractedFields.file_reputation_score);
  console.log('- device_ipv4_addresses:', extractedFields.device_ipv4_addresses);
  console.log('- threat_name:', extractedFields.threat_name);
  console.log('- file_name:', extractedFields.file_name);
  console.log('- file_extension_type:', extractedFields.file_extension_type);
  console.log('- agent_state:', extractedFields.agent_state);
  console.log('- agent_is_active:', extractedFields.agent_is_active);
  console.log('- device_network_status:', extractedFields.device_network_status);
  console.log('- device_os_build:', extractedFields.device_os_build);
  console.log('- device_type:', extractedFields.device_type);
  console.log('- device_interface_names:', extractedFields.device_interface_names);
  console.log('- device_location_desc:', extractedFields.device_location_desc);
  console.log('- device_group_names:', extractedFields.device_group_names);
  console.log('- remediation_desc:', extractedFields.remediation_desc);
  console.log('- remediation_result:', extractedFields.remediation_result);
  console.log('=== END FIELD EXTRACTION DEBUG ===');
  
  return extractedFields;
}

/**
 * Convert extracted fields to ClickHouse insert format
 */
export function fieldsToClickHouseRow(fields: ExtractedFields, normalized: any): any {
  return {
    // Identity
    alpha_id: fields.alpha_id || '',
    alert_id: fields.alert_id || '',
    event_id: fields.event_id || '',
    threat_id: fields.threat_id || '',
    canonical_id: fields.canonical_id || '',
    
    // Source/Vendor
    source_vendor: fields.source_vendor || '',
    source_product: fields.source_product || '',
    
    // Time fields
    event_time: fields.event_time || new Date().toISOString(),
    identified_at: fields.identified_at || new Date().toISOString(),
    ingested_at: fields.ingested_at || new Date().toISOString(),
    
    // Process/Actor
    originator_process: fields.process_name || '',
    malicious_process_arguments: fields.process_args || '',
    process_user: fields.process_user || '',
    process_user_domain: fields.process_user_domain || '',
    actor_user_name: fields.actor_user || '',
    is_fileless: fields.is_fileless ? 1 : 0,
    
    // File
    file_name: fields.file_name || '',
    file_path: fields.file_path || '',
    file_size: fields.file_size || 0,
    file_extension: fields.file_extension || '',
    file_extension_type: fields.file_extension_type || '',
    file_uid: fields.file_uid || '',
    sha1: fields.sha1 || '',
    sha256: fields.sha256 || '',
    md5: fields.md5 || '',
    file_depth: fields.file_depth || 0,
    file_entropy: fields.file_entropy || 0,
    
    // File reputation (now string)
    file_reputation_score: fields.file_reputation_score || '',
    
    // Network
    source_ip: fields.source_ip || '',
    dest_ip: fields.dest_ip || '',
    source_port: fields.source_port || 0,
    dest_port: fields.dest_port || 0,
    
    // Device
    agent_computer_name: fields.device_hostname || '',
    device_domain: fields.device_domain || '',
    device_uuid: fields.device_uuid || '',
    agent_os_type: fields.device_os_type || '',
    device_os_name: fields.device_os_name || '',
    device_os_build: fields.device_os_build || '',
    device_type: fields.device_type || '',
    device_ipv4_addresses: fields.device_ipv4_addresses || [],
    
    // Device interface/location/groups
    device_interface_names: fields.device_interface_names || [],
    device_interface_ips: fields.device_interface_ips || [],
    device_interface_macs: fields.device_interface_macs || [],
    device_location_uid: fields.device_location_uid || '',
    device_location_desc: fields.device_location_desc || '',
    device_group_names: fields.device_group_names || [],
    device_group_uids: fields.device_group_uids || [],
    
    // Agent/Network information
    agent_state: fields.agent_state || '',
    agent_is_active: fields.agent_is_active ? 1 : 0,
    device_network_status: fields.device_network_status || '',
    
    // Threat/Detection
    severity_id: fields.severity_id || 0,
    severity_name: fields.severity_name || '',
    confidence_level: fields.confidence_level || 0,
    classification: fields.classification || '',
    threat_name: fields.threat_name || '',
    detection_type: fields.detection_type || '',
    analyst_verdict: fields.analyst_verdict || '',
    indicators: fields.indicators || [],
    
    // Email
    email_from: fields.email_from || '',
    email_to: fields.email_to || '',
    email_subject: fields.email_subject || '',
    
    // URLs
    url: fields.url || '',
    
    // Status
    incident_status: fields.incident_status || '',
    mitigation_status: fields.mitigation_status || '',
    
    // Remediation details
    remediation_uid: fields.remediation_uid || '',
    remediation_desc: fields.remediation_desc || '',
    remediation_result: fields.remediation_result || '',
    remediation_start_time: fields.remediation_start_time || '',
    remediation_end_time: fields.remediation_end_time || '',
    
    // Store the full normalized object
    normalized: normalized || {},
    
    // Version for ReplacingMergeTree
    version: Math.floor(new Date(fields.ingested_at).getTime() / 1000)
  };
}
