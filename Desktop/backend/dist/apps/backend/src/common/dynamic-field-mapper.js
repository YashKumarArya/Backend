"use strict";
/**
 * Dynamic Field Discovery and Mapping System
 * Intelligently discovers and maps fields from unknown alert formats
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.dynamicFieldMapping = dynamicFieldMapping;
exports.applyDynamicMappings = applyDynamicMappings;
/**
 * Semantic field patterns for intelligent mapping
 */
const SEMANTIC_PATTERNS = [
    // File-related patterns
    { pattern: /.*(?:file|File).*(?:name|Name)/, confidence: 0.95, ocsfPath: 'file.name', dataType: 'string', priority: 1 },
    { pattern: /.*(?:file|File).*(?:path|Path)/, confidence: 0.95, ocsfPath: 'file.path', dataType: 'string', priority: 1 },
    { pattern: /.*(?:file|File).*(?:size|Size)/, confidence: 0.90, ocsfPath: 'file.size', dataType: 'number', priority: 1 },
    { pattern: /.*(?:sha256|SHA256|hash256)/, confidence: 0.98, ocsfPath: 'file.hashes.sha256', dataType: 'string', priority: 1 },
    { pattern: /.*(?:sha1|SHA1|hash1)/, confidence: 0.98, ocsfPath: 'file.hashes.sha1', dataType: 'string', priority: 1 },
    { pattern: /.*(?:md5|MD5)/, confidence: 0.98, ocsfPath: 'file.hashes.md5', dataType: 'string', priority: 1 },
    // Process patterns
    { pattern: /.*(?:process|Process).*(?:name|Name)/, confidence: 0.90, ocsfPath: 'process.name', dataType: 'string', priority: 1 },
    { pattern: /.*(?:process|Process).*(?:args|Args|arguments|Arguments|cmdline|commandline)/, confidence: 0.85, ocsfPath: 'process.cmd.args', dataType: 'string', priority: 1 },
    { pattern: /.*(?:process|Process).*(?:user|User|username|Username)/, confidence: 0.85, ocsfPath: 'actor.process.user.name', dataType: 'string', priority: 1 },
    // Device patterns
    { pattern: /.*(?:hostname|Hostname|host|Host|computer|Computer).*(?:name|Name)/, confidence: 0.90, ocsfPath: 'device.hostname', dataType: 'string', priority: 1 },
    { pattern: /.*(?:domain|Domain)/, confidence: 0.80, ocsfPath: 'device.domain', dataType: 'string', priority: 2 },
    { pattern: /.*(?:ip|IP|ipv4|IPv4|address|Address)/, confidence: 0.80, ocsfPath: 'device.ipv4_addresses', dataType: 'array', priority: 2 },
    { pattern: /.*(?:mac|MAC|macAddress|MacAddress)/, confidence: 0.85, ocsfPath: 'device.interface.mac', dataType: 'string', priority: 2 },
    // Threat patterns
    { pattern: /.*(?:threat|Threat).*(?:name|Name|title|Title)/, confidence: 0.90, ocsfPath: 'threat.name', dataType: 'string', priority: 1 },
    { pattern: /.*(?:threat|Threat).*(?:id|Id|ID)/, confidence: 0.95, ocsfPath: 'threat.id', dataType: 'string', priority: 1 },
    { pattern: /.*(?:confidence|Confidence|score|Score)/, confidence: 0.75, ocsfPath: 'threat.confidence', dataType: 'number', priority: 2 },
    { pattern: /.*(?:severity|Severity|level|Level)/, confidence: 0.80, ocsfPath: 'severity_id', dataType: 'number', priority: 2 },
    { pattern: /.*(?:classification|Classification|category|Category)/, confidence: 0.80, ocsfPath: 'threat.classification', dataType: 'string', priority: 2 },
    { pattern: /.*(?:verdict|Verdict|status|Status)/, confidence: 0.75, ocsfPath: 'threat.verdict', dataType: 'string', priority: 2 },
    // Time patterns
    { pattern: /.*(?:time|Time|timestamp|Timestamp|created|Created|detected|Detected).*(?:at|At)$/, confidence: 0.85, ocsfPath: 'time', dataType: 'string', priority: 1 },
    { pattern: /.*(?:created|Created|ingested|Ingested).*(?:at|At|time|Time)/, confidence: 0.80, ocsfPath: 'time', dataType: 'string', priority: 2 },
    // Network patterns
    { pattern: /.*(?:source|Source).*(?:ip|IP|address|Address)/, confidence: 0.85, ocsfPath: 'src_endpoint.ip', dataType: 'string', priority: 1 },
    { pattern: /.*(?:dest|destination|Dest|Destination).*(?:ip|IP|address|Address)/, confidence: 0.85, ocsfPath: 'dst_endpoint.ip', dataType: 'string', priority: 1 },
    { pattern: /.*(?:source|Source).*(?:port|Port)/, confidence: 0.85, ocsfPath: 'src_endpoint.port', dataType: 'number', priority: 1 },
    { pattern: /.*(?:dest|destination|Dest|Destination).*(?:port|Port)/, confidence: 0.85, ocsfPath: 'dst_endpoint.port', dataType: 'number', priority: 1 },
    // Email patterns
    { pattern: /.*(?:email|Email|mail|Mail).*(?:from|From|sender|Sender)/, confidence: 0.90, ocsfPath: 'email.from', dataType: 'string', priority: 1 },
    { pattern: /.*(?:email|Email|mail|Mail).*(?:to|To|recipient|Recipient)/, confidence: 0.90, ocsfPath: 'email.to', dataType: 'string', priority: 1 },
    { pattern: /.*(?:subject|Subject)/, confidence: 0.75, ocsfPath: 'email.subject', dataType: 'string', priority: 2 },
    // URL patterns
    { pattern: /.*(?:url|URL|uri|URI|link|Link)/, confidence: 0.85, ocsfPath: 'http_request.url.text', dataType: 'string', priority: 1 },
    // OS patterns
    { pattern: /.*(?:os|OS|operating|Operating).*(?:type|Type)/, confidence: 0.85, ocsfPath: 'device.os.type', dataType: 'string', priority: 1 },
    { pattern: /.*(?:os|OS|operating|Operating).*(?:name|Name|version|Version)/, confidence: 0.80, ocsfPath: 'device.os.name', dataType: 'string', priority: 2 },
    // Agent patterns
    { pattern: /.*(?:agent|Agent).*(?:version|Version)/, confidence: 0.85, ocsfPath: 'device.agents[].version', dataType: 'string', priority: 1 },
    { pattern: /.*(?:agent|Agent).*(?:state|State|status|Status)/, confidence: 0.80, ocsfPath: 'device.agents[].state', dataType: 'string', priority: 2 }
];
/**
 * Vendor-specific field mappings for known formats
 */
const VENDOR_MAPPINGS = {
    'sentinelone': {
        'threatInfo.threatName': 'threat.name',
        'threatInfo.threatId': 'threat.id',
        'threatInfo.filePath': 'file.path',
        'threatInfo.sha256': 'file.hashes.sha256',
        'agentRealtimeInfo.agentComputerName': 'device.hostname'
    },
    'crowdstrike': {
        'detection.file_path': 'file.path',
        'detection.sha256': 'file.hashes.sha256',
        'device.hostname': 'device.hostname',
        'detection.threat_name': 'threat.name'
    },
    'microsoft_defender': {
        'AlertTitle': 'threat.name',
        'SHA256': 'file.hashes.sha256',
        'FileName': 'file.name',
        'MachineName': 'device.hostname'
    },
    'paloalto': {
        'threat_name': 'threat.name',
        'file_name': 'file.name',
        'src_ip': 'src_endpoint.ip',
        'dst_ip': 'dst_endpoint.ip'
    }
};
/**
 * Recursively discover all field paths in an object
 */
function discoverFieldPaths(obj, prefix = '') {
    if (!obj || typeof obj !== 'object') {
        return [];
    }
    const paths = [];
    for (const [key, value] of Object.entries(obj)) {
        const currentPath = prefix ? `${prefix}.${key}` : key;
        if (value !== null && value !== undefined) {
            paths.push(currentPath);
            if (Array.isArray(value) && value.length > 0 && typeof value[0] === 'object') {
                // For arrays of objects, explore the first element
                const arrayPaths = discoverFieldPaths(value[0], `${currentPath}[]`);
                paths.push(...arrayPaths);
            }
            else if (typeof value === 'object' && !Array.isArray(value)) {
                // For nested objects
                const nestedPaths = discoverFieldPaths(value, currentPath);
                paths.push(...nestedPaths);
            }
        }
    }
    return paths;
}
/**
 * Detect vendor based on field patterns
 */
function detectVendor(fieldPaths) {
    const vendorIndicators = {
        'sentinelone': ['threatInfo', 'agentRealtimeInfo', 'agentDetectionInfo'],
        'crowdstrike': ['detection', 'device.platform_name', 'behaviors'],
        'microsoft_defender': ['AlertTitle', 'MachineId', 'Evidence'],
        'paloalto': ['threat_name', 'src_user', 'dst_zone'],
        'fortinet': ['devname', 'eventtype', 'subtype'],
        'checkpoint': ['log_id', 'product', 'rule_name']
    };
    for (const [vendor, indicators] of Object.entries(vendorIndicators)) {
        const matches = indicators.filter(indicator => fieldPaths.some(path => path.includes(indicator)));
        if (matches.length >= 2) {
            return vendor;
        }
    }
    return null;
}
/**
 * Apply semantic patterns to discover field mappings
 */
function applySemanticPatterns(fieldPaths, rawData) {
    const mappings = {};
    for (const fieldPath of fieldPaths) {
        let bestMatch = null;
        let highestScore = 0;
        for (const pattern of SEMANTIC_PATTERNS) {
            if (pattern.pattern.test(fieldPath)) {
                const score = pattern.confidence * (1 / pattern.priority);
                if (score > highestScore) {
                    highestScore = score;
                    bestMatch = pattern;
                }
            }
        }
        if (bestMatch && highestScore > 0.5) { // Minimum confidence threshold
            mappings[fieldPath] = bestMatch;
        }
    }
    return mappings;
}
/**
 * Validate data type compatibility
 */
function validateDataType(value, expectedType) {
    switch (expectedType) {
        case 'string':
            return typeof value === 'string';
        case 'number':
            return typeof value === 'number' || !isNaN(Number(value));
        case 'boolean':
            return typeof value === 'boolean' || value === 'true' || value === 'false';
        case 'array':
            return Array.isArray(value);
        case 'object':
            return typeof value === 'object' && value !== null && !Array.isArray(value);
        default:
            return true;
    }
}
/**
 * Get value from nested path with array support
 */
function getNestedValue(obj, path) {
    const parts = path.split('.');
    let current = obj;
    for (const part of parts) {
        if (current === null || current === undefined) {
            return undefined;
        }
        if (part.includes('[]')) {
            const key = part.replace('[]', '');
            if (Array.isArray(current[key]) && current[key].length > 0) {
                current = current[key][0];
            }
            else {
                return undefined;
            }
        }
        else {
            current = current[part];
        }
    }
    return current;
}
/**
 * Main dynamic field mapping function
 */
function dynamicFieldMapping(rawData) {
    // Step 1: Discover all field paths
    const fieldPaths = discoverFieldPaths(rawData);
    console.log(`[DYNAMIC MAPPER] Discovered ${fieldPaths.length} field paths`);
    // Step 2: Detect vendor
    const detectedVendor = detectVendor(fieldPaths);
    console.log(`[DYNAMIC MAPPER] Detected vendor: ${detectedVendor || 'unknown'}`);
    // Step 3: Apply vendor-specific mappings first
    const mappedFields = {};
    if (detectedVendor && VENDOR_MAPPINGS[detectedVendor]) {
        for (const [rawPath, ocsfPath] of Object.entries(VENDOR_MAPPINGS[detectedVendor])) {
            if (fieldPaths.includes(rawPath)) {
                mappedFields[rawPath] = ocsfPath;
            }
        }
    }
    // Step 4: Apply semantic patterns for unmapped fields
    const unmappedPaths = fieldPaths.filter(path => !mappedFields[path]);
    const semanticMappings = applySemanticPatterns(unmappedPaths, rawData);
    // Step 5: Validate and add semantic mappings
    const discoveredPatterns = [];
    for (const [rawPath, pattern] of Object.entries(semanticMappings)) {
        const value = getNestedValue(rawData, rawPath);
        if (validateDataType(value, pattern.dataType)) {
            mappedFields[rawPath] = pattern.ocsfPath;
            discoveredPatterns.push(pattern);
        }
    }
    // Step 6: Calculate confidence
    const totalFields = fieldPaths.length;
    const mappedCount = Object.keys(mappedFields).length;
    const confidence = totalFields > 0 ? (mappedCount / totalFields) : 0;
    // Step 7: Identify unmapped fields
    const unmappedFields = fieldPaths.filter(path => !mappedFields[path]);
    console.log(`[DYNAMIC MAPPER] Mapped ${mappedCount}/${totalFields} fields (${(confidence * 100).toFixed(1)}%)`);
    console.log(`[DYNAMIC MAPPER] Unmapped fields: ${unmappedFields.length}`);
    return {
        mappedFields,
        unmappedFields,
        confidence,
        discoveredPatterns
    };
}
/**
 * Apply dynamic mappings to create OCSF structure
 */
function applyDynamicMappings(rawData, mappings) {
    const ocsfData = {};
    for (const [rawPath, ocsfPath] of Object.entries(mappings.mappedFields)) {
        const value = getNestedValue(rawData, rawPath);
        if (value !== undefined && value !== null && value !== '') {
            // Set nested value in OCSF structure
            setNestedValue(ocsfData, ocsfPath, value);
        }
    }
    return ocsfData;
}
/**
 * Set value in nested object structure
 */
function setNestedValue(obj, path, value) {
    const parts = path.split('.');
    let current = obj;
    for (let i = 0; i < parts.length - 1; i++) {
        const part = parts[i];
        if (part.includes('[]')) {
            const key = part.replace('[]', '');
            if (!current[key]) {
                current[key] = [];
            }
            if (current[key].length === 0) {
                current[key].push({});
            }
            current = current[key][0];
        }
        else {
            if (!current[part]) {
                current[part] = {};
            }
            current = current[part];
        }
    }
    const finalPart = parts[parts.length - 1];
    if (finalPart.includes('[]')) {
        const key = finalPart.replace('[]', '');
        if (!current[key]) {
            current[key] = [];
        }
        if (Array.isArray(value)) {
            current[key] = value;
        }
        else {
            current[key] = [value];
        }
    }
    else {
        current[finalPart] = value;
    }
}
//# sourceMappingURL=dynamic-field-mapper.js.map