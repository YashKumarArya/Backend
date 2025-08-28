"use strict";
/**
 * EDR → OCSF Normalizer (TypeScript)
 * Converted from edrnormal.py - maintains exact mapping compatibility
 * Handles raw EDR alerts and converts them to OCSF v5 format
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.DB_TO_OCSF_MAPPING = exports.OCSF_ARRAY_TARGETS = exports.OCSF_MAPPED = void 0;
exports.getNested = getNested;
exports.isEmpty = isEmpty;
exports.toConfidence = toConfidence;
exports.boolToCertStatus = boolToCertStatus;
exports.extFromPath = extFromPath;
exports.ensureList = ensureList;
exports.flattenToDot = flattenToDot;
exports.splitProcessUser = splitProcessUser;
exports.heuristicMapToOCSF = heuristicMapToOCSF;
exports.buildIpv4List = buildIpv4List;
exports.iterAlertItems = iterAlertItems;
exports.normalizeItemShape = normalizeItemShape;
exports.unflattenDotmap = unflattenDotmap;
exports.buildMetadataProductNames = buildMetadataProductNames;
exports.buildEnrichmentsFlat = buildEnrichmentsFlat;
exports.normalizeOneToNested = normalizeOneToNested;
exports.normalizeEDRPayload = normalizeEDRPayload;
exports.mapDatabaseRowToOCSF = mapDatabaseRowToOCSF;
// ------------------- HELPERS -------------------
/**
 * Dot-path getter with '[]' meaning 'first element of array' for that segment.
 * Example: 'mitigationStatus[].status' -> mitigationStatus[0]['status']
 */
function getNested(obj, path, defaultValue = null) {
    let cur = obj;
    for (const raw of path.split('.')) {
        if (cur === null || cur === undefined) {
            return defaultValue;
        }
        if (raw.endsWith('[]')) {
            const key = raw.slice(0, -2);
            if (typeof cur !== 'object' || !(key in cur)) {
                return defaultValue;
            }
            const lst = cur[key];
            if (!Array.isArray(lst) || lst.length === 0) {
                return defaultValue;
            }
            cur = lst[0];
        }
        else {
            if (typeof cur === 'object' && cur !== null && raw in cur) {
                cur = cur[raw];
            }
            else {
                return defaultValue;
            }
        }
    }
    return cur;
}
function isEmpty(v) {
    if (v === null || v === undefined)
        return true;
    if (typeof v === 'string' && v.trim() === '')
        return true;
    if (Array.isArray(v) && v.length === 0)
        return true;
    if (typeof v === 'object' && Object.keys(v).length === 0)
        return true;
    return false;
}
/**
 * Convert vendor strings to 0..100 confidence scale
 */
function toConfidence(val) {
    if (typeof val === 'number') {
        const n = Math.floor(val);
        return Math.max(0, Math.min(100, n));
    }
    if (typeof val === 'string') {
        const m = val.trim().toLowerCase();
        const mapping = {
            critical: 95,
            malicious: 90,
            high: 85,
            medium: 60,
            suspicious: 50,
            low: 30,
            benign: 10,
            informational: 10,
        };
        return mapping[m] ?? 70;
    }
    return null;
}
function boolToCertStatus(v) {
    if (v === true)
        return 'valid';
    if (v === false)
        return 'invalid';
    return null;
}
function extFromPath(fp) {
    if (typeof fp === 'string' && fp.includes('.')) {
        const ext = fp.split('.').pop()?.trim().toLowerCase();
        return ext || null;
    }
    return null;
}
function ensureList(x) {
    if (x === null || x === undefined)
        return [];
    if (Array.isArray(x))
        return x;
    return [x];
}
/**
 * Flatten a nested object into dot/list-notation keys compatible with unflattenDotmap.
 * Example outputs:
 *  - a.b.c           => key: 'a.b.c'
 *  - arr[0].x        => key: 'arr[0].x'
 */
function flattenToDot(obj, prefix = '') {
    const out = {};
    const makeKey = (k) => (prefix ? `${prefix}.${k}` : k);
    if (Array.isArray(obj)) {
        obj.forEach((v, i) => {
            if (v !== null && typeof v === 'object') {
                Object.assign(out, flattenToDot(v, makeKey(`[${i}]`)));
            }
            else {
                out[makeKey(`[${i}]`)] = v;
            }
        });
        return out;
    }
    if (obj && typeof obj === 'object') {
        for (const [k, v] of Object.entries(obj)) {
            if (Array.isArray(v)) {
                v.forEach((iv, i) => {
                    if (iv !== null && typeof iv === 'object') {
                        Object.assign(out, flattenToDot(iv, makeKey(`${k}[${i}]`)));
                    }
                    else {
                        out[makeKey(`${k}[${i}]`)] = iv;
                    }
                });
            }
            else if (v !== null && typeof v === 'object') {
                Object.assign(out, flattenToDot(v, makeKey(k)));
            }
            else {
                out[makeKey(k)] = v;
            }
        }
        return out;
    }
    // Primitive at root
    if (prefix)
        out[prefix] = obj;
    return out;
}
/**
 * Split 'DOMAIN\\user' → [domain, user]
 */
function splitProcessUser(usernameRaw) {
    if (typeof usernameRaw !== 'string' || !usernameRaw.includes('\\')) {
        return [null, null];
    }
    const parts = usernameRaw.split('\\');
    const domain = parts[0] || null;
    const user = parts[1] || null;
    return [domain, user];
}
// ------------------- HEURISTIC MAPPING -------------------
const RE_IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b/;
const RE_IPV6 = /\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b/;
const RE_SHA256 = /\b[a-fA-F0-9]{64}\b/;
const RE_SHA1 = /\b[a-fA-F0-9]{40}\b/;
const RE_MD5 = /\b[a-fA-F0-9]{32}\b/;
const RE_MAC = /\b([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})\b/;
// lightweight key synonyms → OCSF path (best-effort)
const KEY_SYNONYMS = [
    [/^(file_?path|path|filepath)$/i, 'file.path'],
    [/^(file_?name|filename|name)$/i, 'file.name'],
    [/^(image|image_?path|binary|exe|process_?path)$/i, 'process.path'],
    [/^(sha256|file_?sha256)$/i, 'file.hashes.sha256'],
    [/^(sha1|file_?sha1)$/i, 'file.hashes.sha1'],
    [/^(md5|file_?md5)$/i, 'file.hashes.md5'],
    [/^(user_?name|username|user)$/i, 'actor.user.name'],
    [/^(domain|user_?domain)$/i, 'actor.process.user.domain'],
    [/^(hostname|host|computer_?name)$/i, 'device.hostname'],
    [/^(uuid|device_?uuid)$/i, 'device.uuid'],
    [/^(os_?name)$/i, 'device.os.name'],
    [/^(os_?type|platform)$/i, 'device.os.type'],
    [/^(cmd(line)?|command(_?line)?)$/i, 'process.cmd.args'],
    [/^(process|proc_?name|process_?name)$/i, 'process.name'],
    [/^(pid|process_?id)$/i, 'process.pid'],
    [/^(ppid|parent_?process_?id)$/i, 'process.parent.pid'],
    [/^(parent_?process|parent_?image|parent_?proc_?name)$/i, 'process.parent.name'],
    [/^(external_?ip|public_?ip)$/i, 'device.interface.ip'],
    [/^(src_?ip|source_?ip)$/i, 'device.ipv4_addresses'],
    [/^(dst_?ip|dest(ination)?_?ip)$/i, 'device.ipv4_addresses'],
    [/^(site_?id)$/i, 'device.location.uid'],
    [/^(site_?name)$/i, 'device.location.desc'],
    [/^(group_?id)$/i, 'device.groups[].uid'],
    [/^(group_?name)$/i, 'device.groups[].name'],
    [/^(agent_?version)$/i, 'device.agents[].version'],
    [/^(agent_?state|mitigation_?mode)$/i, 'device.agents[].state'],
    [/^(mac|mac_?address)$/i, 'device.interface.mac'],
    [/^(classification)$/i, 'threat.classification'],
    [/^(confidence(_?level)?|confidence)$/i, 'threat.confidence'],
    [/^(verdict)$/i, 'threat.verdict'],
    [/^(severity(_?name)?|severity)$/i, 'severity_name'],
    [/^(incident_?status)$/i, 'incident.status'],
    [/^(incident_?desc|description)$/i, 'incident.desc'],
];
function detectByValuePattern(val) {
    if (typeof val === 'string') {
        const v = val.trim();
        if (RE_SHA256.test(v))
            return 'file.hashes.sha256';
        if (RE_SHA1.test(v))
            return 'file.hashes.sha1';
        if (RE_MD5.test(v))
            return 'file.hashes.md5';
        if (RE_IPV4.test(v))
            return 'device.ipv4_addresses';
        if (RE_IPV6.test(v))
            return 'device.ipv6_addresses';
        if (RE_MAC.test(v))
            return 'device.interface.mac';
    }
    return null;
}
/**
 * Heuristic mapper: attempts to map unknown vendor fields to OCSF paths.
 * It returns flat OCSF dot paths to values, and the set of source keys consumed.
 */
function heuristicMapToOCSF(srcFlat) {
    const flatOCSF = {};
    const used = new Set();
    for (const [k, v] of Object.entries(srcFlat)) {
        // Skip obvious internal keys
        if (k.startsWith('enrichments[') || k.startsWith('malware['))
            continue;
        let mapped = null;
        // 1) direct synonyms on last segment only
        const lastSeg = k.split('.').pop() || k;
        for (const [re, target] of KEY_SYNONYMS) {
            if (re.test(lastSeg)) {
                mapped = target;
                break;
            }
        }
        // 2) value-based pattern
        if (!mapped) {
            mapped = detectByValuePattern(v);
        }
        if (mapped) {
            // Normalize special targets
            let outVal = v;
            if (mapped === 'threat.confidence')
                outVal = toConfidence(v);
            if (mapped === 'file.signature.certificate.status')
                outVal = boolToCertStatus(v);
            if (mapped === 'device.ipv4_addresses') {
                const ips = Array.isArray(v) ? v : [v];
                outVal = ips
                    .map((s) => (typeof s === 'string' ? s.trim() : null))
                    .filter((s) => !!s && RE_IPV4.test(s));
                // merge if already present
                const prev = flatOCSF[mapped];
                if (Array.isArray(prev)) {
                    const merged = [];
                    const seen = new Set();
                    for (const ip of [...prev, ...outVal]) {
                        if (!seen.has(ip)) {
                            seen.add(ip);
                            merged.push(ip);
                        }
                    }
                    outVal = merged;
                }
            }
            if (mapped === 'device.ipv6_addresses') {
                const ips = Array.isArray(v) ? v : [v];
                outVal = ips
                    .map((s) => (typeof s === 'string' ? s.trim() : null))
                    .filter((s) => !!s && RE_IPV6.test(s));
                const prev = flatOCSF[mapped];
                if (Array.isArray(prev)) {
                    const merged = [];
                    const seen = new Set();
                    for (const ip of [...prev, ...outVal]) {
                        if (!seen.has(ip)) {
                            seen.add(ip);
                            merged.push(ip);
                        }
                    }
                    outVal = merged;
                }
            }
            if (!isEmpty(outVal)) {
                flatOCSF[mapped] = outVal;
                used.add(k);
            }
        }
    }
    return { flatOCSF, usedSrcKeys: used };
}
function buildIpv4List(src) {
    const ips = [];
    const ip1 = getNested(src, 'agentDetectionInfo.agentIpV4');
    if (typeof ip1 === 'string' && ip1.trim()) {
        ips.push(ip1.trim());
    }
    const nis = getNested(src, 'agentRealtimeInfo.networkInterfaces');
    if (Array.isArray(nis)) {
        for (const iface of nis) {
            if (typeof iface === 'object' && iface !== null) {
                const inetList = iface.inet || [];
                for (const ip of inetList) {
                    if (typeof ip === 'string' && ip.trim()) {
                        ips.push(ip.trim());
                    }
                }
            }
        }
    }
    // Dedupe while preserving order
    const seen = new Set();
    const out = [];
    for (const ip of ips) {
        if (!seen.has(ip)) {
            seen.add(ip);
            out.push(ip);
        }
    }
    return out;
}
// ------------------- INPUT SHAPE HANDLERS -------------------
/**
 * Yield alert items from either:
 * - single alert object (old shape), or
 * - wrapper { "data": [ {alert}, ... ] } (new shape).
 */
function iterAlertItems(payload) {
    if (typeof payload === 'object' && payload !== null && 'data' in payload && Array.isArray(payload.data)) {
        return payload.data.filter((item) => typeof item === 'object' && item !== null);
    }
    // Fallback: treat the whole payload as one alert item
    return [payload];
}
function normalizeItemShape(item) {
    /**
     * Make the item compatible with existing mapping logic by converting
     * flat alert fields into the nested structure expected by OCSF_MAPPED.
     * This maps raw alert fields to the Python script's expected structure.
     */
    const s = { ...item };
    const thr = { ...(s.threatInfo || {}) };
    // Map flat alert fields to threatInfo structure
    if (s.threat_name && !thr.threatName)
        thr.threatName = s.threat_name;
    if (s.classification && !thr.classification)
        thr.classification = s.classification;
    if (s.confidence_level && !thr.confidenceLevel)
        thr.confidenceLevel = s.confidence_level;
    if (s.is_fileless !== undefined && !thr.isFileless)
        thr.isFileless = s.is_fileless;
    if (s.is_valid_certificate !== undefined && !thr.isValidCertificate)
        thr.isValidCertificate = s.is_valid_certificate;
    if (s.analyst_verdict && !thr.analystVerdict)
        thr.analystVerdict = s.analyst_verdict;
    if (s.time && !thr.createdAt)
        thr.createdAt = s.time;
    // Handle indicators
    if (!('indicators' in thr) && Array.isArray(s.indicators)) {
        thr.indicators = s.indicators;
    }
    // Create agentRealtimeInfo and agentDetectionInfo structures if device info exists
    if (s.device && typeof s.device === 'object') {
        if (!s.agentRealtimeInfo)
            s.agentRealtimeInfo = {};
        if (!s.agentDetectionInfo)
            s.agentDetectionInfo = {};
        if (s.device.type && !s.agentRealtimeInfo.agentOsType) {
            s.agentRealtimeInfo.agentOsType = s.device.type;
        }
    }
    // Map agent_machine_type to agentRealtimeInfo
    if (s.agent_machine_type && !s.agentRealtimeInfo) {
        s.agentRealtimeInfo = { agentOsType: s.agent_machine_type };
    }
    else if (s.agent_machine_type && s.agentRealtimeInfo && !s.agentRealtimeInfo.agentOsType) {
        s.agentRealtimeInfo.agentOsType = s.agent_machine_type;
    }
    s.threatInfo = thr;
    return s;
}
// ------------------- UNFLATTEN (dot-path → nested) -------------------
const SEG_RE = /([^.[]+)(?:\[(\d*)\])?/;
function unflattenDotmap(flat) {
    /**
     * Convert a flat dict with dot/list-notation keys into nested dict/list JSON.
     * - 'a.b.c'                -> {"a": {"b": {"c": ...}}}
     * - 'arr[1].x'             -> {"arr": [ {}, {"x": ...} ]}
     * - 'device.groups[].uid'  -> {"device": {"groups": [ {"uid": ...} ]}}
     */
    const root = {};
    for (const [path, value] of Object.entries(flat)) {
        let cur = root;
        const parts = path.split('.');
        for (let i = 0; i < parts.length; i++) {
            const part = parts[i];
            const match = part.match(SEG_RE);
            let key, idx;
            if (!match) {
                key = part;
                idx = null;
            }
            else {
                key = match[1];
                idx = match[2] || null;
            }
            const last = (i === parts.length - 1);
            if (idx === null) {
                // Plain object segment
                if (last) {
                    cur[key] = value;
                }
                else {
                    if (!(key in cur) || typeof cur[key] !== 'object' || Array.isArray(cur[key]) || cur[key] === null) {
                        cur[key] = {};
                    }
                    cur = cur[key];
                    // Safety check: ensure cur is not null
                    if (cur === null) {
                        cur = {};
                    }
                }
            }
            else {
                // List segment (idx can be '' for [] placeholder)
                const index = idx === '' ? 0 : parseInt(idx, 10);
                if (!(key in cur) || !Array.isArray(cur[key])) {
                    cur[key] = [];
                }
                // Extend to fit index
                while (cur[key].length <= index) {
                    cur[key].push({});
                }
                if (last) {
                    cur[key][index] = value;
                }
                else {
                    if (typeof cur[key][index] !== 'object' || Array.isArray(cur[key][index])) {
                        cur[key][index] = {};
                    }
                    cur = cur[key][index];
                }
            }
        }
    }
    return root;
}
// ------------------- OCSF MAPPINGS -------------------
exports.OCSF_MAPPED = [
    ['threatInfo.filePath', 'file.path'],
    ['threatInfo.fileExtensionType', 'file.extension'],
    ['threatInfo.sha256', 'file.hashes.sha256'],
    ['threatInfo.sha1', 'file.hashes.sha1'],
    ['threatInfo.md5', 'file.hashes.md5'],
    ['threatInfo.originatorProcess', 'process.name'],
    ['threatInfo.detectionType', 'threat.detection.type'],
    ['threatInfo.processUser (username)', 'actor.process.user.name'],
    ['agentRealtimeInfo.agentComputerName', 'device.hostname'],
    ['agentRealtimeInfo.agentOsType', 'device.os.type'],
    ['threatInfo.fileVerificationType', 'file.verification.type'],
    ['threatInfo.isValidCertificate', 'file.signature.certificate.status'],
    ['mitigationStatus[].status', 'remediation.status'],
    ['agentRealtimeInfo.networkInterfaces[].inet', 'device.ipv4_addresses'],
    ['threatInfo.incidentStatus', 'incident.status'],
    ['threatInfo.maliciousProcessArguments', 'process.cmd.args'],
    ['threatInfo.fileSize', 'file.size'],
    ['threatInfo.isFileless', 'process.isFileless'],
    ['threatInfo.indicators', 'threat.indicators'],
    ['threatInfo.confidenceLevel', 'threat.confidence'],
    ['threatInfo.classification', 'threat.classification'],
    ['threatInfo.mitigationStatus', 'remediation.status'],
    ['agentDetectionInfo.agentDomain', 'device.domain'],
    ['agentDetectionInfo.agentIpV4', 'device.ipv4_addresses'],
    ['agentDetectionInfo.agentVersion', 'device.agents[].version'],
    ['agentDetectionInfo.agentLastLoggedInUserName', 'actor.user.name'],
    ['agentDetectionInfo.agentMitigationMode', 'device.agents.state'],
    ['agentRealtimeInfo.agentNetworkStatus', 'device.network.status'],
    ['agentRealtimeInfo.agentIsActive', 'device.is_active'],
    ['threatInfo.identifiedAt', 'threat.detected_time'],
    ['threatInfo.threatId', 'threat.id'],
    ['threatInfo.analystVerdict', 'threat.verdict'],
    ['threatInfo.threatName', 'threat.name'],
    ['threatInfo.createdAt', 'time'],
    ['threatInfo.processUser (domain)', 'actor.process.user.domain'],
    ['agentRealtimeInfo.agentUuid', 'device.uuid'],
    ['agentRealtimeInfo.agentOsName', 'device.os.name'],
    ['threatInfo.filePath + agentRealtimeInfo.agentUuid', 'file.uid'],
    ['threatInfo.publisherName', 'file.signature.certificate.issuer'],
    ['threatInfo.cloudFilesHashVerdict', 'file.reputation.score'],
    ['agentDetectionInfo.externalIp', 'device.interface.ip'],
    ['mitigationStatus[].action', 'remediation.desc'],
    ['mitigationStatus[].mitigationStartedAt', 'remediation.start_time'],
    ['mitigationStatus[].mitigationEndedAt', 'remediation.end_time'],
    ['mitigationStatus[].reportId', 'remediation.uid'],
    ['threatInfo.detectionEngines[].key', 'metadata.product.feature.name'],
    ['threatInfo.detectionEngines[].title', 'metadata.product.feature.version'],
    ['agentDetectionInfo.siteId', 'device.location.uid'],
    ['agentDetectionInfo.siteName', 'device.location.desc'],
    ['agentDetectionInfo.groupId', 'device.groups[].uid'],
    ['agentDetectionInfo.groupName', 'device.groups[].name'],
    ['agentRealtimeInfo.networkInterfaces[].name', 'device.interface.name'],
    ['agentRealtimeInfo.networkInterfaces[].physical', 'device.interface.mac'],
    ['threatInfo.incidentStatusDescription', 'incident.desc'],
    ['agentRealtimeInfo.agentOsRevision', 'device.os.build'],
    ['whiteningOptions[]', 'remediation.result'],
    ['id', 'alert.id'],
    ['threatInfo.threatName', 'file.name'],
    ['id', 'id'],
    ['threatInfo.isFileless', 'process.is_fileless'],
    ['agentDetectionInfo.agentMitigationMode', 'device.agents.state'],
    ['agentRealtimeInfo.agentMachineType', 'agent_machine_type'],
    ['agentRealtimeInfo.agentMachineType', 'device.type'],
    ['threatInfo.analystVerdict', 'analyst_verdict'],
    ['threatInfo.classification', 'classification'],
    ['threatInfo.confidenceLevel', 'confidence_level'],
    ['agentDetectionInfo.agentMitigationMode', 'device.agents[].state'],
    ['threatInfo.fileExtensionType', 'file.extension_type'],
    ['threatInfo.fileDepth', 'file.depth'],
    ['threatInfo.isFileless', 'is_fileless'],
    ['threatInfo.isValidCertificate', 'is_valid_certificate'],
    ['threatInfo.severity', 'severity_id'],
    ['threatInfo.threatName', 'threat_name'],
    ['threatInfo.behavior', 'threat.behavior.observed'],
    ['threatInfo.malwareClassification', 'malware[].classification_ids[]'],
    ['threatInfo.malwareName', 'malware[].name[]'],
    ['agentRealtimeInfo.productName', 'metadata.product.name[]'],
    ['threatInfo.detectionEngines[].key', 'metadata.product.feature.name[].key'],
    ['threatInfo.detectionEngines[].title', 'metadata.product.feature.name[].title'],
    ['cp_enrichment.risk', 'gnn_score.false_positive'],
    ['vt_enrichment.score', 'ml_score.false_positive'],
    ['baseline_score', 'rule_base_score.false_positive'],
    ['cp_enrichment.reputation.classification', 'enrichments[].data.classification'],
    ['cp_enrichment.reputation.confidence', 'enrichments[].data.confidence'],
    ['cp_enrichment.findings.first_seen', 'enrichments[].data.first_seen_time'],
    ['cp_enrichment.reputation.malicious', 'enrichments[].data.malicious'],
    ['cp_enrichment.resource', 'enrichments[].data.name'],
    ['cp_enrichment.findings.positives', 'enrichments[].data.positives'],
    ['cp_enrichment.resource', 'enrichments[].data.resource'],
    ['cp_enrichment.risk', 'enrichments[].data.risk_score'],
    ['vt_enrichment.scan_date', 'enrichments[].data.scan_time'],
    ['cp_enrichment.reputation.severity', 'enrichments[].data.severity'],
    ['cp_enrichment.findings.file_size', 'enrichments[].data.size'],
    ['vt_enrichment.last_analysis_stats.confirmed-timeout', 'enrichments[].data.stats.confirmed_timeout'],
    ['vt_enrichment.last_analysis_stats.failure', 'enrichments[].data.stats.failure'],
    ['vt_enrichment.last_analysis_stats.harmless', 'enrichments[].data.stats.harmless'],
    ['vt_enrichment.last_analysis_stats.malicious', 'enrichments[].data.stats.malicious'],
    ['vt_enrichment.last_analysis_stats.suspicious', 'enrichments[].data.stats.suspicious'],
    ['vt_enrichment.last_analysis_stats.timeout', 'enrichments[].data.stats.timeout'],
    ['vt_enrichment.last_analysis_stats.undetected', 'enrichments[].data.stats.undetected'],
    ['vt_enrichment.last_analysis_stats.type-unsupported', 'enrichments[].data.stats.unsupported'],
    ['cp_enrichment.reputation.suspicious', 'enrichments[].data.suspicious'],
    ['vt_enrichment.total', 'enrichments[].data.total'],
    ['cp_enrichment.findings.file_type', 'enrichments[].data.type'],
];
exports.OCSF_ARRAY_TARGETS = new Set([
    'threat.indicators',
    'device.ipv4_addresses',
    'device.ipv6_addresses',
    'device.agents',
    'device.groups',
    'metadata.product.name',
    'malware',
    'enrichments',
]);
// ------------------- SPECIAL BUILDERS -------------------
function buildMetadataProductNames(src) {
    const vals = [];
    const initBy = getNested(src, 'threatInfo.initiatedBy');
    if (typeof initBy === 'string' && initBy.trim()) {
        vals.push(initBy.trim());
    }
    const engines = getNested(src, 'threatInfo.engines');
    if (Array.isArray(engines)) {
        for (const e of engines) {
            if (typeof e === 'string' && e.trim()) {
                vals.push(e.trim());
            }
        }
    }
    // Dedupe while preserving order
    const seen = new Set();
    const out = [];
    for (const v of vals) {
        if (!seen.has(v)) {
            seen.add(v);
            out.push(v);
        }
    }
    return out;
}
function buildEnrichmentsFlat(src) {
    /**
     * Build two enrichments entries as flat keys:
     *   enrichments[0] -> Check Point (cp_enrichment.*)
     *   enrichments[1] -> VirusTotal (vt_enrichment.*)
     * Also build malware[0] from CP context.
     */
    const out = {};
    // CP as enrichments[0]
    const cpMap = {
        'enrichments[0].data.classification': getNested(src, 'cp_enrichment.reputation.classification'),
        'enrichments[0].data.confidence': getNested(src, 'cp_enrichment.reputation.confidence'),
        'enrichments[0].data.severity': getNested(src, 'cp_enrichment.reputation.severity'),
        'enrichments[0].data.risk_score': getNested(src, 'cp_enrichment.risk'),
        'enrichments[0].data.name': getNested(src, 'cp_enrichment.context.protection_name'),
        'enrichments[0].data.type': getNested(src, 'cp_enrichment.findings.file_type'),
        'enrichments[0].data.size': getNested(src, 'cp_enrichment.findings.file_size'),
        'enrichments[0].data.first_seen_time': getNested(src, 'cp_enrichment.findings.first_seen'),
        'enrichments[0].data.positives': getNested(src, 'cp_enrichment.findings.positives'),
        'enrichments[0].data.total': getNested(src, 'cp_enrichment.findings.total'),
        'enrichments[0].data.resource': getNested(src, 'cp_enrichment.resource'),
    };
    for (const [k, v] of Object.entries(cpMap)) {
        out[k] = isEmpty(v) ? null : v;
    }
    const fam = getNested(src, 'cp_enrichment.context.malware_family');
    const mtys = getNested(src, 'cp_enrichment.context.malware_types');
    out['malware[0].classification_ids'] = !isEmpty(fam) ? [fam] : null;
    out['malware[0].name'] = (Array.isArray(mtys) && mtys.length > 0) ? mtys : null;
    // VT as enrichments[1]
    const vtMap = {
        'enrichments[1].data.positives': getNested(src, 'vt_enrichment.vt_positives'),
        'enrichments[1].data.total': getNested(src, 'vt_enrichment.total'),
        'enrichments[1].data.malicious': getNested(src, 'vt_enrichment.malicious'),
        'enrichments[1].data.suspicious': getNested(src, 'vt_enrichment.suspicious'),
        'enrichments[1].data.scan_time': getNested(src, 'vt_enrichment.scan_date'),
        'enrichments[1].data.stats.malicious': getNested(src, 'vt_enrichment.last_analysis_stats.malicious'),
        'enrichments[1].data.stats.suspicious': getNested(src, 'vt_enrichment.last_analysis_stats.suspicious'),
        'enrichments[1].data.stats.undetected': getNested(src, 'vt_enrichment.last_analysis_stats.undetected'),
        'enrichments[1].data.stats.harmless': getNested(src, 'vt_enrichment.last_analysis_stats.harmless'),
        'enrichments[1].data.stats.unsupported': getNested(src, 'vt_enrichment.last_analysis_stats.type-unsupported'),
        'enrichments[1].data.stats.timeout': getNested(src, 'vt_enrichment.last_analysis_stats.timeout') || 0,
        'enrichments[1].data.stats.confirmed_timeout': getNested(src, 'vt_enrichment.last_analysis_stats.confirmed-timeout') || 0,
        'enrichments[1].data.stats.failure': getNested(src, 'vt_enrichment.last_analysis_stats.failure') || 0,
    };
    for (const [k, v] of Object.entries(vtMap)) {
        out[k] = isEmpty(v) ? null : v;
    }
    return out;
}
// ------------------- CROSS-FILLS -------------------
const SEVERITY_NAME_TO_ID = {
    informational: 0,
    info: 0,
    low: 1,
    medium: 2,
    med: 2,
    high: 3,
    critical: 4,
    crit: 4,
};
const SEVERITY_ID_TO_NAME = {
    0: 'informational',
    1: 'low',
    2: 'medium',
    3: 'high',
    4: 'critical',
};
function normalizeSeverityInFlat(flat) {
    const namePath = 'severity_name';
    const idPath = 'severity_id';
    const nameVal = flat[namePath];
    const idVal = flat[idPath];
    // If ID present and name missing, fill name for known small IDs
    if (isEmpty(nameVal) && typeof idVal === 'number') {
        if (idVal in SEVERITY_ID_TO_NAME) {
            flat[namePath] = SEVERITY_ID_TO_NAME[idVal];
        }
        else if (idVal >= 4) {
            flat[namePath] = 'critical';
        }
    }
    // If name present and id missing, map common labels to canonical small IDs
    if ((idVal === null || idVal === undefined) && typeof nameVal === 'string') {
        const key = nameVal.trim().toLowerCase();
        if (key in SEVERITY_NAME_TO_ID) {
            flat[idPath] = SEVERITY_NAME_TO_ID[key];
        }
    }
}
function isLikelyOCSF(obj) {
    if (!obj || typeof obj !== 'object')
        return false;
    // Look for common OCSF substructures and fields
    if ('file' in obj && typeof obj.file === 'object' && ('path' in obj.file || 'hashes' in obj.file))
        return true;
    if ('process' in obj && typeof obj.process === 'object' && ('name' in obj.process || 'cmd' in obj.process || 'cmd_line' in obj.process))
        return true;
    if ('device' in obj && typeof obj.device === 'object' && ('hostname' in obj.device || 'ipv4_addresses' in obj.device))
        return true;
    if ('threat' in obj && typeof obj.threat === 'object' && ('name' in obj.threat || 'id' in obj.threat))
        return true;
    return false;
}
// ------------------- NORMALIZE ONE ALERT → NESTED -------------------
function normalizeOneToNested(src) {
    // Short-circuit: if input already looks like OCSF, return as-is to avoid null overwrites
    if (isLikelyOCSF(src)) {
        // Minimal touch: ensure cmd_line if provided via cmd.args
        const cloned = JSON.parse(JSON.stringify(src));
        const args = getNested(cloned, 'process.cmd.args');
        if (!getNested(cloned, 'process.cmd_line') && !isEmpty(args)) {
            if (!cloned.process)
                cloned.process = {};
            cloned.process.cmd_line = args;
        }
        return cloned;
    }
    // src is one alert item already. (We may have moved indicators into threatInfo.)
    const flat = {};
    const usedSrcKeys = new Set();
    const usedTopLevels = new Set();
    // 1) Map the straightforward OCSF targets
    for (const [edrPath, ocsfPath] of exports.OCSF_MAPPED) {
        let val;
        if (edrPath === 'threatInfo.processUser (username)') {
            const rawUser = getNested(src, 'threatInfo.processUser');
            const [, username] = splitProcessUser(rawUser);
            val = username;
        }
        else if (ocsfPath === 'threat.confidence') {
            val = toConfidence(getNested(src, edrPath));
        }
        else if (ocsfPath === 'file.signature.certificate.status') {
            val = boolToCertStatus(getNested(src, edrPath));
        }
        else if (ocsfPath === 'device.ipv4_addresses') {
            val = buildIpv4List(src);
        }
        else if (ocsfPath === 'file.extension') {
            const v0 = getNested(src, edrPath);
            if (isEmpty(v0)) {
                const fp = getNested(src, 'threatInfo.filePath');
                val = extFromPath(fp);
            }
            else {
                val = v0;
            }
        }
        else if (edrPath === 'threatInfo.filePath + agentRealtimeInfo.agentUuid') {
            const fp = getNested(src, 'threatInfo.filePath');
            const uuid = getNested(src, 'agentRealtimeInfo.agentUuid');
            val = (typeof fp === 'string' && typeof uuid === 'string') ? `${fp}_${uuid}` : null;
        }
        else {
            val = getNested(src, edrPath);
        }
        flat[ocsfPath] = isEmpty(val) ? null : val;
        if (!isEmpty(val)) {
            usedSrcKeys.add(edrPath);
            usedTopLevels.add(edrPath.split('.')[0]);
        }
    }
    // 2) Aggregate metadata.product.name from initiatedBy + engines[]
    const productNames = buildMetadataProductNames(src);
    flat['metadata.product.name'] = productNames; // list
    if (productNames.length) {
        usedSrcKeys.add('threatInfo.initiatedBy');
        usedTopLevels.add('threatInfo');
        usedSrcKeys.add('threatInfo.engines');
        usedTopLevels.add('threatInfo');
    }
    // 3) Build enrichments & malware (CP -> [0], VT -> [1])
    Object.assign(flat, buildEnrichmentsFlat(src));
    // track some common enrichment keys as used if present
    ['cp_enrichment', 'vt_enrichment'].forEach((k) => {
        if (!isEmpty(src[k]))
            usedSrcKeys.add(k);
    });
    // 4) Coalesce device.agents.state into device.agents[].state (single agent)
    if ('device.agents.state' in flat) {
        const stateVal = flat['device.agents.state'];
        delete flat['device.agents.state'];
        flat['device.agents[].state'] = stateVal;
    }
    // 5) Unflatten to nested JSON
    // 4a) Vendor-specific mapping (if provided)
    try {
        const { loadVendorMappings, detectVendor } = require('./vendor-mapping');
        const mappingDir = process.env.VENDOR_MAPPING_DIR || undefined;
        const allMaps = loadVendorMappings(mappingDir);
        const vendor = detectVendor(src);
        if (vendor && allMaps[vendor]) {
            for (const [srcPath, ocsfPath] of allMaps[vendor].mappings) {
                const v = getNested(src, srcPath);
                if (!isEmpty(v) && (isEmpty(flat[ocsfPath]) || !(ocsfPath in flat))) {
                    flat[ocsfPath] = v;
                    usedSrcKeys.add(srcPath);
                    usedTopLevels.add(srcPath.split('.')[0]);
                }
            }
        }
    }
    catch (e) {
        // ignore vendor mapping errors to keep normalization robust
    }
    // 4b) Heuristic mapping for unknown vendor fields
    const srcFlat = flattenToDot(src);
    const { flatOCSF: heur, usedSrcKeys: heurUsed } = heuristicMapToOCSF(srcFlat);
    // only apply heuristic values if target not already set or null
    for (const [k, v] of Object.entries(heur)) {
        if (!(k in flat) || isEmpty(flat[k])) {
            flat[k] = v;
        }
    }
    heurUsed.forEach((k) => usedSrcKeys.add(k));
    heurUsed.forEach((k) => usedTopLevels.add(k.split('.')[0]));
    // 4c) Cross-fill severity fields if one of name/id is present
    normalizeSeverityInFlat(flat);
    // 4d) Cross-fill OCSF process command line field if args exist
    if (!isEmpty(flat['process.cmd.args']) && isEmpty(flat['process.cmd_line'])) {
        flat['process.cmd_line'] = flat['process.cmd.args'];
    }
    const nested = unflattenDotmap(flat);
    // 6) Preserve unmapped fields for future processing
    const unmappedFlat = {};
    for (const [k, v] of Object.entries(srcFlat)) {
        // not used in direct mapping or heuristic (top-level), and not obviously housekeeping
        if (!usedTopLevels.has(k.split('.')[0])) {
            unmappedFlat[k] = v;
        }
    }
    const unmapped = unflattenDotmap(unmappedFlat);
    if (!isEmpty(unmapped)) {
        nested.unmapped_fields = unmapped;
    }
    return nested;
}
// ------------------- BATCH PROCESSING -------------------
function normalizeEDRPayload(payload) {
    /**
     * Main entry point: takes raw EDR payload and returns array of OCSF-normalized objects
     */
    const items = iterAlertItems(payload);
    const results = [];
    const shouldValidate = process.env.OCSF_VALIDATE === '1';
    let validator = null;
    if (shouldValidate) {
        try {
            validator = require('./ocsf-validator');
        }
        catch {
            validator = null;
        }
    }
    for (const rawItem of items) {
        try {
            const item = normalizeItemShape(rawItem);
            const normalized = normalizeOneToNested(item);
            if (shouldValidate && validator && typeof validator.validateOCSF === 'function') {
                const res = validator.validateOCSF(normalized);
                if (!res.valid) {
                    // eslint-disable-next-line no-console
                    console.warn('OCSF validation errors:', res.errors);
                }
            }
            results.push(normalized);
        }
        catch (error) {
            console.warn('Failed to normalize item:', error, rawItem);
        }
    }
    return results;
}
// ------------------- REVERSE MAPPING (Database → OCSF) -------------------
/**
 * Reverse mapping from ClickHouse columns back to OCSF paths
 * This maps database column names to their corresponding OCSF field paths
 */
exports.DB_TO_OCSF_MAPPING = {
    // Identity
    'alert_id': 'alert.id',
    'event_id': 'id',
    'event_time': 'time',
    'canonical_id': 'id',
    // File fields
    'file_name': 'file.name',
    'file_path': 'file.path',
    'file_size': 'file.size',
    'file_extension': 'file.extension',
    'file_extension_type': 'file.extension_type',
    'file_depth': 'file.depth',
    'file_sha256': 'file.hashes.sha256',
    'file_sha1': 'file.hashes.sha1',
    'file_md5': 'file.hashes.md5',
    'file_uid': 'file.uid',
    'file_verification_type': 'file.verification.type',
    'file_reputation_score': 'file.reputation.score',
    'is_valid_certificate': 'file.signature.certificate.status',
    'file_signature_certificate_issuer': 'file.signature.certificate.issuer',
    // Process fields
    'originator_process': 'process.name',
    'malicious_process_arguments': 'process.cmd.args',
    'process_user': 'actor.process.user.name',
    'process_user_domain': 'actor.process.user.domain',
    'is_fileless': 'process.is_fileless',
    // Device fields
    'agent_machine_type': 'device.type',
    'device_hostname': 'device.hostname',
    'device_domain': 'device.domain',
    'device_uuid': 'device.uuid',
    'device_os_type': 'device.os.type',
    'device_os_name': 'device.os.name',
    'device_os_build': 'device.os.build',
    'device_network_status': 'device.network.status',
    'device_is_active': 'device.is_active',
    'device_interface_ip': 'device.interface.ip',
    'device_interface_name': 'device.interface.name',
    'device_interface_mac': 'device.interface.mac',
    'device_location_uid': 'device.location.uid',
    'device_location_desc': 'device.location.desc',
    // Threat fields
    'threat_name': 'threat.name',
    'threat_id': 'threat.id',
    'classification': 'threat.classification',
    'confidence_level': 'threat.confidence',
    'analyst_verdict': 'threat.verdict',
    'threat_detected_time': 'threat.detected_time',
    'threat_behavior_observed': 'threat.behavior.observed',
    'threat_detection_type': 'threat.detection.type',
    // Actor fields
    'actor_user_name': 'actor.user.name',
    // Remediation fields
    'remediation_status': 'remediation.status',
    'remediation_desc': 'remediation.desc',
    'remediation_result': 'remediation.result',
    'remediation_start_time': 'remediation.start_time',
    'remediation_end_time': 'remediation.end_time',
    'remediation_uid': 'remediation.uid',
    // Incident fields
    'incident_status': 'incident.status',
    'incident_desc': 'incident.desc',
    // Severity fields
    'severity_id': 'severity_id',
    'severity_name': 'severity_name',
    // Metadata fields
    'metadata_product_feature_name': 'metadata.product.feature.name',
    'metadata_product_feature_version': 'metadata.product.feature.version',
};
/**
 * Convert ClickHouse row back to OCSF format
 */
function mapDatabaseRowToOCSF(row) {
    const ocsf = {};
    // Helper function to set nested value
    const setNestedValue = (obj, path, value) => {
        if (value === null || value === undefined || value === '')
            return;
        const parts = path.split('.');
        let current = obj;
        for (let i = 0; i < parts.length - 1; i++) {
            const part = parts[i];
            if (!(part in current)) {
                current[part] = {};
            }
            current = current[part];
        }
        current[parts[parts.length - 1]] = value;
    };
    // Map basic fields
    for (const [dbCol, ocsfPath] of Object.entries(exports.DB_TO_OCSF_MAPPING)) {
        if (dbCol in row) {
            let value = row[dbCol];
            // Special handling for certain fields
            if (dbCol === 'is_valid_certificate') {
                value = boolToCertStatus(value);
            }
            else if (dbCol === 'confidence_level' && typeof value === 'string') {
                // Keep as string, but also set numeric confidence
                setNestedValue(ocsf, 'threat.confidence', toConfidence(value));
            }
            setNestedValue(ocsf, ocsfPath, value);
        }
    }
    // Handle arrays - these come from enrichment columns
    const arrays = {};
    // Device IP addresses
    if (row.device_ipv4_addresses_arr && Array.isArray(row.device_ipv4_addresses_arr)) {
        setNestedValue(ocsf, 'device.ipv4_addresses', row.device_ipv4_addresses_arr);
    }
    // Device agents
    if (row.device_agents_arr && Array.isArray(row.device_agents_arr)) {
        const agents = row.device_agents_arr.map((agent) => ({
            version: agent.version || undefined,
            state: agent.state || undefined,
        })).filter((agent) => agent.version || agent.state);
        if (agents.length > 0) {
            setNestedValue(ocsf, 'device.agents', agents);
        }
    }
    // Device groups
    if (row.device_groups_arr && Array.isArray(row.device_groups_arr)) {
        const groups = row.device_groups_arr.map((group) => ({
            uid: group.uid || undefined,
            name: group.name || undefined,
        })).filter((group) => group.uid || group.name);
        if (groups.length > 0) {
            setNestedValue(ocsf, 'device.groups', groups);
        }
    }
    // Threat indicators
    if (row.threat_indicators_arr && Array.isArray(row.threat_indicators_arr)) {
        setNestedValue(ocsf, 'threat.indicators', row.threat_indicators_arr);
    }
    // Malware
    if (row.malware_arr && Array.isArray(row.malware_arr)) {
        const malware = row.malware_arr.map((m) => ({
            name: m.name || undefined,
            classification_ids: m.classification_ids || undefined,
        })).filter((m) => m.name || m.classification_ids);
        if (malware.length > 0) {
            setNestedValue(ocsf, 'malware', malware);
        }
    }
    // Enrichments (support JSON string array or typed)
    if (row.enrichments_json_arr && Array.isArray(row.enrichments_json_arr)) {
        const parsed = [];
        for (const s of row.enrichments_json_arr) {
            try {
                parsed.push(typeof s === 'string' ? JSON.parse(s) : s);
            }
            catch { /* ignore bad entries */ }
        }
        if (parsed.length)
            setNestedValue(ocsf, 'enrichments', parsed);
    }
    else if (row.enrichments_arr && Array.isArray(row.enrichments_arr)) {
        setNestedValue(ocsf, 'enrichments', row.enrichments_arr);
    }
    // Metadata product names
    if (row.metadata_product_name_arr && Array.isArray(row.metadata_product_name_arr)) {
        setNestedValue(ocsf, 'metadata.product.name', row.metadata_product_name_arr);
    }
    // Scores
    if (row.gnn_score_false_positive !== null && row.gnn_score_false_positive !== undefined) {
        setNestedValue(ocsf, 'gnn_score.false_positive', row.gnn_score_false_positive);
    }
    if (row.ml_score_false_positive !== null && row.ml_score_false_positive !== undefined) {
        setNestedValue(ocsf, 'ml_score.false_positive', row.ml_score_false_positive);
    }
    if (row.rule_base_score_false_positive !== null && row.rule_base_score_false_positive !== undefined) {
        setNestedValue(ocsf, 'rule_base_score.false_positive', row.rule_base_score_false_positive);
    }
    return ocsf;
}
//# sourceMappingURL=edr-normalizer.js.map