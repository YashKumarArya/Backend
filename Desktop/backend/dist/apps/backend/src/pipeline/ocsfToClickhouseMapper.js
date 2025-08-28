"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.mapOCSFToClickhouseV6 = mapOCSFToClickhouseV6;
const alpha_id_1 = require("../libs/alpha_id");
function toISO(d) {
    if (!d)
        return new Date().toISOString();
    const dt = new Date(d);
    if (isNaN(dt.getTime()))
        return new Date().toISOString();
    return dt.toISOString();
}
function toEpochSeconds(d) {
    const dt = new Date(d || new Date());
    const secs = Math.floor(dt.getTime() / 1000);
    return isNaN(secs) ? Math.floor(Date.now() / 1000) : secs;
}
function toUInt8Bool(v) {
    if (v === true || v === 1 || v === 'valid' || v === 'true' || v === '1')
        return 1;
    return 0;
}
function firstNonEmpty(...vals) {
    for (const v of vals) {
        if (v !== undefined && v !== null && (typeof v !== 'string' || v !== ''))
            return v;
    }
    return '';
}
function mapOCSFToClickhouseV6(alert) {
    // Treat input as normalized OCSF-like object
    const alphaId = (0, alpha_id_1.generateAlphaId)(alert);
    // Identity
    const eventId = firstNonEmpty(alert?.id, alert?.event_id);
    const alertId = firstNonEmpty(alert?.alert?.id, alert?.alert_id, eventId);
    const canonicalId = firstNonEmpty(alert?.canonical_id, eventId);
    // Times
    const ingestedAt = toISO(alert?.ingested_at || alert?.ingestedAt || new Date());
    const eventTime = firstNonEmpty(alert?.time, alert?.event_time);
    const detectedTime = firstNonEmpty(alert?.threat?.detected_time, alert?.threat_detected_time);
    // Device agents/groups compactors
    const deviceAgentsArr = Array.isArray(alert?.device?.agents)
        ? alert.device.agents.map((a) => ({ version: a?.version || '', state: a?.state || '' }))
        : [];
    const deviceGroupsArr = Array.isArray(alert?.device?.groups)
        ? alert.device.groups.map((g) => ({ uid: g?.uid || '', name: g?.name || '' }))
        : [];
    // Malware compact
    const malwareArr = Array.isArray(alert?.malware)
        ? alert.malware.map((m) => ({
            name: Array.isArray(m?.name) ? m.name : (m?.name ? [m.name] : []),
            classification_ids: Array.isArray(m?.classification_ids) ? m.classification_ids : (m?.classification_ids ? [m?.classification_ids] : [])
        }))
        : [];
    // Enrichments compact (keep structure shallow but compatible)
    // NOTE: JSONEachRow parsing for Array(Tuple(data Nested(...))) is strict/fragile.
    // To guarantee insert success, leave enrichments_arr empty for now.
    const enrichmentsArr = [];
    // Gather common enrichment items from normalized alert
    try {
        const pushItem = (obj) => { try {
            enrichmentsArr.push(JSON.stringify(obj));
        }
        catch { } };
        // Hashes
        if (alert?.file?.hashes?.sha256)
            pushItem({ provider: 'edr', type: 'sha256', key: 'file.hash', value: String(alert.file.hashes.sha256) });
        if (alert?.file?.hashes?.sha1)
            pushItem({ provider: 'edr', type: 'sha1', key: 'file.hash', value: String(alert.file.hashes.sha1) });
        if (alert?.file?.hashes?.md5)
            pushItem({ provider: 'edr', type: 'md5', key: 'file.hash', value: String(alert.file.hashes.md5) });
        // IPs
        const ips = [];
        if (Array.isArray(alert?.device?.ipv4_addresses))
            ips.push(...alert.device.ipv4_addresses.map((x) => String(x)));
        if (alert?.source_ip)
            ips.push(String(alert.source_ip));
        if (alert?.dest_ip)
            ips.push(String(alert.dest_ip));
        for (const ip of ips.filter(Boolean))
            pushItem({ provider: 'edr', type: 'ip', key: 'network.ip', value: ip });
        // URLs
        if (alert?.url)
            pushItem({ provider: 'edr', type: 'url', key: 'network.url', value: String(alert.url) });
        // Email
        if (alert?.email_from)
            pushItem({ provider: 'edr', type: 'email_from', key: 'email.from', value: String(alert.email_from) });
        if (alert?.email_to)
            pushItem({ provider: 'edr', type: 'email_to', key: 'email.to', value: String(alert.email_to) });
        // Passthrough any pre-built enrichments array/object
        // Accept array of strings or objects and stringify each
        const pre = alert?.enrichments;
        if (Array.isArray(pre)) {
            for (const item of pre) {
                if (!item)
                    continue;
                if (typeof item === 'string')
                    pushItem({ provider: 'custom', type: 'text', value: item });
                else
                    pushItem(item);
            }
        }
        else if (pre && typeof pre === 'object') {
            pushItem(pre);
        }
    }
    catch { }
    // Build indicators (flatten to strings) and MITRE array
    const indicators = Array.isArray(alert?.threat?.indicators)
        ? alert.threat.indicators
        : (Array.isArray(alert?.indicators) ? alert.indicators : []);
    const mitreArr = [];
    try {
        for (const ind of indicators) {
            // Extract MITRE techniques ids like T1129 from text fields
            const texts = [];
            if (ind) {
                if (typeof ind === 'string')
                    texts.push(ind);
                if (typeof ind?.description === 'string')
                    texts.push(ind.description);
                if (Array.isArray(ind?.ids))
                    texts.push(...ind.ids.map((x) => String(x)));
                // Capture tactics/techniques
                if (Array.isArray(ind?.tactics)) {
                    for (const t of ind.tactics) {
                        if (t?.name)
                            mitreArr.push(String(t.name));
                        if (Array.isArray(t?.techniques)) {
                            for (const tech of t.techniques) {
                                if (tech?.name)
                                    mitreArr.push(String(tech.name));
                                if (tech?.link) {
                                    const m = String(tech.link).match(/T\d{4,}/);
                                    if (m && m[0])
                                        mitreArr.push(m[0]);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    catch { }
    const row = {
        // Identity / ingestion
        version: toEpochSeconds(ingestedAt),
        ingested_at: ingestedAt,
        source_vendor: firstNonEmpty(alert?.source_vendor, alert?.vendor, alert?.metadata?.product?.name),
        alert_id: String(alertId || ''),
        event_id: String(eventId || ''),
        canonical_id: String(canonicalId || ''),
        alpha_id: String(alphaId || ''),
        // Time
        event_time: eventTime ? toISO(eventTime) : toISO('1970-01-01T00:00:00.000Z'),
        threat_detected_time: detectedTime ? toISO(detectedTime) : toISO('1970-01-01T00:00:00.000Z'),
        // File
        file_name: alert?.file?.name || '',
        file_path: alert?.file?.path || '',
        file_size: Number(alert?.file?.size || 0),
        file_extension: alert?.file?.extension || '',
        file_extension_type: alert?.file?.extension_type || '',
        file_depth: Number(alert?.file?.depth || 0),
        file_uid: alert?.file?.uid || '',
        file_sha256: alert?.file?.hashes?.sha256 || '',
        file_sha1: alert?.file?.hashes?.sha1 || '',
        file_md5: alert?.file?.hashes?.md5 || '',
        file_verification_type: alert?.file?.verification?.type || '',
        is_valid_certificate: toUInt8Bool(alert?.file?.signature?.certificate?.status),
        file_signature_certificate_issuer: alert?.file?.signature?.certificate?.issuer || '',
        file_reputation_score: firstNonEmpty(alert?.file?.reputation?.score, alert?.file_reputation_score),
        // Process
        originator_process: alert?.process?.name || '',
        malicious_process_arguments: firstNonEmpty(alert?.process?.cmd?.args, alert?.process?.cmd_line, ''),
        is_fileless: toUInt8Bool(alert?.process?.is_fileless ?? alert?.process?.isFileless),
        process_is_fileless: toUInt8Bool(alert?.process?.isFileless ?? alert?.process?.is_fileless),
        // Actor
        actor_process_user_name: alert?.actor?.process?.user?.name || '',
        actor_process_user_domain: alert?.actor?.process?.user?.domain || '',
        actor_user_name: alert?.actor?.user?.name || '',
        // Device
        agent_machine_type: firstNonEmpty(alert?.agent_machine_type, alert?.device?.type, ''),
        device_type: firstNonEmpty(alert?.device?.type, alert?.agent_machine_type, ''),
        device_hostname: alert?.device?.hostname || '',
        device_domain: alert?.device?.domain || '',
        device_uuid: alert?.device?.uuid || '',
        device_os_type: alert?.device?.os?.type || '',
        device_os_name: alert?.device?.os?.name || '',
        device_os_build: alert?.device?.os?.build || '',
        device_network_status: alert?.device?.network?.status || '',
        device_is_active: toUInt8Bool(alert?.device?.is_active),
        device_interface_ip: alert?.device?.interface?.ip || '',
        device_interface_name: alert?.device?.interface?.name || '',
        device_interface_mac: alert?.device?.interface?.mac || '',
        device_location_uid: alert?.device?.location?.uid || '',
        device_location_desc: alert?.device?.location?.desc || '',
        // Threat
        threat_name: alert?.threat?.name || '',
        threat_id: alert?.threat?.id || '',
        classification: alert?.threat?.classification || '',
        confidence_level: String(firstNonEmpty(alert?.threat?.confidence, alert?.confidence_level, '')),
        threat_confidence: Number(alert?.threat?.confidence || 0),
        analyst_verdict: alert?.threat?.verdict || '',
        threat_behavior_observed: (() => {
            const observed = firstNonEmpty(alert?.threat?.behavior?.observed, '');
            if (observed && typeof observed === 'string')
                return observed;
            if (Array.isArray(alert?.threat?.behavior?.observed)) {
                try {
                    return JSON.stringify(alert.threat.behavior.observed);
                }
                catch {
                    return String(alert.threat.behavior.observed);
                }
            }
            // Fallback: use indicators payload (as JSON string) if provided at top-level or under threat
            if (Array.isArray(indicators) && indicators.length > 0) {
                try {
                    return JSON.stringify(indicators);
                }
                catch {
                    return String(indicators);
                }
            }
            return '';
        })(),
        threat_detection_type: alert?.threat?.detection?.type || '',
        // Remediation
        remediation_status: alert?.remediation?.status || '',
        remediation_desc: alert?.remediation?.desc || '',
        remediation_result: alert?.remediation?.result || '',
        remediation_start_time: toISO(alert?.remediation?.start_time || '1970-01-01T00:00:00.000Z'),
        remediation_end_time: toISO(alert?.remediation?.end_time || '1970-01-01T00:00:00.000Z'),
        remediation_uid: alert?.remediation?.uid || '',
        // Incident
        incident_status: alert?.incident?.status || '',
        incident_desc: alert?.incident?.desc || '',
        // Severity
        severity_id: Number(firstNonEmpty(alert?.severity_id, 0)),
        severity_name: String(firstNonEmpty(alert?.severity_name, '')),
        // Metadata
        metadata_product_feature_name: Array.isArray(alert?.metadata?.product?.feature?.name)
            ? String(alert?.metadata?.product?.feature?.name?.[0] || '')
            : String(alert?.metadata?.product?.feature?.name || ''),
        metadata_product_feature_version: Array.isArray(alert?.metadata?.product?.feature?.version)
            ? String(alert?.metadata?.product?.feature?.version?.[0] || '')
            : String(alert?.metadata?.product?.feature?.version || ''),
        // ML Scores
        gnn_score_false_positive: Number(alert?.gnn_score?.false_positive || 0),
        ml_score_false_positive: Number(alert?.ml_score?.false_positive || 0),
        rule_base_score_false_positive: Number(alert?.rule_base_score?.false_positive || 0),
        // Arrays
        device_ipv4_addresses_arr: Array.isArray(alert?.device?.ipv4_addresses) ? alert.device.ipv4_addresses : [],
        device_agents_arr: deviceAgentsArr,
        device_groups_arr: deviceGroupsArr,
        threat_indicators_arr: Array.isArray(indicators) ? indicators.map((i) => (typeof i === 'string' ? i : JSON.stringify(i))) : [],
        mitre_arr: mitreArr,
        malware_arr: malwareArr,
        enrichments_json_arr: enrichmentsArr,
        metadata_product_name_arr: Array.isArray(alert?.metadata?.product?.name) ? alert.metadata.product.name : (alert?.metadata?.product?.name ? [alert.metadata.product.name] : []),
    };
    return row;
}
exports.default = { mapOCSFToClickhouseV6 };
//# sourceMappingURL=ocsfToClickhouseMapper.js.map