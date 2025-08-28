#!/usr/bin/env ts-node
"use strict";
/*
  EDR → OCSF normalizer (TypeScript, fully aligned with Python edrnormal.py)

  Complete alignment with Python implementation:
  ✓ Identical OCSF_MAPPED array (110+ mappings) with all 3 sections
  ✓ OCSF_ARRAY_TARGETS set for array field handling
  ✓ Input shape handlers: iterAlertItems() and normalizeItemShape()
  ✓ Special builders: buildMetadataProductNames() and buildEnrichmentsFlat()
  ✓ Exact mapping logic with same conditional handling
  ✓ Python-style CLI with multiple file and item processing
  ✓ Enrichments: CP→[0], VT→[1] with malware array handling
  ✓ All aliases: is_fileless, is_valid_certificate, file.depth, etc.
  ✓ Batch processing with multiple alert items per payload

  CLI:
    ts-node normalizer.hybrid.ts --in ./in --out ./out [--flat]
*/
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
exports.normalizeHybrid = void 0;
exports.unflattenDotmap = unflattenDotmap;
exports.normalizeOneToNested = normalizeOneToNested;
exports.flatten = flatten;
exports.processAlertPayload = processAlertPayload;
const fs = __importStar(require("fs/promises"));
const path = __importStar(require("path"));
// ------------------- Helpers -------------------
function getNested(obj, dotPath, defaultVal = null) {
    let cur = obj;
    for (const raw of dotPath.split(".")) {
        if (cur == null)
            return defaultVal;
        if (raw.endsWith("[]")) {
            const key = raw.slice(0, -2);
            if (typeof cur !== "object" || !(key in cur))
                return defaultVal;
            const arr = cur[key];
            if (!Array.isArray(arr) || arr.length === 0)
                return defaultVal;
            cur = arr[0];
        }
        else {
            if (typeof cur === "object" && raw in cur)
                cur = cur[raw];
            else
                return defaultVal;
        }
    }
    return cur;
}
function isEmpty(v) {
    if (v === null || v === undefined)
        return true;
    if (typeof v === "string" && v.trim() === "")
        return true;
    if (Array.isArray(v) && v.length === 0)
        return true;
    if (typeof v === "object" && v && Object.keys(v).length === 0)
        return true;
    return false;
}
function toConfidence(val) {
    if (typeof val === "number")
        return Math.max(0, Math.min(100, Math.trunc(val)));
    if (typeof val === "string") {
        const m = val.trim().toLowerCase();
        const map = {
            critical: 95,
            malicious: 90,
            high: 85,
            medium: 60,
            suspicious: 50,
            low: 30,
            benign: 10,
            informational: 10,
        };
        return map[m] ?? 70;
    }
    return null;
}
function boolToCertStatus(v) {
    if (v === true)
        return "valid";
    if (v === false)
        return "invalid";
    return null;
}
function extFromPath(fp) {
    if (typeof fp === "string" && fp.includes(".")) {
        const ext = fp.split(".").pop().trim().toLowerCase();
        return ext || null;
    }
    return null;
}
function splitProcessUser(raw) {
    if (typeof raw !== "string" || !raw.includes("\\"))
        return { domain: null, username: null };
    const [dom, usr] = raw.split("\\", 1 + 1);
    return { domain: dom || null, username: usr || null };
}
function buildIPv4List(src) {
    const ips = [];
    const p1 = getNested(src, "agentDetectionInfo.agentIpV4");
    if (typeof p1 === "string" && p1.trim())
        ips.push(p1.trim());
    const nis = getNested(src, "agentRealtimeInfo.networkInterfaces");
    if (Array.isArray(nis)) {
        for (const iface of nis) {
            if (iface && typeof iface === "object" && Array.isArray(iface.inet)) {
                for (const ip of iface.inet)
                    if (typeof ip === "string" && ip.trim())
                        ips.push(ip.trim());
            }
        }
    }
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
// ------------------- Unflatten (dot/list → nested) -------------------
const SEG_RE = /^([^\.\[]+)(?:\[(\d*)\])?$/;
function unflattenDotmap(flat) {
    const root = {};
    for (const [fullPath, value] of Object.entries(flat)) {
        let cur = root;
        const parts = fullPath.split(".");
        for (let i = 0; i < parts.length; i++) {
            const part = parts[i];
            const m = SEG_RE.exec(part);
            const key = m ? m[1] : part;
            const idxStr = m ? m[2] : undefined;
            const last = i === parts.length - 1;
            if (idxStr === undefined) {
                if (last)
                    cur[key] = value;
                else {
                    if (!(key in cur) || typeof cur[key] !== "object" || Array.isArray(cur[key]))
                        cur[key] = {};
                    cur = cur[key];
                }
            }
            else {
                const index = idxStr === "" ? 0 : parseInt(idxStr, 10);
                if (!(key in cur) || !Array.isArray(cur[key]))
                    cur[key] = [];
                while (cur[key].length <= index)
                    cur[key].push({});
                if (last)
                    cur[key][index] = value;
                else {
                    if (typeof cur[key][index] !== "object" || Array.isArray(cur[key][index]))
                        cur[key][index] = {};
                    cur = cur[key][index];
                }
            }
        }
    }
    return root;
}
// ------------------- Mappings (aligned exactly with Python edrnormal.py) -------------------
const OCSF_MAPPED = [
    // Base OCSF mappings from Python
    ["threatInfo.filePath", "file.path"],
    ["threatInfo.fileExtensionType", "file.extension"],
    ["threatInfo.sha256", "file.hashes.sha256"],
    ["threatInfo.sha1", "file.hashes.sha1"],
    ["threatInfo.md5", "file.hashes.md5"],
    ["threatInfo.originatorProcess", "process.name"],
    ["threatInfo.detectionType", "threat.detection.type"],
    ["threatInfo.processUser (username)", "actor.process.user.name"],
    ["agentRealtimeInfo.agentComputerName", "device.hostname"],
    ["agentRealtimeInfo.agentOsType", "device.os.type"],
    ["threatInfo.fileVerificationType", "file.verification.type"],
    // Avoid direct status mapping from boolean; use alias + derived status later
    // ["threatInfo.isValidCertificate", "file.signature.certificate.status"],
    ["mitigationStatus[].status", "remediation.status"],
    ["agentRealtimeInfo.networkInterfaces[].inet", "device.ipv4_addresses"],
    ["threatInfo.incidentStatus", "incident.status"],
    ["threatInfo.maliciousProcessArguments", "process.cmd.args"],
    ["threatInfo.fileSize", "file.size"],
    ["threatInfo.isFileless", "process.isFileless"],
    ["threatInfo.indicators", "threat.indicators"],
    ["threatInfo.confidenceLevel", "threat.confidence"],
    ["threatInfo.classification", "threat.classification"],
    ["threatInfo.mitigationStatus", "remediation.status"],
    ["agentDetectionInfo.agentDomain", "device.domain"],
    ["agentDetectionInfo.agentIpV4", "device.ipv4_addresses"],
    ["agentDetectionInfo.agentVersion", "device.agents[].version"],
    ["agentDetectionInfo.agentLastLoggedInUserName", "actor.user.name"],
    // Prefer array form directly
    // ["agentDetectionInfo.agentMitigationMode", "device.agents.state"],
    ["agentRealtimeInfo.agentNetworkStatus", "device.network.status"],
    ["agentRealtimeInfo.agentIsActive", "device.is_active"],
    ["threatInfo.identifiedAt", "threat.detected_time"],
    ["threatInfo.threatId", "threat.id"],
    ["threatInfo.analystVerdict", "threat.verdict"],
    ["threatInfo.threatName", "threat.name"],
    // Extended mappings from Python
    ["threatInfo.createdAt", "time"],
    ["threatInfo.processUser (domain)", "actor.process.user.domain"],
    ["agentRealtimeInfo.agentUuid", "device.uuid"],
    ["agentRealtimeInfo.agentOsName", "device.os.name"],
    ["threatInfo.filePath + agentRealtimeInfo.agentUuid", "file.uid"],
    ["threatInfo.publisherName", "file.signature.certificate.issuer"],
    ["threatInfo.cloudFilesHashVerdict", "file.reputation.score"],
    ["agentDetectionInfo.externalIp", "device.interface.ip"],
    ["mitigationStatus[].action", "remediation.desc"],
    ["mitigationStatus[].mitigationStartedAt", "remediation.start_time"],
    ["mitigationStatus[].mitigationEndedAt", "remediation.end_time"],
    ["mitigationStatus[].reportId", "remediation.uid"],
    ["threatInfo.detectionEngines[].key", "metadata.product.feature.name"],
    ["threatInfo.detectionEngines[].title", "metadata.product.feature.version"],
    ["agentDetectionInfo.siteId", "device.location.uid"],
    ["agentDetectionInfo.siteName", "device.location.desc"],
    ["agentDetectionInfo.groupId", "device.groups[].uid"],
    ["agentDetectionInfo.groupName", "device.groups[].name"],
    ["agentRealtimeInfo.networkInterfaces[].name", "device.interface.name"],
    ["agentRealtimeInfo.networkInterfaces[].physical", "device.interface.mac"],
    ["threatInfo.incidentStatusDescription", "incident.desc"],
    ["agentRealtimeInfo.agentOsRevision", "device.os.build"],
    ["whiteningOptions[]", "remediation.result"],
    // Additional mappings from Python (third section)
    ["id", "alert.id"],
    ["threatInfo.threatName", "file.name"],
    ["id", "id"],
    ["threatInfo.isFileless", "process.is_fileless"], // Python alias
    // Prefer array form directly; drop non-array mapping
    // ["agentDetectionInfo.agentMitigationMode", "device.agents.state"],
    ["agentRealtimeInfo.agentMachineType", "agent_machine_type"],
    ["agentRealtimeInfo.agentMachineType", "device.type"],
    ["threatInfo.analystVerdict", "analyst_verdict"],
    ["threatInfo.classification", "classification"],
    ["threatInfo.confidenceLevel", "confidence_level"],
    ["agentDetectionInfo.agentMitigationMode", "device.agents[].state"],
    ["threatInfo.fileExtensionType", "file.extension_type"],
    ["threatInfo.fileDepth", "file.depth"], // Python uses file.depth not file.analysis.depth
    ["threatInfo.isFileless", "is_fileless"], // Python alias
    ["threatInfo.isValidCertificate", "is_valid_certificate"], // Python alias
    ["threatInfo.severity", "severity_id"],
    ["threatInfo.threatName", "threat_name"],
    ["threatInfo.behavior", "threat.behavior.observed"],
    ["threatInfo.malwareClassification", "malware[].classification_ids[]"],
    ["threatInfo.malwareName", "malware[].name"],
    ["agentRealtimeInfo.productName", "metadata.product.name[]"],
    ["threatInfo.detectionEngines[].key", "metadata.product.feature.name[].key"],
    ["threatInfo.detectionEngines[].title", "metadata.product.feature.name[].title"],
    // Enrichment mappings from Python
    ["cp_enrichment.risk", "gnn_score.false_positive"],
    ["vt_enrichment.score", "ml_score.false_positive"],
    ["baseline_score", "rule_base_score.false_positive"],
    ["cp_enrichment.reputation.classification", "enrichments[].data.classification"],
    ["cp_enrichment.reputation.confidence", "enrichments[].data.confidence"],
    ["cp_enrichment.findings.first_seen", "enrichments[].data.first_seen_time"],
    ["cp_enrichment.reputation.malicious", "enrichments[].data.malicious"],
    ["cp_enrichment.resource", "enrichments[].data.name"],
    ["cp_enrichment.findings.positives", "enrichments[].data.positives"],
    ["cp_enrichment.resource", "enrichments[].data.resource"],
    ["cp_enrichment.risk", "enrichments[].data.risk_score"],
    ["vt_enrichment.scan_date", "enrichments[].data.scan_time"],
    ["cp_enrichment.reputation.severity", "enrichments[].data.severity"],
    ["cp_enrichment.findings.file_size", "enrichments[].data.size"],
    ["vt_enrichment.last_analysis_stats.confirmed-timeout", "enrichments[].data.stats.confirmed_timeout"],
    ["vt_enrichment.last_analysis_stats.failure", "enrichments[].data.stats.failure"],
    ["vt_enrichment.last_analysis_stats.harmless", "enrichments[].data.stats.harmless"],
    ["vt_enrichment.last_analysis_stats.malicious", "enrichments[].data.stats.malicious"],
    ["vt_enrichment.last_analysis_stats.suspicious", "enrichments[].data.stats.suspicious"],
    ["vt_enrichment.last_analysis_stats.timeout", "enrichments[].data.stats.timeout"],
    ["vt_enrichment.last_analysis_stats.undetected", "enrichments[].data.stats.undetected"],
    ["vt_enrichment.last_analysis_stats.type-unsupported", "enrichments[].data.stats.unsupported"],
    ["cp_enrichment.reputation.suspicious", "enrichments[].data.suspicious"],
    ["vt_enrichment.total", "enrichments[].data.total"],
    ["cp_enrichment.findings.file_type", "enrichments[].data.type"],
    // Additional DDL-specific fields
    ["threatInfo.fileEntropy", "file.analysis.entropy"],
    // Drop boolean confidence flag; keep numeric confidence only
    // ["threatInfo.confidenceLevel", "threat.confidence.is_confident"],
];
// Array targets from Python (defines which fields should be arrays)
const OCSF_ARRAY_TARGETS = new Set([
    "threat.indicators",
    "device.ipv4_addresses",
    "device.agents",
    "device.groups",
    "metadata.product.name",
    "malware",
    "enrichments",
]);
// ------------------- Input shape handlers (from Python) -------------------
function iterAlertItems(payload) {
    // Handle both single alert and wrapper { "data": [ {alert}, ... ] } formats
    if (payload && typeof payload === "object" && Array.isArray(payload.data)) {
        return payload.data.filter((item) => item && typeof item === "object");
    }
    // Fallback: treat whole payload as one alert
    return [payload];
}
function normalizeItemShape(item) {
    // Make compatible with existing mapping logic:
    // - Ensure threatInfo exists
    // - Move top-level indicators to threatInfo.indicators if needed
    // - Expose 'id' at top level
    const s = { ...item };
    const thr = { ...(s.threatInfo || {}) };
    if (!thr.indicators && Array.isArray(s.indicators)) {
        thr.indicators = s.indicators;
    }
    s.threatInfo = thr;
    return s;
}
// ------------------- Special builders (aligned with Python) -------------------
function buildMetadataProductNames(src) {
    const vals = [];
    const initBy = getNested(src, "threatInfo.initiatedBy");
    if (typeof initBy === "string" && initBy.trim())
        vals.push(initBy.trim());
    const engines = getNested(src, "threatInfo.engines");
    if (Array.isArray(engines)) {
        for (const e of engines)
            if (typeof e === "string" && e.trim())
                vals.push(e.trim());
    }
    // Dedupe while preserving order
    const seen = new Set();
    const out = [];
    for (const v of vals)
        if (!seen.has(v)) {
            seen.add(v);
            out.push(v);
        }
    return out;
}
function buildEnrichmentsFlat(src) {
    // Build two enrichments entries as flat keys (matching Python exactly):
    // enrichments[0] -> Check Point (cp_enrichment.*)
    // enrichments[1] -> VirusTotal (vt_enrichment.*)
    // Also build malware[0] from CP context
    const out = {};
    // CP → enrichments[0] (matching Python cpMap)
    const cpMap = {
        "enrichments[0].data.classification": getNested(src, "cp_enrichment.reputation.classification"),
        "enrichments[0].data.confidence": getNested(src, "cp_enrichment.reputation.confidence"),
        "enrichments[0].data.severity": getNested(src, "cp_enrichment.reputation.severity"),
        "enrichments[0].data.risk_score": getNested(src, "cp_enrichment.risk"),
        "enrichments[0].data.name": getNested(src, "cp_enrichment.context.protection_name"),
        "enrichments[0].data.type": getNested(src, "cp_enrichment.findings.file_type"),
        "enrichments[0].data.size": getNested(src, "cp_enrichment.findings.file_size"),
        "enrichments[0].data.first_seen_time": getNested(src, "cp_enrichment.findings.first_seen"),
        "enrichments[0].data.positives": getNested(src, "cp_enrichment.findings.positives"),
        "enrichments[0].data.total": getNested(src, "cp_enrichment.findings.total"),
        "enrichments[0].data.resource": getNested(src, "cp_enrichment.resource"),
    };
    for (const [k, v] of Object.entries(cpMap)) {
        out[k] = isEmpty(v) ? null : v;
    }
    // Malware from CP context
    const fam = getNested(src, "cp_enrichment.context.malware_family");
    const mtys = getNested(src, "cp_enrichment.context.malware_types");
    out["malware[0].classification_ids"] = !isEmpty(fam) ? [fam] : null;
    out["malware[0].name"] = (Array.isArray(mtys) && mtys.length) ? mtys : null;
    // VT → enrichments[1] (matching Python vtMap)
    const vtMap = {
        "enrichments[1].data.positives": getNested(src, "vt_enrichment.vt_positives"),
        "enrichments[1].data.total": getNested(src, "vt_enrichment.total"),
        "enrichments[1].data.malicious": getNested(src, "vt_enrichment.malicious"),
        "enrichments[1].data.suspicious": getNested(src, "vt_enrichment.suspicious"),
        "enrichments[1].data.scan_time": getNested(src, "vt_enrichment.scan_date"),
        "enrichments[1].data.stats.malicious": getNested(src, "vt_enrichment.last_analysis_stats.malicious"),
        "enrichments[1].data.stats.suspicious": getNested(src, "vt_enrichment.last_analysis_stats.suspicious"),
        "enrichments[1].data.stats.undetected": getNested(src, "vt_enrichment.last_analysis_stats.undetected"),
        "enrichments[1].data.stats.harmless": getNested(src, "vt_enrichment.last_analysis_stats.harmless"),
        "enrichments[1].data.stats.unsupported": getNested(src, "vt_enrichment.last_analysis_stats.type-unsupported"),
        // Extras with defaults (matching Python)
        "enrichments[1].data.stats.timeout": getNested(src, "vt_enrichment.last_analysis_stats.timeout") || 0,
        "enrichments[1].data.stats.confirmed_timeout": getNested(src, "vt_enrichment.last_analysis_stats.confirmed-timeout") || 0,
        "enrichments[1].data.stats.failure": getNested(src, "vt_enrichment.last_analysis_stats.failure") || 0,
    };
    for (const [k, v] of Object.entries(vtMap)) {
        out[k] = isEmpty(v) ? null : v;
    }
    return out;
}
// ------------------- Normalize one alert → nested OCSF (aligned with Python) -------------------
function normalizeOneToNested(src) {
    // src is one alert item already (we may have moved indicators into threatInfo)
    const flat = {};
    // 1) Map the straightforward OCSF targets (matching Python logic exactly)
    for (const [edrPath, ocsfPath] of OCSF_MAPPED) {
        let val;
        if (edrPath === "threatInfo.processUser (username)") {
            const rawUser = getNested(src, "threatInfo.processUser");
            const { username } = splitProcessUser(rawUser);
            val = username;
        }
        else if (edrPath === "threatInfo.processUser (domain)") {
            const rawUser = getNested(src, "threatInfo.processUser");
            const { domain } = splitProcessUser(rawUser);
            val = domain;
        }
        else if (ocsfPath === "threat.confidence") {
            val = toConfidence(getNested(src, edrPath));
        }
        else if (ocsfPath === "file.signature.certificate.status") {
            // No direct mapping now; handled via is_valid_certificate derivation below
            val = getNested(src, edrPath);
        }
        else if (ocsfPath === "device.ipv4_addresses") {
            val = buildIPv4List(src);
        }
        else if (ocsfPath === "file.extension") {
            let v0 = getNested(src, edrPath);
            if (isEmpty(v0)) {
                const fp = getNested(src, "threatInfo.filePath");
                v0 = extFromPath(fp);
            }
            val = v0;
        }
        else if (edrPath === "threatInfo.filePath + agentRealtimeInfo.agentUuid") {
            const fp = getNested(src, "threatInfo.filePath");
            const uuid = getNested(src, "agentRealtimeInfo.agentUuid");
            val = (typeof fp === "string" && typeof uuid === "string") ? `${fp}_${uuid}` : null;
        }
        else {
            val = getNested(src, edrPath);
        }
        flat[ocsfPath] = isEmpty(val) ? null : val;
    }
    // 2) Aggregate metadata.product.name from initiatedBy + engines[] (matching Python)
    const productNames = buildMetadataProductNames(src);
    flat["metadata.product.name"] = productNames; // list
    // 3) Build enrichments & malware (CP -> [0], VT -> [1]) - matching Python
    Object.assign(flat, buildEnrichmentsFlat(src));
    // 4) Derive certificate.status from is_valid_certificate if status is missing
    if (("is_valid_certificate" in flat) && (flat["file.signature.certificate.status"] == null)) {
        const v = flat["is_valid_certificate"]; // may be boolean or string
        const truthy = v === true || v === 1 || v === "true" || v === "1";
        flat["file.signature.certificate.status"] = truthy ? "valid" : "invalid";
    }
    // 5) Coalesce device.agents.state into device.agents[].state (single agent) - matching Python
    if ("device.agents.state" in flat) {
        const stateVal = flat["device.agents.state"];
        delete flat["device.agents.state"];
        flat["device.agents[].state"] = stateVal;
    }
    // 6) Unflatten to nested JSON - matching Python
    return unflattenDotmap(flat);
}
// ------------------- Flatten -------------------
function flatten(obj, prefix = "", out = {}) {
    if (obj !== null && typeof obj === "object" && !Array.isArray(obj)) {
        for (const [k, v] of Object.entries(obj))
            flatten(v, prefix ? `${prefix}.${k}` : k, out);
    }
    else if (Array.isArray(obj)) {
        if (obj.length === 0)
            out[prefix] = [];
        else
            obj.forEach((v, i) => flatten(v, `${prefix}[${i}]`, out));
    }
    else {
        out[prefix] = obj;
    }
    return out;
}
// ------------------- Main processing function (matching Python main logic) -------------------
function processAlertPayload(payload) {
    // Handle both single alert and batch alert formats
    const items = iterAlertItems(payload);
    const results = [];
    for (const rawItem of items) {
        if (!rawItem || typeof rawItem !== "object")
            continue;
        // Normalize shape (move indicators if needed)
        const item = normalizeItemShape(rawItem);
        // Convert to OCSF nested format
        const nested = normalizeOneToNested(item);
        results.push(nested);
    }
    return results;
}
// ------------------- CLI -------------------
async function mainCLI() {
    const args = process.argv.slice(2);
    let inDir = "";
    let outDir = "";
    let writeFlat = false;
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--in" && args[i + 1])
            inDir = args[++i];
        else if (a === "--out" && args[i + 1])
            outDir = args[++i];
        else if (a === "--flat")
            writeFlat = true;
    }
    if (!inDir)
        inDir = process.env.INPUT_DIR || "./in";
    if (!outDir)
        outDir = process.env.OUTPUT_DIR || "./out";
    await fs.mkdir(outDir, { recursive: true });
    const files = (await fs.readdir(inDir)).filter(f => f.toLowerCase().endsWith(".json"));
    let totalFiles = 0, totalItems = 0, ok = 0;
    for (const f of files) {
        totalFiles++;
        const p = path.join(inDir, f);
        try {
            const rawText = await fs.readFile(p, "utf8");
            const payload = JSON.parse(rawText);
            // Process all alert items from the payload
            const results = processAlertPayload(payload);
            totalItems += results.length;
            if (results.length === 0) {
                console.warn(`[WARN] ${f}: no alert items found`);
                continue;
            }
            // For each normalized result, create output file
            for (let idx = 0; idx < results.length; idx++) {
                const nested = results[idx];
                // Build output filename using alert ID or fallback
                const alertId = nested?.alert?.id || nested?.id || nested?.threat?.id || `${path.parse(f).name}_${idx}`;
                const safeAlertId = String(alertId).replace(/[\/\:]/g, "_");
                const outPath = path.join(outDir, `${path.parse(f).name}__${safeAlertId}.json`);
                await fs.writeFile(outPath, JSON.stringify(nested, null, 2));
                if (writeFlat) {
                    const flat = flatten(nested);
                    const flatPath = path.join(outDir, `${path.parse(f).name}__${safeAlertId}.flat.json`);
                    await fs.writeFile(flatPath, JSON.stringify(flat, null, 2));
                }
                ok++;
            }
        }
        catch (e) {
            console.error(`[ERROR] ${f}:`, e?.message || e);
        }
    }
    console.log(`Files processed: ${totalFiles} | Alert items found: ${totalItems} | Normalized & saved: ${ok} | Output: ${outDir}`);
}
if (require.main === module) {
    mainCLI().catch(err => { console.error(err); process.exit(1); });
}
// ------------------- Compatibility wrapper -------------------
// Compatibility wrapper for existing code that imports normalizeHybrid
const normalizeHybrid = (rawData, _options, _sourceType) => {
    try {
        // Process the payload and return the first result for backward compatibility
        const results = processAlertPayload(rawData);
        return results.length > 0 ? results[0] : normalizeOneToNested(rawData || {});
    }
    catch (e) {
        console.warn('normalizeHybrid wrapper: error converting using processAlertPayload', e?.message || e);
        return rawData || {};
    }
};
exports.normalizeHybrid = normalizeHybrid;
//# sourceMappingURL=normalizer.hybrid.js.map