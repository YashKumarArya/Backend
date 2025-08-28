"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.triageService = void 0;
exports.computeS0ByEmbeddings = computeS0ByEmbeddings;
exports.decideRouting = decideRouting;
const embeddings_repo_1 = require("../embeddings/embeddings.repo");
const normalization_repo_1 = require("../normalization/normalization.repo");
exports.triageService = { async score() { return null; } };
async function computeS0ByEmbeddings(id, fallbackSeverity) {
    // load normalized alert to access timestamp and severity
    const rec = await normalization_repo_1.normalizationRepo.get(id);
    const normalized = rec?.normalized || {};
    // Resolve severity from normalized OCSF fields
    const severity = resolveSeverity(normalized, fallbackSeverity);
    // base mapping for severity
    const mapping = { critical: 95, high: 85, medium: 60, low: 30, unknown: 50 };
    const severityBase = mapping[severity.toLowerCase()] ?? 50;
    // similarity component
    try {
        const sims = await embeddings_repo_1.embeddingsRepo.getSimilarForAlert(id);
        if (sims && sims.length) {
            // sims expected: [{ score: number, meta: { ... } }]
            const meanSim = sims.reduce((s, x) => s + (x.score || 0), 0) / sims.length;
            // meanSim is inner product or cosine in range [-1,1] or positive — normalize to 0..1
            const normSim = Math.max(0, meanSim);
            const simScore = Math.round(Math.min(100, normSim * 100));
            // recency weight: recent alerts get slight boost
            let recencyFactor = 1.0;
            try {
                const ts = resolveTimestamp(normalized);
                if (ts) {
                    const ageMs = Date.now() - new Date(ts).getTime();
                    const ageHours = ageMs / (1000 * 60 * 60);
                    // less than 24h -> 1.1, 24-72h ->1.0, older degrade to 0.8
                    if (ageHours < 24)
                        recencyFactor = 1.1;
                    else if (ageHours < 72)
                        recencyFactor = 1.0;
                    else
                        recencyFactor = 0.9;
                }
            }
            catch (e) { }
            // combine: weighted sum (similarity 60%, severity 40%) scaled by recency
            const combined = Math.round(Math.min(100, ((simScore * 0.6) + (severityBase * 0.4)) * recencyFactor));
            return combined;
        }
    }
    catch (err) {
        console.warn('embeddings lookup failed', err);
    }
    return severityBase;
}
function decideRouting(s0) {
    if (s0 >= 79)
        return { route: 'verdict', s1: s0 };
    return { route: 'ml', s1: s0 };
}
// expose triageService.score to be used by controller
exports.triageService.score = async function (id, fallbackSeverity) {
    const s0 = await computeS0ByEmbeddings(id, fallbackSeverity);
    const decision = decideRouting(s0);
    return { id, s0, decision };
};
// -------- helpers: OCSF alignment --------
const SEVERITY_ID_TO_NAME = {
    0: 'informational',
    1: 'low',
    2: 'medium',
    3: 'high',
    4: 'critical',
};
function resolveSeverity(n, fallback) {
    // Prefer an explicit string severity if present (legacy)
    if (typeof n?.severity === 'string' && n.severity)
        return n.severity;
    // OCSF-aligned fields
    if (typeof n?.severity_name === 'string' && n.severity_name)
        return n.severity_name;
    if (typeof n?.severity_id === 'number')
        return SEVERITY_ID_TO_NAME[n.severity_id] || (n.severity_id >= 4 ? 'critical' : 'unknown');
    // sometimes nested under threat or metadata
    if (typeof n?.threat?.severity === 'string' && n.threat.severity)
        return n.threat.severity;
    return fallback || 'unknown';
}
function resolveTimestamp(n) {
    // Prefer top-level OCSF 'time'
    if (n?.time)
        return n.time;
    // Next, threat.detected_time
    if (n?.threat?.detected_time)
        return n.threat.detected_time;
    // Legacy aliases
    if (n?.timestamp)
        return n.timestamp;
    if (n?.created_at)
        return n.created_at;
    return null;
}
//# sourceMappingURL=triage.service.js.map