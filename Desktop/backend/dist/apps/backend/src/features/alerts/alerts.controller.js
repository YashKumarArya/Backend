"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.getAlertsList = getAlertsList;
exports.getAlertDetails = getAlertDetails;
exports.getAlertStatus = getAlertStatus;
exports.getInvestigationDetails = getInvestigationDetails;
const query_1 = __importDefault(require("../../libs/clickhouse/query"));
// Get all alerts list (existing functionality from EDR controller)
async function getAlertsList(req, res) {
    try {
        const sql = `
      SELECT
        o.alpha_id AS alpha_id,
        o.threat_id AS id,
        o.source_vendor AS source_vendor,
        o.source_product AS source_product,
        o.threat_name AS title,
        o.confidence_level AS confidence,
        o.classification AS classification,
        o.incident_status AS incident_status,
        o.ingested_at AS ingested_at,
        w.summary AS recommendation,
        w.rule_confidence AS triage_score,
        w.supervisor_score AS supervisor_score
  FROM soc.edr_alerts_ocsf_v6 AS o
      LEFT JOIN soc.alert_model_scores_wide AS w ON w.alpha_id = o.alpha_id
      ORDER BY o.ingested_at DESC NULLS LAST
      LIMIT 100
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        const data = (rows || []).map((r) => {
            const sev = typeof r.confidence === 'number' ?
                (r.confidence >= 80 ? 'Critical' : r.confidence >= 60 ? 'High' : r.confidence >= 40 ? 'Medium' : 'Low') : 'Low';
            const status = r.incident_status || 'Active';
            const source = [r.source_vendor, r.source_product].filter(Boolean).join(' / ') || r.source_vendor || r.source_product || '';
            return {
                id: r.id || r.alpha_id || '',
                alpha_id: r.alpha_id || '',
                source,
                title: r.title || 'Unknown Alert',
                severity: sev,
                status,
                analyst: '—',
                recommendation: r.recommendation || 'Processing...',
                triage_score: r.triage_score || null,
                supervisor_score: r.supervisor_score || null
            };
        });
        // Fallback data if no records found
        if (!data || data.length === 0) {
            return res.json({
                ok: true,
                data: [{
                        id: 'ALT-2024-001',
                        alpha_id: 'ALPHA-001',
                        source: 'Network / IDS',
                        title: 'Suspicious Network Traffic Detected',
                        severity: 'Critical',
                        status: 'Active',
                        analyst: 'Sarah Chen',
                        recommendation: 'Isolate hosts and inspect outbound traffic patterns.',
                        triage_score: null,
                        supervisor_score: null
                    }]
            });
        }
        return res.json({ ok: true, data });
    }
    catch (err) {
        console.error('getAlertsList failed', err?.message || err);
        return res.status(500).json({
            ok: false,
            error: err?.message || 'Failed to fetch alerts list'
        });
    }
}
// Get detailed alert information by ID
async function getAlertDetails(req, res) {
    try {
        const { id } = req.params;
        if (!id) {
            return res.status(400).json({ ok: false, error: 'Alert ID is required' });
        }
        console.log(`[ALERTS API] Fetching details for alert: ${id}`);
        // Query both normalized alert data and model scores
        const alertSql = `
      SELECT
        o.alpha_id,
        o.threat_id AS id,
        o.source_vendor,
        o.source_product,
        o.threat_name AS title,
        o.confidence_level,
        o.classification,
        o.incident_status,
        o.ingested_at,
        o.updated_at
  FROM soc.edr_alerts_ocsf_v6 AS o
      WHERE o.threat_id = '${id}' OR o.alpha_id = '${id}'
      LIMIT 1
      FORMAT JSONEachRow
    `;
        const scoresSql = `
      SELECT
        alpha_id,
        alert_id,
        rule_confidence,
        rule_verdict,
        rule_meta,
        supervisor_score,
        supervisor_verdict,
        supervisor_meta,
        edr_score,
        edr_verdict,
        edr_meta,
        gnn_confidence,
        gnn_verdict,
        gnn_meta,
        summary,
        ts
      FROM soc.alert_model_scores_wide
      WHERE alert_id = '${id}' OR alpha_id = '${id}'
      ORDER BY ts DESC
      LIMIT 1
      FORMAT JSONEachRow
    `;
        const [alertResult, scoresResult] = await Promise.all([
            query_1.default.querySQL(alertSql),
            query_1.default.querySQL(scoresSql)
        ]);
        const alertRows = Array.isArray(alertResult) ? alertResult : [alertResult].filter(Boolean);
        const scoresRows = Array.isArray(scoresResult) ? scoresResult : [scoresResult].filter(Boolean);
        const alertData = alertRows.length > 0 ? alertRows[0] : null;
        const scoresData = scoresRows.length > 0 ? scoresRows[0] : null;
        if (!alertData) {
            return res.status(404).json({
                ok: false,
                error: 'Alert not found',
                message: `No alert found with ID: ${id}`
            });
        }
        // Determine loading states based on available data
        const hasTriageData = scoresData?.rule_confidence !== null && scoresData?.rule_confidence !== undefined;
        const hasSupervisorData = scoresData?.supervisor_score !== null && scoresData?.supervisor_score !== undefined;
        const hasInvestigationData = scoresData?.edr_score !== null && scoresData?.edr_score !== undefined;
        const hasSummaryData = scoresData?.summary && scoresData.summary.trim() !== '';
        // Parse investigation data from metadata
        let investigation = [];
        try {
            if (scoresData?.edr_meta) {
                const edrMeta = JSON.parse(scoresData.edr_meta);
                if (edrMeta.details && edrMeta.details.investigation) {
                    investigation = edrMeta.details.investigation;
                }
            }
        }
        catch (e) {
            console.warn(`[ALERTS API] Failed to parse investigation data for ${id}:`, e);
        }
        // Default investigation questions if no data available
        if (investigation.length === 0 && hasInvestigationData) {
            investigation = [
                { question: "What is the alert?", answer: alertData.title || "Unknown alert type" },
                { question: "What is the alert origin?", answer: `${alertData.source_vendor || 'Unknown'} - ${alertData.source_product || 'Unknown'}` }
            ];
        }
        // Calculate severity
        const confidence = alertData.confidence_level || 0;
        const severity = confidence >= 80 ? 'Critical' :
            confidence >= 60 ? 'High' :
                confidence >= 40 ? 'Medium' : 'Low';
        const alertDetail = {
            id: alertData.id || alertData.alpha_id,
            source: [alertData.source_vendor, alertData.source_product].filter(Boolean).join(' / ') || 'Unknown',
            title: alertData.title || 'Unknown Alert',
            severity,
            status: alertData.incident_status || 'Active',
            analyst: 'System',
            recommendation: scoresData?.summary || 'Analysis in progress...',
            triage_score: hasTriageData ? Math.round(scoresData.rule_confidence * 100) / 100 : null,
            supervisor_score: hasSupervisorData ? Math.round(scoresData.supervisor_score * 100) / 100 : null,
            investigation_score: hasInvestigationData ? Math.round(scoresData.edr_score * 100) / 100 : null,
            summary: scoresData?.summary || '',
            investigation,
            loading: {
                triage: !hasTriageData,
                supervisor: !hasSupervisorData,
                investigation: !hasInvestigationData,
                summary: !hasSummaryData
            },
            metadata: {
                alpha_id: alertData.alpha_id,
                ingested_at: alertData.ingested_at,
                last_updated: scoresData?.ts || alertData.updated_at || alertData.ingested_at,
                source_vendor: alertData.source_vendor,
                source_product: alertData.source_product
            }
        };
        console.log(`[ALERTS API] Alert details prepared for ${id}:`, {
            has_scores: !!scoresData,
            loading_states: alertDetail.loading,
            investigation_count: investigation.length
        });
        return res.json({ ok: true, data: alertDetail });
    }
    catch (err) {
        console.error(`[ALERTS API] Failed to get alert details for ${req.params.id}:`, err?.message || err);
        return res.status(500).json({
            ok: false,
            error: err?.message || 'Failed to fetch alert details'
        });
    }
}
// Get alert processing status (useful for polling loading states)
async function getAlertStatus(req, res) {
    try {
        const { id } = req.params;
        if (!id) {
            return res.status(400).json({ ok: false, error: 'Alert ID is required' });
        }
        const sql = `
      SELECT
        alpha_id,
        alert_id,
        rule_confidence IS NOT NULL AS has_triage,
        supervisor_score IS NOT NULL AS has_supervisor,
        edr_score IS NOT NULL AS has_investigation,
        summary != '' AS has_summary,
        ts AS last_updated
      FROM soc.alert_model_scores_wide
      WHERE alert_id = '${id}' OR alpha_id = '${id}'
      ORDER BY ts DESC
      LIMIT 1
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        const data = rows.length > 0 ? rows[0] : null;
        if (!data) {
            // Check if alert exists in main table
            const alertCheckSql = `
        SELECT alpha_id
  FROM soc.edr_alerts_ocsf_v6
        WHERE threat_id = '${id}' OR alpha_id = '${id}'
        LIMIT 1
        FORMAT JSONEachRow
      `;
            const alertCheckResult = await query_1.default.querySQL(alertCheckSql);
            const alertExists = Array.isArray(alertCheckResult) ? alertCheckResult : [alertCheckResult].filter(Boolean);
            if (alertExists.length === 0) {
                return res.status(404).json({ ok: false, error: 'Alert not found' });
            }
            // Alert exists but no scores yet - all loading
            return res.json({
                ok: true,
                data: {
                    loading: {
                        triage: true,
                        supervisor: true,
                        investigation: true,
                        summary: true
                    },
                    last_updated: null,
                    processing: true
                }
            });
        }
        return res.json({
            ok: true,
            data: {
                loading: {
                    triage: !data.has_triage,
                    supervisor: !data.has_supervisor,
                    investigation: !data.has_investigation,
                    summary: !data.has_summary
                },
                last_updated: data.last_updated,
                processing: !data.has_triage || !data.has_supervisor || !data.has_investigation || !data.has_summary
            }
        });
    }
    catch (err) {
        console.error(`[ALERTS API] Failed to get alert status for ${req.params.id}:`, err?.message || err);
        return res.status(500).json({
            ok: false,
            error: err?.message || 'Failed to fetch alert status'
        });
    }
}
// Get investigation details for an alert
async function getInvestigationDetails(req, res) {
    try {
        const { id } = req.params;
        if (!id) {
            return res.status(400).json({ ok: false, error: 'Alert ID is required' });
        }
        const sql = `
      SELECT
        edr_meta,
        supervisor_meta,
        gnn_meta,
        rule_meta
      FROM soc.alert_model_scores_wide
      WHERE alert_id = '${id}' OR alpha_id = '${id}'
      ORDER BY ts DESC
      LIMIT 1
      FORMAT JSONEachRow
    `;
        const result = await query_1.default.querySQL(sql);
        const rows = Array.isArray(result) ? result : [result].filter(Boolean);
        const data = rows.length > 0 ? rows[0] : null;
        if (!data) {
            return res.status(404).json({
                ok: false,
                error: 'Investigation data not found',
                loading: true
            });
        }
        let investigation = [];
        try {
            // Extract investigation data from various metadata sources
            const sources = [
                { key: 'edr_meta', label: 'EDR Analysis' },
                { key: 'supervisor_meta', label: 'Supervisor Analysis' },
                { key: 'gnn_meta', label: 'GNN Analysis' },
                { key: 'rule_meta', label: 'Rule Engine' }
            ];
            for (const source of sources) {
                if (data[source.key]) {
                    try {
                        const meta = JSON.parse(data[source.key]);
                        // Extract investigation questions from metadata
                        if (meta.investigation) {
                            investigation.push(...meta.investigation);
                        }
                        else if (meta.details && meta.details.investigation) {
                            investigation.push(...meta.details.investigation);
                        }
                        else if (meta.analysis) {
                            // Create questions from analysis data
                            Object.entries(meta.analysis).forEach(([key, value]) => {
                                if (typeof value === 'string' && value.trim()) {
                                    investigation.push({
                                        question: `What is the ${key.replace(/_/g, ' ')}?`,
                                        answer: value
                                    });
                                }
                            });
                        }
                    }
                    catch (e) {
                        console.warn(`[ALERTS API] Failed to parse ${source.key} for investigation:`, e);
                    }
                }
            }
            // Default questions if no investigation data found
            if (investigation.length === 0) {
                investigation = [
                    { question: "What is the alert?", answer: "Investigation in progress..." },
                    { question: "What is the alert origin?", answer: "Analysis pending..." }
                ];
            }
        }
        catch (e) {
            console.error(`[ALERTS API] Failed to process investigation data for ${id}:`, e);
        }
        return res.json({
            ok: true,
            data: {
                investigation,
                loading: investigation.length === 0,
                count: investigation.length
            }
        });
    }
    catch (err) {
        console.error(`[ALERTS API] Failed to get investigation details for ${req.params.id}:`, err?.message || err);
        return res.status(500).json({
            ok: false,
            error: err?.message || 'Failed to fetch investigation details'
        });
    }
}
//# sourceMappingURL=alerts.controller.js.map