"use strict";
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
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.fromTriageToWideRow = fromTriageToWideRow;
exports.insertTriageWide = insertTriageWide;
exports.optimizeTriageWideTable = optimizeTriageWideTable;
exports.upsertTriageWide = upsertTriageWide;
const index_1 = __importDefault(require("./index"));
const MAX_BATCH = 100;
async function getFetch() {
    if (typeof fetch !== 'undefined')
        return globalThis.fetch.bind(globalThis);
    const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
    return (nf && (nf.default || nf));
}
function safeNumber(v) {
    const n = Number(v);
    return Number.isFinite(n) ? n : 0;
}
function fromTriageToWideRow(alert_id, alpha_id, triage, _opts) {
    // Prefer risk_score for rule_confidence, fallback to confidence
    const rule_confidence = safeNumber((triage?.prediction?.risk_score ?? triage?.prediction?.confidence ?? 0));
    const rule_verdict = String(triage?.prediction?.predicted_verdict ?? '').toLowerCase();
    const rule_meta = JSON.stringify(triage?.metadata ?? {});
    return {
        alert_id,
        alpha_id,
        rule_confidence,
        rule_verdict,
        rule_meta
    };
}
async function postSQL(sql, body) {
    const fetchFn = await getFetch();
    const headers = { 'Content-Type': 'text/plain' };
    if (index_1.default.user && index_1.default.password) {
        const token = Buffer.from(`${index_1.default.user}:${index_1.default.password}`).toString('base64');
        headers.Authorization = `Basic ${token}`;
    }
    const bodyText = body ? `${sql}\n${body}\n` : `${sql}\n`;
    const res = await fetchFn(index_1.default.url, { method: 'POST', headers, body: bodyText });
    if (!res.ok) {
        const txt = await res.text().catch(() => '<no body>');
        throw new Error(`ClickHouse insert failed ${res.status}: ${txt}`);
    }
    return true;
}
async function insertTriageWide(rows) {
    if (!rows || rows.length === 0)
        return 0;
    const chunks = [];
    for (let i = 0; i < rows.length; i += MAX_BATCH) {
        chunks.push(rows.slice(i, i + MAX_BATCH));
    }
    for (const chunk of chunks) {
        // For ReplacingMergeTree, we can just INSERT and the engine will handle deduplication
        // The ts field acts as the version column - newer records replace older ones
        const sql = `INSERT INTO soc.alert_model_scores_wide FORMAT JSONEachRow`;
        const body = chunk.map((r) => {
            // Ensure ts is set for proper versioning in ReplacingMergeTree
            if (!r.ts) {
                r.ts = new Date().toISOString().replace('T', ' ').replace('Z', '');
            }
            return JSON.stringify(r);
        }).join('\n');
        await postSQL(sql, body);
    }
    return rows.length;
}
async function optimizeTriageWideTable() {
    try {
        // Force merge to deduplicate records immediately
        const sql = `OPTIMIZE TABLE soc.alert_model_scores_wide FINAL`;
        await postSQL(sql);
        return true;
    }
    catch (e) {
        console.warn('Failed to optimize alert_model_scores_wide table:', e);
        return false;
    }
}
async function upsertTriageWide(rows) {
    if (!rows || rows.length === 0)
        return 0;
    // Insert the new/updated records
    const insertCount = await insertTriageWide(rows);
    // Optionally trigger optimization for immediate deduplication
    // Note: This is expensive for frequent operations, use sparingly
    // await optimizeTriageWideTable();
    return insertCount;
}
exports.default = { fromTriageToWideRow, insertTriageWide, upsertTriageWide, optimizeTriageWideTable };
//# sourceMappingURL=insert_model_scores.js.map