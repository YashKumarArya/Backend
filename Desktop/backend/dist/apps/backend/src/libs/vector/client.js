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
Object.defineProperty(exports, "__esModule", { value: true });
exports.insertEmbedding = insertEmbedding;
exports.fetchEmbeddings = fetchEmbeddings;
exports.fetchEmbeddingById = fetchEmbeddingById;
// Lightweight vector client for ClickHouse (inserts + simple reads)
const alpha_id_1 = require("../alpha_id");
async function getFetch() {
    // runtime fetch resolver: prefer global fetch (Node 18+), otherwise dynamic import
    // @ts-ignore
    if (typeof globalThis.fetch === 'function')
        return globalThis.fetch;
    // eslint-disable-next-line @typescript-eslint/ban-ts-comment
    // @ts-ignore: optional dynamic import for node-fetch
    const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
    return nf.default || nf;
}
const CLICKHOUSE_URL = process.env.CLICKHOUSE_URL || 'http://localhost:8123';
async function insertEmbedding(row) {
    const fetcher = await getFetch();
    const embedding_id = row.embedding_id || (0, alpha_id_1.generateAlphaId)();
    const payload = {
        alpha_id: row.alpha_id,
        alert_id: row.alert_id,
        embedding_id,
        vector: row.vector,
        dimension: row.dimension || row.vector.length,
        created_at: new Date().toISOString(),
    };
    const sql = `INSERT INTO alerts_embeddings (alpha_id, alert_id, embedding_id, vector, dimension, created_at) FORMAT JSONEachRow`;
    const body = JSON.stringify(payload);
    const res = await fetcher(CLICKHOUSE_URL, { method: 'POST', body: sql + '\n' + body });
    if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`clickhouse insert failed: ${res.status} ${res.statusText} ${text}`);
    }
    return embedding_id;
}
// fetch recent embeddings (simple approach for MVP). Use LIMIT to avoid huge reads.
async function fetchEmbeddings(limit = 10000) {
    const fetcher = await getFetch();
    const sql = `SELECT alpha_id, alert_id, embedding_id, vector, dimension, created_at FROM alerts_embeddings ORDER BY created_at DESC LIMIT ${limit} FORMAT JSONEachRow`;
    const url = `${CLICKHOUSE_URL}?query=${encodeURIComponent(sql)}`;
    const res = await fetcher(url);
    if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`clickhouse select failed: ${res.status} ${res.statusText} ${text}`);
    }
    const text = await res.text();
    if (!text)
        return [];
    // parse JSONEachRow: one JSON object per line
    const rows = text.split('\n').filter(Boolean).map((line) => JSON.parse(line));
    return rows;
}
async function fetchEmbeddingById(embedding_id) {
    const fetcher = await getFetch();
    const sql = `SELECT alpha_id, alert_id, embedding_id, vector, dimension, created_at FROM alerts_embeddings WHERE embedding_id = '${embedding_id}' LIMIT 1 FORMAT JSONEachRow`;
    const url = `${CLICKHOUSE_URL}?query=${encodeURIComponent(sql)}`;
    const res = await fetcher(url);
    if (!res.ok)
        throw new Error(`clickhouse select failed: ${res.status}`);
    const text = await res.text();
    const line = text.split('\n').find(Boolean);
    if (!line)
        return null;
    return JSON.parse(line);
}
//# sourceMappingURL=client.js.map