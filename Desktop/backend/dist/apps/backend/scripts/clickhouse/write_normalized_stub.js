"use strict";
/*
Small Node script (TypeScript) to write normalized rows to ClickHouse via HTTP API (stub).
This uses a runtime fetch resolver to support Node 18+ global fetch and optional node-fetch fallback.
Run with ts-node: npx ts-node scripts/clickhouse/write_normalized_stub.ts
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
const CLICKHOUSE_URL = process.env.CLICKHOUSE_URL || 'http://localhost:8123';
async function getFetch() {
    if (typeof fetch !== 'undefined')
        return globalThis.fetch.bind(globalThis);
    try {
        // @ts-ignore optional dependency
        const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
        return (nf && (nf.default || nf));
    }
    catch (err) {
        throw new Error('fetch is not available. Please run on Node 18+ or install node-fetch');
    }
}
async function writeNormalized(row) {
    const fetchFn = await getFetch();
    const sql = `INSERT INTO security_alerts.alerts_normalized FORMAT JSONEachRow`;
    const body = JSON.stringify(row);
    const res = await fetchFn(CLICKHOUSE_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: `${body}\n`
    });
    if (!res.ok) {
        const txt = await res.text();
        throw new Error(`clickhouse write failed: ${res.status} ${txt}`);
    }
    return true;
}
async function main() {
    const sample = {
        alpha_id: 'alpha-001',
        alert_id: 's1-1001',
        vendor: 'SentinelOne',
        product: 'EDR',
        severity: 'high',
        category: 'threat-detected',
        event_action: 'threat-detected',
        source_ip: '203.0.113.45',
        dest_ip: null,
        src_username: null,
        dest_username: null,
        file_name: 'evil.exe',
        file_hash: 'abcd1234',
        url: null,
        email_from: null,
        email_to: null,
        email_subject: null,
        timestamp: '2025-08-16 12:34:56',
        normalized: { message: 'sample normalized payload' },
        embedding_id: null
    };
    try {
        await writeNormalized(sample);
        console.info('written');
    }
    catch (err) {
        console.error('error', err.message || err);
    }
}
main();
//# sourceMappingURL=write_normalized_stub.js.map