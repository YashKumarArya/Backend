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
exports.normalizeMapInsertV6 = normalizeMapInsertV6;
const edr_normalizer_1 = require("../common/edr-normalizer");
// Load .env early (side-effect) so CLICKHOUSE_* envs are available in this module
require("../config");
const ocsfToClickhouseMapper_1 = require("./ocsfToClickhouseMapper");
const chConfig = __importStar(require("../libs/clickhouse"));
async function getFetch() {
    if (typeof fetch !== 'undefined')
        return globalThis.fetch.bind(globalThis);
    try {
        // @ts-ignore optional dependency
        const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
        return (nf && (nf.default || nf));
    }
    catch {
        throw new Error('fetch is not available in this runtime; provide global fetch or install node-fetch');
    }
}
async function normalizeMapInsertV6(payload) {
    const normalized = (0, edr_normalizer_1.normalizeEDRPayload)(payload);
    const rows = normalized.map(ocsfToClickhouseMapper_1.mapOCSFToClickhouseV6);
    const fetchFn = await getFetch();
    const body = rows.map((r) => JSON.stringify(r)).join('\n');
    const sql = `INSERT INTO soc.edr_alerts_ocsf_v6 FORMAT JSONEachRow\n${body}`;
    const cfg = chConfig.default || chConfig;
    const res = await fetchFn(cfg.url, {
        method: 'POST',
        headers: (() => {
            const h = { 'Content-Type': 'text/plain' };
            if (cfg.user && cfg.password) {
                const token = Buffer.from(`${cfg.user}:${cfg.password}`).toString('base64');
                h.Authorization = `Basic ${token}`;
            }
            return h;
        })(),
        body: sql,
    });
    if (!res.ok) {
        const text = await res.text();
        throw new Error(`ClickHouse insert v6 failed ${res.status}: ${text}`);
    }
    return { inserted: rows.length };
}
exports.default = { normalizeMapInsertV6 };
//# sourceMappingURL=normalizeMapInsert.js.map