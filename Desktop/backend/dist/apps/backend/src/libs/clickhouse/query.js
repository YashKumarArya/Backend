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
exports.querySQL = querySQL;
const index_1 = __importDefault(require("./index"));
async function getFetch() {
    if (typeof fetch !== 'undefined')
        return globalThis.fetch.bind(globalThis);
    try {
        // @ts-ignore
        const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
        return (nf && (nf.default || nf));
    }
    catch (err) {
        throw new Error('fetch is not available. Please run on Node 18+ or install node-fetch');
    }
}
async function querySQL(sql) {
    const fetchFn = await getFetch();
    const url = (index_1.default && index_1.default.url) || process.env.CLICKHOUSE_URL || 'http://localhost:8123';
    const headers = { 'Content-Type': 'text/plain' };
    if (index_1.default.user && index_1.default.password) {
        const token = Buffer.from(`${index_1.default.user}:${index_1.default.password}`).toString('base64');
        headers.Authorization = `Basic ${token}`;
    }
    const controller = new AbortController();
    const timeoutMs = 10000; // 10s
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
        res = await fetchFn(url, { method: 'POST', headers, body: sql, signal: controller.signal });
    }
    catch (err) {
        clearTimeout(timeout);
        throw new Error(`ClickHouse fetch failed to ${url}: ${err && err.message ? err.message : err}`);
    }
    clearTimeout(timeout);
    if (!res.ok) {
        const text = await res.text();
        throw new Error(`ClickHouse query error ${res.status} (${url}): ${text}`);
    }
    const txt = await res.text();
    // ClickHouse returns tabular text by default; request JSONEachRow by appending FORMAT JSON
    try {
        return JSON.parse(txt);
    }
    catch (e) {
        // fallback: try to parse lines of JSON
        return txt.split('\n').filter(Boolean).map((l) => {
            try {
                return JSON.parse(l);
            }
            catch {
                return l;
            }
        });
    }
}
exports.default = { querySQL };
//# sourceMappingURL=query.js.map