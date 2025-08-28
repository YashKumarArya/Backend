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
exports.normalizeToV4 = normalizeToV4;
exports.insertAlertsV4 = insertAlertsV4;
const normalizer_hybrid_1 = require("../../common/normalizer.hybrid");
const client_1 = __importDefault(require("../../libs/clickhouse/client"));
function normalizeToV4(raw, opts) {
    // use normalizeHybrid to produce nested OCSF-like object, then return as-is for v4 conversion elsewhere
    return (0, normalizer_hybrid_1.normalizeHybrid)(raw, {}, undefined);
}
async function insertAlertsV4(rows) {
    // best-effort: if clickhouse client exists, write JSONEachRow directly
    if (!rows || rows.length === 0)
        return;
    const body = 'INSERT INTO soc.edr_alerts_ocsf_v6 FORMAT JSONEachRow\n' + rows.map((r) => JSON.stringify(r)).join('\n');
    const cfg = client_1.default.config || client_1.default;
    const url = cfg.url;
    if (!url)
        throw new Error('CLICKHOUSE_URL not configured');
    const fetchFn = globalThis.fetch || (async () => { const nf = await Promise.resolve().then(() => __importStar(require('node-fetch'))); return nf.default || nf; })();
    const token = cfg.user && cfg.password ? Buffer.from(`${cfg.user}:${cfg.password}`).toString('base64') : null;
    const headers = { 'Content-Type': 'text/plain' };
    if (token)
        headers.Authorization = `Basic ${token}`;
    const fn = await fetchFn;
    const res = await fn(url, { method: 'POST', headers, body });
    if (!res.ok)
        throw new Error(`insertAlertsV4 failed ${res.status}: ${await res.text()}`);
}
//# sourceMappingURL=ocsf.normalizer.js.map