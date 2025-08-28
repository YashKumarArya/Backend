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
exports.insertAlertsRaw = insertAlertsRaw;
const alpha_id_1 = require("../alpha_id");
const index_1 = __importDefault(require("./index"));
async function getFetch() {
    if (typeof fetch !== 'undefined')
        return globalThis.fetch.bind(globalThis);
    // dynamic import to keep optional
    const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
    return (nf && (nf.default || nf));
}
function toISO(d) {
    if (!d)
        return new Date().toISOString();
    const dt = new Date(d);
    if (isNaN(dt.getTime()))
        return new Date().toISOString();
    return dt.toISOString();
}
async function insertAlertsRaw(alert) {
    const fetchFn = await getFetch();
    if (!alert)
        throw new Error('missing alert');
    const alphaId = (0, alpha_id_1.generateAlphaId)(alert);
    const alertId = alert.id || '';
    const row = {
        alpha_id: alphaId,
        alert_id: alertId,
        raw_alert: typeof alert === 'string' ? alert : JSON.stringify(alert),
        source_vendor: alert.source_vendor || alert.vendor || '',
        source_product: alert.source_product || alert.product || '',
        ingested_at: toISO(alert.ingested_at || alert.ingestedAt || new Date()),
        version: Math.floor(new Date((alert.ingested_at || alert.ingestedAt || new Date())).getTime() / 1000)
    };
    const body = `INSERT INTO soc.alerts_raw FORMAT JSONEachRow\n${JSON.stringify(row)}`;
    const res = await fetchFn(index_1.default.url, {
        method: 'POST',
        headers: (() => {
            const h = { 'Content-Type': 'text/plain' };
            if (index_1.default.user && index_1.default.password) {
                const token = Buffer.from(`${index_1.default.user}:${index_1.default.password}`).toString('base64');
                h.Authorization = `Basic ${token}`;
            }
            return h;
        })(),
        body
    });
    if (!res.ok) {
        const text = await res.text();
        throw new Error(`ClickHouse insert alerts_raw failed ${res.status}: ${text}`);
    }
    return alphaId;
}
exports.default = { insertAlertsRaw };
//# sourceMappingURL=insert_raw.js.map