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
exports.buildIndex = buildIndex;
exports.searchByVector = searchByVector;
exports.searchByText = searchByText;
exports.addEmbedding = addEmbedding;
async function getFetch() {
    // prefer global fetch (Node 18+), otherwise dynamic import
    // @ts-ignore
    if (typeof globalThis.fetch === 'function')
        return globalThis.fetch;
    // eslint-disable-next-line @typescript-eslint/ban-ts-comment
    // @ts-ignore
    const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
    return nf.default || nf;
}
const SIM_URL = process.env.SIMILARITY_URL || 'http://localhost:8001';
async function buildIndex(limit = 10000) {
    const fetcher = await getFetch();
    const url = `${SIM_URL}/build-index`;
    const res = await fetcher(url, { method: 'POST', body: JSON.stringify({ limit }), headers: { 'Content-Type': 'application/json' } });
    if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`similarity build failed: ${res.status} ${res.statusText} ${text}`);
    }
    return res.json();
}
async function searchByVector(vector, top_k = 10) {
    const fetcher = await getFetch();
    const url = `${SIM_URL}/search`;
    const res = await fetcher(url, { method: 'POST', body: JSON.stringify({ vector, top_k }), headers: { 'Content-Type': 'application/json' } });
    if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`similarity search failed: ${res.status} ${res.statusText} ${text}`);
    }
    return res.json();
}
async function searchByText(text, top_k = 10) {
    const fetcher = await getFetch();
    const url = `${SIM_URL}/search`;
    const res = await fetcher(url, { method: 'POST', body: JSON.stringify({ text, top_k }), headers: { 'Content-Type': 'application/json' } });
    if (!res.ok) {
        const textResp = await res.text().catch(() => '');
        throw new Error(`similarity search failed: ${res.status} ${res.statusText} ${textResp}`);
    }
    return res.json();
}
async function addEmbedding(alpha_id, alert_id, vector, embedding_id) {
    const fetcher = await getFetch();
    const url = `${SIM_URL}/add-embedding`;
    const body = { alpha_id, alert_id, embedding_id, vector };
    const res = await fetcher(url, { method: 'POST', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } });
    if (!res.ok) {
        const textResp = await res.text().catch(() => '');
        throw new Error(`similarity add-embedding failed: ${res.status} ${res.statusText} ${textResp}`);
    }
    return res.json();
}
//# sourceMappingURL=client.js.map