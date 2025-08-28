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
exports.getFetch = getFetch;
exports.sendRawWebhook = sendRawWebhook;
exports.sendNormalizedWebhook = sendNormalizedWebhook;
exports.tryPost = tryPost;
const fs_1 = __importDefault(require("fs"));
const path_1 = __importDefault(require("path"));
const DLQ_FILE = process.env.WEBHOOK_DLQ_FILE || path_1.default.join(process.cwd(), 'webhook-dlq.jsonl');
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
async function tryPost(url, body, headers = {}, retries = 2) {
    const fetchFn = await getFetch();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
        const res = await fetchFn(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...headers },
            body: JSON.stringify(body),
            signal: controller.signal
        });
        clearTimeout(timeout);
        if (!res.ok) {
            const txt = await res.text();
            throw new Error(`webhook ${url} failed ${res.status}: ${txt}`);
        }
        return true;
    }
    catch (err) {
        clearTimeout(timeout);
        if (retries > 0) {
            await new Promise((r) => setTimeout(r, 200 * (3 - retries)));
            return tryPost(url, body, headers, retries - 1);
        }
        throw err;
    }
}
async function appendToDLQ(entry) {
    try {
        const line = JSON.stringify(entry) + '\n';
        await fs_1.default.promises.appendFile(DLQ_FILE, line, { encoding: 'utf8' });
    }
    catch (err) {
        console.error('failed to append webhook dlq', err?.message || err);
    }
}
async function sendRawWebhook(payload) {
    const url = process.env.OUTBOUND_WEBHOOK_RAW || process.env.OUTBOUND_WEBHOOK_URL;
    // Allow quick disable of outbound webhooks during local testing
    if (process.env.OUTBOUND_WEBHOOK_DISABLED === '1') {
        console.debug('sendRawWebhook skipped: OUTBOUND_WEBHOOK_DISABLED=1');
        return false;
    }
    // Treat empty or placeholder URLs (example.com) as disabled
    if (!url || url.includes('example.com')) {
        console.debug('sendRawWebhook skipped: outbound webhook disabled or placeholder URL');
        return false;
    }
    const auth = process.env.OUTBOUND_WEBHOOK_AUTH || undefined;
    const headers = {};
    if (auth)
        headers.Authorization = auth.replace(/^'+|'+$/g, '');
    try {
        await tryPost(url, payload, headers);
        return true;
    }
    catch (err) {
        console.error('sendRawWebhook failed, writing to dlq', err?.message || err);
        await appendToDLQ({ type: 'raw', url, headers, payload, attempts: 0, last_attempt: new Date().toISOString(), next_retry_at: Date.now() });
        return false;
    }
}
async function sendNormalizedWebhook(payload) {
    const url = process.env.OUTBOUND_WEBHOOK_NORMALIZED || process.env.OUTBOUND_WEBHOOK_URL;
    // Allow quick disable of outbound webhooks during local testing
    if (process.env.OUTBOUND_WEBHOOK_DISABLED === '1') {
        console.debug('sendNormalizedWebhook skipped: OUTBOUND_WEBHOOK_DISABLED=1');
        return false;
    }
    if (!url)
        return false;
    const auth = process.env.OUTBOUND_WEBHOOK_AUTH || undefined;
    const headers = {};
    if (auth)
        headers.Authorization = auth.replace(/^'+|'+$/g, '');
    try {
        await tryPost(url, payload, headers);
        return true;
    }
    catch (err) {
        console.error('sendNormalizedWebhook failed, writing to dlq', err?.message || err);
        await appendToDLQ({ type: 'normalized', url, headers, payload, attempts: 0, last_attempt: new Date().toISOString(), next_retry_at: Date.now() });
        return false;
    }
}
exports.default = { sendRawWebhook, sendNormalizedWebhook };
//# sourceMappingURL=webhook.js.map