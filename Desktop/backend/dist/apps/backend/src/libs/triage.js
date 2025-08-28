"use strict";
// Robust triage poster used by normalization flow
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
exports.postTriage = postTriage;
async function getFetch() {
    if (typeof fetch !== 'undefined')
        return globalThis.fetch.bind(globalThis);
    // dynamic import so node-fetch is optional in some environments
    const nf = await Promise.resolve().then(() => __importStar(require('node-fetch')));
    return (nf && (nf.default || nf));
}
const alpha_id_1 = require("./alpha_id");
// Simple async semaphore to limit concurrent outbound triage requests
class Semaphore {
    constructor(max) {
        this.current = 0;
        this.queue = [];
        this.max = Math.max(1, max || 5);
    }
    async acquire() {
        if (this.current < this.max) {
            this.current += 1;
            return () => this.release();
        }
        return await new Promise(resolve => {
            this.queue.push(() => {
                this.current += 1;
                resolve(() => this.release());
            });
        });
    }
    release() {
        this.current = Math.max(0, this.current - 1);
        if (this.queue.length > 0) {
            const fn = this.queue.shift();
            if (fn)
                fn();
        }
    }
}
const TRIAGE_CONCURRENCY = Number(process.env.TRIAGE_CONCURRENCY || '5');
const triageSemaphore = new Semaphore(TRIAGE_CONCURRENCY);
async function postTriage(payload) {
    const requestId = `${String((0, alpha_id_1.generateAlphaId)(payload))}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    const maxRetries = Number(process.env.TRIAGE_MAX_RETRIES || '3');
    const baseBackoffMs = Number(process.env.TRIAGE_BACKOFF_MS || '250');
    const perRequestTimeoutMs = Number(process.env.TRIAGE_TIMEOUT_MS || '10000'); // default 10s
    const release = await triageSemaphore.acquire();
    try {
        const fetchFn = await getFetch();
        const url = process.env.TRIAGE_URL || 'https://043cebff3dba.ngrok-free.app/triage';
        // Build file bytes
        let fileBuffer = undefined;
        if (payload && payload.triage_file_path) {
            try {
                const { readFileSync } = await Promise.resolve().then(() => __importStar(require('fs')));
                fileBuffer = readFileSync(String(payload.triage_file_path));
            }
            catch (e) {
                console.error(`[${requestId}] postTriage: failed to read triage_file_path`, e?.message || e);
            }
        }
        if (fileBuffer === undefined && payload && payload.triage_file_content !== undefined) {
            const val = payload.triage_file_content;
            // If caller provided a Buffer, use it directly
            if (Buffer.isBuffer(val)) {
                fileBuffer = val;
            }
            else if (typeof val === 'string') {
                fileBuffer = Buffer.from(val);
            }
            else if (typeof val === 'object') {
                // pretty-print JSON so uploaded file closely matches saved JSON files like 1.json
                fileBuffer = Buffer.from(JSON.stringify(val, null, 2));
            }
            else {
                fileBuffer = Buffer.from(String(val));
            }
        }
        if (fileBuffer === undefined) {
            fileBuffer = Buffer.from(JSON.stringify(payload || {}));
        }
        // Debug write (best-effort)
        try {
            const { writeFileSync } = await Promise.resolve().then(() => __importStar(require('fs')));
            const idForFile = String((0, alpha_id_1.generateAlphaId)(payload));
            const outBinPath = `/tmp/triage-out-${idForFile}.bin`;
            const outJsonPath = `/tmp/triage-out-${idForFile}.json`;
            writeFileSync(outBinPath, fileBuffer);
            try {
                const text = fileBuffer.toString('utf8');
                JSON.parse(text);
                writeFileSync(outJsonPath, text);
            }
            catch (e) { /* not JSON, ignore */ }
            console.log(`[${requestId}] postTriage debug: wrote fileBuffer to`, outBinPath, 'byteLength=', Buffer.byteLength(fileBuffer));
        }
        catch (e) {
            console.warn(`[${requestId}] postTriage debug: could not write debug files`, e?.message || e);
        }
        // Build multipart using form-data
        const FormDataPkg = await Promise.resolve().then(() => __importStar(require('form-data')));
        const FormData = FormDataPkg.default || FormDataPkg;
        const fd = new FormData();
        // Ensure the file part has a .json filename — some triage endpoints reject non-JSON filenames
        let fileNameToUse = String(payload?.triage_file_name || `${String((0, alpha_id_1.generateAlphaId)(payload))}.json`);
        try {
            if (!fileNameToUse.toLowerCase().endsWith('.json')) {
                // replace extension if present, otherwise append .json
                fileNameToUse = fileNameToUse.replace(/\.[^.]+$/, '') + '.json';
            }
        }
        catch (e) {
            fileNameToUse = `${String((0, alpha_id_1.generateAlphaId)(payload))}.json`;
        }
        fd.append('file', fileBuffer, {
            filename: fileNameToUse,
            contentType: payload?.triage_file_content_type || 'application/json'
        });
        const includeScalars = process.env.TRIAGE_INCLUDE_SCALARS === '1';
        if (includeScalars) {
            const scalarFields = ['id', 'alpha_id', 'file_name', 'sha256', 'sha1', 'file_path', 'severity_id', 'threat_name', 'source_vendor', 'source_product', 'event_time'];
            for (const k of scalarFields) {
                const v = payload[k];
                if (v !== undefined && v !== null)
                    fd.append(k, String(v));
            }
        }
        const headers = fd.getHeaders ? fd.getHeaders() : { 'Content-Type': 'multipart/form-data' };
        if (typeof fd.getLength === 'function') {
            try {
                const len = await new Promise((resolve, reject) => fd.getLength((err, length) => (err ? reject(err) : resolve(length))));
                if (len)
                    headers['Content-Length'] = String(len);
            }
            catch (e) {
                console.warn(`[${requestId}] postTriage: could not compute Content-Length for multipart body`, e?.message || e);
            }
        }
        // Helper to perform a single submit attempt with ability to abort on timeout
        async function singleSubmitAttempt(timeoutMs) {
            return await new Promise((resolve, reject) => {
                let timedOut = false;
                let req = null;
                const onError = (err) => {
                    if (timedOut)
                        return; // ignore after timeout
                    reject(err);
                };
                try {
                    req = fd.submit(url, (err, resp) => {
                        if (err)
                            return onError(err);
                        const chunks = [];
                        resp.on('data', (c) => chunks.push(c));
                        resp.on('end', async () => {
                            if (timedOut)
                                return; // ignore late response
                            const bodyText = Buffer.concat(chunks).toString('utf8');
                            try {
                                const parsed = JSON.parse(bodyText);
                                return resolve({ ok: resp.statusCode >= 200 && resp.statusCode < 300, status: resp.statusCode, bodyText, json: parsed });
                            }
                            catch (e) {
                                return resolve({ ok: resp.statusCode >= 200 && resp.statusCode < 300, status: resp.statusCode, bodyText, json: null });
                            }
                        });
                        resp.on('error', onError);
                    });
                }
                catch (e) {
                    return reject(e);
                }
                // enforce timeout by aborting request
                const to = setTimeout(() => {
                    timedOut = true;
                    try {
                        if (req && typeof req.abort === 'function')
                            req.abort();
                    }
                    catch (e) { }
                    reject(new Error(`triage request timeout after ${timeoutMs}ms`));
                }, timeoutMs);
                // ensure cleanup when promise settles
                const cleanup = () => clearTimeout(to);
                // attach resolution handlers to clear timeout
                (async () => {
                    try {
                        const val = await new Promise((res2, rej2) => { });
                    }
                    catch (e) {
                        // noop: this scaffolding won't run; cleanup handled in callbacks above
                    }
                    cleanup();
                })();
            });
        }
        // Retry loop with exponential backoff + jitter
        let lastErr = null;
        for (let attempt = 0; attempt < Math.max(1, maxRetries); attempt++) {
            const attemptIdx = attempt + 1;
            const attemptTimeout = perRequestTimeoutMs;
            try {
                console.log(`[${requestId}] postTriage attempt ${attemptIdx}/${maxRetries} to ${url}`);
                const res = await Promise.race([
                    singleSubmitAttempt(attemptTimeout),
                    new Promise((_, rej) => setTimeout(() => rej(new Error('postTriage overall timeout exceeded')), attemptTimeout + 50))
                ]);
                if (!res || !res.ok) {
                    const txt = res ? (res.bodyText || '<no body>') : '<no response>';
                    lastErr = new Error(`postTriage failed status=${res ? res.status : 'no-resp'} body=${String(txt).slice(0, 200)}`);
                    console.error(`[${requestId}] ${lastErr.message}`);
                    // If server complains that only JSON files are supported, try falling back to a raw JSON POST
                    try {
                        if (res && res.status === 400 && String(res.bodyText || '').includes('Only JSON files are supported')) {
                            console.log(`[${requestId}] remote triage expects raw JSON — attempting fallback raw POST`);
                            try {
                                // Build a JSON wrapper object for fallback: include id/alpha_id and the triage JSON under 'triage'
                                let rawBodyContent = undefined;
                                try {
                                    rawBodyContent = JSON.parse(fileBuffer.toString('utf8'));
                                }
                                catch (e) {
                                    rawBodyContent = fileBuffer.toString('utf8');
                                }
                                const fallbackBody = JSON.stringify({ id: payload?.id, alpha_id: payload?.alpha_id, triage: rawBodyContent });
                                const rawRes = await fetchFn(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: fallbackBody });
                                const rawText = await rawRes.text().catch(() => '');
                                try {
                                    const parsed = JSON.parse(rawText || '{}');
                                    if (rawRes.ok) {
                                        console.log(`[${requestId}] postTriage raw POST succeeded`);
                                        return parsed;
                                    }
                                    else {
                                        console.warn(`[${requestId}] postTriage raw POST failed status=${rawRes.status} body=${String(rawText).slice(0, 200)}`);
                                    }
                                }
                                catch (e) {
                                    console.warn(`[${requestId}] postTriage raw POST response not JSON, status=${rawRes.status}`);
                                    if (rawRes.ok)
                                        return null;
                                }
                            }
                            catch (e) {
                                console.warn(`[${requestId}] fallback raw POST attempt failed`, String(e));
                            }
                        }
                    }
                    catch (e) {
                        /* ignore fallback errors */
                    }
                }
                else {
                    // parse response (res.json already if parsed)
                    if (res.json) {
                        console.log(`[${requestId}] postTriage succeeded`);
                        return res.json;
                    }
                    try {
                        const parsed = JSON.parse(res.bodyText || '{}');
                        console.log(`[${requestId}] postTriage succeeded (parsed)`);
                        return parsed;
                    }
                    catch (e) {
                        console.warn(`[${requestId}] postTriage: response not JSON`);
                        return null;
                    }
                }
            }
            catch (err) {
                lastErr = err;
                console.warn(`[${requestId}] postTriage attempt ${attemptIdx} error:`, err?.message || err);
            }
            // backoff before next attempt (if any)
            if (attempt < maxRetries - 1) {
                const jitter = Math.random() * 100;
                const backoff = Math.pow(2, attempt) * baseBackoffMs + jitter;
                await new Promise((r) => setTimeout(r, backoff));
            }
        }
        console.error(`[${requestId}] postTriage all attempts failed:`, lastErr?.message || lastErr);
        return null;
    }
    catch (err) {
        console.error(`[${String((0, alpha_id_1.generateAlphaId)(payload))}] postTriage fatal error`, err?.message || err);
        return null;
    }
    finally {
        release();
    }
}
//# sourceMappingURL=triage.js.map