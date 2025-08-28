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
const dotenv_1 = __importDefault(require("dotenv"));
const fs_1 = __importDefault(require("fs"));
const path_1 = __importDefault(require("path"));
dotenv_1.default.config();
const { CLICKHOUSE_URL, CLICKHOUSE_USER, CLICKHOUSE_PASSWORD } = process.env;
if (!CLICKHOUSE_URL || !CLICKHOUSE_USER || !CLICKHOUSE_PASSWORD) {
    console.error('Missing CLICKHOUSE_URL / CLICKHOUSE_USER / CLICKHOUSE_PASSWORD in environment');
    process.exit(1);
}
// Resolve DDL path: prefer explicit argv[2], otherwise resolve relative to this script file
const ddlPath = process.argv[2]
    ? path_1.default.resolve(process.cwd(), process.argv[2])
    : path_1.default.resolve(__dirname, 'ddl_edr_ocsf.sql');
if (!fs_1.default.existsSync(ddlPath)) {
    console.error('DDL file not found:', ddlPath);
    process.exit(1);
}
const sql = fs_1.default.readFileSync(ddlPath, 'utf8');
// Split into statements on semicolons followed by line-break or EOF. This is simple but works for our DDL file.
const statements = sql
    .split(/;\s*(?=(?:\r?\n|$))/)
    .map(s => s.trim())
    .filter(Boolean);
async function runWithClient() {
    const { ClickHouseClient } = await Promise.resolve().then(() => __importStar(require('@clickhouse/client')));
    // some @clickhouse/client versions use different option names; cast to any to avoid TS type issues
    const client = new ClickHouseClient({
        url: CLICKHOUSE_URL,
        username: CLICKHOUSE_USER,
        password: CLICKHOUSE_PASSWORD
    });
    for (const stmt of statements) {
        console.log('Executing statement:', stmt.split('\n')[0].slice(0, 200));
        await client.exec({ query: stmt });
    }
}
async function runWithHttp() {
    const fetchMod = await Promise.resolve().then(() => __importStar(require('node-fetch')));
    const fetch = (fetchMod.default || fetchMod);
    const auth = 'Basic ' + Buffer.from(`${CLICKHOUSE_USER}:${CLICKHOUSE_PASSWORD}`).toString('base64');
    for (const stmt of statements) {
        console.log('POSTing statement:', stmt.split('\n')[0].slice(0, 200));
        const res = await fetch(CLICKHOUSE_URL, {
            method: 'POST',
            headers: { 'Authorization': auth, 'Content-Type': 'text/plain' },
            body: stmt
        });
        const text = await res.text();
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}: ${text}`);
        }
    }
}
async function main() {
    try {
        console.log('Attempting to run DDL using @clickhouse/client...');
        await runWithClient();
        console.log('DDL applied successfully via @clickhouse/client');
        process.exit(0);
    }
    catch (err) {
        console.warn('@clickhouse/client failed or not installed, falling back to HTTP POST. Reason:', err?.message || err);
        try {
            await runWithHttp();
            console.log('DDL applied successfully via HTTP POST');
            process.exit(0);
        }
        catch (err2) {
            console.error('Failed to apply DDL via HTTP POST:', err2?.message || err2);
            process.exit(1);
        }
    }
}
main().catch(err => { console.error(err); process.exit(1); });
//# sourceMappingURL=run-ddl.js.map