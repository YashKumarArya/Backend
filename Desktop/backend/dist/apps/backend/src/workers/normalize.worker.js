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
exports.startNormalizeWorker = startNormalizeWorker;
const timers_1 = require("timers");
const ingestion_repo_1 = require("../features/ingestion/ingestion.repo");
const normalization_repo_1 = require("../features/normalization/normalization.repo");
const normalizer_hybrid_1 = require("../common/normalizer.hybrid");
const normalizeMapInsert_1 = require("../pipeline/normalizeMapInsert");
const chCfg = __importStar(require("../libs/clickhouse"));
// Kafka consumer worker for normalization (stub)
async function startNormalizeWorker() {
    const useV6 = process.env.NORMALIZE_V6 === '1';
    const cfg = chCfg.default || chCfg;
    if (useV6) {
        console.log('Starting normalize worker (mode=v6) → table=soc.edr_alerts_ocsf_v6 @', cfg?.url || '(unset)');
    }
    else {
        console.log('Starting normalize worker (mode=legacy)');
    }
    async function poll() {
        try {
            const items = await ingestion_repo_1.ingestionRepo.listUnprocessed();
            for (const it of items) {
                try {
                    if (useV6) {
                        // Normalize + map + insert into ClickHouse v6
                        await (0, normalizeMapInsert_1.normalizeMapInsertV6)(it.payload);
                        await normalization_repo_1.normalizationRepo.save(it.id, { status: 'inserted_v6', rows: 1 });
                        await ingestion_repo_1.ingestionRepo.markProcessed(it.id);
                        console.log('[v6] Normalized+Inserted', it.id);
                    }
                    else {
                        // Legacy in-memory normalization using hybrid mapper
                        const normalized = (0, normalizer_hybrid_1.normalizeHybrid)(it.payload, { logUnmappedFields: false });
                        await normalization_repo_1.normalizationRepo.save(it.id, normalized);
                        await ingestion_repo_1.ingestionRepo.markProcessed(it.id);
                        console.log('[legacy] Normalized', it.id);
                    }
                }
                catch (err) {
                    console.error('normalize error for', it.id, err);
                }
            }
        }
        catch (err) {
            console.error('normalize poll error', err);
        }
    }
    // poll every 5s
    await poll();
    (0, timers_1.setInterval)(poll, 5000);
}
//# sourceMappingURL=normalize.worker.js.map