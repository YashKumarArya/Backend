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
exports.embeddingsRepo = void 0;
const vectorClient = __importStar(require("../../libs/vector/client"));
const simClient = __importStar(require("../../libs/similarity/client"));
exports.embeddingsRepo = {
    async save(row) {
        const id = await vectorClient.insertEmbedding({ alpha_id: row.alpha_id, alert_id: row.alert_id, vector: row.vector, dimension: row.dimension || row.vector.length, embedding_id: row.embedding_id });
        // also notify similarity service to add to index
        try {
            await simClient.addEmbedding(row.alpha_id, row.alert_id, row.vector, id);
        }
        catch (e) {
            // ignore similarity service errors, index can be rebuilt later
            console.warn('similarity.addEmbedding failed', e);
        }
        return id;
    },
    async getSimilarForAlert(alert_id) {
        // Try to find the most recent embedding for this alert, then use vector search
        try {
            // simple approach: fetch all embeddings and find one matching alert_id
            const rows = await vectorClient.fetchEmbeddings(1000);
            const found = rows.find((r) => r.alert_id === alert_id || r.embedding_id === alert_id);
            if (found && found.vector && found.vector.length) {
                const resp = await simClient.searchByVector(found.vector, 10);
                return resp.results || [];
            }
        }
        catch (e) {
            console.warn('vector search path failed', e);
        }
        // fallback: search by text (alert_id treated as text)
        try {
            const resp = await simClient.searchByText(alert_id, 5);
            return resp.results || [];
        }
        catch (e) {
            console.warn('similarity.search failed', e);
            return [];
        }
    }
};
//# sourceMappingURL=embeddings.repo.js.map