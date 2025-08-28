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
exports.getExport = getExport;
exports.postExportReady = postExportReady;
exports.getConfig = getConfig;
exports.patchConfig = patchConfig;
exports.postBuildIndex = postBuildIndex;
exports.postSearch = postSearch;
const simClient = __importStar(require("../../libs/similarity/client"));
async function getExport(req, res) {
    res.json({ ok: true, export: null });
}
async function postExportReady(req, res) {
    res.json({ ok: true });
}
async function getConfig(req, res) {
    res.json({ thresholds: {} });
}
async function patchConfig(req, res) {
    res.json({ ok: true, patched: req.body });
}
// admin: build similarity index
async function postBuildIndex(req, res) {
    const limit = req.body?.limit || 10000;
    try {
        const out = await simClient.buildIndex(limit);
        res.json({ ok: true, out });
    }
    catch (e) {
        res.status(500).json({ ok: false, error: String(e?.message || e) });
    }
}
// admin: proxy search (useful for debugging)
async function postSearch(req, res) {
    try {
        const { vector, text, top_k } = req.body || {};
        let out;
        if (vector)
            out = await simClient.searchByVector(vector, top_k || 10);
        else
            out = await simClient.searchByText(text || '', top_k || 10);
        res.json({ ok: true, out });
    }
    catch (e) {
        res.status(500).json({ ok: false, error: String(e?.message || e) });
    }
}
//# sourceMappingURL=admin.controller.js.map