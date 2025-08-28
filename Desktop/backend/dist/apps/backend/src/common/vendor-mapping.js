"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadVendorMappings = loadVendorMappings;
exports.detectVendor = detectVendor;
const fs_1 = __importDefault(require("fs"));
const path_1 = __importDefault(require("path"));
function loadVendorMappings(dirOrFile) {
    const out = {};
    if (!dirOrFile)
        return out;
    const stat = fs_1.default.existsSync(dirOrFile) ? fs_1.default.statSync(dirOrFile) : null;
    if (!stat)
        return out;
    const files = [];
    if (stat.isDirectory()) {
        for (const entry of fs_1.default.readdirSync(dirOrFile)) {
            const p = path_1.default.join(dirOrFile, entry);
            if (p.endsWith('.json') && fs_1.default.statSync(p).isFile())
                files.push(p);
        }
    }
    else if (stat.isFile()) {
        files.push(dirOrFile);
    }
    for (const f of files) {
        try {
            const cfg = JSON.parse(fs_1.default.readFileSync(f, 'utf-8'));
            if (cfg && cfg.vendor && Array.isArray(cfg.mappings)) {
                out[cfg.vendor] = cfg;
            }
        }
        catch (e) {
            // eslint-disable-next-line no-console
            console.warn('Failed to load vendor mapping from', f, e);
        }
    }
    return out;
}
function detectVendor(obj) {
    // Try a few common hints; extend as needed.
    const vendor = obj?.metadata?.product?.name?.[0] || obj?.vendor || obj?.source || obj?.product?.vendor_name;
    if (typeof vendor === 'string' && vendor.trim())
        return vendor.trim().toLowerCase();
    return null;
}
//# sourceMappingURL=vendor-mapping.js.map