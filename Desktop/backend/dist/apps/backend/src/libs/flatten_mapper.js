"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildDotToColumnMap = buildDotToColumnMap;
exports.mapFlatToSnake = mapFlatToSnake;
const fs_1 = require("fs");
const path_1 = __importDefault(require("path"));
// Build a mapping from dot-path (as used in raw flattened alerts) to ClickHouse column name
function buildDotToColumnMap() {
    try {
        const ddlPath = path_1.default.join(process.cwd(), 'scripts', 'ddl', '02_alerts_normalized.sql');
        const txt = (0, fs_1.readFileSync)(ddlPath, 'utf8');
        const map = {};
        // match lines like: file_path Nullable(String) COMMENT 'dot: file.path',
        const re = /^(\s*)([A-Za-z0-9_]+)\s+[^\n]*COMMENT\s+'dot:\s*([^']+)'/gm;
        let m;
        while ((m = re.exec(txt)) !== null) {
            const col = m[2];
            const dot = m[3];
            if (col && dot)
                map[dot.trim()] = col.trim();
        }
        return map;
    }
    catch (e) {
        // best-effort: return empty mapping if DDL not present
        return {};
    }
}
function mapFlatToSnake(flat) {
    const dotToCol = buildDotToColumnMap();
    const out = {};
    for (const [k, v] of Object.entries(flat)) {
        // prefer explicit mapping from DDL comments
        if (k in dotToCol) {
            out[dotToCol[k]] = v;
            continue;
        }
        // fallback: convert dot notation to snake_case-like key
        let key = String(k);
        // convert indices: enrichments[1] -> enrichments_1
        key = key.replace(/\[(\d+)\]/g, '_$1');
        // replace dots and dashes with underscores
        key = key.replace(/[.\-]/g, '_');
        // collapse multiple underscores
        key = key.replace(/__+/g, '_');
        // trim leading/trailing underscores
        key = key.replace(/^_+|_+$/g, '');
        key = key.toLowerCase();
        out[key] = v;
    }
    return out;
}
//# sourceMappingURL=flatten_mapper.js.map