"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const path_1 = __importDefault(require("path"));
const promises_1 = __importDefault(require("fs/promises"));
const fast_glob_1 = __importDefault(require("fast-glob"));
const ocsf_validator_1 = require("../src/common/ocsf-validator");
const edr_normalizer_1 = require("../src/common/edr-normalizer");
function parseArgs(argv) {
    const args = {
        input: process.env.INPUT || 'data/**/*.json',
        outDir: process.env.OUT_DIR || 'reports/ocsf',
        schemaDir: process.env.OCSF_SCHEMA_DIR,
        schemaTag: process.env.OCSF_SCHEMA_TAG || '1.6.0',
        thresholdInvalid: process.env.THRESHOLD_INVALID ? Number(process.env.THRESHOLD_INVALID) : 0.01,
        limit: process.env.LIMIT ? Number(process.env.LIMIT) : undefined,
        quiet: process.env.QUIET === '1',
    };
    for (let i = 2; i < argv.length; i++) {
        const a = argv[i];
        const n = argv[i + 1];
        if (a === '--in' && n) {
            args.input = n;
            i++;
        }
        else if (a === '--out' && n) {
            args.outDir = n;
            i++;
        }
        else if (a === '--schema-dir' && n) {
            args.schemaDir = n;
            i++;
        }
        else if (a === '--schema-tag' && n) {
            args.schemaTag = n;
            i++;
        }
        else if (a === '--threshold-invalid' && n) {
            args.thresholdInvalid = Number(n);
            i++;
        }
        else if (a === '--limit' && n) {
            args.limit = Number(n);
            i++;
        }
        else if (a === '--quiet') {
            args.quiet = true;
        }
    }
    return args;
}
async function readJson(file) {
    const text = await promises_1.default.readFile(file, 'utf-8');
    try {
        const data = JSON.parse(text);
        if (Array.isArray(data))
            return data;
        const items = (0, edr_normalizer_1.iterAlertItems)(data);
        return items && Array.isArray(items) && items.length ? items : [data];
    }
    catch (e) {
        console.warn(`Failed to parse JSON: ${file} (${e.message})`);
        return [];
    }
}
async function ensureDir(dir) {
    await promises_1.default.mkdir(dir, { recursive: true });
}
async function main() {
    const args = parseArgs(process.argv);
    const { input, outDir, schemaDir, schemaTag, thresholdInvalid, limit, quiet } = args;
    const files = await (0, fast_glob_1.default)(input, { absolute: true });
    if (!files.length) {
        console.error(`[ocsf] No files matched: ${input}`);
        process.exit(2);
    }
    if (!quiet)
        console.log(`[ocsf] Validating ${files.length} files (limit: ${limit ?? '∞'})`);
    const compiled = await (0, ocsf_validator_1.loadOCSFValidators)({ schemaDir, schemaTag, cacheRoot: path_1.default.resolve(process.cwd(), '.cache'), quiet });
    await ensureDir(outDir);
    let total = 0;
    let normalized = 0;
    let invalid = 0;
    const errorCounts = {};
    const unmappedFreq = {};
    for (const file of files) {
        if (limit && total >= limit)
            break;
        const items = await readJson(file);
        for (const item of items) {
            if (limit && total >= limit)
                break;
            total++;
            const shaped = (0, edr_normalizer_1.normalizeItemShape)(item);
            const out = (0, edr_normalizer_1.normalizeOneToNested)(shaped);
            normalized++;
            // count unmapped top keys
            const unm = out?.unmapped_fields;
            if (unm && typeof unm === 'object') {
                for (const k of Object.keys(unm)) {
                    unmappedFreq[k] = (unmappedFreq[k] || 0) + 1;
                }
            }
            const results = (0, ocsf_validator_1.validateNormalizedOCSF)(out, compiled);
            for (const r of results) {
                if (!r.valid) {
                    invalid++;
                    const key = r.target;
                    errorCounts[key] = (errorCounts[key] || 0) + 1;
                }
            }
        }
    }
    const invalidRate = total ? invalid / total : 0;
    const report = {
        total_items: total,
        normalized_items: normalized,
        invalid_items: invalid,
        invalid_rate: invalidRate,
        error_counts: errorCounts,
        top_unmapped_keys: Object.entries(unmappedFreq).sort((a, b) => b[1] - a[1]).slice(0, 20),
        schema_dir: compiled.schemaDir,
        timestamp: new Date().toISOString(),
    };
    await promises_1.default.writeFile(path_1.default.join(outDir, 'report.json'), JSON.stringify(report, null, 2), 'utf-8');
    if (!quiet) {
        console.log('[ocsf] Report written to', path_1.default.join(outDir, 'report.json'));
        console.log('[ocsf] Invalid rate:', (invalidRate * 100).toFixed(2) + '%');
    }
    if (invalidRate > thresholdInvalid) {
        console.error(`[ocsf] Invalid rate ${invalidRate} exceeded threshold ${thresholdInvalid}`);
        process.exit(1);
    }
}
main().catch((e) => {
    console.error('[ocsf] Batch validation failed:', e);
    process.exit(1);
});
//# sourceMappingURL=validate-batch.js.map