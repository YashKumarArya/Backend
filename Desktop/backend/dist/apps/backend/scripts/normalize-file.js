"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const fs_1 = require("fs");
const edr_normalizer_1 = require("../src/common/edr-normalizer");
const fp = process.argv[2];
if (!fp) {
    console.error('Usage: ts-node scripts/normalize-file.ts <path-to-json>');
    process.exit(1);
}
const raw = (0, fs_1.readFileSync)(fp, 'utf-8');
const json = JSON.parse(raw);
const out = (0, edr_normalizer_1.normalizeEDRPayload)(json);
console.log(JSON.stringify(out, null, 2));
//# sourceMappingURL=normalize-file.js.map