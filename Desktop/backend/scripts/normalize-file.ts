import { readFileSync } from 'fs';
import { normalizeEDRPayload } from '../src/common/edr-normalizer';

const fp = process.argv[2];
if (!fp) {
  console.error('Usage: ts-node scripts/normalize-file.ts <path-to-json>');
  process.exit(1);
}

const raw = readFileSync(fp, 'utf-8');
const json = JSON.parse(raw);
const out = normalizeEDRPayload(json);
console.log(JSON.stringify(out, null, 2));
