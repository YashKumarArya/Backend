import fs from 'fs';
import path from 'path';
import { exec as execCb } from 'child_process';
import { promisify } from 'util';
import Ajv, { ErrorObject, ValidateFunction } from 'ajv';
import addFormats from 'ajv-formats';

export type Json = any;

export interface OcsfValidationResult {
  valid: boolean;
  errors?: ErrorObject[] | null;
  skipped?: boolean; // true if validation could not run due to missing schema
}

let ajv: Ajv | null = null;
let compiledValidate: ValidateFunction | null = null;
const exec = promisify(execCb);

// A light fallback schema to catch obvious shape mistakes when official schema isn't provided.
const FALLBACK_SCHEMA = {
  $id: 'https://example.com/ocsf/normalized-alert.schema.json',
  type: 'object',
  properties: {
    file: {
      type: 'object',
      properties: {
        path: { type: ['string', 'null'] },
        name: { type: ['string', 'null'] },
        hashes: {
          type: 'object',
          properties: {
            sha256: { type: ['string', 'null'] },
            sha1: { type: ['string', 'null'] },
            md5: { type: ['string', 'null'] },
          },
          additionalProperties: true,
        },
      },
      additionalProperties: true,
    },
    process: {
      type: 'object',
      properties: {
        name: { type: ['string', 'null'] },
        path: { type: ['string', 'null'] },
        pid: { type: ['integer', 'null'] },
        cmd_line: { type: ['string', 'null'] },
        cmd: {
          type: 'object',
          properties: { args: { type: ['string', 'array', 'null'] } },
          additionalProperties: true,
        },
      },
      additionalProperties: true,
    },
    device: {
      type: 'object',
      properties: {
        hostname: { type: ['string', 'null'] },
        ipv4_addresses: { type: 'array', items: { type: 'string' } },
        ipv6_addresses: { type: 'array', items: { type: 'string' } },
        interface: {
          type: 'object',
          properties: {
            ip: { type: ['string', 'null'] },
            mac: { type: ['string', 'null'] },
          },
          additionalProperties: true,
        },
      },
      additionalProperties: true,
    },
    threat: {
      type: 'object',
      properties: {
        id: { type: ['string', 'null'] },
        name: { type: ['string', 'null'] },
        confidence: { type: ['integer', 'null'] },
      },
      additionalProperties: true,
    },
  },
  additionalProperties: true,
};

function lazyInit() {
  if (ajv) return;
  ajv = new Ajv({ allErrors: true, strict: false });

  const schemaFile = process.env.OCSF_SCHEMA_FILE; // single file to validate against
  const schemaDir = process.env.OCSF_SCHEMA_DIR; // directory containing multiple schema JSONs

  try {
    if (schemaDir && fs.existsSync(schemaDir)) {
      // Load all .json files into ajv
      const files = walkDir(schemaDir).filter((f) => f.endsWith('.json'));
      for (const f of files) {
        const raw = fs.readFileSync(f, 'utf-8');
        const json = JSON.parse(raw);
        ajv.addSchema(json);
      }
      // If a top-level schema file is provided, compile it; otherwise fall back to light schema
      if (schemaFile && fs.existsSync(schemaFile)) {
        const target = JSON.parse(fs.readFileSync(schemaFile, 'utf-8'));
        compiledValidate = ajv.compile(target);
      } else {
        compiledValidate = ajv.compile(FALLBACK_SCHEMA as any);
      }
    } else if (schemaFile && fs.existsSync(schemaFile)) {
      const target = JSON.parse(fs.readFileSync(schemaFile, 'utf-8'));
      compiledValidate = ajv.compile(target);
    } else {
      // No official schema provided; use fallback
      compiledValidate = ajv.compile(FALLBACK_SCHEMA as any);
    }
  } catch (e) {
    // If anything goes wrong, leave compiledValidate null so we can skip validation gracefully
    // eslint-disable-next-line no-console
    console.warn('OCSF validator initialization failed:', e);
    compiledValidate = null;
  }
}

function walkDir(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir)) {
    const p = path.join(dir, entry);
    const stat = fs.statSync(p);
    if (stat.isDirectory()) {
      out.push(...walkDir(p));
    } else {
      out.push(p);
    }
  }
  return out;
}

export function validateOCSF(obj: Json): OcsfValidationResult {
  lazyInit();
  if (!compiledValidate) return { valid: true, skipped: true };
  const ok = compiledValidate(obj);
  return { valid: !!ok, errors: compiledValidate.errors ?? null };
}

// Advanced loader for full OCSF repo schemas
export type SchemaTarget =
  | 'objects/file.json'
  | 'objects/process.json'
  | 'objects/device.json'
  | 'events/security_finding.json';

export interface LoadSchemaOptions {
  schemaDir?: string;
  schemaTag?: string; // e.g., 1.6.0 or v1.6.0
  cacheRoot?: string;
  targets?: SchemaTarget[];
  quiet?: boolean;
}

export interface CompiledValidators {
  ajv: Ajv;
  validators: Map<SchemaTarget, ValidateFunction>;
  schemaDir: string | null;
  skipped: boolean;
}

async function ensureSchemaDir(tag: string, cacheRoot: string, quiet = false): Promise<string | null> {
  const sanitized = tag.startsWith('v') ? tag : `v${tag}`;
  const dest = path.resolve(cacheRoot, `ocsf-schema-${sanitized}`);
  if (fs.existsSync(path.join(dest, 'objects')) && fs.existsSync(path.join(dest, 'events'))) {
    if (!quiet) console.log(`[ocsf] Using cached schema at ${dest}`);
    return dest;
  }
  try {
    await fs.promises.mkdir(cacheRoot, { recursive: true });
    if (!quiet) console.log(`[ocsf] Cloning OCSF schema ${sanitized} into ${dest}`);
    await exec(`git clone --depth 1 --branch ${sanitized} https://github.com/ocsf/ocsf-schema "${dest}"`);
    return dest;
  } catch (e) {
    if (!quiet) console.warn('[ocsf] Failed to clone schema repo:', e);
    return null;
  }
}

export async function loadOCSFValidators(opts: LoadSchemaOptions = {}): Promise<CompiledValidators> {
  const {
    schemaDir: inputDir,
    schemaTag = '1.6.0',
    cacheRoot = path.resolve(process.cwd(), '.cache'),
    targets = [
      'objects/file.json',
      'objects/process.json',
      'objects/device.json',
      'events/security_finding.json',
    ],
    quiet = false,
  } = opts;

  let schemaDir = inputDir || process.env.OCSF_SCHEMA_DIR || null;
  if (!schemaDir) {
    schemaDir = await ensureSchemaDir(schemaTag, cacheRoot, quiet);
  }
  if (!schemaDir) {
    const ajvLite = new Ajv({ allErrors: true, strict: false });
    return { ajv: ajvLite, validators: new Map(), schemaDir: null, skipped: true };
  }

  const ajvFull = new Ajv({ allErrors: true, strict: false });
  addFormats(ajvFull);

  // Optionally load dictionary or shared defs if the repo structure requires
  // Not strictly necessary for common objects, Ajv will request $refs as needed if paths are relative

  const validators = new Map<SchemaTarget, ValidateFunction>();
  for (const tgt of targets) {
    const full = path.join(schemaDir, tgt);
    if (!fs.existsSync(full)) {
      if (!quiet) console.warn('[ocsf] Missing schema file:', full);
      continue;
    }
    try {
      const schema = JSON.parse(await fs.promises.readFile(full, 'utf-8'));
      const validate = ajvFull.compile(schema);
      validators.set(tgt, validate);
    } catch (e) {
      if (!quiet) console.warn('[ocsf] Failed to compile schema', tgt, e);
    }
  }

  return { ajv: ajvFull, validators, schemaDir, skipped: validators.size === 0 };
}

export function validateNormalizedOCSF(obj: Json, compiled: CompiledValidators) {
  const results: Array<{ target: SchemaTarget; valid: boolean; errors: ErrorObject[] | null | undefined }> = [];
  if (compiled.skipped) return results;
  const pairs: Array<[SchemaTarget, any]> = [
    ['objects/file.json', obj?.file],
    ['objects/process.json', obj?.process],
    ['objects/device.json', obj?.device],
  ];
  for (const [tgt, data] of pairs) {
    if (data && compiled.validators.has(tgt)) {
      const vfn = compiled.validators.get(tgt)!;
      const ok = vfn(data);
      results.push({ target: tgt, valid: !!ok, errors: vfn.errors });
    }
  }
  // If you later wrap into full event classes, you can also validate events/* here
  return results;
}
