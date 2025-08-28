import fs from 'fs';
import path from 'path';

export type VendorMap = Array<[string, string]>; // [sourcePath, ocsfPath]

export interface VendorMappingConfig {
  vendor: string;
  version?: string;
  mappings: VendorMap;
}

export function loadVendorMappings(dirOrFile?: string): Record<string, VendorMappingConfig> {
  const out: Record<string, VendorMappingConfig> = {};
  if (!dirOrFile) return out;

  const stat = fs.existsSync(dirOrFile) ? fs.statSync(dirOrFile) : null;
  if (!stat) return out;

  const files: string[] = [];
  if (stat.isDirectory()) {
    for (const entry of fs.readdirSync(dirOrFile)) {
      const p = path.join(dirOrFile, entry);
      if (p.endsWith('.json') && fs.statSync(p).isFile()) files.push(p);
    }
  } else if (stat.isFile()) {
    files.push(dirOrFile);
  }

  for (const f of files) {
    try {
      const cfg = JSON.parse(fs.readFileSync(f, 'utf-8')) as VendorMappingConfig;
      if (cfg && cfg.vendor && Array.isArray(cfg.mappings)) {
        out[cfg.vendor] = cfg;
      }
    } catch (e) {
      // eslint-disable-next-line no-console
      console.warn('Failed to load vendor mapping from', f, e);
    }
  }

  return out;
}

export function detectVendor(obj: any): string | null {
  // Try a few common hints; extend as needed.
  const vendor = obj?.metadata?.product?.name?.[0] || obj?.vendor || obj?.source || obj?.product?.vendor_name;
  if (typeof vendor === 'string' && vendor.trim()) return vendor.trim().toLowerCase();
  return null;
}
