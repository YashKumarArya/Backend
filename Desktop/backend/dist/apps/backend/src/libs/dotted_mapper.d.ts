export declare function flatten(obj: any, prefix?: string, out?: Record<string, any>): Record<string, any>;
export declare function isAlreadyDotted(x: any): any;
export declare function setIfMissing(flat: Record<string, any>, key: string, val: any): void;
/**
 * Convert raw + optional snake_case sources into a single dotted map.
 * - Keeps existing dotted keys from `raw` as-is.
 * - Adds dotted equivalents from snake_case if missing.
 * - Converts enrichments_* parallel arrays -> enrichments[<idx>].data.*
 * - Builds metadata.product.feature.name as array of {title,key} when keys/titles arrays exist.
 *
 * @param raw       uploaded JSON; may already be dotted or nested
 * @param snake     optional snake_case source (e.g., DB/normalized fields)
 * @param opts      { enrichIndexBase: 1 | 0 } default 1 to match your sample
 */
export declare function toDottedAlert(raw: any, snake?: any, opts?: {
    enrichIndexBase?: 0 | 1;
}): Record<string, any>;
