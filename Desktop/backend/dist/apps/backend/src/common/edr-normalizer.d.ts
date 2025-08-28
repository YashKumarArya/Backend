/**
 * EDR → OCSF Normalizer (TypeScript)
 * Converted from edrnormal.py - maintains exact mapping compatibility
 * Handles raw EDR alerts and converts them to OCSF v5 format
 */
export type Json = any;
/**
 * Dot-path getter with '[]' meaning 'first element of array' for that segment.
 * Example: 'mitigationStatus[].status' -> mitigationStatus[0]['status']
 */
export declare function getNested(obj: any, path: string, defaultValue?: any): any;
export declare function isEmpty(v: any): boolean;
/**
 * Convert vendor strings to 0..100 confidence scale
 */
export declare function toConfidence(val: any): number | null;
export declare function boolToCertStatus(v: boolean | null | undefined): string | null;
export declare function extFromPath(fp: string | null | undefined): string | null;
export declare function ensureList(x: any): any[];
/**
 * Flatten a nested object into dot/list-notation keys compatible with unflattenDotmap.
 * Example outputs:
 *  - a.b.c           => key: 'a.b.c'
 *  - arr[0].x        => key: 'arr[0].x'
 */
export declare function flattenToDot(obj: any, prefix?: string): Record<string, any>;
/**
 * Split 'DOMAIN\\user' → [domain, user]
 */
export declare function splitProcessUser(usernameRaw: string | null | undefined): [string | null, string | null];
/**
 * Heuristic mapper: attempts to map unknown vendor fields to OCSF paths.
 * It returns flat OCSF dot paths to values, and the set of source keys consumed.
 */
export declare function heuristicMapToOCSF(srcFlat: Record<string, any>): {
    flatOCSF: Record<string, any>;
    usedSrcKeys: Set<string>;
};
export declare function buildIpv4List(src: Json): string[];
/**
 * Yield alert items from either:
 * - single alert object (old shape), or
 * - wrapper { "data": [ {alert}, ... ] } (new shape).
 */
export declare function iterAlertItems(payload: Json): Json[];
export declare function normalizeItemShape(item: Json): Json;
export declare function unflattenDotmap(flat: Record<string, any>): Json;
export declare const OCSF_MAPPED: Array<[string, string]>;
export declare const OCSF_ARRAY_TARGETS: Set<string>;
export declare function buildMetadataProductNames(src: Json): string[];
export declare function buildEnrichmentsFlat(src: Json): Record<string, any>;
export declare function normalizeOneToNested(src: Json): Json;
export declare function normalizeEDRPayload(payload: Json): Json[];
/**
 * Reverse mapping from ClickHouse columns back to OCSF paths
 * This maps database column names to their corresponding OCSF field paths
 */
export declare const DB_TO_OCSF_MAPPING: Record<string, string>;
/**
 * Convert ClickHouse row back to OCSF format
 */
export declare function mapDatabaseRowToOCSF(row: any): Json;
