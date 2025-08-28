#!/usr/bin/env ts-node
export type Json = any;
export declare function unflattenDotmap(flat: Record<string, any>): Json;
export declare function normalizeOneToNested(src: Json): Json;
export declare function flatten(obj: any, prefix?: string, out?: Record<string, any>): Record<string, any>;
export declare function processAlertPayload(payload: Json): Json[];
export declare const normalizeHybrid: (rawData: any, _options?: any, _sourceType?: string) => any;
