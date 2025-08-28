import Ajv, { ErrorObject, ValidateFunction } from 'ajv';
export type Json = any;
export interface OcsfValidationResult {
    valid: boolean;
    errors?: ErrorObject[] | null;
    skipped?: boolean;
}
export declare function validateOCSF(obj: Json): OcsfValidationResult;
export type SchemaTarget = 'objects/file.json' | 'objects/process.json' | 'objects/device.json' | 'events/security_finding.json';
export interface LoadSchemaOptions {
    schemaDir?: string;
    schemaTag?: string;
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
export declare function loadOCSFValidators(opts?: LoadSchemaOptions): Promise<CompiledValidators>;
export declare function validateNormalizedOCSF(obj: Json, compiled: CompiledValidators): {
    target: SchemaTarget;
    valid: boolean;
    errors: ErrorObject[] | null | undefined;
}[];
