/**
 * Dynamic Field Discovery and Mapping System
 * Intelligently discovers and maps fields from unknown alert formats
 */
export interface FieldPattern {
    pattern: RegExp;
    confidence: number;
    ocsfPath: string;
    dataType: 'string' | 'number' | 'boolean' | 'array' | 'object';
    priority: number;
}
export interface DynamicMappingResult {
    mappedFields: {
        [rawPath: string]: string;
    };
    unmappedFields: string[];
    confidence: number;
    discoveredPatterns: FieldPattern[];
}
/**
 * Main dynamic field mapping function
 */
export declare function dynamicFieldMapping(rawData: any): DynamicMappingResult;
/**
 * Apply dynamic mappings to create OCSF structure
 */
export declare function applyDynamicMappings(rawData: any, mappings: DynamicMappingResult): any;
