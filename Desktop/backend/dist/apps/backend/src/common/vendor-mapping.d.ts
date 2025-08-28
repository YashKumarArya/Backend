export type VendorMap = Array<[string, string]>;
export interface VendorMappingConfig {
    vendor: string;
    version?: string;
    mappings: VendorMap;
}
export declare function loadVendorMappings(dirOrFile?: string): Record<string, VendorMappingConfig>;
export declare function detectVendor(obj: any): string | null;
