export declare const normalizationService: {
    normalize(id: string, raw: any, sourceType?: string, options?: {}): Promise<any>;
    normalizeMany(batch: any[], sourceType?: string, options?: any): Promise<never[] | {
        normalized: any[];
        errors: any[];
    }>;
    normalizeAndInsertWide(id: string, raw: any, sourceType?: string, options?: any): Promise<any>;
    get(id: string): Promise<any>;
};
