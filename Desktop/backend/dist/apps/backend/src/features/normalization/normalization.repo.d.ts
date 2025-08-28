export declare const normalizationRepo: {
    _store: Map<string, any>;
    save(id?: string, normalized?: any): Promise<any>;
    get(id: string): Promise<any>;
};
