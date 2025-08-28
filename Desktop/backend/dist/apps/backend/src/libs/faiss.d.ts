export declare function similar(id: string, topK?: number): Promise<{
    id: string;
    score: number;
}[]>;
export declare function reindex(): Promise<boolean>;
