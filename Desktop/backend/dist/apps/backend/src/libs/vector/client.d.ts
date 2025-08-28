export type EmbeddingRow = {
    alpha_id: string;
    alert_id: string;
    embedding_id: string;
    vector: number[];
    dimension: number;
    created_at: string;
};
export declare function insertEmbedding(row: Omit<EmbeddingRow, 'created_at' | 'embedding_id'> & {
    embedding_id?: string;
}): Promise<string>;
export declare function fetchEmbeddings(limit?: number): Promise<EmbeddingRow[]>;
export declare function fetchEmbeddingById(embedding_id: string): Promise<EmbeddingRow | null>;
