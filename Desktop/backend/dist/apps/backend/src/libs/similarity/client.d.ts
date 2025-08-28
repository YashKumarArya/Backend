export declare function buildIndex(limit?: number): Promise<any>;
export declare function searchByVector(vector: number[], top_k?: number): Promise<any>;
export declare function searchByText(text: string, top_k?: number): Promise<any>;
export declare function addEmbedding(alpha_id: string, alert_id: string, vector: number[], embedding_id?: string): Promise<any>;
