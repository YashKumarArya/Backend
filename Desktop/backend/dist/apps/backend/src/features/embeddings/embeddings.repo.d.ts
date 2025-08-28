export declare const embeddingsRepo: {
    save(row: {
        alpha_id: string;
        alert_id: string;
        vector: number[];
        dimension?: number;
        embedding_id?: string;
    }): Promise<string>;
    getSimilarForAlert(alert_id: string): Promise<any>;
};
