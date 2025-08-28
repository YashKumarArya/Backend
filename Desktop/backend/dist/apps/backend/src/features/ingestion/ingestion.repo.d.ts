export type IngestRecord = {
    id: string;
    alpha_id?: string | null;
    payload: any;
    _receivedAt: number;
    _processed: boolean;
    _processedAt?: number;
    _processing?: boolean;
    _processingAt?: number;
    _processingBy?: string;
    _failed?: boolean;
    _failedAt?: number;
};
export declare const ingestionRepo: {
    _store: Map<string, IngestRecord>;
    /**
     * Save a raw alert. Will derive id from alpha_id/alphaId/id or generate one.
     * If a record already exists it will merge by default (won't overwrite _processed records unless allowOverwrite=true).
     */
    saveRaw(alert?: any, opts?: {
        allowOverwrite?: boolean;
    }): Promise<IngestRecord | undefined>;
    get(id: string): Promise<IngestRecord | undefined>;
    getByAlphaId(alphaId: string): Promise<IngestRecord | undefined>;
    /**
     * List unprocessed items and acquire a processing lease so workers don't process same item concurrently.
     * - limit: max items to return
     * - leaseMs: how long the lease lasts before another worker can reclaim (default 60s)
     */
    listUnprocessed(limit?: number, leaseMs?: number): Promise<IngestRecord[]>;
    /**
     * Mark an item as processed and clear processing flags
     */
    markProcessed(id: string): Promise<void>;
    /**
     * Mark an item as failed and clear processing flag so it can be retried later
     */
    markFailed(id: string): Promise<void>;
    /**
     * Release processing lease without marking processed (e.g., when worker dies or wants to put back)
     */
    releaseProcessing(id: string): Promise<void>;
    /**
     * For debugging / small admin tasks
     */
    stats(): Promise<{
        total: number;
        processed: number;
        processing: number;
        failed: number;
    }>;
};
