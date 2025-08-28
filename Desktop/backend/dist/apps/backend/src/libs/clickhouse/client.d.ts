export declare function insertNormalized(rows: any[]): Promise<number>;
/**
 * Insert rows into the DLQ table. Each row should be an object with keys matching the DLQ DDL.
 * The function will stringify normalized payloads where necessary.
 */
export declare function insertDLQ(rows: any[], errorMessage?: string): Promise<number>;
declare const _default: {
    insertNormalized: typeof insertNormalized;
    insertDLQ: typeof insertDLQ;
};
export default _default;
