export type TriageAgent = {
    prediction?: {
        predicted_verdict?: string;
        risk_score?: number;
        confidence?: number;
    };
    metadata?: any;
    model_version?: string;
    timestamp?: string;
};
export type WideRow = {
    alert_id: string;
    alpha_id: string;
    ts?: string;
    rule_confidence: number;
    rule_verdict: string;
    rule_meta: string;
    gnn_confidence?: number;
    gnn_verdict?: string;
    gnn_meta?: string;
    edr_score?: number;
    edr_verdict?: string;
    edr_meta?: string;
    supervisor_score?: number;
    supervisor_verdict?: string;
    supervisor_meta?: string;
    summary?: string;
};
export declare function fromTriageToWideRow(alert_id: string, alpha_id: string, triage: TriageAgent, _opts?: {
    v4_fields_present?: number;
    v4_fields_total?: number;
    v4_schema_version?: string;
}): WideRow;
export declare function insertTriageWide(rows: WideRow[]): Promise<number>;
export declare function optimizeTriageWideTable(): Promise<boolean>;
export declare function upsertTriageWide(rows: WideRow[]): Promise<number>;
declare const _default: {
    fromTriageToWideRow: typeof fromTriageToWideRow;
    insertTriageWide: typeof insertTriageWide;
    upsertTriageWide: typeof upsertTriageWide;
    optimizeTriageWideTable: typeof optimizeTriageWideTable;
};
export default _default;
