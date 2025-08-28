export type AlertsOcsfV4Row = any;
export declare function normalizeToV4(raw: any, opts: any): AlertsOcsfV4Row;
export declare function insertAlertsV4(rows: AlertsOcsfV4Row[]): Promise<void>;
