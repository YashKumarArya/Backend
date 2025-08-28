export type AlertsListItem = {
    id: string;
    alpha_id?: string;
    source: string;
    title: string;
    severity: 'Critical' | 'High' | 'Medium' | 'Low' | string;
    status: string;
    analyst: string;
    recommendation: string;
    ts: number;
};
export declare function addAlertsListItem(item: Omit<AlertsListItem, 'ts'> & Partial<Pick<AlertsListItem, 'ts'>>): void;
export declare function latestAlertsList(limit?: number): AlertsListItem[];
