import { Request, Response } from 'express';
export interface AlertDetail {
    id: string;
    source: string;
    title: string;
    severity: string;
    status: string;
    analyst: string;
    recommendation: string;
    triage_score: number | null;
    supervisor_score: number | null;
    investigation_score: number | null;
    summary: string;
    investigation: Array<{
        question: string;
        answer: string;
    }>;
    loading?: {
        triage: boolean;
        supervisor: boolean;
        investigation: boolean;
        summary: boolean;
    };
    metadata?: {
        alpha_id: string;
        ingested_at: string;
        last_updated: string;
        source_vendor: string;
        source_product: string;
    };
}
export declare function getAlertsList(req: Request, res: Response): Promise<Response<any, Record<string, any>>>;
export declare function getAlertDetails(req: Request, res: Response): Promise<Response<any, Record<string, any>>>;
export declare function getAlertStatus(req: Request, res: Response): Promise<Response<any, Record<string, any>>>;
export declare function getInvestigationDetails(req: Request, res: Response): Promise<Response<any, Record<string, any>>>;
