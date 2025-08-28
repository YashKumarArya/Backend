import { Request, Response } from 'express';
export declare function postTriage(req: Request, res: Response): Promise<void>;
export declare function postTriagePreview(req: Request, res: Response): Promise<Response<any, Record<string, any>>>;
