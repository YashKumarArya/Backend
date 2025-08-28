import { Request, Response } from 'express';
export declare function postRawAlert(req: Request, res: Response): Promise<Response<any, Record<string, any>>>;
export declare function getRawUploadUrl(req: Request, res: Response): Promise<void>;
