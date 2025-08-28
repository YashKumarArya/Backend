import { Request, Response } from 'express';
export declare function postNormalized(req: Request, res: Response): Promise<Response<any, Record<string, any>> | undefined>;
export declare function triggerNormalize(req: Request, res: Response): Promise<Response<any, Record<string, any>> | undefined>;
export declare function testCoverageV6(req: Request, res: Response): Promise<Response<any, Record<string, any>>>;
