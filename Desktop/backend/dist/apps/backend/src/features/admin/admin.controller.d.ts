import { Request, Response } from 'express';
export declare function getExport(req: Request, res: Response): Promise<void>;
export declare function postExportReady(req: Request, res: Response): Promise<void>;
export declare function getConfig(req: Request, res: Response): Promise<void>;
export declare function patchConfig(req: Request, res: Response): Promise<void>;
export declare function postBuildIndex(req: Request, res: Response): Promise<void>;
export declare function postSearch(req: Request, res: Response): Promise<void>;
