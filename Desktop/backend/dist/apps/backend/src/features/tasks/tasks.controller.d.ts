import { Request, Response } from 'express';
export declare function createTask(req: Request, res: Response): Promise<void>;
export declare function listTasks(req: Request, res: Response): Promise<void>;
export declare function patchTask(req: Request, res: Response): Promise<void>;
