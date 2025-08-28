import { Request, Response, NextFunction } from 'express';
export declare function validateSchema(schema: any): (req: Request, res: Response, next: NextFunction) => void;
