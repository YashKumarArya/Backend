import { Router } from 'express';
import { postTriage, postTriagePreview } from './triage.controller';
const router = Router();
router.post('/:id/score/triage', postTriage);
router.post('/preview', postTriagePreview);
export default router;
