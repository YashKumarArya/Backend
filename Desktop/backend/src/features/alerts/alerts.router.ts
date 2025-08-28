import { Router } from 'express';
import { getAlertsList, getAlertDetails, getAlertStatus, getInvestigationDetails } from './alerts.controller';

const router = Router();

// GET /api/alerts - Get all alerts list
router.get('/', getAlertsList);

// GET /api/alerts/:id - Get detailed alert information
router.get('/:id', getAlertDetails);

// GET /api/alerts/:id/status - Get alert processing status (for polling loading states)
router.get('/:id/status', getAlertStatus);

// GET /api/alerts/:id/investigation - Get investigation details
router.get('/:id/investigation', getInvestigationDetails);

export default router;
