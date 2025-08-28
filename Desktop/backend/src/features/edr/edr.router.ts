import { Router } from 'express';
import { getOCSF, getOCSFFlat, getAlertsSourceList, getNoiseStats, getTopMitre, getConfusion, getTimeMetrics, getAlertsList, getTotalAlerts, getDashboardResults, getResultsStream } from './edr.controller';

const router = Router();
router.get('/alerts/:alphaId/ocsf', getOCSF);
router.get('/alerts/:alphaId/ocsf/flat', getOCSFFlat);
router.get('/alerts/sources', getAlertsSourceList);

// New analytics routes
router.get('/alerts/noise', getNoiseStats);
router.get('/alerts/mitre', getTopMitre);
router.get('/alerts/confusion', getConfusion);
router.get('/alerts/timemetrics', getTimeMetrics);
router.get('/alerts/totalalerts', getTotalAlerts);
router.get('/alerts/results', getDashboardResults);
router.get('/alerts/stream', getResultsStream);
router.get('/alertslist', getAlertsList);

export default router;
