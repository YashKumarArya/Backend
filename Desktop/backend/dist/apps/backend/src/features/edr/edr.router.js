"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const edr_controller_1 = require("./edr.controller");
const router = (0, express_1.Router)();
router.get('/alerts/:alphaId/ocsf', edr_controller_1.getOCSF);
router.get('/alerts/:alphaId/ocsf/flat', edr_controller_1.getOCSFFlat);
router.get('/alerts/sources', edr_controller_1.getAlertsSourceList);
// New analytics routes
router.get('/alerts/noise', edr_controller_1.getNoiseStats);
router.get('/alerts/mitre', edr_controller_1.getTopMitre);
router.get('/alerts/confusion', edr_controller_1.getConfusion);
router.get('/alerts/timemetrics', edr_controller_1.getTimeMetrics);
router.get('/alerts/totalalerts', edr_controller_1.getTotalAlerts);
router.get('/alerts/results', edr_controller_1.getDashboardResults);
router.get('/alerts/stream', edr_controller_1.getResultsStream);
router.get('/alertslist', edr_controller_1.getAlertsList);
exports.default = router;
//# sourceMappingURL=edr.router.js.map