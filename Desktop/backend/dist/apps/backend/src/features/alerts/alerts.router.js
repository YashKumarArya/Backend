"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const alerts_controller_1 = require("./alerts.controller");
const router = (0, express_1.Router)();
// GET /api/alerts - Get all alerts list
router.get('/', alerts_controller_1.getAlertsList);
// GET /api/alerts/:id - Get detailed alert information
router.get('/:id', alerts_controller_1.getAlertDetails);
// GET /api/alerts/:id/status - Get alert processing status (for polling loading states)
router.get('/:id/status', alerts_controller_1.getAlertStatus);
// GET /api/alerts/:id/investigation - Get investigation details
router.get('/:id/investigation', alerts_controller_1.getInvestigationDetails);
exports.default = router;
//# sourceMappingURL=alerts.router.js.map