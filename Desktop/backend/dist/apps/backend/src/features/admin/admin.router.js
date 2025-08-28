"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const admin_controller_1 = require("./admin.controller");
const metrics_1 = require("../../observability/metrics");
const router = (0, express_1.Router)();
router.get('/export', admin_controller_1.getExport);
router.post('/:id/export-ready', admin_controller_1.postExportReady);
router.get('/config/thresholds', admin_controller_1.getConfig);
router.patch('/config/thresholds', admin_controller_1.patchConfig);
router.post('/embeddings/build-index', admin_controller_1.postBuildIndex);
router.post('/embeddings/search', admin_controller_1.postSearch);
router.get('/healthz', (_, res) => res.send('ok'));
router.get('/metrics', metrics_1.metricsHandler);
exports.default = router;
//# sourceMappingURL=admin.router.js.map