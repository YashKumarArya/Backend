"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const normalization_controller_1 = require("./normalization.controller");
const normalization_service_1 = require("./normalization.service");
const router = (0, express_1.Router)();
router.post('/:id/normalized', normalization_controller_1.postNormalized);
router.post('/normalize/trigger/:id', normalization_controller_1.triggerNormalize);
router.post('/coverage/v6', normalization_controller_1.testCoverageV6);
router.get('/:id', async (req, res) => {
    const id = req.params.id;
    const rec = await normalization_service_1.normalizationService.get(id);
    if (!rec)
        return res.status(404).json({ error: 'not found' });
    res.json(rec);
});
exports.default = router;
//# sourceMappingURL=normalization.router.js.map