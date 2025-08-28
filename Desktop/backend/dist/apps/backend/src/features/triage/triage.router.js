"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const triage_controller_1 = require("./triage.controller");
const router = (0, express_1.Router)();
router.post('/:id/score/triage', triage_controller_1.postTriage);
router.post('/preview', triage_controller_1.postTriagePreview);
exports.default = router;
//# sourceMappingURL=triage.router.js.map