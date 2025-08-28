"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const verdicts_controller_1 = require("./verdicts.controller");
const router = (0, express_1.Router)();
router.post('/:id/verdict', verdicts_controller_1.postVerdict);
router.get('/:id/verdicts', verdicts_controller_1.getVerdicts);
exports.default = router;
//# sourceMappingURL=verdicts.router.js.map