"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const ml_controller_1 = require("./ml.controller");
const router = (0, express_1.Router)();
router.post('/:id/agent-output', ml_controller_1.postAgentOutput);
router.post('/:id/aggregate-score', ml_controller_1.postAggregate);
exports.default = router;
//# sourceMappingURL=ml.router.js.map