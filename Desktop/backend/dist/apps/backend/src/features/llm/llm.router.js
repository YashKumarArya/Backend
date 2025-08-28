"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const llm_controller_1 = require("./llm.controller");
const router = (0, express_1.Router)();
router.post('/:id/llm-result', llm_controller_1.postLLMResult);
exports.default = router;
//# sourceMappingURL=llm.router.js.map