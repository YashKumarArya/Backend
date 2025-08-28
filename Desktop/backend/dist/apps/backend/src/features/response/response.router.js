"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const response_controller_1 = require("./response.controller");
const router = (0, express_1.Router)();
router.post('/:id/response-action', response_controller_1.postAction);
router.post('/:id/response-result', response_controller_1.postResult);
exports.default = router;
//# sourceMappingURL=response.router.js.map