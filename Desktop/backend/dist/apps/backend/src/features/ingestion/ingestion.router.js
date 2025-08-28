"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const ingestion_controller_1 = require("./ingestion.controller");
const idempotency_1 = require("../../middleware/idempotency");
const router = (0, express_1.Router)();
router.post('/raw', idempotency_1.idempotencyMiddleware, ingestion_controller_1.postRawAlert);
router.get('/raw-url', ingestion_controller_1.getRawUploadUrl);
exports.default = router;
//# sourceMappingURL=ingestion.router.js.map