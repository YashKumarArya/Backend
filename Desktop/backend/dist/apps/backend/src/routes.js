"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const ingestion_router_1 = __importDefault(require("./features/ingestion/ingestion.router"));
const normalization_router_1 = __importDefault(require("./features/normalization/normalization.router"));
const embeddings_router_1 = __importDefault(require("./features/embeddings/embeddings.router"));
const triage_router_1 = __importDefault(require("./features/triage/triage.router"));
const ml_router_1 = __importDefault(require("./features/ml/ml.router"));
const llm_router_1 = __importDefault(require("./features/llm/llm.router"));
const verdicts_router_1 = __importDefault(require("./features/verdicts/verdicts.router"));
const tasks_router_1 = __importDefault(require("./features/tasks/tasks.router"));
const response_router_1 = __importDefault(require("./features/response/response.router"));
const admin_router_1 = __importDefault(require("./features/admin/admin.router"));
const edr_router_1 = __importDefault(require("./features/edr/edr.router"));
const alerts_router_1 = __importDefault(require("./features/alerts/alerts.router"));
const router = (0, express_1.Router)();
// Mount feature routers
router.use('/ingestion', ingestion_router_1.default);
router.use('/normalization', normalization_router_1.default);
router.use('/embeddings', embeddings_router_1.default);
router.use('/triage', triage_router_1.default);
router.use('/ml', ml_router_1.default);
router.use('/llm', llm_router_1.default);
router.use('/verdicts', verdicts_router_1.default);
router.use('/', tasks_router_1.default); // tasks at /api/tasks
router.use('/', response_router_1.default);
router.use('/admin', admin_router_1.default);
router.use('/edr', edr_router_1.default);
router.use('/alerts', alerts_router_1.default);
router.get('/healthz', (_, res) => res.status(200).send('ok'));
exports.default = router;
//# sourceMappingURL=routes.js.map