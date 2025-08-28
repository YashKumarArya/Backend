"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const dotenv_1 = __importDefault(require("dotenv"));
dotenv_1.default.config();
const http_1 = __importDefault(require("http"));
const app_1 = __importDefault(require("./app"));
const kafka_1 = require("./libs/kafka");
const clickhouse_1 = require("./libs/clickhouse");
const metrics_1 = require("./observability/metrics");
const normalize_worker_1 = require("./workers/normalize.worker");
const ml_worker_1 = require("./workers/ml.worker");
const faiss_worker_1 = require("./workers/faiss.worker");
const export_worker_1 = require("./workers/export.worker");
const webhook_dlq_worker_1 = require("./workers/webhook-dlq.worker");
const PORT = Number(process.env.PORT || 3002);
const server = http_1.default.createServer(app_1.default);
async function bootstrap() {
    try {
        await (0, kafka_1.initKafka)();
        await (0, clickhouse_1.queryClickhouse)('SELECT 1');
        (0, metrics_1.initMetrics)();
        // start workers (in-process for dev)
        (0, normalize_worker_1.startNormalizeWorker)().catch((err) => console.error('normalize worker', err));
        (0, ml_worker_1.startMlWorker)().catch((err) => console.error('ml worker', err));
        (0, faiss_worker_1.startFaissWorker)().catch((err) => console.error('faiss worker', err));
        (0, export_worker_1.startExportWorker)().catch((err) => console.error('export worker', err));
        // start webhook DLQ worker (file-based) to retry failed outbound webhooks
        (0, webhook_dlq_worker_1.startWebhookDlqWorker)().catch((err) => console.error('webhook dlq worker', err));
        server.listen(PORT, () => {
            // eslint-disable-next-line no-console
            console.log(`Server listening on port ${PORT}`);
        });
    }
    catch (err) {
        console.error('Failed to bootstrap services', err);
        process.exit(1);
    }
}
bootstrap();
exports.default = server;
//# sourceMappingURL=server.js.map