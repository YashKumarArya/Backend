"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.config = void 0;
const dotenv_1 = __importDefault(require("dotenv"));
const path_1 = __importDefault(require("path"));
const fs_1 = __importDefault(require("fs"));
// Robust .env loading for monorepo layouts
const candidates = [
    path_1.default.resolve(process.cwd(), '.env'),
    path_1.default.resolve(process.cwd(), '..', '.env'),
    path_1.default.resolve(process.cwd(), '..', '..', '.env'),
    // legacy folder in this repo layout
    path_1.default.resolve(process.cwd(), '..', '..', 'security-alert-backend', '.env')
];
for (const p of candidates) {
    try {
        if (fs_1.default.existsSync(p)) {
            dotenv_1.default.config({ path: p });
        }
    }
    catch { }
}
exports.config = {
    port: Number(process.env.PORT || 3000),
    kafka: {
        brokers: (process.env.KAFKA_BROKERS || 'localhost:9092').split(','),
        clientId: process.env.KAFKA_CLIENT_ID || 'security-alert-backend'
    },
    clickhouseUrl: process.env.CLICKHOUSE_URL || 'http://localhost:8123',
    clickhouseUser: process.env.CLICKHOUSE_USER || '',
    clickhousePassword: process.env.CLICKHOUSE_PASSWORD || ''
};
//# sourceMappingURL=index.js.map