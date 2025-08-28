"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CLICKHOUSE_PASSWORD = exports.CLICKHOUSE_USER = exports.CLICKHOUSE_TIMEOUT_MS = exports.CLICKHOUSE_URL = void 0;
// Ensure .env is loaded for monorepo layouts and provide fallbacks via app config
require("../../config");
const config_1 = require("../../config");
exports.CLICKHOUSE_URL = process.env.CLICKHOUSE_URL || config_1.config.clickhouseUrl;
exports.CLICKHOUSE_TIMEOUT_MS = Number(process.env.CLICKHOUSE_TIMEOUT_MS || 30000);
exports.CLICKHOUSE_USER = process.env.CLICKHOUSE_USER || config_1.config.clickhouseUser;
exports.CLICKHOUSE_PASSWORD = process.env.CLICKHOUSE_PASSWORD || config_1.config.clickhousePassword;
exports.default = {
    url: exports.CLICKHOUSE_URL,
    user: exports.CLICKHOUSE_USER,
    password: exports.CLICKHOUSE_PASSWORD,
    timeoutMs: exports.CLICKHOUSE_TIMEOUT_MS
};
//# sourceMappingURL=index.js.map