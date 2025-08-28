"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.queryClickhouse = queryClickhouse;
// ClickHouse client helpers (stub)
const config_1 = require("../config");
// Provide a default export with basic HTTP config for ClickHouse inserts/queries
const defaultExport = {
    url: config_1.config.clickhouseUrl,
    user: config_1.config.clickhouseUser,
    password: config_1.config.clickhousePassword,
};
async function queryClickhouse(sql) {
    // implement query logic (e.g. use @clickhouse/client)
    console.log('QUERY CH (stub):', sql, 'using', config_1.config.clickhouseUrl);
    return Promise.resolve([]);
}
exports.default = defaultExport;
//# sourceMappingURL=clickhouse.js.map