// ClickHouse client helpers (stub)
import { config } from '../config';

// Provide a default export with basic HTTP config for ClickHouse inserts/queries
const defaultExport = {
  url: config.clickhouseUrl,
  user: config.clickhouseUser,
  password: config.clickhousePassword,
};

export async function queryClickhouse(sql: string) {
  // implement query logic (e.g. use @clickhouse/client)
  console.log('QUERY CH (stub):', sql, 'using', config.clickhouseUrl);
  return Promise.resolve([]);
}

export default defaultExport;
