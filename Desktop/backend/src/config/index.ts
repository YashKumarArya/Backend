import dotenv from 'dotenv';
import path from 'path';
import fs from 'fs';

// Robust .env loading for monorepo layouts
const candidates = [
  path.resolve(process.cwd(), '.env'),
  path.resolve(process.cwd(), '..', '.env'),
  path.resolve(process.cwd(), '..', '..', '.env'),
  // legacy folder in this repo layout
  path.resolve(process.cwd(), '..', '..', 'security-alert-backend', '.env')
];
for (const p of candidates) {
  try {
    if (fs.existsSync(p)) { dotenv.config({ path: p }); }
  } catch {}
}

export const config = {
  port: Number(process.env.PORT || 3000),
  kafka: {
    brokers: (process.env.KAFKA_BROKERS || 'localhost:9092').split(','),
    clientId: process.env.KAFKA_CLIENT_ID || 'security-alert-backend'
  },
  clickhouseUrl: process.env.CLICKHOUSE_URL || 'http://localhost:8123',
  clickhouseUser: process.env.CLICKHOUSE_USER || '',
  clickhousePassword: process.env.CLICKHOUSE_PASSWORD || ''
};

export type Config = typeof config;
