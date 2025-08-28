"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const alterSQL = `ALTER TABLE soc.edr_alerts_ocsf MODIFY COLUMN file_reputation_score String DEFAULT ''`;
console.log('Executing ALTER statement...');
// Use HTTP POST approach like in run-ddl.ts
const https = require('https');
const http = require('http');
const url = process.env.CLICKHOUSE_URL || 'https://your-clickhouse-url';
const username = process.env.CLICKHOUSE_USERNAME || '';
const password = process.env.CLICKHOUSE_PASSWORD || '';
const urlObj = new URL(url);
const isHttps = urlObj.protocol === 'https:';
const client = isHttps ? https : http;
const auth = Buffer.from(`${username}:${password}`).toString('base64');
const options = {
    hostname: urlObj.hostname,
    port: urlObj.port || (isHttps ? 443 : 80),
    path: urlObj.pathname,
    method: 'POST',
    headers: {
        'Authorization': `Basic ${auth}`,
        'Content-Type': 'text/plain',
        'Content-Length': Buffer.byteLength(alterSQL)
    }
};
const req = client.request(options, (res) => {
    let data = '';
    res.on('data', (chunk) => data += chunk);
    res.on('end', () => {
        if (res.statusCode === 200) {
            console.log('✅ ALTER TABLE successful');
            console.log('file_reputation_score changed from Int32 to String');
        }
        else {
            console.error(`❌ ALTER failed with status ${res.statusCode}:`, data);
        }
    });
});
req.on('error', (e) => {
    console.error('❌ Request failed:', e.message);
});
req.write(alterSQL);
req.end();
//# sourceMappingURL=alter_table.js.map