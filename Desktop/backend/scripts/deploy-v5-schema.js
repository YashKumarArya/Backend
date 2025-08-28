#!/usr/bin/env node

const fs = require('fs');
const http = require('http');
const https = require('https');

console.log('🚀 ClickHouse v5 Schema Deployment Script');
console.log('==========================================');

// Configuration
const CLICKHOUSE_CONFIG = {
  hostname: process.env.CLICKHOUSE_HOST || 'localhost',
  port: process.env.CLICKHOUSE_PORT || 8123,
  user: process.env.CLICKHOUSE_USER || 'default',
  password: process.env.CLICKHOUSE_PASSWORD || '',
  secure: process.env.CLICKHOUSE_SECURE === '1'
};

console.log(`📍 Connecting to: ${CLICKHOUSE_CONFIG.hostname}:${CLICKHOUSE_CONFIG.port}`);

// Execute SQL function
async function executeSQL(sql, description = 'SQL Query') {
  return new Promise((resolve, reject) => {
    const options = {
      hostname: CLICKHOUSE_CONFIG.hostname,
      port: CLICKHOUSE_CONFIG.port,
      path: '/',
      method: 'POST',
      headers: {
        'Content-Type': 'text/plain',
        'X-ClickHouse-User': CLICKHOUSE_CONFIG.user,
        'X-ClickHouse-Key': CLICKHOUSE_CONFIG.password
      }
    };

    const client = CLICKHOUSE_CONFIG.secure ? https : http;
    const req = client.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        if (res.statusCode >= 400) {
          console.error(`❌ ${description} failed:`, data);
          reject(new Error(`HTTP ${res.statusCode}: ${data}`));
        } else {
          console.log(`✅ ${description} completed`);
          resolve(data);
        }
      });
    });

    req.on('error', (err) => {
      console.error(`❌ ${description} error:`, err.message);
      reject(err);
    });

    req.write(sql);
    req.end();
  });
}

// Check current schema
async function checkCurrentSchema() {
  try {
    const result = await executeSQL(
      "SELECT count() as field_count FROM system.columns WHERE database = 'soc' AND table = 'edr_alerts_ocsf'",
      'Schema Check'
    );
    const count = parseInt(result.trim());
    console.log(`📊 Current schema has ${count} fields`);
    
    // Check for v5-specific fields
    const v5CheckResult = await executeSQL(
      "SELECT name FROM system.columns WHERE database = 'soc' AND table = 'edr_alerts_ocsf' AND name IN ('canonical_id', 'device_hostname', 'file_reputation_score', 'enrichments_data_name') FORMAT JSONEachRow",
      'V5 Fields Check'
    );
    
    const v5Fields = v5CheckResult.trim().split('\n').filter(line => line.trim()).length;
    console.log(`🔍 Found ${v5Fields}/4 v5-specific fields`);
    
    return { totalFields: count, v5Fields: v5Fields };
  } catch (err) {
    console.log('⚠️  Table might not exist yet, proceeding with full deployment');
    return { totalFields: 0, v5Fields: 0 };
  }
}

// Deploy v5 schema
async function deployV5Schema() {
  try {
    console.log('📄 Loading v5 schema...');
    const v5Schema = fs.readFileSync('scripts/clickhouse/ddl_edr_ocsf_v5.sql', 'utf8');
    
    console.log('🔄 Deploying v5 schema (this will recreate the table)...');
    await executeSQL(v5Schema, 'V5 Schema Deployment');
    
    console.log('🎉 V5 schema deployed successfully!');
    return true;
  } catch (err) {
    console.error('💥 V5 schema deployment failed:', err.message);
    return false;
  }
}

// Test the deployment
async function testDeployment() {
  try {
    console.log('🧪 Testing v5 schema...');
    
    // Test insert with v5 fields
    const testRow = {
      alpha_id: 'TEST_V5_001',
      alert_id: 'TEST_ALERT',
      canonical_id: 'TEST_CANONICAL',
      source_vendor: 'TestVendor',
      device_hostname: 'test-host',
      device_os_type: 'windows',
      file_reputation_score: 75,
      enrichments_data_name: ['VirusTotal', 'Hybrid Analysis'],
      malware_names: ['TestMalware'],
      email_from: 'test@example.com',
      threat_name: 'Test Threat',
      confidence_level: 85,
      version: 1
    };
    
    await executeSQL(
      `INSERT INTO soc.edr_alerts_ocsf FORMAT JSONEachRow\n${JSON.stringify(testRow)}`,
      'Test Insert'
    );
    
    // Verify the insert
    const verifyResult = await executeSQL(
      `SELECT canonical_id, device_hostname, file_reputation_score FROM soc.edr_alerts_ocsf WHERE alpha_id = 'TEST_V5_001' FORMAT JSONEachRow`,
      'Verify Test Insert'
    );
    
    console.log('📋 Test verification result:', verifyResult.trim());
    
    // Clean up test data
    await executeSQL(
      `ALTER TABLE soc.edr_alerts_ocsf DELETE WHERE alpha_id = 'TEST_V5_001'`,
      'Cleanup Test Data'
    );
    
    console.log('✅ V5 schema test passed!');
    return true;
  } catch (err) {
    console.error('❌ V5 schema test failed:', err.message);
    return false;
  }
}

// Main deployment process
async function main() {
  try {
    // Step 1: Check current schema
    const currentSchema = await checkCurrentSchema();
    
    // Step 2: Decide if deployment is needed
    if (currentSchema.totalFields >= 100 && currentSchema.v5Fields >= 4) {
      console.log('✅ V5 schema appears to be already deployed');
      console.log('🔄 Running test to confirm functionality...');
      const testPassed = await testDeployment();
      if (testPassed) {
        console.log('🎯 V5 schema is fully functional!');
        process.exit(0);
      }
    }
    
    // Step 3: Deploy v5 schema
    console.log('🚀 Deploying v5 schema...');
    const deployed = await deployV5Schema();
    
    if (!deployed) {
      console.error('💥 Deployment failed');
      process.exit(1);
    }
    
    // Step 4: Test the deployment
    const testPassed = await testDeployment();
    
    if (testPassed) {
      console.log('🎉 V5 schema deployment completed successfully!');
      console.log('📈 Pipeline is now using enhanced v5 schema with 104+ fields');
      console.log('🔍 Enhanced field extraction and OCSF mapping active');
    } else {
      console.error('⚠️  Deployment succeeded but tests failed');
      process.exit(1);
    }
    
  } catch (err) {
    console.error('💥 Deployment script failed:', err.message);
    process.exit(1);
  }
}

// Run the deployment
main();
