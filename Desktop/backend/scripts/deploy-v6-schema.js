#!/usr/bin/env node

/**
 * Deploy script for ClickHouse v6 schema with Python-aligned OCSF mappings
 * Based on edrnormal.py for exact compatibility
 */

require('dotenv').config();

async function getFetch() {
  if (typeof fetch !== 'undefined') return fetch;
  const nf = await import('node-fetch');
  return (nf && (nf.default || nf));
}

async function executeSQL(sql, description = 'SQL Query') {
  console.log(`🔄 ${description}...`);
  
  const fetchFn = await getFetch();
  const url = process.env.CLICKHOUSE_URL || 'http://localhost:8123';
  const headers = { 'Content-Type': 'text/plain' };
  
  if (process.env.CLICKHOUSE_USER && process.env.CLICKHOUSE_PASSWORD) {
    const auth = Buffer.from(`${process.env.CLICKHOUSE_USER}:${process.env.CLICKHOUSE_PASSWORD}`).toString('base64');
    headers.Authorization = `Basic ${auth}`;
  }

  const res = await fetchFn(url, {
    method: 'POST',
    headers,
    body: sql
  });

  if (!res.ok) {
    const errorText = await res.text();
    throw new Error(`${description} failed (${res.status}): ${errorText}`);
  }

  console.log(`✅ ${description} completed successfully`);
  return await res.text();
}

async function deployV6Schema() {
  console.log('🚀 ClickHouse OCSF v6 Schema Deployment (Python-aligned)');
  console.log('========================================================');

  try {
    // Read the DDL file and split by statements
    const fs = require('fs');
    const path = require('path');
    const ddlPath = path.join(__dirname, 'clickhouse', 'ddl_edr_ocsf_v6.sql');
    
    if (!fs.existsSync(ddlPath)) {
      throw new Error(`DDL file not found: ${ddlPath}`);
    }

    const ddlContent = fs.readFileSync(ddlPath, 'utf8');
    
    // Split statements and filter out comments and empty lines
    const statements = ddlContent
      .split(/;\s*\n/)
      .map(stmt => stmt.trim())
      .filter(stmt => stmt && !stmt.startsWith('--') && stmt !== 'CREATE DATABASE IF NOT EXISTS soc');
    
    console.log(`📝 Found ${statements.length} SQL statements to execute`);

    // Execute database creation first
    await executeSQL('CREATE DATABASE IF NOT EXISTS soc', 'Create database');

    // Execute each statement individually
    for (let i = 0; i < statements.length; i++) {
      const stmt = statements[i];
      if (stmt.trim()) {
        const description = getStatementDescription(stmt);
        await executeSQL(stmt + ';', `Statement ${i + 1}: ${description}`);
        
        // Small delay between statements
        await new Promise(resolve => setTimeout(resolve, 500));
      }
    }

    // Test the deployment
    const testResult = await executeSQL('SELECT count() as row_count FROM soc.edr_alerts_ocsf_v6', 'Test v6 table access');
    console.log('📊 Test result:', testResult);

    console.log('\n🎉 v6 Schema deployment completed successfully!');
    console.log('📋 Summary:');
    console.log('   - Table: soc.edr_alerts_ocsf_v6 (Python-aligned OCSF mappings)');
    console.log('   - Views: edr_alerts_by_severity_v6, edr_threat_summary_v6');
    console.log('   - Features: 95+ fields + arrays for complex OCSF structures');
    console.log('   - Compatibility: Based on edrnormal.py exact mappings');

  } catch (error) {
    console.error('❌ Deployment failed:', error.message);
    process.exit(1);
  }
}

function getStatementDescription(stmt) {
  if (stmt.includes('DROP TABLE')) return 'Drop existing table';
  if (stmt.includes('CREATE TABLE')) return 'Create v6 table';
  if (stmt.includes('CREATE MATERIALIZED VIEW') && stmt.includes('severity')) return 'Create severity view';
  if (stmt.includes('CREATE MATERIALIZED VIEW') && stmt.includes('threat')) return 'Create threat summary view';
  return 'Execute SQL statement';
}

async function testPythonAlignment() {
  console.log('\n🧪 Testing Python Alignment...');
  console.log('================================');

  try {
    // Test basic schema structure
    const schemaResult = await executeSQL(`
      SELECT 
        name as column_name, 
        type as column_type, 
        comment as field_description
      FROM system.columns 
      WHERE database = 'soc' AND table = 'edr_alerts_ocsf_v6'
      ORDER BY position
    `, 'Check v6 schema structure');

    // Parse and display key fields
    const columns = schemaResult.split('\n').filter(line => line.trim());
    console.log(`📊 Found ${columns.length} columns in v6 schema`);
    
    // Check for Python-specific fields
    const pythonFields = [
      'file_uid',  // from threatInfo.filePath + agentRealtimeInfo.agentUuid
      'device_ipv4_addresses_arr',  // from buildIpv4List
      'enrichments_arr',  // from buildEnrichmentsFlat
      'malware_arr',  // from malware mapping
      'metadata_product_name_arr'  // from buildMetadataProductNames
    ];

    for (const field of pythonFields) {
      const hasField = columns.some(col => col.includes(field));
      console.log(`   ${hasField ? '✅' : '❌'} ${field}: ${hasField ? 'Present' : 'Missing'}`);
    }

    console.log('\n✅ Python alignment test completed');

  } catch (error) {
    console.warn('⚠️  Python alignment test failed:', error.message);
  }
}

async function main() {
  try {
    await deployV6Schema();
    await testPythonAlignment();
    
    console.log('\n🏁 Deployment process completed successfully!');
    console.log('\n📝 Next Steps:');
    console.log('   1. Test raw alert ingestion with new Python-aligned normalizer');
    console.log('   2. Verify OCSF reconstruction from v6 table');
    console.log('   3. Monitor pipeline performance with dual table writes');
    console.log('   4. Migrate existing data if needed');

  } catch (error) {
    console.error('💥 Deployment process failed:', error);
    process.exit(1);
  }
}

if (require.main === module) {
  main().catch(console.error);
}

module.exports = { deployV6Schema, testPythonAlignment };
