#!/usr/bin/env node

/**
 * Script to check for duplicate records in alert_model_scores_wide table
 * and verify the ReplacingMergeTree migration
 */

const fs = require('fs');
const path = require('path');

// Import config from the TypeScript files
async function getConfig() {
  try {
    // Try to load the config
    const configPath = path.join(__dirname, '../src/config/index.ts');
    if (fs.existsSync(configPath)) {
      console.log('Loading config from TypeScript files...');
      // For now, use environment variables or hardcoded values
      return {
        clickhouse: {
          url: process.env.CLICKHOUSE_URL || 'http://localhost:8123',
          user: process.env.CLICKHOUSE_USER || 'default',
          password: process.env.CLICKHOUSE_PASSWORD || ''
        }
      };
    }
  } catch (e) {
    console.log('Using environment variables for config...');
  }
  
  return {
    clickhouse: {
      url: process.env.CLICKHOUSE_URL || 'http://localhost:8123',
      user: process.env.CLICKHOUSE_USER || 'default', 
      password: process.env.CLICKHOUSE_PASSWORD || ''
    }
  };
}

async function getFetch() {
  if (typeof fetch !== 'undefined') return (globalThis).fetch.bind(globalThis);
  const nf = await import('node-fetch');
  return (nf && (nf.default || nf));
}

async function queryClickHouse(sql, config) {
  const fetchFn = await getFetch();
  const headers = { 'Content-Type': 'text/plain' };
  
  if (config.clickhouse.user && config.clickhouse.password) {
    const token = Buffer.from(`${config.clickhouse.user}:${config.clickhouse.password}`).toString('base64');
    headers.Authorization = `Basic ${token}`;
  }

  const res = await fetchFn(config.clickhouse.url, {
    method: 'POST',
    headers,
    body: `${sql} FORMAT JSONEachRow`
  });

  if (!res.ok) {
    const txt = await res.text().catch(() => '<no body>');
    throw new Error(`ClickHouse query failed ${res.status}: ${txt}`);
  }

  const text = await res.text();
  return text.trim().split('\n').filter(line => line).map(line => JSON.parse(line));
}

async function checkDuplicates() {
  console.log('🔍 Checking for duplicate records in alert_model_scores_wide...\n');

  try {
    const config = await getConfig();
    console.log(`📡 Connecting to: ${config.clickhouse.url}\n`);

    // Check total records
    const totalRecords = await queryClickHouse(`
      SELECT count() as total_records 
      FROM soc.alert_model_scores_wide
    `, config);
    
    console.log(`📊 Total records: ${totalRecords[0].total_records}`);

    // Check for duplicates by (alert_id, alpha_id)
    const duplicates = await queryClickHouse(`
      SELECT 
        alert_id,
        alpha_id,
        count() as duplicate_count,
        min(ts) as earliest_ts,
        max(ts) as latest_ts
      FROM soc.alert_model_scores_wide
      GROUP BY alert_id, alpha_id
      HAVING count() > 1
      ORDER BY duplicate_count DESC
      LIMIT 20
    `, config);

    if (duplicates.length === 0) {
      console.log('✅ No duplicates found!');
    } else {
      console.log(`❌ Found ${duplicates.length} sets of duplicate records:`);
      duplicates.forEach((dup, i) => {
        console.log(`${i+1}. alert_id: ${dup.alert_id}, alpha_id: ${dup.alpha_id}`);
        console.log(`   📈 Count: ${dup.duplicate_count}, Range: ${dup.earliest_ts} to ${dup.latest_ts}`);
      });
    }

    // Check table engine
    const tableInfo = await queryClickHouse(`
      SELECT 
        engine,
        engine_full,
        sorting_key,
        partition_key
      FROM system.tables 
      WHERE database = 'soc' AND name = 'alert_model_scores_wide'
    `, config);

    console.log('\n🔧 Table Configuration:');
    if (tableInfo.length > 0) {
      const info = tableInfo[0];
      console.log(`   Engine: ${info.engine}`);
      console.log(`   Full Engine: ${info.engine_full}`);
      console.log(`   Sorting Key: ${info.sorting_key}`);
      console.log(`   Partition Key: ${info.partition_key}`);
      
      if (info.engine === 'ReplacingMergeTree') {
        console.log('✅ Table is using ReplacingMergeTree - duplicates will be handled automatically');
      } else {
        console.log('⚠️  Table is not using ReplacingMergeTree - migration needed');
      }
    }

    // Sample recent records
    console.log('\n📋 Sample recent records:');
    const samples = await queryClickHouse(`
      SELECT 
        alert_id,
        alpha_id,
        ts,
        rule_verdict,
        rule_confidence
      FROM soc.alert_model_scores_wide
      ORDER BY ts DESC
      LIMIT 5
    `, config);

    samples.forEach((sample, i) => {
      console.log(`${i+1}. ${sample.alert_id} | ${sample.alpha_id} | ${sample.ts} | ${sample.rule_verdict} (${sample.rule_confidence})`);
    });

  } catch (error) {
    console.error('❌ Error checking duplicates:', error.message);
  }
}

async function main() {
  console.log('🚀 Alert Model Scores Wide - Duplicate Check\n');
  await checkDuplicates();
}

if (require.main === module) {
  main().catch(console.error);
}

module.exports = { checkDuplicates };
