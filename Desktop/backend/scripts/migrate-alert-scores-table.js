#!/usr/bin/env node

/**
 * Deploy script to migrate alert_model_scores_wide table to ReplacingMergeTree
 * This fixes the duplicate insertion issue
 */

require('dotenv').config();

async function getFetch() {
  if (typeof fetch !== 'undefined') return (globalThis).fetch.bind(globalThis);
  const nf = await import('node-fetch');
  return (nf && (nf.default || nf));
}

async function execClickHouse(sql) {
  console.log(`🔄 Executing: ${sql.substring(0, 100)}${sql.length > 100 ? '...' : ''}`);
  
  const fetchFn = await getFetch();
  const headers = { 'Content-Type': 'text/plain' };
  
  if (process.env.CLICKHOUSE_USER && process.env.CLICKHOUSE_PASSWORD) {
    const token = Buffer.from(`${process.env.CLICKHOUSE_USER}:${process.env.CLICKHOUSE_PASSWORD}`).toString('base64');
    headers.Authorization = `Basic ${token}`;
  }

  const res = await fetchFn(process.env.CLICKHOUSE_URL, {
    method: 'POST',
    headers,
    body: sql
  });

  if (!res.ok) {
    const txt = await res.text().catch(() => '<no body>');
    throw new Error(`ClickHouse execution failed ${res.status}: ${txt}`);
  }

  const result = await res.text();
  console.log(`✅ Success: ${result || 'OK'}`);
  return result;
}

async function queryClickHouse(sql) {
  const result = await execClickHouse(`${sql} FORMAT JSONEachRow`);
  return result.trim().split('\\n').filter(line => line).map(line => JSON.parse(line));
}

async function migrateToReplacingMergeTree() {
  console.log('🚀 Migrating alert_model_scores_wide to ReplacingMergeTree');
  console.log('====================================================');
  
  try {
    // Step 1: Check current table structure
    console.log('\\n1️⃣ Checking current table...');
    const tableInfo = await queryClickHouse(`
      SELECT 
        engine,
        engine_full,
        sorting_key,
        partition_key
      FROM system.tables 
      WHERE database = 'soc' AND name = 'alert_model_scores_wide'
    `);

    if (tableInfo.length === 0) {
      console.log('❌ Table alert_model_scores_wide not found!');
      return;
    }

    const info = tableInfo[0];
    console.log(`   Current Engine: ${info.engine}`);
    console.log(`   Engine Full: ${info.engine_full}`);
    console.log(`   Sorting Key: ${info.sorting_key}`);

    if (info.engine === 'ReplacingMergeTree') {
      console.log('✅ Table is already using ReplacingMergeTree!');
      
      // Still check for duplicates
      console.log('\\n🔍 Checking for existing duplicates...');
      const duplicates = await queryClickHouse(`
        SELECT 
          alert_id,
          alpha_id,
          count() as duplicate_count
        FROM soc.alert_model_scores_wide
        GROUP BY alert_id, alpha_id
        HAVING count() > 1
        ORDER BY duplicate_count DESC
        LIMIT 10
      `);

      if (duplicates.length > 0) {
        console.log(`⚠️  Found ${duplicates.length} sets of duplicates. Running OPTIMIZE to clean up...`);
        await execClickHouse('OPTIMIZE TABLE soc.alert_model_scores_wide FINAL');
        console.log('✅ Table optimized - duplicates should be resolved');
      } else {
        console.log('✅ No duplicates found');
      }
      return;
    }

    // Step 2: Check record count
    console.log('\\n2️⃣ Checking record count...');
    const countResult = await queryClickHouse('SELECT count() as total FROM soc.alert_model_scores_wide');
    const totalRecords = countResult[0].total;
    console.log(`   Total records: ${totalRecords}`);

    // Step 3: Create new table with ReplacingMergeTree
    console.log('\\n3️⃣ Creating new table with ReplacingMergeTree...');
    await execClickHouse(`
      CREATE TABLE IF NOT EXISTS soc.alert_model_scores_wide_new
      (
          alert_id String                               COMMENT 'id',
          alpha_id String                               COMMENT 'alpha_id',
          ts DateTime DEFAULT now()                     COMMENT 'ts',

          -- GNN
          gnn_confidence Float32                        COMMENT 'supervisor.metadata.agent_results[? agent="GNN"].confidence',
          gnn_verdict LowCardinality(String)            COMMENT 'supervisor.metadata.agent_results[? agent="GNN"].verdict',
          gnn_meta String DEFAULT ''                     COMMENT 'supervisor.metadata.agent_results[? agent="GNN"]',

          -- Rule-based (from triage response)
          rule_confidence Float32                       COMMENT 'triage.prediction.confidence',
          rule_verdict LowCardinality(String)           COMMENT 'triage.prediction.predicted_verdict',
          rule_meta String DEFAULT ''                    COMMENT 'triage.metadata',

          -- EDR (from supervisor agent_results)
          edr_score Float32                             COMMENT 'supervisor.metadata.agent_results[? agent="EDR"].score',
          edr_verdict LowCardinality(String)            COMMENT 'supervisor.metadata.agent_results[? agent="EDR"].verdict',
          edr_meta String DEFAULT ''                     COMMENT 'supervisor.metadata.agent_results[? agent="EDR"]',

          -- Supervisor (overall analysis)
          supervisor_score Float32                       COMMENT 'supervisor.metadata.supervisor_analysis.consolidated_score',
          supervisor_verdict LowCardinality(String)      COMMENT 'supervisor.metadata.supervisor_analysis.final_decision',
          supervisor_meta String DEFAULT ''               COMMENT 'supervisor.metadata',

          -- Summary
          summary String DEFAULT ''                       COMMENT 'summary'
      )
      ENGINE = ReplacingMergeTree(ts)
      PARTITION BY toYYYYMM(ts)
      ORDER BY (alert_id, alpha_id)
      SETTINGS index_granularity = 8192
    `);

    // Step 4: Copy data with deduplication
    if (totalRecords > 0) {
      console.log('\\n4️⃣ Copying deduplicated data...');
      await execClickHouse(`
        INSERT INTO soc.alert_model_scores_wide_new
        SELECT 
            alert_id,
            alpha_id,
            max(ts) as ts,
            argMax(gnn_confidence, ts) as gnn_confidence,
            argMax(gnn_verdict, ts) as gnn_verdict,
            argMax(gnn_meta, ts) as gnn_meta,
            argMax(rule_confidence, ts) as rule_confidence,
            argMax(rule_verdict, ts) as rule_verdict,
            argMax(rule_meta, ts) as rule_meta,
            argMax(edr_score, ts) as edr_score,
            argMax(edr_verdict, ts) as edr_verdict,
            argMax(edr_meta, ts) as edr_meta,
            argMax(supervisor_score, ts) as supervisor_score,
            argMax(supervisor_verdict, ts) as supervisor_verdict,
            argMax(supervisor_meta, ts) as supervisor_meta,
            argMax(summary, ts) as summary
        FROM soc.alert_model_scores_wide
        GROUP BY alert_id, alpha_id
      `);

      // Verify count
      const newCountResult = await queryClickHouse('SELECT count() as total FROM soc.alert_model_scores_wide_new');
      const newTotalRecords = newCountResult[0].total;
      console.log(`   Deduplicated records: ${newTotalRecords} (was ${totalRecords})`);
    }

    // Step 5: Exchange tables (atomic operation)
    console.log('\\n5️⃣ Exchanging tables (atomic)...');
    await execClickHouse('EXCHANGE TABLES soc.alert_model_scores_wide AND soc.alert_model_scores_wide_new');

    // Step 6: Drop old table
    console.log('\\n6️⃣ Cleaning up...');
    await execClickHouse('DROP TABLE IF EXISTS soc.alert_model_scores_wide_new');

    // Step 7: Verify final state
    console.log('\\n7️⃣ Verifying migration...');
    const finalTableInfo = await queryClickHouse(`
      SELECT 
        engine,
        sorting_key
      FROM system.tables 
      WHERE database = 'soc' AND name = 'alert_model_scores_wide'
    `);

    console.log(`   Final Engine: ${finalTableInfo[0].engine}`);
    console.log(`   Final Sorting Key: ${finalTableInfo[0].sorting_key}`);

    console.log('\\n🎉 Migration completed successfully!');
    console.log('\\n📈 Benefits:');
    console.log('   • Duplicate records will be automatically handled');
    console.log('   • Latest timestamp wins for duplicate (alert_id, alpha_id)');
    console.log('   • Background merges will keep only the most recent version');

  } catch (error) {
    console.error('❌ Migration failed:', error.message);
    console.log('\\n🔧 Manual cleanup may be required:');
    console.log('   DROP TABLE IF EXISTS soc.alert_model_scores_wide_new;');
  }
}

async function main() {
  console.log(`📡 Connecting to: ${process.env.CLICKHOUSE_URL}`);
  await migrateToReplacingMergeTree();
}

if (require.main === module) {
  main().catch(console.error);
}
