-- Migration script to convert alert_model_scores_wide to ReplacingMergeTree
-- This fixes the issue of multiple records for the same alert

-- Step 1: Create new table with ReplacingMergeTree engine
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
SETTINGS index_granularity = 8192;

-- Step 2: Copy deduplicated data from old table to new table
-- This will automatically deduplicate based on ORDER BY (alert_id, alpha_id) and keep the latest ts
INSERT INTO soc.alert_model_scores_wide_new
SELECT 
    alert_id,
    alpha_id,
    argMax(ts, ts) as ts,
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
GROUP BY alert_id, alpha_id;

-- Step 3: Drop old table and rename new table
-- CAUTION: This will cause downtime. Do this during maintenance window.
-- DROP TABLE IF EXISTS soc.alert_model_scores_wide;
-- RENAME TABLE soc.alert_model_scores_wide_new TO soc.alert_model_scores_wide;

-- Alternative: For zero-downtime migration, use EXCHANGE TABLES
-- EXCHANGE TABLES soc.alert_model_scores_wide AND soc.alert_model_scores_wide_new;
-- DROP TABLE IF EXISTS soc.alert_model_scores_wide_new;
