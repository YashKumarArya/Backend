#!/bin/bash

# Load environment variables
source .env

echo "🔄 Migrating alert_model_scores_wide to ReplacingMergeTree"
echo "========================================================"

# ClickHouse connection details
CLICKHOUSE_URL="${CLICKHOUSE_URL}"
CLICKHOUSE_USER="${CLICKHOUSE_USER}"
CLICKHOUSE_PASSWORD="${CLICKHOUSE_PASSWORD}"

# Function to execute ClickHouse SQL
execute_sql() {
    local sql="$1"
    local description="$2"
    
    echo "🔄 $description..."
    
    local response=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
        -X POST \
        -u "${CLICKHOUSE_USER}:${CLICKHOUSE_PASSWORD}" \
        -H "Content-Type: text/plain" \
        -d "$sql" \
        "$CLICKHOUSE_URL")
    
    local http_code=$(echo "$response" | grep "HTTP_CODE:" | cut -d: -f2)
    local body=$(echo "$response" | sed '/HTTP_CODE:/d')
    
    if [ "$http_code" -eq 200 ]; then
        echo "✅ $description completed"
        if [ -n "$body" ]; then
            echo "   Result: $body"
        fi
        return 0
    else
        echo "❌ $description failed (HTTP $http_code)"
        echo "   Error: $body"
        return 1
    fi
}

# Step 1: Check current table engine
echo "1️⃣ Checking current table engine..."
current_engine=$(curl -s -u "${CLICKHOUSE_USER}:${CLICKHOUSE_PASSWORD}" \
    -X POST \
    -H "Content-Type: text/plain" \
    -d "SELECT engine FROM system.tables WHERE database = 'soc' AND name = 'alert_model_scores_wide'" \
    "$CLICKHOUSE_URL")

echo "   Current engine: $current_engine"

if [ "$current_engine" = "ReplacingMergeTree" ]; then
    echo "✅ Table is already using ReplacingMergeTree!"
    echo "🔄 Running OPTIMIZE to clean up any existing duplicates..."
    execute_sql "OPTIMIZE TABLE soc.alert_model_scores_wide FINAL" "Optimize table"
    echo "🎉 Migration already complete!"
    exit 0
fi

# Step 2: Create new table with ReplacingMergeTree
execute_sql "
CREATE TABLE soc.alert_model_scores_wide_new
(
    alert_id String                               COMMENT 'id',
    alpha_id String                               COMMENT 'alpha_id',
    ts DateTime DEFAULT now()                     COMMENT 'ts',

    -- GNN
    gnn_confidence Float32                        COMMENT 'supervisor.metadata.agent_results[? agent=\"GNN\"].confidence',
    gnn_verdict LowCardinality(String)            COMMENT 'supervisor.metadata.agent_results[? agent=\"GNN\"].verdict',
    gnn_meta String DEFAULT ''                     COMMENT 'supervisor.metadata.agent_results[? agent=\"GNN\"]',

    -- Rule-based (from triage response)
    rule_confidence Float32                       COMMENT 'triage.prediction.confidence',
    rule_verdict LowCardinality(String)           COMMENT 'triage.prediction.predicted_verdict',
    rule_meta String DEFAULT ''                    COMMENT 'triage.metadata',

    -- EDR (from supervisor agent_results)
    edr_score Float32                             COMMENT 'supervisor.metadata.agent_results[? agent=\"EDR\"].score',
    edr_verdict LowCardinality(String)            COMMENT 'supervisor.metadata.agent_results[? agent=\"EDR\"].verdict',
    edr_meta String DEFAULT ''                     COMMENT 'supervisor.metadata.agent_results[? agent=\"EDR\"]',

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
" "Create new ReplacingMergeTree table" || exit 1

# Step 3: Copy data (automatically deduplicated by ReplacingMergeTree)
execute_sql "
INSERT INTO soc.alert_model_scores_wide_new 
SELECT * FROM soc.alert_model_scores_wide
" "Copy data to new table" || exit 1

# Step 4: Sequential rename (for replicated databases)
execute_sql "
RENAME TABLE soc.alert_model_scores_wide TO soc.alert_model_scores_wide_old
" "Rename original table to backup" || exit 1

execute_sql "
RENAME TABLE soc.alert_model_scores_wide_new TO soc.alert_model_scores_wide
" "Rename new table to active" || exit 1

# Step 5: Verify the new table
new_engine=$(curl -s -u "${CLICKHOUSE_USER}:${CLICKHOUSE_PASSWORD}" \
    -X POST \
    -H "Content-Type: text/plain" \
    -d "SELECT engine FROM system.tables WHERE database = 'soc' AND name = 'alert_model_scores_wide'" \
    "$CLICKHOUSE_URL")

echo "5️⃣ Verifying migration..."
echo "   New engine: $new_engine"

if [ "$new_engine" = "ReplacingMergeTree" ]; then
    echo "🎉 SUCCESS! Migration completed successfully!"
    echo ""
    echo "✅ Benefits now active:"
    echo "   • Automatic deduplication on (alert_id, alpha_id)"
    echo "   • Latest timestamp (ts) wins for duplicates"
    echo "   • No more multiple records for same alert"
    echo "   • Background merges handle deduplication automatically"
    echo ""
    echo "🗑️  To clean up the old table when you're confident everything works:"
    echo "   DROP TABLE soc.alert_model_scores_wide_old"
    echo ""
    echo "🔄 Running initial optimization to ensure clean state..."
    execute_sql "OPTIMIZE TABLE soc.alert_model_scores_wide FINAL" "Initial optimization"
else
    echo "❌ Migration verification failed!"
    echo "   The table engine is still: $new_engine"
    exit 1
fi
