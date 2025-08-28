CREATE TABLE IF NOT EXISTS soc.edr_alerts_ocsf
(
    -- Add column modification to existing table structure
    file_reputation_score String DEFAULT '' COMMENT 'File reputation score from threat intel'
);

-- Apply the alter
ALTER TABLE soc.edr_alerts_ocsf MODIFY COLUMN file_reputation_score String DEFAULT '';
