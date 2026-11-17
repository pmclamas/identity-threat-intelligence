
-- Migration 002
-- Persist metadata for successfully committed MITRE ATT&CK ingestions.
--
-- An ingestion_runs row must be inserted in the same transaction
-- as the corresponding successful data refresh.
-- Failed or rolled-back ingestions must not create a history entry.

CREATE TABLE IF NOT EXISTS ingestion_runs (
    id INTEGER PRIMARY KEY,

    completed_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    source_name TEXT NOT NULL,

    source_sha256 TEXT NOT NULL
        CHECK (length(source_sha256) = 64),

    taxonomy_sha256 TEXT NOT NULL,

    code_revision TEXT,

    code_working_tree_dirty INTEGER
        CHECK (
            code_working_tree_dirty IS NULL
            OR code_working_tree_dirty IN (0, 1)
        ),

    technique_count INTEGER NOT NULL
        CHECK (technique_count >= 0),

    actor_count INTEGER NOT NULL
        CHECK (actor_count >= 0),

    relationship_count INTEGER NOT NULL
        CHECK (relationship_count >= 0)
);

CREATE INDEX IF NOT EXISTS
    idx_ingestion_runs_completed_at
ON ingestion_runs(completed_at);