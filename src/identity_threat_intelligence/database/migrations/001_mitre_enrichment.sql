-- Migration 001
-- MITRE ATT&CK threat actor enrichment and relationship persistence.

-- Extend threat actor metadata.

ALTER TABLE threat_actors
ADD COLUMN attack_id TEXT;

ALTER TABLE threat_actors
ADD COLUMN stix_id TEXT;

ALTER TABLE threat_actors
ADD COLUMN aliases TEXT;

-- Ensure official identifiers are unique.

CREATE UNIQUE INDEX IF NOT EXISTS
idx_threat_actors_attack_id
ON threat_actors(attack_id);

CREATE UNIQUE INDEX IF NOT EXISTS
idx_threat_actors_stix_id
ON threat_actors(stix_id);


-- Store individual MITRE ATT&CK STIX relationships.

CREATE TABLE IF NOT EXISTS mitre_actor_technique_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    actor_id INTEGER NOT NULL,
    technique_id INTEGER NOT NULL,

    relationship_stix_id TEXT NOT NULL UNIQUE,

    description TEXT,
    external_references TEXT,

    source TEXT NOT NULL DEFAULT 'MITRE ATT&CK',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (actor_id)
        REFERENCES threat_actors(id)
        ON DELETE CASCADE,

    FOREIGN KEY (technique_id)
        REFERENCES techniques(id)
        ON DELETE CASCADE
);


-- Indexes for analytical queries.

CREATE INDEX IF NOT EXISTS
idx_mitre_relationships_actor
ON mitre_actor_technique_relationships(actor_id);

CREATE INDEX IF NOT EXISTS
idx_mitre_relationships_technique
ON mitre_actor_technique_relationships(technique_id);
