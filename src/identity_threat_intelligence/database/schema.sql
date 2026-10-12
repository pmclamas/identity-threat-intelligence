-- Core entity: MITRE ATT&CK techniques
CREATE TABLE IF NOT EXISTS techniques (
    id INTEGER PRIMARY KEY,
    attack_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT,
    tactics TEXT,
    url TEXT,
    is_subtechnique INTEGER NOT NULL DEFAULT 0
        CHECK (is_subtechnique IN (0, 1)),
    source TEXT NOT NULL DEFAULT 'MITRE ATT&CK',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Core entity: Threat actors
CREATE TABLE IF NOT EXISTS threat_actors (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    source TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Core entity: Campaigns
CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    first_seen TEXT,
    last_seen TEXT,
    source TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (
        first_seen IS NULL
        OR last_seen IS NULL
        OR first_seen <= last_seen
    )
);

-- Core entity: Intelligence reports
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    publisher TEXT,
    publication_date TEXT,
    url TEXT NOT NULL UNIQUE,
    source_type TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Core entity: Indicators of Compromise
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (type, value)
);

-- Relationship: Threat actors use techniques
CREATE TABLE IF NOT EXISTS actor_techniques (
    actor_id INTEGER NOT NULL,
    technique_id INTEGER NOT NULL,
    report_id INTEGER,
    relationship_type TEXT NOT NULL DEFAULT 'uses',
    confidence TEXT,
    PRIMARY KEY (actor_id, technique_id, report_id),
    FOREIGN KEY (actor_id)
        REFERENCES threat_actors(id) ON DELETE CASCADE,
    FOREIGN KEY (technique_id)
        REFERENCES techniques(id) ON DELETE CASCADE,
    FOREIGN KEY (report_id)
        REFERENCES reports(id) ON DELETE SET NULL
);

-- Relationship: Campaigns use techniques
CREATE TABLE IF NOT EXISTS campaign_techniques (
    campaign_id INTEGER NOT NULL,
    technique_id INTEGER NOT NULL,
    report_id INTEGER,
    PRIMARY KEY (campaign_id, technique_id, report_id),
    FOREIGN KEY (campaign_id)
        REFERENCES campaigns(id) ON DELETE CASCADE,
    FOREIGN KEY (technique_id)
        REFERENCES techniques(id) ON DELETE CASCADE,
    FOREIGN KEY (report_id)
        REFERENCES reports(id) ON DELETE SET NULL
);

-- Relationship: Threat actors participate in campaigns
CREATE TABLE IF NOT EXISTS actor_campaigns (
    actor_id INTEGER NOT NULL,
    campaign_id INTEGER NOT NULL,
    report_id INTEGER,
    PRIMARY KEY (actor_id, campaign_id, report_id),
    FOREIGN KEY (actor_id)
        REFERENCES threat_actors(id) ON DELETE CASCADE,
    FOREIGN KEY (campaign_id)
        REFERENCES campaigns(id) ON DELETE CASCADE,
    FOREIGN KEY (report_id)
        REFERENCES reports(id) ON DELETE SET NULL
);

-- Relationship: Reports describe campaigns
CREATE TABLE IF NOT EXISTS report_campaigns (
    report_id INTEGER NOT NULL,
    campaign_id INTEGER NOT NULL,
    PRIMARY KEY (report_id, campaign_id),
    FOREIGN KEY (report_id)
        REFERENCES reports(id) ON DELETE CASCADE,
    FOREIGN KEY (campaign_id)
        REFERENCES campaigns(id) ON DELETE CASCADE
);

-- Relationship: Reports contain or reference IOCs
CREATE TABLE IF NOT EXISTS report_iocs (
    report_id INTEGER NOT NULL,
    ioc_id INTEGER NOT NULL,
    PRIMARY KEY (report_id, ioc_id),
    FOREIGN KEY (report_id)
        REFERENCES reports(id) ON DELETE CASCADE,
    FOREIGN KEY (ioc_id)
        REFERENCES iocs(id) ON DELETE CASCADE
);

-- Indexes for common lookups
CREATE INDEX IF NOT EXISTS idx_techniques_attack_id
    ON techniques(attack_id);

CREATE INDEX IF NOT EXISTS idx_actors_name
    ON threat_actors(name);

CREATE INDEX IF NOT EXISTS idx_iocs_type
    ON iocs(type);

CREATE INDEX IF NOT EXISTS idx_reports_publisher
    ON reports(publisher);
