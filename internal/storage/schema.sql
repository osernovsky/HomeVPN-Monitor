CREATE TABLE subscriptions (
    name TEXT PRIMARY KEY,
    source_url TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0)
) STRICT;

CREATE TABLE nodes (
    subscription_name TEXT NOT NULL REFERENCES subscriptions(name),
    config_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    uri TEXT NOT NULL,
    transport TEXT NOT NULL,
    security TEXT NOT NULL,
    parser_supported INTEGER NOT NULL CHECK (parser_supported IN (0, 1)),
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    PRIMARY KEY (subscription_name, config_id)
) STRICT;

-- A series belongs to exactly one subscription, VLESS identity and HTTPS target.
CREATE TABLE check_series (
    id INTEGER PRIMARY KEY,
    subscription_name TEXT NOT NULL,
    config_id TEXT NOT NULL,
    https_target TEXT NOT NULL,
    total INTEGER NOT NULL,
    successes INTEGER NOT NULL CHECK (successes >= 0),
    failures INTEGER NOT NULL CHECK (failures >= 0),
    successful_latency_ns INTEGER NOT NULL CHECK (successful_latency_ns >= 0),
    last_at_ns INTEGER NOT NULL,
    last_outcome TEXT NOT NULL,
    last_latency_ns INTEGER,
    last_error_category TEXT NOT NULL,
    CHECK (total >= successes + failures),
    UNIQUE (subscription_name, config_id, https_target),
    FOREIGN KEY (subscription_name, config_id) REFERENCES nodes(subscription_name, config_id)
) STRICT;

CREATE TABLE measurements (
    id INTEGER PRIMARY KEY,
    series_id INTEGER NOT NULL REFERENCES check_series(id),
    checked_at_ns INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'unsupported', 'skipped', 'cancelled', 'infrastructure')),
    latency_ns INTEGER,
    error_category TEXT NOT NULL,
    CHECK ((outcome = 'success' AND latency_ns IS NOT NULL AND latency_ns >= 0 AND error_category = '')
        OR (outcome <> 'success' AND latency_ns IS NULL AND error_category <> ''))
) STRICT;

CREATE INDEX measurements_series_time ON measurements (series_id, checked_at_ns);
CREATE INDEX measurements_retention ON measurements (checked_at_ns);

PRAGMA application_id = 0x4856504d;
PRAGMA user_version = 1;
