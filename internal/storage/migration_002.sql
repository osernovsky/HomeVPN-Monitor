CREATE TABLE subscription_imports (
    subscription_name TEXT PRIMARY KEY,
    finished_ns INTEGER NOT NULL,
    successful_ns INTEGER,
    category TEXT NOT NULL,
    counts TEXT NOT NULL
) STRICT;

PRAGMA user_version = 2;
