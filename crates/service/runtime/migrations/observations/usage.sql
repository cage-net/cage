CREATE TABLE IF NOT EXISTS usage_totals (
    id INTEGER PRIMARY KEY,
    dataset INTEGER NOT NULL,
    application TEXT NOT NULL,
    route TEXT NOT NULL,
    name TEXT NOT NULL,
    identifier TEXT NOT NULL,
    connections INTEGER NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL,
    connected INTEGER NOT NULL DEFAULT 0, connect_failed INTEGER NOT NULL DEFAULT 0,
    cancelled INTEGER NOT NULL DEFAULT 0, transfer_errors INTEGER NOT NULL DEFAULT 0,
    UNIQUE(dataset, application, route)
);
CREATE TABLE IF NOT EXISTS usage_buckets (
    subject INTEGER NOT NULL REFERENCES usage_totals(id) ON DELETE CASCADE,
    time INTEGER NOT NULL,
    connections INTEGER NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL,
    connected INTEGER NOT NULL DEFAULT 0, connect_failed INTEGER NOT NULL DEFAULT 0,
    cancelled INTEGER NOT NULL DEFAULT 0, transfer_errors INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(subject, time)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS usage_metadata (
    dataset INTEGER NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL,
    PRIMARY KEY(dataset,name)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS usage_commits (
    dataset INTEGER NOT NULL, instance TEXT NOT NULL, sequence INTEGER NOT NULL,
    PRIMARY KEY(dataset,instance)
) WITHOUT ROWID;
