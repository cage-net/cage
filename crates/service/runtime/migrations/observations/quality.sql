CREATE TABLE proxy_series(id INTEGER PRIMARY KEY, series TEXT NOT NULL UNIQUE);
CREATE TABLE proxy_identities(id INTEGER PRIMARY KEY, identity TEXT NOT NULL UNIQUE);
CREATE TABLE proxy_buckets (
    resolution INTEGER NOT NULL, time INTEGER NOT NULL, series INTEGER NOT NULL REFERENCES proxy_series(id),
    identity INTEGER NOT NULL REFERENCES proxy_identities(id), stats TEXT NOT NULL,
    PRIMARY KEY(resolution,time,series)
);
CREATE TABLE proxy_totals (
    series INTEGER PRIMARY KEY REFERENCES proxy_series(id),
    identity INTEGER NOT NULL REFERENCES proxy_identities(id),
    stats TEXT NOT NULL
);
CREATE TABLE bandwidth_estimates (identity TEXT PRIMARY KEY, state TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE proxy_failures (id INTEGER PRIMARY KEY, time INTEGER NOT NULL, detail TEXT NOT NULL);
CREATE TABLE proxy_commits (instance TEXT PRIMARY KEY, sequence INTEGER NOT NULL, time INTEGER NOT NULL);
CREATE TABLE proxy_metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL);
