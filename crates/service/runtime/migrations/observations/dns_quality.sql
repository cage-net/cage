CREATE TABLE dns_series (
    id INTEGER PRIMARY KEY, identity TEXT NOT NULL UNIQUE,
    resolver TEXT NOT NULL, revision TEXT NOT NULL, network TEXT NOT NULL
);
CREATE INDEX dns_series_lookup ON dns_series(resolver,revision,network);
CREATE TABLE dns_buckets (
    resolution INTEGER NOT NULL, time INTEGER NOT NULL, series INTEGER NOT NULL REFERENCES dns_series(id),
    stats TEXT NOT NULL, PRIMARY KEY(resolution,time,series)
);
CREATE TABLE dns_quality_metadata(name TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE dns_quality_commits(instance TEXT PRIMARY KEY,sequence INTEGER NOT NULL);
