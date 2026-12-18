CREATE TABLE check_settings (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
CREATE TABLE check_samples (
    id INTEGER PRIMARY KEY, time INTEGER NOT NULL,
    path TEXT NOT NULL, revision TEXT NOT NULL, core TEXT NOT NULL,
    target TEXT NOT NULL, latency INTEGER, value TEXT NOT NULL
);
CREATE INDEX sample_time ON check_samples(time);
CREATE INDEX sample_series ON check_samples(path, revision, core, target, time DESC, id DESC);
