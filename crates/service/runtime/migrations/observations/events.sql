CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time INTEGER NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL,
    instance TEXT NOT NULL, sequence INTEGER NOT NULL, value TEXT NOT NULL,
    UNIQUE(instance, sequence)
);
CREATE INDEX event_time ON events(time);
CREATE INDEX event_filter ON events(kind, source, time);
CREATE TABLE event_metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL);
