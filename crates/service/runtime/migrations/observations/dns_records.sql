CREATE TABLE records (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, source TEXT NOT NULL,
    application TEXT NOT NULL, search TEXT NOT NULL, failed INTEGER NOT NULL,
    summary TEXT NOT NULL, request BLOB NOT NULL, response BLOB, attempts TEXT
);
CREATE INDEX records_time ON records(time);
CREATE INDEX records_source ON records(source, seq);
CREATE INDEX records_application ON records(application, seq);
CREATE TABLE dns_record_metadata (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT INTO dns_record_metadata VALUES
    ('enabled',1), ('dropped',0), ('evicted',0), ('persisted',0), ('clean',1), ('interrupted',0);
