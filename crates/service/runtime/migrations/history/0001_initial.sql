CREATE TABLE IF NOT EXISTS connections (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, instance TEXT NOT NULL, id TEXT NOT NULL,
  started INTEGER NOT NULL, status TEXT NOT NULL, failed INTEGER NOT NULL, application TEXT NOT NULL, app_search TEXT NOT NULL,
  proxy TEXT NOT NULL, revision TEXT NOT NULL, transport TEXT NOT NULL, route TEXT NOT NULL,
  target TEXT NOT NULL, summary TEXT NOT NULL, detail TEXT, updated INTEGER NOT NULL,
  UNIQUE(instance,id));
CREATE INDEX IF NOT EXISTS connections_started ON connections(started);
CREATE INDEX IF NOT EXISTS connections_application ON connections(application,seq);
CREATE INDEX IF NOT EXISTS connections_proxy ON connections(proxy,seq);
CREATE INDEX IF NOT EXISTS connections_status ON connections(status,seq);
CREATE INDEX IF NOT EXISTS connections_details ON connections(updated) WHERE detail IS NOT NULL;
CREATE INDEX IF NOT EXISTS connections_updated ON connections(updated);
CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT OR IGNORE INTO metadata VALUES ('enabled',1),('dropped',0),('evicted',0),('persisted',0),('clean',1),('interrupted',0);
