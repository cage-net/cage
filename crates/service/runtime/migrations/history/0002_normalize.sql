-- Split summary fields into dedicated columns; store instances, runtime profiles, node identities, and applications once and reference them by ID.
-- Dictionary JSON formatting must match the writer's serialization output.
DROP INDEX connections_started;
DROP INDEX connections_application;
DROP INDEX connections_proxy;
DROP INDEX connections_status;
DROP INDEX connections_details;
DROP INDEX connections_updated;
ALTER TABLE connections RENAME TO legacy;

CREATE TABLE instances (id INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE);
CREATE TABLE profiles (id INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE);
CREATE TABLE identities (id INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE,
  proxy TEXT NOT NULL, revision TEXT NOT NULL);
CREATE TABLE applications (id INTEGER PRIMARY KEY, name TEXT NOT NULL, identifier TEXT NOT NULL,
  path TEXT NOT NULL, key TEXT NOT NULL, UNIQUE(name,identifier,path));
CREATE TABLE connections (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, instance INTEGER NOT NULL, id TEXT NOT NULL,
  started INTEGER NOT NULL, updated INTEGER NOT NULL, status TEXT NOT NULL, failed INTEGER NOT NULL,
  route TEXT NOT NULL, transport TEXT NOT NULL, host TEXT NOT NULL, domain TEXT, query_domain TEXT,
  application INTEGER NOT NULL, identity INTEGER, profile INTEGER NOT NULL,
  extra TEXT NOT NULL, detail TEXT, UNIQUE(instance,id));
CREATE INDEX connections_started ON connections(started);
CREATE INDEX connections_application ON connections(application,seq);
CREATE INDEX connections_identity ON connections(identity,seq);
CREATE INDEX connections_status ON connections(status,seq);
CREATE INDEX connections_details ON connections(updated) WHERE detail IS NOT NULL;

CREATE TEMP TABLE source AS SELECT seq, instance, id, started, updated, status, failed, detail, summary,
  json_object('runtimeName', coalesce(summary->>'$.runtimeName',''),
    'capabilities', coalesce(summary->'$.capabilities', json('{"canClose":false,"traffic":false,"lifecycle":false}')),
    'backend', coalesce(summary->>'$.backend','unknown')) AS profile,
  summary->'$.quality' AS quality
  FROM legacy;
INSERT OR IGNORE INTO instances(value) SELECT instance FROM source;
INSERT OR IGNORE INTO profiles(value) SELECT profile FROM source;
INSERT OR IGNORE INTO identities(value,proxy,revision)
  SELECT quality, quality->>'$.id', quality->>'$.revision' FROM source WHERE quality IS NOT NULL;
INSERT OR IGNORE INTO applications(name,identifier,path,key)
  SELECT summary->>'$.appName', summary->>'$.appIdentifier', summary->>'$.appPath',
    CASE WHEN summary->>'$.appIdentifier'<>'' THEN summary->>'$.appIdentifier'
      WHEN summary->>'$.appPath'<>'' THEN summary->>'$.appPath' ELSE summary->>'$.appName' END
  FROM source;
INSERT INTO connections
  SELECT s.seq, i.id, s.id, s.started, s.updated, s.status, s.failed,
    s.summary->>'$.route', s.summary->>'$.transport', s.summary->>'$.targetHost',
    s.summary->>'$.domain', s.summary->>'$.queryDomain', a.id, q.id, p.id,
    json_remove(s.summary, '$.instanceId', '$.id', '$.transport', '$.startTime', '$.route', '$.status',
      '$.targetHost', '$.domain', '$.queryDomain', '$.appName', '$.appIdentifier', '$.appPath',
      '$.quality', '$.runtimeName', '$.capabilities', '$.backend'),
    s.detail
  FROM source s
  JOIN instances i ON i.value=s.instance
  JOIN profiles p ON p.value=s.profile
  JOIN applications a ON a.name=s.summary->>'$.appName' AND a.identifier=s.summary->>'$.appIdentifier'
    AND a.path=s.summary->>'$.appPath'
  LEFT JOIN identities q ON q.value=s.quality
  ORDER BY s.seq;
DROP TABLE source;
DROP TABLE legacy;
