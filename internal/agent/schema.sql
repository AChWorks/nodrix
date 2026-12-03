CREATE TABLE IF NOT EXISTS identity (
 singleton integer PRIMARY KEY CHECK(singleton=1), node text NOT NULL, epoch text NOT NULL
);
CREATE TABLE IF NOT EXISTS resources (
 key text PRIMARY KEY, fence integer NOT NULL DEFAULT 0 CHECK(fence>=0),
 local_authority integer NOT NULL DEFAULT 0, managed integer NOT NULL DEFAULT 0,
 spec blob, pending text
);
-- Keyset monitoring must not scan retired resource tombstones.
CREATE INDEX IF NOT EXISTS resources_managed_keys ON resources(key) WHERE managed=1;
-- id is the internal source-qualified key; command and receipt retain wire IDs.
CREATE TABLE IF NOT EXISTS operations (
 seq integer PRIMARY KEY AUTOINCREMENT, id text NOT NULL UNIQUE,
 source text NOT NULL CHECK(source IN ('local','remote')), fingerprint text NOT NULL,
 command blob NOT NULL, state text NOT NULL CHECK(state IN ('pending','verified','rejected','uncertain')),
 receipt blob, sent integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS operations_outbox ON operations(seq) WHERE sent=0 AND receipt IS NOT NULL;
CREATE TABLE IF NOT EXISTS claims (
 key text PRIMARY KEY, resource text NOT NULL REFERENCES resources(key)
);


-- Monitoring configuration uses the existing resources, authority fences
-- and operation receipts. This metadata identifies the last committed
-- configuration revision and the exact local file definition adopted.
CREATE TABLE IF NOT EXISTS probe_config_state (
 resource text PRIMARY KEY REFERENCES resources(key),
 revision text NOT NULL,
 adopted_local text NOT NULL DEFAULT ''
);
