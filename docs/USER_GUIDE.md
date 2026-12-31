# User Guide

## Postgres

The schema uses three PostgreSQL extensions, `citext`, `pg_trgm` and
`btree_gin`. Creating them needs elevated privileges, so either open the
database once as a superuser, or prepare it as below and connect as an ordinary
user, which is the better practice. The image this repository's `Dockerfile`
builds is prepared this way already.

As a superuser, create the database and the user:

```sql
CREATE DATABASE assetdb;
-- times are stored in UTC
ALTER DATABASE assetdb SET timezone TO 'UTC';
CREATE USER your_username WITH PASSWORD 'your_password';
```

Reconnect to the `assetdb` database, still as a superuser, and run:

```sql
CREATE EXTENSION IF NOT EXISTS citext    WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS pg_trgm   WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS btree_gin WITH SCHEMA public;

-- from PostgreSQL 15 on, only superusers may use the public schema by default
GRANT USAGE, CREATE ON SCHEMA public TO your_username;
GRANT ALL ON ALL TABLES IN SCHEMA public TO your_username;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO your_username;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO your_username;
```

Then open it with `assetdb.New("postgres", dsn)`, which creates the tables:

```text
postgres://your_username:your_password@localhost:5432/assetdb
```

If you would like to keep the schema modifications separate from the collection user,
you can create a separate user for this purpose.

## Collection runs

Any tool that collects into the database, not only Amass, can record each
run: what it was asked to collect, when it started and ended, and how it
ended. Readers use runs to tell "not seen by a run that looked" apart from
"not looked for": an asset in a finished run's scope that was last seen
before the run started was not found by that run.

A run's scope is a list of Open Asset Model targets, each an asset type and
the asset's key (`{"type": "FQDN", "key": "example.com"}`,
`{"type": "Netblock", "key": "192.0.2.0/24"}`). Its status is `running`,
`finished` (all its work done), `stopped` (ended early) or `failed`. Only
finished runs should be read as complete. Times are UTC.

From Go, with any of the PostgreSQL, SQLite or Neo4j repositories:

```go
runs, ok := repo.(repository.RunRecorder)
if ok {
	run, err := runs.StartRun(ctx, &types.CollectionRun{
		Tool:        "my-scanner",
		ToolVersion: "1.2.0",
		StartedAt:   time.Now().UTC(),
		Scope:       []types.RunTarget{{Type: oam.FQDN, Key: "example.com"}},
		Metadata:    map[string]any{"mode": "passive"},
	})
	// ... collect ...
	_, err = runs.FinishRun(ctx, run.ID, types.RunFinished, time.Time{})
}
```

Tools in other languages can write the `collection_run` table directly
(PostgreSQL and SQLite) once the migrations have run: `run_id` is any unique
text (a UUID), `scope` and `metadata` are JSON, and SQLite stores times as
`YYYY-MM-DD HH:MM:SS.SSS` text in UTC. On Neo4j a run is a `CollectionRun`
node with the same properties and `scope` and `metadata` as JSON strings.

## Names of organizations

An `org_name` or `legal_name` Identifier is one Identifier in any case. Its
unique ID is stored in small letters, and its ID keeps the name as it was
written: "Acme Corp" is kept over "ACME CORP" and "acme corp". Writes and
`FindEntitiesByContent` accept a name in any case. Names stored before, or by
another tool, get this unique ID when the database is opened, and those that
differ only in case become one, with the relations, sources and other tags of
each. Every other type of Identifier keeps its case.

## Address ranges

`repository.IPRangeReader` finds the stored addresses inside a range
(`FindAddressesInRange`, up to 1,000 at a time, reporting when there are
more) and the stored netblocks that contain an address, most specific first
(`FindNetblocksContaining`). PostgreSQL uses GiST indexes on the `inet` and
`cidr` columns; SQLite and Neo4j keep fixed-width range keys beside each
address and netblock, filled in when the database is opened, so existing
data needs no manual step.
