# Polyglot storage design

THREVIA stores four different shapes of data. Using one engine for all of them
would force every access pattern through the wrong data model, so the storage
layer (`storage/abstraction.py`) exposes four narrow interfaces and picks a
backend per interface:

| Data | Shape / access pattern | Store | Fallback |
| --- | --- | --- | --- |
| Latest risk scores, blacklist hits, per-host counters | key → small JSON, read on every dashboard poll | **Redis** (key-value) | `artifacts/storage/cache.json` |
| Event time series | append-only, always read one host for one day in time order | **Cassandra** (wide column) | one JSONL file per (host, day) |
| Alerts, risk explanations, incident reports | document with nested arrays, queried by host/time | **MongoDB** (document) | `artifacts/storage/documents/*.json` |
| Host↔host communication graph | whole-graph algorithms (Louvain, PageRank) | **NetworkX** in-process | same |

The dashboard's `/api/storage` endpoint reports which backend is actually
live. A missing Docker stack never breaks the app: every interface degrades to
its fallback and says so. This is the "shared-nothing" property in practice —
each store owns its data and can be scaled or replaced independently.

## Cassandra: `events_by_host_day`

```sql
CREATE KEYSPACE threvia
  WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1};

CREATE TABLE threvia.events_by_host_day (
  host text,
  day  text,
  ts   timestamp,
  event text,
  PRIMARY KEY ((host, day), ts)
) WITH CLUSTERING ORDER BY (ts DESC);
```

Why this partition key:

* The access pattern is "show me host X's events for day D, newest first".
  `(host, day)` bounds every query to a single partition, so it never becomes
  a multi-node scatter/gather.
* `ts` as the clustering column stores rows in time order inside the
  partition; `LIMIT n` returns the newest events without a sort.
* A single day keeps partitions bounded (CICIDS working hours ≈ tens of
  thousands of flows per host-day, well under Cassandra's ~100 MB guidance).
  Partitioning by host alone would create ever-growing partitions; partitioning
  by day alone would scatter one host across the cluster.
* `event` is a JSON string: the flow schema is heterogeneous (protocol-specific
  fields arrive over time) and Cassandra is not being used for ad-hoc column
  queries here.
* Replication factor 1 is correct for the single-machine lab setup; the design
  scales by increasing RF and adding nodes without changing the key.

Backfill with `python -m storage.backfill_timeline` (defaults to the 50 most
active hosts; `--hosts 0` writes every host).

## Redis: key-value cache

Keys are namespaced (`risk:radar:5`, `host:last:<ip>`) and values are JSON.
The dashboard's radar is cached for 30 seconds, which turns a burst of browser
polls into one artifact read. The fallback keeps the same JSON structure in a
file and honors the same TTL, so behavior is identical without Redis.

## MongoDB: documents

Collections: `risk_scores` (top-k per window), `alerts`, `incident_reports`.
Risk explanations are nested arrays (top features), which is why a document
store is a better fit than a fixed relational table.

`risk/train.py` replaces the `risk_scores` collection with the freshly
computed top-k rows; if MongoDB is down it writes the same documents to
`artifacts/risk/risk_scores_mongo_fallback.json` and records that in
`artifacts/risk/metrics.json` under `storage`.

## Graph

The project's graph stack is NetworkX (`graph/graph_analytics.py`); there is no
Neo4j dependency and no Neo4j container in `docker-compose.yml`. The
`GraphStore` interface marks the boundary so a future Neo4j implementation
only needs to implement `snapshot()`.

## Running it

```bash
docker compose up -d            # mongodb + redis + cassandra
python -m storage.backfill_timeline
curl http://localhost:5001/api/storage
```

Expected `mode: polyglot` when all three are healthy. On a machine without
Docker it reports `mode: fallback` and each service carries a reason string.
