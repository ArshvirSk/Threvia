"""Thin storage abstraction: Redis (cache), Cassandra (timeline), MongoDB (documents).

Design rule: the application must work with NO external services. Each backend
is probed once; when it is unreachable the layer downgrades to a local
file/in-memory implementation and reports that in ``status()``. The dashboard
never breaks just because Docker is not running.

Schemas and the reasoning behind each data model are in docs/storage.md.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from collections import defaultdict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORAGE_DIR = os.path.join(BASE_DIR, "artifacts", "storage")
MONGO_URI = os.environ.get("THREVIA_MONGO_URI", "mongodb://localhost:27017/")
REDIS_HOST = os.environ.get("THREVIA_REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("THREVIA_REDIS_PORT", "6379"))
CASSANDRA_HOSTS = os.environ.get("THREVIA_CASSANDRA_HOSTS", "127.0.0.1").split(",")
CASSANDRA_KEYSPACE = os.environ.get("THREVIA_CASSANDRA_KEYSPACE", "threvia")


def _atomic_write(path: str, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


class Cache:
    """Key-value cache. Redis when reachable, JSON-file fallback otherwise."""

    def __init__(self):
        self.backend = "file-fallback"
        self.reason = None
        self._client = None
        try:
            import redis

            client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT,
                                 socket_connect_timeout=1, socket_timeout=1,
                                 decode_responses=True)
            client.ping()
            self._client = client
            self.backend = "redis"
        except Exception as exc:
            self.reason = f"{type(exc).__name__}: {exc}"
        self._path = os.path.join(STORAGE_DIR, "cache.json")
        self._memory = None

    def _load(self):
        if self._memory is None:
            self._memory = _read_json(self._path, {})
        return self._memory

    def get(self, key):
        if self._client is not None:
            raw = self._client.get(key)
            return json.loads(raw) if raw else None
        entry = self._load().get(key)
        if not entry:
            return None
        if entry.get("expires_at") and entry["expires_at"] < time.time():
            return None
        return entry.get("value")

    def set(self, key, value, ttl_seconds: int = 60):
        if self._client is not None:
            self._client.set(key, json.dumps(value, default=str), ex=ttl_seconds)
            return
        data = self._load()
        data[key] = {"value": value, "expires_at": time.time() + ttl_seconds}
        _atomic_write(self._path, data)

    def delete(self, key):
        if self._client is not None:
            self._client.delete(key)
            return
        data = self._load()
        data.pop(key, None)
        _atomic_write(self._path, data)

    def status(self):
        return {"backend": self.backend, "reason": self.reason}


class DocumentStore:
    """MongoDB document store; JSON files under artifacts/storage/documents."""

    def __init__(self):
        self.backend = "file-fallback"
        self.reason = None
        self._db = None
        try:
            from pymongo import MongoClient

            client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=1500)
            client.server_info()
            self._db = client["threvia"]
            self.backend = "mongo"
        except Exception as exc:
            self.reason = f"{type(exc).__name__}: {exc}"

    def replace_many(self, collection: str, documents: list[dict]):
        if self._db is not None:
            target = self._db[collection]
            target.delete_many({})
            if documents:
                target.insert_many(documents)
            return "mongo"
        _atomic_write(os.path.join(STORAGE_DIR, "documents", f"{collection}.json"), {
            "generated_at": time.time(),
            "collection": collection,
            "documents": documents,
        })
        return "file-fallback"

    def insert_one(self, collection: str, document: dict):
        if self._db is not None:
            self._db[collection].insert_one(document)
            return "mongo"
        path = os.path.join(STORAGE_DIR, "documents", f"{collection}.json")
        existing = _read_json(path, {"documents": []})
        existing.setdefault("documents", []).append(document)
        _atomic_write(path, existing)
        return "file-fallback"

    def find(self, collection: str, query: dict | None = None, limit: int = 100):
        if self._db is not None:
            return list(self._db[collection].find(query or {}, {"_id": False}).limit(limit))
        existing = _read_json(os.path.join(STORAGE_DIR, "documents", f"{collection}.json"),
                              {"documents": []})
        rows = existing.get("documents", [])
        if query:
            rows = [row for row in rows if all(row.get(k) == v for k, v in query.items())]
        return rows[:limit]

    def status(self):
        return {"backend": self.backend, "reason": self.reason}


class TimelineStore:
    """Cassandra column family keyed by (host, day), clustered by timestamp.

    Schema:
        PRIMARY KEY ((host, day), ts) WITH CLUSTERING ORDER BY (ts DESC)

    The fallback writes one JSONL file per (host, day) under
    artifacts/storage/timeline, which has the same access pattern.
    """

    def __init__(self):
        self.backend = "file-fallback"
        self.reason = None
        self._session = None
        try:
            from cassandra.cluster import Cluster

            cluster = Cluster(CASSANDRA_HOSTS, connect_timeout=2)
            session = cluster.connect()
            session.execute(
                f"CREATE KEYSPACE IF NOT EXISTS {CASSANDRA_KEYSPACE} "
                "WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}"
            )
            session.set_keyspace(CASSANDRA_KEYSPACE)
            session.execute(
                "CREATE TABLE IF NOT EXISTS events_by_host_day ("
                "host text, day text, ts timestamp, event text, "
                "PRIMARY KEY ((host, day), ts)"
                ") WITH CLUSTERING ORDER BY (ts DESC)"
            )
            self._cluster = cluster
            self._session = session
            self.backend = "cassandra"
        except Exception as exc:
            self.reason = f"{type(exc).__name__}: {exc}"

    def append_event(self, host: str, day: str, timestamp: str, event: dict):
        payload = json.dumps(event, default=str)
        if self._session is not None:
            from datetime import datetime

            try:
                ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except (TypeError, ValueError):
                ts = datetime.utcnow()
            self._session.execute(
                "INSERT INTO events_by_host_day (host, day, ts, event) VALUES (%s, %s, %s, %s)",
                (host, day, ts, payload),
            )
            return "cassandra"
        path = os.path.join(STORAGE_DIR, "timeline", host.replace("/", "_"), f"{day}.jsonl")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": timestamp, "event": event}, default=str) + "\n")
        return "file-fallback"

    def get_events(self, host: str, day: str, limit: int = 100) -> list[dict]:
        if self._session is not None:
            rows = self._session.execute(
                "SELECT ts, event FROM events_by_host_day WHERE host=%s AND day=%s LIMIT %s",
                (host, day, limit),
            )
            return [{"ts": row.ts.isoformat(), "event": json.loads(row.event)} for row in rows]
        path = os.path.join(STORAGE_DIR, "timeline", host.replace("/", "_"), f"{day}.jsonl")
        rows = []
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return rows[-limit:][::-1]

    def status(self):
        return {"backend": self.backend, "reason": self.reason}


class GraphStore:
    """Graph stays in NetworkX: Neo4j is not part of this project's stack.

    The abstraction keeps the call site independent, so swapping in Neo4j later
    only changes this class.
    """

    backend = "networkx"
    reason = "Neo4j is not in the project stack; in-process NetworkX graph is used"

    def snapshot(self):
        from graph.graph_analytics import get_graph_data_for_ui

        return get_graph_data_for_ui()

    def status(self):
        return {"backend": self.backend, "reason": self.reason}


_cache_store = None
_document_store = None
_timeline_store = None
_graph_store = None


def get_cache() -> Cache:
    global _cache_store
    if _cache_store is None:
        _cache_store = Cache()
    return _cache_store


def get_document_store() -> DocumentStore:
    global _document_store
    if _document_store is None:
        _document_store = DocumentStore()
    return _document_store


def get_timeline_store() -> TimelineStore:
    global _timeline_store
    if _timeline_store is None:
        _timeline_store = TimelineStore()
    return _timeline_store


def get_graph_store() -> GraphStore:
    global _graph_store
    if _graph_store is None:
        _graph_store = GraphStore()
    return _graph_store


def status() -> dict:
    cache = get_cache()
    documents = get_document_store()
    timeline = get_timeline_store()
    graph = get_graph_store()
    backends = [cache.status(), documents.status(), timeline.status(), graph.status()]
    return {
        "mode": "polyglot" if all(b["backend"] != "file-fallback" for b in backends[:3]) else "fallback",
        "services": {
            "redis": cache.status(),
            "cassandra": timeline.status(),
            "mongodb": documents.status(),
            "graph": graph.status(),
        },
    }
