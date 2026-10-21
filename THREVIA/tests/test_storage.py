import uuid

import storage.abstraction as abstraction
from storage.abstraction import Cache, DocumentStore


def test_cache_round_trip_uses_fallback_when_redis_is_absent(tmp_path):
    cache = Cache()
    cache._client = None
    cache._path = str(tmp_path / "cache.json")
    cache._memory = None
    key = f"test:{uuid.uuid4()}"
    cache.set(key, {"value": 42}, ttl_seconds=60)
    assert cache.get(key) == {"value": 42}
    cache.delete(key)
    assert cache.get(key) is None


def test_document_store_round_trip_uses_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(abstraction, "STORAGE_DIR", str(tmp_path))
    store = DocumentStore()
    store._db = None
    collection = f"test_{uuid.uuid4().hex[:8]}"
    assert store.replace_many(collection, [{"host": "10.0.0.1", "risk": 42.0}]) == "file-fallback"
    assert store.find(collection, {"host": "10.0.0.1"}) == [{"host": "10.0.0.1", "risk": 42.0}]
    assert store.find(collection, {"host": "10.0.0.2"}) == []


def test_storage_status_reports_every_backend():
    status = abstraction.status()
    for name in ("redis", "cassandra", "mongodb", "graph"):
        assert status["services"][name]["backend"]
