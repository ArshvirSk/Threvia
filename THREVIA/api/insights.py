"""Read-only API layer over the computed artifacts.

Every route returns ``{"available": False, ...}`` when its artifact has not
been produced yet, so the dashboard can render an honest empty state instead
of inventing numbers. No metrics are computed here: this module only reads
files written by the pipeline.
"""
from __future__ import annotations

import json
import os

import pandas as pd
from flask import Blueprint, jsonify, request

from common.io_utils import artifact_path, read_artifact
from storage.abstraction import get_cache, status as storage_status

insights_bp = Blueprint("insights", __name__)

_scores_cache = {"mtime": None, "frame": None}
MAX_TIMELINE_POINTS = 400


def _scores():
    path = artifact_path("risk", "scores.parquet")
    if not os.path.exists(path):
        return None
    mtime = os.path.getmtime(path)
    if _scores_cache["mtime"] != mtime:
        try:
            _scores_cache["frame"] = pd.read_parquet(path)
            _scores_cache["mtime"] = mtime
        except Exception:
            return None
    return _scores_cache["frame"]


def _meta(artifact: dict) -> dict:
    return artifact.get("meta", {}) if artifact else {}


def latest_communities() -> dict:
    """Host -> community id from the latest scored window.

    Incident grouping in the API uses the same community ids as
    ``evaluation.run_all``, so the live Alerts count and the stored artifact
    describe the same grouping instead of two different label sources.
    """
    frame = _scores()
    if frame is None or "community_id" not in frame.columns:
        return {}
    latest = frame.sort_values("window_start").groupby("host").tail(1)
    return {str(row.host): int(row.community_id) for row in latest.itertuples()}


def risk_radar(limit: int = 5) -> dict:
    cache = get_cache()
    cache_key = f"risk:radar:{limit}"
    cached = cache.get(cache_key)
    if cached is not None:
        return {**cached, "cached": True, "cache_backend": cache.backend}

    artifact = read_artifact("risk/scores_top.json")
    if not artifact:
        return {"available": False, "targets": [], "watchlist": [],
                "reason": "Run `python -m risk.train` to produce artifacts/risk/scores_top.json"}
    all_hosts = artifact.get("hosts", [])
    # Risk is a target score. Keep external attackers out of that list and rank
    # them separately by the causal decayed-attack counter. Build the target
    # list from the full score table rather than the global top-20, otherwise
    # attackers crowd internal victims out of a five-row panel.
    targets = _internal_targets(limit) or [
        host for host in all_hosts
        if str(host.get("host", "")).startswith("192.168.10.")
        and not host.get("known_bad")
    ][:limit]
    attackers = read_artifact("risk/attackers.json") or {}
    watchlist = [
        host for host in attackers.get("hosts", [])
        if ((not host.get("is_internal")) or host.get("known_bad"))
        and float(host.get("decayed_attacks") or 0.0) >= 0.01
    ][:max(limit, 10)]

    result = {
        "available": True,
        "generated_at": _meta(artifact).get("generated_at"),
        "latest": artifact.get("latest"),
        "radar_window_minutes": artifact.get("radar_window_minutes", 60),
        "targets": targets,
        "watchlist": watchlist,
        "watchlist_as_of": attackers.get("as_of"),
        "watchlist_half_life_minutes": attackers.get("half_life_minutes"),
        "cached": False,
        "cache_backend": cache.backend,
    }
    cache.set(cache_key, result, ttl_seconds=30)
    return result


def _internal_targets(limit: int) -> list[dict]:
    """Top internal, non-flagged hosts by peak risk in the 60-minute radar window."""
    frame = _scores()
    if frame is None or frame.empty:
        return []
    frame = frame.copy()
    frame["window_start"] = pd.to_datetime(frame["window_start"])
    latest = frame["window_start"].max()
    recent = frame[frame["window_start"] >= latest - pd.Timedelta(minutes=60)]
    internal = recent[
        recent["host"].astype(str).str.startswith("192.168.10.")
        & ~recent["known_bad"].astype(bool)
    ]
    ranked = internal.sort_values(["risk", "window_start"], ascending=False)
    rows = []
    for row in ranked.drop_duplicates("host").head(limit).itertuples():
        try:
            indicators = json.loads(row.top_features)
        except (TypeError, ValueError, AttributeError):
            indicators = []
        rows.append({
            "host": str(row.host),
            "window_start": row.window_start.isoformat(),
            "risk": round(float(row.risk), 2),
            "state": row.state_now,
            "label_next": int(row.label_next),
            "indicators": indicators,
            "known_bad": bool(row.known_bad),
            "community_id": int(row.community_id) if pd.notna(row.community_id) else None,
        })
    return rows


def risk_metrics() -> dict:
    artifact = read_artifact("risk/metrics.json")
    if not artifact:
        return {"available": False,
                "reason": "Run `python -m risk.train` to produce artifacts/risk/metrics.json"}
    return {
        "available": True,
        "generated_at": _meta(artifact).get("generated_at"),
        "model": artifact.get("model", {}),
        "evaluation": artifact.get("evaluation", {}),
        "dataset": artifact.get("dataset", {}),
        "config": artifact.get("config", {}),
        "latest": artifact.get("latest", {}),
        "storage": artifact.get("storage", {}),
    }


def risk_for_host(ip: str, limit: int = MAX_TIMELINE_POINTS) -> dict:
    frame = _scores()
    if frame is None:
        return {"available": False,
                "reason": "Run `python -m risk.train` to produce scores.parquet"}
    rows = frame[frame["host"] == ip].sort_values("window_start")
    if rows.empty:
        return {"available": True, "host": ip, "history": [], "latest": None}

    rows = rows.tail(limit)
    history = []
    for _, row in rows.iterrows():
        try:
            indicators = json.loads(row["top_features"])
        except (TypeError, ValueError):
            indicators = []
        history.append({
            "window_start": row["window_start"],
            "risk": float(row["risk"]),
            "state": row["state_now"],
            "label_next": int(row["label_next"]),
            "indicators": indicators,
        })

    latest = history[-1]
    top = read_artifact("risk/scores_top.json") or {}
    return {
        "available": True,
        "host": ip,
        "history": history,
        "latest": latest,
        "peak_risk": max(h["risk"] for h in history),
        "split": str(rows.iloc[-1].get("split", "")),
        "generated_at": _meta(top).get("generated_at"),
    }


def pagerank_for_host(ip: str) -> dict:
    artifact = read_artifact("pagerank/scores.json")
    if not artifact:
        return {"available": False,
                "reason": "Run `python -m mapreduce.run_all` to produce PageRank scores"}
    scores = artifact.get("scores", [])
    for rank, row in enumerate(scores, start=1):
        if row.get("host") == ip:
            total = len(scores)
            return {
                "available": True,
                "rank": rank,
                "total_hosts": total,
                "score": row.get("score"),
                "percentile": round(100 * (1 - (rank - 1) / max(total, 1)), 2),
            }
    return {"available": True, "rank": None, "score": None, "total_hosts": len(scores)}


def known_bad_contacts_for_host(ip: str, limit: int = 10) -> dict:
    artifact = read_artifact("relational/known_bad_contacts.json")
    if not artifact:
        return {"available": False, "contacts": [],
                "reason": "Run `python -m mapreduce.run_all` to produce the join output"}
    matched = [row for row in artifact.get("contacts", [])
               if ip in (row.get("src_ip"), row.get("dst_ip"))]
    # A flow whose source and destination are both on the intel list joins
    # twice (match_field=src and dst). It is one contact, so collapse the
    # duplicate rows before showing them.
    contacts, seen = [], set()
    for row in matched:
        key = (row.get("src_ip"), row.get("dst_ip"), row.get("dst_port"),
               row.get("attack_type"), row.get("first_seen"), row.get("last_seen"))
        if key not in seen:
            seen.add(key)
            contacts.append(row)
    return {
        "available": True,
        "contacts": contacts[:limit],
        "total": len(contacts),
        "matched_rows": len(matched),
        "dataset_unique_contacts": artifact.get("unique_contacts"),
        "truncated": bool(artifact.get("truncated")),
        "source": artifact.get("source", "threat_intel_join"),
    }


def explanation_for_host(ip: str) -> dict:
    artifact = read_artifact("risk/explanations.json")
    if not artifact:
        return {"available": False, "explanations": [],
                "reason": "Run `python -m explanations.shap_explain` to produce SHAP values"}
    rows = [row for row in artifact.get("explanations", []) if row.get("host") == ip]
    if not rows:
        return {"available": True, "explanations": [],
                "method": artifact.get("method")}
    latest = max(rows, key=lambda row: row.get("window_start", ""))
    return {"available": True, "method": artifact.get("method"),
            "target": artifact.get("target"), "explanation": latest}


def investigate_extras(ip: str) -> dict:
    """The extra blocks merged into /api/investigate."""
    return {
        "risk": risk_for_host(ip),
        "pagerank": pagerank_for_host(ip),
        "known_bad_contacts": known_bad_contacts_for_host(ip),
        "explanation": explanation_for_host(ip),
    }


@insights_bp.route("/api/risk/radar", methods=["GET"])
def api_risk_radar():
    try:
        limit = max(1, min(int(request.args.get("limit", 5)), 20))
    except (TypeError, ValueError):
        limit = 5
    return jsonify(risk_radar(limit))


@insights_bp.route("/api/risk/metrics", methods=["GET"])
def api_risk_metrics():
    return jsonify(risk_metrics())


@insights_bp.route("/api/risk/host", methods=["GET"])
def api_risk_host():
    ip = (request.args.get("ip") or "").strip()
    if not ip:
        return jsonify({"error": "Provide an ?ip= query parameter"}), 400
    return jsonify(risk_for_host(ip))


@insights_bp.route("/api/pagerank", methods=["GET"])
def api_pagerank():
    artifact = read_artifact("pagerank/scores.json")
    if not artifact:
        return jsonify({"available": False,
                        "reason": "Run `python -m mapreduce.run_all`"})
    payload = {k: v for k, v in artifact.items() if k != "meta"}
    payload["scores"] = payload.get("scores", [])[:25]
    payload["total_hosts"] = len(artifact.get("scores", []))
    return jsonify({"available": True, "meta": _meta(artifact), **payload})


@insights_bp.route("/api/relational", methods=["GET"])
def api_relational():
    artifact = read_artifact("relational/known_bad_contacts.json")
    if not artifact:
        return jsonify({"available": False,
                        "reason": "Run `python -m mapreduce.run_all`"})
    return jsonify({"available": True, "meta": _meta(artifact),
                    **{k: v for k, v in artifact.items() if k != "meta"}})


@insights_bp.route("/api/classifier/explanations", methods=["GET"])
def api_classifier_explanations():
    artifact = read_artifact("explanations/classifier.json")
    if not artifact:
        return jsonify({"available": False,
                        "reason": "Run `python -m explanations.shap_explain`"})
    return jsonify({"available": True, "meta": _meta(artifact),
                    **{k: v for k, v in artifact.items() if k != "meta"}})


@insights_bp.route("/api/forecast", methods=["GET"])
def api_forecast():
    """Per-host risk forecasting 5/10/15 minutes ahead from lag features.

    Answers whether the DGIM/learned risk series is predictable far enough out
    to pre-position, which is a different question from detection: it reports
    skill relative to a persistence baseline because attacks arrive as
    contiguous blocks, so copying the last value is a strong competitor.
    """
    artifact = read_artifact("eval/forecast.json")
    if not artifact:
        return jsonify({"available": False,
                        "reason": "Run `python -m evaluation.forecast`"})
    return jsonify({"available": True, "meta": _meta(artifact),
                    **{k: v for k, v in artifact.items() if k != "meta"}})


@insights_bp.route("/api/eval", methods=["GET"])
def api_eval():
    names = {
        "leave_one_out": "eval/leave_one_out.json",
        "lead_time": "eval/lead_time.json",
        "incidents": "eval/incidents.json",
        "complementarity": "eval/complementarity.json",
        "threshold_curve": "eval/threshold_curve.json",
        "calibration": "eval/calibration.json",
        "classifier_metrics": "eval/classifier_metrics.json",
        "forecast": "eval/forecast.json",
    }
    results, generated = {}, []
    for key, filename in names.items():
        artifact = read_artifact(filename)
        if artifact:
            results[key] = artifact
            generated.append(_meta(artifact).get("generated_at"))
    if not results:
        return jsonify({"available": False, "results": {},
                        "reason": "Run `python -m evaluation.run_all`"})
    return jsonify({
        "available": True,
        "generated_at": max([value for value in generated if value], default=None),
        "results": results,
    })


@insights_bp.route("/api/storage", methods=["GET"])
def api_storage():
    return jsonify(storage_status())


@insights_bp.route("/api/benchmarks", methods=["GET"])
def api_benchmarks():
    names = {
        "bloom": "bloom.json",
        "fm": "fm.json",
        "dgim": "dgim.json",
        "scalability": "scalability.json",
        "streaming": "streaming.json",
    }
    results, generated = {}, []
    for key, filename in names.items():
        artifact = read_artifact(f"benchmarks/{filename}")
        if artifact:
            results[key] = artifact
            generated.append(_meta(artifact).get("generated_at"))
    if not results:
        return jsonify({"available": False, "results": {},
                        "reason": "Run `python -m benchmarks.run_all`"})
    return jsonify({
        "available": True,
        "generated_at": max([g for g in generated if g], default=None),
        "results": results,
    })
