"""Baselines the learned model must beat.

1. ``heuristic_score`` — the kind of hand-weighted risk formula an analyst
   would write: known-bad hit, risky cluster, recent attack involvement,
   exposure to flagged neighbours, graph influence, activity volume. The
   weights are deliberately fixed and documented so the comparison is honest.
2. ``logistic_score`` — the same features through an L2 logistic regression
   with balanced class weights. A learned baseline with far less capacity.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

HEURISTIC_WEIGHTS = {
    "prev_attack_flows": 0.30,
    "known_bad": 0.20,
    "cluster_is_high_risk": 0.15,
    "infection_exposure": 0.15,
    "pagerank": 0.10,
    "dgim_count": 0.10,
}


def _minmax(series: pd.Series, fit_series: pd.Series | None = None) -> pd.Series:
    values = series.astype(float).fillna(0.0)
    reference = values if fit_series is None else fit_series.astype(float).fillna(0.0)
    low, high = float(reference.quantile(0.01)), float(reference.quantile(0.99))
    if high <= low:
        return values * 0.0
    return ((values - low) / (high - low)).clip(0.0, 1.0)


def heuristic_score(table: pd.DataFrame, weights: dict | None = None,
                    fit_table: pd.DataFrame | None = None) -> pd.Series:
    """Hand-weighted score in [0, 1]. No fitting, no future data.

    ``fit_table`` supplies the min/max scaling reference (the training split)
    so the baseline is not normalised with test-set quantiles.
    """
    weights = weights or HEURISTIC_WEIGHTS
    fit_table = table if fit_table is None else fit_table
    score = pd.Series(0.0, index=table.index)
    for column, weight in weights.items():
        if column not in table.columns:
            continue
        raw = table[column].astype(float).fillna(0.0)
        if column in ("known_bad", "cluster_is_high_risk"):
            normalised = raw.clip(0.0, 1.0)
        else:
            normalised = _minmax(raw, fit_table[column] if column in fit_table else None)
        score = score + weight * normalised
    return score.clip(0.0, 1.0)


def fit_logistic(table: pd.DataFrame, feature_columns: list[str], train_mask: pd.Series):
    """Median-impute + standardise + balanced logistic regression."""
    from sklearn.impute import SimpleImputer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    X = table.loc[train_mask, feature_columns].to_numpy(dtype=float)
    y = table.loc[train_mask, "label_next"].to_numpy(dtype=int)
    if len(np.unique(y)) < 2:
        return None
    model = Pipeline([
        ("impute", SimpleImputer(strategy="median")),
        ("scale", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
    ])
    model.fit(X, y)
    return model


def logistic_score(model, table: pd.DataFrame, feature_columns: list[str]) -> np.ndarray:
    if model is None:
        return np.full(len(table), 0.0)
    X = table[feature_columns].to_numpy(dtype=float)
    return model.predict_proba(X)[:, 1]
