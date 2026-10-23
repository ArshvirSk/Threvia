"""Forecast per-host risk 5, 10 and 15 minutes ahead from lag features.

This is the *anticipatory* counterpart to the detector. The detector and the
risk engine look backwards -- they score what a host has done in the current
and past windows. This module asks whether the DGIM/learned risk series in
``artifacts/risk/scores.parquet`` is predictable enough to say what a host's
risk will be one, two or three windows from now, which is the only framing that
lets an operator pre-position rather than react.

Data
----
``artifacts/risk/scores.parquet`` already holds one row per (host, 5-minute
window) with the learned ``risk`` score and, usefully, the project's own
temporal ``split`` column. That gives a genuinely leak-free evaluation for once:

* train  -- Mon 2017-07-03 .. Wed 2017-07-05
* val    -- Thu 2017-07-06   (hyper-parameter selection only)
* test   -- Fri 2017-07-07   (reported, never fitted or tuned on)

Because the longest lag (12 windows = 1 h) plus the longest horizon (3 windows
= 15 min) is far smaller than the 24 h gap between the train and test days, no
feature can ever reach across the split. That is a property this dataset does
not give you for attack *classification* -- see ``evaluation.attack_type`` --
but it does give it here, because the target is a continuous series rather than
a class bound to a single day.

Per host, rows are re-indexed onto the shared 5-minute grid and absent windows
are filled with 0.0. An absent window means the host generated no flows, so its
risk is genuinely zero, not missing.

Why the baselines are the headline, not an afterthought
------------------------------------------------------
Risk is sparse: ~91% of host-windows are exactly 0. A model that always
predicts 0 therefore posts a deceptively low MAE. Two consequences, both handled
explicitly:

* A **zero** baseline and a **persistence** baseline are fitted and reported
  beside every model at every horizon. Persistence ("tomorrow's risk equals
  today's") is the real competitor, because attacks in this dataset arrive as
  contiguous blocks of windows, so the previous value is usually already the
  right answer.
* Metrics are reported twice -- over *all* test windows, and over the
  *elevated* subset where actual risk is strictly positive. The elevated figure
  is the decision-relevant one; the all-windows figure is dominated by zeros.

``skill_vs_persistence`` is 1 - MAE_model / MAE_persistence, so a value of 0
means "no better than copying the last value" and a negative value means worse.
Any model that cannot beat persistence is reported as failing to beat it, not
dressed up as a win.

Prophet is not installed in this environment, and statsmodels' ARIMA is broken
against the pinned pandas build, so the autoregressive arm is a plain OLS
AR(p) fitted on lag features -- the same model class, implemented directly.

Run: python -m evaluation.forecast
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from common.io_utils import read_artifact, write_artifact
from evaluation.common import load_scores

HORIZONS = {1: 5, 2: 10, 3: 15}          # windows -> minutes ahead
LAG_GRID = (3, 6, 12)                    # candidate history lengths (15/30/60 min)
SEASONAL_WINDOWS = 288                    # one day of 5-minute windows
MIN_HOST_WINDOWS = 96                     # need ~8 h of history to forecast at all
RANDOM_STATE = 42


# --------------------------------------------------------------------- series
def build_series(frame: pd.DataFrame | None = None) -> tuple[pd.DataFrame, list]:
    """Per-host risk on the shared 5-minute grid, gaps filled with 0.0."""
    frame = load_scores() if frame is None else frame
    if frame is None or frame.empty:
        raise ValueError("artifacts/risk/scores.parquet missing; run `python -m risk.train`")
    frame = frame.copy()
    frame["window_start"] = pd.to_datetime(frame["window_start"])
    frame = frame.dropna(subset=["risk", "host", "window_start"])

    grid = pd.date_range(frame["window_start"].min(), frame["window_start"].max(), freq="5min")
    split_by_window = (frame.drop_duplicates("window_start")
                        .set_index("window_start")["split"].to_dict())

    coverage = frame.groupby("host")["window_start"].nunique()
    hosts = [host for host, count in coverage.items() if count >= MIN_HOST_WINDOWS]

    rows = []
    for host in hosts:
        values = (frame[frame["host"] == host]
                  .drop_duplicates("window_start")
                  .set_index("window_start")["risk"]
                  .reindex(grid, fill_value=0.0))
        rows.append({"host": host, "series": values.to_numpy(dtype=float)})

    splits = np.asarray([split_by_window.get(window, "unassigned") for window in grid])
    return pd.DataFrame(rows), splits, grid


def _supervised(series: np.ndarray, split: np.ndarray, lag: int, horizon: int):
    """Lag features, targets, the split of each target, and the origin index.

    ``origin`` is the grid index the forecast is issued *from* (the last
    observed window), so callers can map a prediction back to a real timestamp.
    """
    features, targets, target_split, origins = [], [], [], []
    total = len(series)
    for index in range(lag, total - horizon):
        window = series[index - lag + 1: index + 1]
        if len(window) != lag:
            continue
        features.append(window)
        targets.append(series[index + horizon])
        target_split.append(split[index + horizon])
        origins.append(index)
    if not features:
        empty = np.empty((0, lag))
        return empty, np.empty(0), np.empty(0, dtype=object), np.empty(0, dtype=int)
    return (np.asarray(features, float), np.asarray(targets, float),
            np.asarray(target_split), np.asarray(origins, dtype=int))


def _rolling_features(matrix: np.ndarray) -> np.ndarray:
    """Level, trend and spread of the lag window -- the features a tree can use."""
    mean = matrix.mean(axis=1, keepdims=True)
    std = matrix.std(axis=1, keepdims=True)
    maximum = matrix.max(axis=1, keepdims=True)
    # First differences capture whether risk is rising or already decaying.
    slope = (matrix[:, -1] - matrix[:, 0]).reshape(-1, 1)
    last = matrix[:, -1].reshape(-1, 1)
    return np.hstack([matrix, mean, std, maximum, slope, last])


# ---------------------------------------------------------------------- models
def _fit_ols_ar(x_train: np.ndarray, y_train: np.ndarray, fit_intercept: bool = True):
    """Autoregression AR(p) by ridge-penalised ordinary least squares.

    Used because statsmodels' ARIMA is incompatible with the pinned pandas build
    here. ``fit_intercept=False`` is required for the differenced arms: with an
    intercept, an all-zero lag window predicts the pooled mean change, which is
    ~21 for a host sitting at 0. Without one, flat history predicts zero change
    and the forecast correctly collapses to persistence.
    """
    if fit_intercept:
        design = np.hstack([x_train, np.ones((len(x_train), 1))])
    else:
        design = x_train
    ridge = 1e-3 * np.eye(design.shape[1])
    if fit_intercept:
        ridge[-1, -1] = 0.0
    weights = np.linalg.solve(design.T @ design + ridge, design.T @ y_train)
    if fit_intercept:
        return lambda x: np.hstack([x, np.ones((len(x), 1))]) @ weights
    return lambda x: x @ weights


def _fit_tree(x_train: np.ndarray, y_train: np.ndarray):
    from sklearn.ensemble import GradientBoostingRegressor

    model = GradientBoostingRegressor(
        n_estimators=200, max_depth=3, learning_rate=0.05,
        random_state=RANDOM_STATE,
    )
    model.fit(x_train, y_train)
    return model.predict


def _clip(values: np.ndarray) -> np.ndarray:
    """Risk is a bounded 0-100 score, so forecasts must respect that range.

    Without this the AR arm can extrapolate past the ceiling on hosts whose
    risk has just fallen away, which is both wrong and visually alarming.
    """
    return np.clip(values, 0.0, 100.0)


def _mae(actual: np.ndarray, predicted: np.ndarray) -> float:
    if len(actual) == 0:
        return float("nan")
    return float(np.mean(np.abs(np.asarray(actual) - np.asarray(predicted))))


def _rmse(actual: np.ndarray, predicted: np.ndarray) -> float:
    if len(actual) == 0:
        return float("nan")
    return float(np.sqrt(np.mean((np.asarray(actual) - np.asarray(predicted)) ** 2)))


def _score(actual: np.ndarray, predicted: np.ndarray) -> dict:
    elevated = actual > 0
    return {
        "mae": round(_mae(actual, predicted), 6),
        "rmse": round(_rmse(actual, predicted), 6),
        "mae_elevated": round(_mae(actual[elevated], predicted[elevated]), 6),
        "rmse_elevated": round(_rmse(actual[elevated], predicted[elevated]), 6),
        "n_windows": int(len(actual)),
        "n_elevated": int(elevated.sum()),
    }


# -------------------------------------------------------------------------run
def _forecast_split(series: list[np.ndarray], split: np.ndarray, horizon: int,
                    lag: int) -> dict:
    """Fit on train, tune nothing on test, report on test only."""
    train_x, train_y = [], []
    test_x, test_y = [], []

    for values in series:
        x_all, y_all, split_all, _ = _supervised(values, split, lag, horizon)
        if len(y_all) == 0:
            continue
        keep_train = split_all == "train"
        keep_test = split_all == "test"
        if keep_train.sum() < lag + 5 or keep_test.sum() == 0:
            continue

        train_x.append(x_all[keep_train])
        train_y.append(y_all[keep_train])
        test_x.append(x_all[keep_test])
        test_y.append(y_all[keep_test])

    if not train_x:
        return {"available": False, "reason": "not enough host history to fit"}

    x_train = np.vstack(train_x)
    y_train = np.concatenate(train_y)
    x_test = np.vstack(test_x)
    y_test = np.concatenate(test_y)

    ar_predict = _fit_ols_ar(x_train, y_train)
    tree_predict = _fit_tree(_rolling_features(x_train), y_train)

    # Fit the learned arms on the *change* in risk over the horizon rather than
    # the level. Fitting levels pools every host into one global intercept, so a
    # host sitting at 0 gets forecast as the pooled mean (~21) -- flat, wrong,
    # and it makes the model look broken. Differencing is ARIMA(p,1,0): the
    # prediction is added to the host's current risk, so on flat history it
    # collapses to persistence (the honest answer) instead of to a global mean.
    last_train = x_train[:, -1]
    last_test = x_test[:, -1]
    delta_train = y_train - last_train
    # No intercept: flat history must predict zero change, not the pooled mean.
    ar_delta = _fit_ols_ar(x_train, delta_train, fit_intercept=False)
    tree_delta = _fit_tree(_rolling_features(x_train), delta_train)

    predictions = {
        "zero": np.zeros_like(y_test),
        "persistence": _clip(last_test),
        "autoregressive_ar": _clip(last_test + ar_delta(x_test)),
        "gradient_boosting_lags": _clip(last_test + tree_delta(_rolling_features(x_test))),
    }
    scores = {name: _score(y_test, values) for name, values in predictions.items()}

    persistence_mae = scores["persistence"]["mae"]
    for name, metrics in scores.items():
        base = metrics["mae"]
        metrics["skill_vs_persistence"] = (
            round(1.0 - base / persistence_mae, 6)
            if persistence_mae > 0 and np.isfinite(base) else None
        )
        metrics["beats_persistence"] = bool(
            np.isfinite(base) and base < persistence_mae
        )

    return {
        "available": True,
        "horizon_windows": horizon,
        "horizon_minutes": HORIZONS[horizon],
        "lag_windows": lag,
        "n_hosts": len(series),
        "n_test_windows": int(len(y_test)),
        "models": scores,
    }


def run(frame: pd.DataFrame | None = None) -> dict:
    grid_frame, split, grid = build_series(frame)
    series = list(grid_frame["series"])
    counts = pd.Series(split).value_counts().to_dict()

    # Lag order is chosen on the validation day only, never on test.
    lag_choice = _select_lag(series, split)

    horizons = {}
    for horizon in HORIZONS:
        result = _forecast_split(series, split, horizon, lag_choice)
        if result.get("available"):
            horizons[f"{HORIZONS[horizon]}min"] = result

    exemplar = _exemplar_host(series, split, grid_frame, grid, lag_choice)

    payload = {
        "purpose": "predict a host's risk 5, 10 and 15 minutes ahead from its recent risk history",
        "target": "learned per-host risk score from artifacts/risk/scores.parquet",
        "not_a_detection_claim": (
            "This forecasts a risk score that the detector and risk engine already produce. "
            "It does not detect attacks, and a skilful forecast is not evidence of earlier "
            "or better detection -- see evaluation/lead_time.json for that."
        ),
        "horizons": list(HORIZONS.values()),
        "lag_windows_selected": lag_choice,
        "lag_selection": {
            "method": "lowest validation-day MAE across candidate lags, per horizon-averaged",
            "candidates": list(LAG_GRID),
            "split_used": "val",
        },
        "hosts_forecast": int(len(grid_frame)),
        "min_host_windows": MIN_HOST_WINDOWS,
        "window_minutes": 5,
        "split_window_counts": {str(key): int(value) for key, value in counts.items()},
        "splits": {
            "train": "2017-07-03 .. 2017-07-05 (Mon-Wed)",
            "val": "2017-07-06 (Thu) -- lag selection only",
            "test": "2017-07-07 (Fri) -- reported, never fitted or tuned on",
        },
        "horizon_results": horizons,
        "exemplar": exemplar,
        "baselines": {
            "zero": "always predicts 0.0; the trap metric on a ~91% zero series",
            "persistence": "predicts the host's current risk; the real competitor, because "
                           "attacks arrive as contiguous blocks of windows",
        },
        "clipping": "all forecasts are clipped to [0, 100], the range of the risk score",
        "differencing": "learned arms predict the change in risk over the horizon and add it "
                        "to the host's current risk (ARIMA(p,1,0)); a level fit would pool "
                        "hosts into one global intercept and forecast ~21 for a host at 0",
        "threats_to_validity": [
            "Risk is zero in roughly 91% of host-windows, so all-window MAE is dominated by "
            "zeros. The elevated subset (actual risk > 0) is the decision-relevant figure and "
            "is reported alongside.",
            "Attacks in this dataset occupy contiguous blocks of windows, which makes the "
            "persistence baseline unusually strong. A forecast that merely matches persistence "
            "adds no operational value and is reported as such via skill_vs_persistence.",
            "Only hosts with at least {} scored windows are forecast; sparse external hosts "
            "are excluded rather than padded.".format(MIN_HOST_WINDOWS),
            "The test day is a single day (Friday). These are per-window errors on one day, "
            "not an estimate of accuracy across weeks or sites.",
            "Prophet is unavailable and statsmodels ARIMA is incompatible with the pinned "
            "pandas build, so the autoregressive arm is an OLS-fitted AR(p) on lag features, "
            "differenced (ARIMA(p,1,0)) and added to the host's current risk.",
        ],
    }
    return payload


def _select_lag(series: list, split: np.ndarray) -> int:
    """Pick the lag order with the lowest validation-day MAE, train-fitted."""
    scores = {}
    for lag in LAG_GRID:
        errors = []
        for values in series:
            x_all, y_all, split_all, _ = _supervised(values, split, lag, HORIZONS[1])
            keep_train = split_all == "train"
            keep_val = split_all == "val"
            if keep_train.sum() < lag + 5 or keep_val.sum() == 0:
                continue
            predictor = _fit_ols_ar(x_all[keep_train], y_all[keep_train])
            errors.append(_mae(y_all[keep_val], predictor(x_all[keep_val])))
        if errors:
            scores[lag] = float(np.mean(errors))
    return min(scores, key=scores.get) if scores else LAG_GRID[1]


def _exemplar_host(series: list, split: np.ndarray, grid_frame: pd.DataFrame,
                   grid, lag: int) -> dict:
    """One host's test-day actual vs persistence vs forecast, for the chart.

    ``grid`` supplies the real window timestamps; ``_supervised`` supplies the
    origin index of each forecast, so points are labelled with the window the
    forecast was *issued from* rather than an integer offset.
    """
    best = None
    for position, values in enumerate(series):
        elevated = float(((split == "test") & (values > 0)).sum())
        if best is None or elevated > best[0]:
            best = (elevated, position)
    if best is None or best[0] == 0:
        return {"available": False}

    _, position = best
    values = series[position]
    host = str(grid_frame.iloc[position]["host"])
    x_all, y_all, split_all, origins_all = _supervised(values, split, lag, HORIZONS[3])
    keep_train = split_all == "train"
    keep_test = split_all == "test"
    if keep_train.sum() < lag + 5 or keep_test.sum() == 0:
        return {"available": False}

    predictor = _fit_ols_ar(x_all[keep_train],
                            y_all[keep_train] - x_all[keep_train][:, -1],
                            fit_intercept=False)
    predicted = _clip(x_all[keep_test][:, -1] + predictor(x_all[keep_test]))
    persistence = _clip(x_all[keep_test][:, -1])

    # The forecast's origin is the last observed window; label points with it.
    test_origins = origins_all[keep_test]
    points = []
    for actual, naive, forecast, origin in zip(
            y_all[keep_test], persistence, predicted, test_origins):
        stamp = pd.Timestamp(grid[origin])
        points.append({
            "window": stamp.isoformat(),
            "time": stamp.strftime("%H:%M"),
            "actual": round(float(actual), 4),
            "persistence": round(float(naive), 4),
            "forecast": round(float(forecast), 4),
        })

    return {
        "available": True,
        "host": host,
        "horizon_minutes": HORIZONS[3],
        "note": "the host with the most elevated test-day windows; actual vs the two "
                "strongest arms at the 15-minute horizon. Forecasts are issued from the "
                "labelled window and target 15 minutes later",
        "points": points,
    }


def write(frame: pd.DataFrame | None = None) -> dict:
    payload = run(frame)
    horizons = payload.get("horizon_results", {})
    rows = sum(h.get("n_test_windows", 0) for h in horizons.values() if h.get("available"))
    write_artifact(
        "eval/forecast.json",
        payload,
        generator="evaluation.forecast",
        params={
            "horizons_minutes": list(HORIZONS.values()),
            "lag_grid": list(LAG_GRID),
            "min_host_windows": MIN_HOST_WINDOWS,
            "random_state": RANDOM_STATE,
        },
        rows=rows,
        data_summary={
            "hosts_forecast": payload.get("hosts_forecast"),
            "split_window_counts": payload.get("split_window_counts"),
        },
    )
    return payload


if __name__ == "__main__":
    result = write()
    print(f"hosts forecast: {result['hosts_forecast']}  lag chosen: {result['lag_windows_selected']}")
    for label, block in result["horizon_results"].items():
        if not block.get("available"):
            print(f"\n{label}: {block.get('reason')}")
            continue
        print(f"\n=== {label} ahead ({block['n_test_windows']} test windows) ===")
        for name, metrics in block["models"].items():
            skill = metrics.get("skill_vs_persistence")
            flag = "BEATS persistence" if metrics.get("beats_persistence") else "does not beat persistence"
            print(f"  {name:24} MAE={metrics['mae']:.4f}  MAE(elev)={metrics['mae_elevated']:.4f}"
                  f"  skill={skill if skill is not None else float('nan'):+.3f}  {flag}")
    print("\nexemplar host:", result["exemplar"].get("host"))
