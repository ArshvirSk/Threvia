import numpy as np
import pytest


def test_shap_values_are_additive_on_a_small_forest():
    pytest.importorskip("shap")
    from sklearn.ensemble import RandomForestClassifier

    from explanations.shap_explain import explain_matrix

    rng = np.random.default_rng(7)
    X = rng.normal(size=(200, 4))
    y = (X[:, 0] + X[:, 1] * 0.5 > 0).astype(int)
    model = RandomForestClassifier(n_estimators=20, max_depth=3, random_state=0).fit(X, y)
    features = ["a", "b", "c", "d"]

    base, values, predictions = explain_matrix(model, X[:20], features)
    assert values.shape == (20, 4)
    additivity = np.abs(base + values.sum(axis=1) - predictions)
    assert additivity.max() < 1e-6
