"""Supplementary regression training & group-CV evaluation for UCI RT-IoT2022.

Implements:
    * DummyRegressor baselines (mean & median)
    * Simple Linear Regression (single highest-training-correlation structural predictor)
    * Multiple Linear Regression (OLS on all leak-free structural + protocol/service features)
    * Ridge Regression (L2, alpha tuned via 5-fold GroupKFold inside train only)
    * Lasso Regression (L1, alpha tuned via 5-fold GroupKFold inside train only)
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np
import pandas as pd
import psutil
from sklearn.dummy import DummyRegressor
from sklearn.linear_model import Lasso, LinearRegression, Ridge
from sklearn.metrics import mean_squared_error
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from ml.regression.dataset_audit import (
    ALLOWED_CATEGORICAL_FEATURES,
    ALLOWED_NUMERIC_FEATURES,
    REGRESSION_TARGET_NAME,
    assert_no_target_leakage,
    audit_and_prepare_rt_iot2022,
)
from ml.regression.preprocessing import (
    _safe_log1p,
    build_regression_preprocessor,
    get_transformed_feature_names,
)
from ml.regression.regression_metrics import (
    compute_regression_metrics,
    compute_residual_diagnostics,
)


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)


def _select_best_single_feature_on_train(
    train_df: pd.DataFrame,
    numeric_cols: tuple[str, ...],
    target_col: str,
) -> tuple[str, float]:
    """Choose the single strongest numeric predictor strictly on the training split."""
    y_tr = train_df[target_col].to_numpy(dtype=np.float64)
    best_col = numeric_cols[0]
    best_r = -1.0
    for col in numeric_cols:
        x_log = np.log1p(np.maximum(train_df[col].to_numpy(dtype=np.float64), 0.0))
        if np.std(x_log) < 1e-12:
            continue
        r = abs(float(np.corrcoef(x_log, y_tr)[0, 1]))
        if r > best_r:
            best_r = r
            best_col = col
    return best_col, round(best_r, 4)


def _tune_regularized_alpha(
    model_kind: str,
    x_train_df: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: np.ndarray,
    alphas: list[float],
    n_splits: int = 5,
    random_state: int = 42,
) -> tuple[float, list[dict[str, Any]]]:
    """Tune Ridge or Lasso alpha strictly inside train using GroupKFold(group=id.orig_p)."""
    gkf = GroupKFold(n_splits=n_splits)
    folds = list(gkf.split(x_train_df, y_train, groups_train))
    trials: list[dict[str, Any]] = []
    best_alpha = alphas[0]
    best_rmse = float("inf")

    for alpha in alphas:
        fold_rmses: list[float] = []
        fold_r2s: list[float] = []
        for tr_i, va_i in folds:
            prep = build_regression_preprocessor()
            est = (
                Ridge(alpha=alpha, random_state=random_state)
                if model_kind == "ridge"
                else Lasso(alpha=alpha, max_iter=5000, random_state=random_state)
            )
            pipe = Pipeline(steps=[("prep", prep), ("reg", est)])
            pipe.fit(x_train_df.iloc[tr_i], y_train[tr_i])
            preds = pipe.predict(x_train_df.iloc[va_i])
            fold_rmses.append(float(np.sqrt(mean_squared_error(y_train[va_i], preds))))
            m = compute_regression_metrics(y_train[va_i], preds)
            fold_r2s.append(m["r2"])
        mean_rmse = float(np.mean(fold_rmses))
        mean_r2 = float(np.mean(fold_r2s))
        trials.append(
            {
                "alpha": float(alpha),
                "cv_rmse_mean": round(mean_rmse, 6),
                "cv_rmse_std": round(float(np.std(fold_rmses)), 6),
                "cv_r2_mean": round(mean_r2, 6),
            }
        )
        if mean_rmse < best_rmse:
            best_rmse = mean_rmse
            best_alpha = float(alpha)

    return best_alpha, trials


def run_regression_research(seed: int = 42) -> dict[str, Any]:
    """Run complete leak-free supplementary cybersecurity regression experiment on UCI RT-IoT2022."""
    t_total = time.perf_counter()
    rss_start = _rss_mb()

    df, audit = audit_and_prepare_rt_iot2022(seed=seed)
    feature_cols = list(ALLOWED_NUMERIC_FEATURES) + list(ALLOWED_CATEGORICAL_FEATURES)
    assert_no_target_leakage(feature_cols)

    tr_df = df[df["split"] == "train"].reset_index(drop=True)
    va_df = df[df["split"] == "val"].reset_index(drop=True)
    te_df = df[df["split"] == "test"].reset_index(drop=True)

    x_tr = tr_df[feature_cols]
    y_tr = tr_df[REGRESSION_TARGET_NAME].to_numpy(dtype=np.float64)
    g_tr = tr_df["id.orig_p"].to_numpy()

    y_va = va_df[REGRESSION_TARGET_NAME].to_numpy(dtype=np.float64)
    y_te = te_df[REGRESSION_TARGET_NAME].to_numpy(dtype=np.float64)

    # Select single strongest predictor on training split only for Simple Linear Regression
    simple_feat, simple_train_r = _select_best_single_feature_on_train(
        tr_df, ALLOWED_NUMERIC_FEATURES, REGRESSION_TARGET_NAME
    )

    # Tune Ridge and Lasso alphas via 5-fold GroupKFold inside train ONLY
    ridge_alphas = [0.01, 0.1, 1.0, 10.0, 50.0, 100.0, 500.0, 1000.0]
    lasso_alphas = [1e-4, 5e-4, 1e-3, 5e-3, 1e-2, 5e-2, 1e-1, 5e-1]

    best_ridge_alpha, ridge_trials = _tune_regularized_alpha(
        "ridge", x_tr, y_tr, g_tr, ridge_alphas, n_splits=5, random_state=seed
    )
    best_lasso_alpha, lasso_trials = _tune_regularized_alpha(
        "lasso", x_tr, y_tr, g_tr, lasso_alphas, n_splits=5, random_state=seed
    )

    model_specs: list[tuple[str, Any, list[str]]] = [
        ("dummy_mean", DummyRegressor(strategy="mean"), feature_cols),
        ("dummy_median", DummyRegressor(strategy="median"), feature_cols),
        (
            "simple_linear_regression",
            Pipeline(
                steps=[
                    ("safe_log1p", FunctionTransformer(_safe_log1p)),
                    ("scaler", StandardScaler()),
                    ("reg", LinearRegression()),
                ]
            ),
            [simple_feat],
        ),
        (
            "multiple_linear_regression",
            Pipeline(steps=[("prep", build_regression_preprocessor()), ("reg", LinearRegression())]),
            feature_cols,
        ),
        (
            "ridge_regression",
            Pipeline(
                steps=[
                    ("prep", build_regression_preprocessor()),
                    ("reg", Ridge(alpha=best_ridge_alpha, random_state=seed)),
                ]
            ),
            feature_cols,
        ),
        (
            "lasso_regression",
            Pipeline(
                steps=[
                    ("prep", build_regression_preprocessor()),
                    ("reg", Lasso(alpha=best_lasso_alpha, max_iter=5000, random_state=seed)),
                ]
            ),
            feature_cols,
        ),
    ]

    model_results: dict[str, Any] = {}
    fitted_pipes: dict[str, Any] = {}
    val_preds_map: dict[str, np.ndarray] = {}
    test_preds_map: dict[str, np.ndarray] = {}

    for name, model, cols in model_specs:
        t0 = time.perf_counter()
        model.fit(tr_df[cols], y_tr)
        fit_sec = time.perf_counter() - t0

        t_p = time.perf_counter()
        p_va = model.predict(va_df[cols])
        val_pred_sec = time.perf_counter() - t_p
        p_te = model.predict(te_df[cols])

        val_m = compute_regression_metrics(y_va, p_va)
        val_res = compute_residual_diagnostics(y_va, p_va)
        test_m = compute_regression_metrics(y_te, p_te)
        test_res = compute_residual_diagnostics(y_te, p_te)

        extra: dict[str, Any] = {}
        if name == "simple_linear_regression":
            extra["selected_single_feature"] = simple_feat
            extra["train_abs_corr_with_target"] = simple_train_r
            extra["slope_standardized"] = round(float(model.named_steps["reg"].coef_[0]), 6)
            extra["intercept"] = round(float(model.named_steps["reg"].intercept_), 6)
        elif name == "ridge_regression":
            extra["selected_alpha"] = best_ridge_alpha
            extra["cv_trials"] = ridge_trials
        elif name == "lasso_regression":
            coefs = model.named_steps["reg"].coef_
            extra["selected_alpha"] = best_lasso_alpha
            extra["cv_trials"] = lasso_trials
            extra["nonzero_coefficients"] = int(np.sum(np.abs(coefs) > 1e-6))
            extra["zeroed_coefficients"] = int(np.sum(np.abs(coefs) <= 1e-6))
            extra["total_transformed_features"] = int(len(coefs))

        model_results[name] = {
            "model_name": name,
            "n_input_columns": len(cols),
            "fit_time_seconds": round(fit_sec, 4),
            "val_predict_seconds": round(val_pred_sec, 4),
            "val_metrics": val_m,
            "val_residual_diagnostics": val_res,
            "test_metrics": test_m,
            "test_residual_diagnostics": test_res,
            **extra,
        }
        fitted_pipes[name] = model
        val_preds_map[name] = p_va
        test_preds_map[name] = p_te
        print(
            f"  REG {name:27s}: "
            f"VAL R2={val_m['r2']:.4f} RMSE={val_m['rmse']:.4f} MAE={val_m['mae']:.4f} | "
            f"TEST R2={test_m['r2']:.4f} RMSE={test_m['rmse']:.4f} MAE={test_m['mae']:.4f}"
        )

    # Select best linear regression model strictly on validation RMSE (among supervised regressors)
    supervised_names = [
        "simple_linear_regression",
        "multiple_linear_regression",
        "ridge_regression",
        "lasso_regression",
    ]
    best_model_name = min(supervised_names, key=lambda n: model_results[n]["val_metrics"]["rmse"])

    # Coefficient comparison table (OLS vs Ridge vs Lasso)
    feat_names_out = get_transformed_feature_names(fitted_pipes["ridge_regression"].named_steps["prep"])
    ols_c = fitted_pipes["multiple_linear_regression"].named_steps["reg"].coef_
    ridge_c = fitted_pipes["ridge_regression"].named_steps["reg"].coef_
    lasso_c = fitted_pipes["lasso_regression"].named_steps["reg"].coef_
    coef_rows = [
        {
            "feature": fname,
            "ols_coef": round(float(oc), 6),
            "ridge_coef": round(float(rc), 6),
            "lasso_coef": round(float(lc), 6),
            "abs_ridge_coef": round(abs(float(rc)), 6),
            "retained_by_lasso": bool(abs(float(lc)) > 1e-6),
        }
        for fname, oc, rc, lc in zip(feat_names_out, ols_c, ridge_c, lasso_c, strict=False)
    ]
    coef_rows.sort(key=lambda r: -r["abs_ridge_coef"])

    # Post-hoc residual analysis by Attack_type on held-out test set for best model
    best_te_pred = test_preds_map[best_model_name]
    te_resid = y_te - best_te_pred
    attack_resid_rows: list[dict[str, Any]] = []
    for atk, grp_df in te_df.assign(_y=y_te, _pred=best_te_pred, _res=te_resid).groupby("Attack_type", observed=True):
        cnt = int(len(grp_df))
        if cnt < 5:
            continue
        attack_resid_rows.append(
            {
                "attack_type": str(atk),
                "test_count": cnt,
                "actual_mean_log10_ms": round(float(grp_df["_y"].mean()), 4),
                "predicted_mean_log10_ms": round(float(grp_df["_pred"].mean()), 4),
                "mean_residual": round(float(grp_df["_res"].mean()), 4),
                "mae": round(float(np.mean(np.abs(grp_df["_res"]))), 4),
                "rmse": round(float(np.sqrt(np.mean(grp_df["_res"] ** 2))), 4),
            }
        )
    attack_resid_rows.sort(key=lambda r: -r["test_count"])

    return {
        "schema_version": "1.0",
        "supplementary_research_notice": (
            "Separate supplementary Statistical ML regression experiment on UCI RT-IoT2022. "
            "Never combined with WebKnit's phishing URL corpus and never connected to live phishing verdicts."
        ),
        "dataset_audit": audit,
        "random_seed": int(seed),
        "best_validation_model": best_model_name,
        "simple_linear_selected_feature": simple_feat,
        "simple_linear_train_abs_r": simple_train_r,
        "models": model_results,
        "coefficients": coef_rows,
        "test_attack_type_residuals": attack_resid_rows,
        "runtime_seconds": round(time.perf_counter() - t_total, 3),
        "rss_start_mb": rss_start,
        "rss_end_mb": _rss_mb(),
        # Arrays for chart rendering (stripped before JSON dump)
        "_plot_payload": {
            "y_test": y_te,
            "best_test_pred": best_te_pred,
            "best_model_name": best_model_name,
        },
    }
