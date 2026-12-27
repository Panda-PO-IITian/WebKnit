"""Run WebKnit Block 3 training, evaluation, artifact generation, and chart rendering."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import precision_recall_curve, roc_curve

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.pipelines import MODEL_NAMES
from ml.training.train_models import run_block3_training_and_evaluation

EVAL_CHARTS_DIR = PROJECT_ROOT / "reports" / "charts" / "model_evaluation"

MODEL_LABELS = {
    "logistic_regression": "Logistic Reg.",
    "decision_tree": "Decision Tree",
    "random_forest": "Random Forest",
    "knn": "KNN (40k sub)",
    "naive_bayes": "Gaussian NB",
    "svm": "Linear SVM",
}


def render_evaluation_charts(results: dict[str, Any]) -> list[str]:
    """Generate publication-quality Block 3 evaluation charts under reports/charts/model_evaluation/."""
    EVAL_CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []

    plt.rcParams.update(
        {
            "figure.dpi": 150,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "font.size": 9,
        }
    )

    comp = results["model_comparison"]
    split_sum = results["split_summary"]
    fq = results["feature_quality"]
    thr_res = results["threshold_results"]
    cal_val = results["calibration_val"]
    sub_test = results["subgroup_test"]
    err = results["error_analysis"]
    fi = results["feature_importances"]
    y_test = results["y_test"]
    test_scores = results["test_scores_for_charts"]
    champion = comp["selection_decision"]["provisional_production_candidate"]

    # 1. Feature signal (|target Pearson r|) vs source association (eta^2)
    f_rows = sorted(fq["per_feature_summary"], key=lambda d: -abs(d["target_pearson_r"]))[:18]
    fig, ax = plt.subplots(figsize=(10.5, 6.2))
    y_pos = np.arange(len(f_rows))
    ax.barh(y_pos - 0.18, [abs(r["target_pearson_r"]) for r in f_rows], 0.35, label="|Pearson r with Target (Phishing)|", color="#1565C0")
    ax.barh(y_pos + 0.18, [r["source_eta_squared"] for r in f_rows], 0.35, label="Source Association (eta² with dataset_id)", color="#EF6C00")
    ax.set_yticks(y_pos)
    ax.set_yticklabels([r["feature"] for r in f_rows], fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlabel("Association Magnitude")
    ax.set_title(f"Top 18 Engineered URL Features: Target Signal vs. Source Association (Train n={fq['rows_audited']:,})")
    ax.legend()
    fig.tight_layout()
    p1 = EVAL_CHARTS_DIR / "01_feature_target_vs_source_signal.png"
    fig.savefig(p1)
    plt.close(fig)
    generated.append(p1.relative_to(PROJECT_ROOT).as_posix())

    # 2. Locked 70/15/15 domain-grouped split row & domain balance
    splits = ["train", "val", "test"]
    row_shares = [split_sum["split_distributions"][s]["row_share_pct"] for s in splits]
    dom_shares = [split_sum["split_distributions"][s]["domain_share_pct"] for s in splits]
    phish_rates = [split_sum["split_distributions"][s]["phishing_pct"] for s in splits]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.4))
    x = np.arange(3)
    w = 0.35
    ax1.bar(x - w / 2, row_shares, w, label="Row Share (%)", color="#1E88E5")
    ax1.bar(x + w / 2, dom_shares, w, label="Registrable-Domain Share (%)", color="#00897B")
    ax1.set_xticks(x)
    ax1.set_xticklabels([f"{s.upper()}\n(n={split_sum['split_distributions'][s]['rows']:,})" for s in splits])
    ax1.set_ylabel("Share of Approved Corpus (%)")
    ax1.set_ylim(0, 82)
    ax1.set_title("Locked 70/15/15 Domain-Grouped Split Allocation")
    ax1.legend()
    for i, (rs, ds) in enumerate(zip(row_shares, dom_shares, strict=False)):
        ax1.text(i - w / 2, rs + 1.2, f"{rs:.1f}%", ha="center", fontsize=8)
        ax1.text(i + w / 2, ds + 1.2, f"{ds:.1f}%", ha="center", fontsize=8)

    ax2.bar(x, phish_rates, 0.45, color="#C62828")
    ax2.axhline(split_sum["overall_distribution"]["phishing_pct"], linestyle="--", color="black", alpha=0.6, label=f"Overall ({split_sum['overall_distribution']['phishing_pct']:.2f}%)")
    ax2.set_xticks(x)
    ax2.set_xticklabels([s.upper() for s in splits])
    ax2.set_ylim(0, 50)
    ax2.set_ylabel("Phishing Prevalence (%)")
    ax2.set_title("Class Balance Consistency Across Locked Splits")
    ax2.legend()
    for i, pr in enumerate(phish_rates):
        ax2.text(i, pr + 1.0, f"{pr:.2f}%", ha="center", fontsize=8.5)
    fig.tight_layout()
    p2 = EVAL_CHARTS_DIR / "02_split_class_and_domain_balance.png"
    fig.savefig(p2)
    plt.close(fig)
    generated.append(p2.relative_to(PROJECT_ROOT).as_posix())

    # 3. Six-Model Validation vs Held-Out Test vs External Benchmark comparison
    m_names = list(MODEL_NAMES)
    m_labels = [MODEL_LABELS[m] for m in m_names]
    x = np.arange(len(m_names))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 4.8), sharey=True)
    w = 0.26
    ax1.bar(x - w, [comp["models_validation"][m]["locked_val_metrics"]["f1_score"] for m in m_names], w, label="Validation", color="#1565C0")
    ax1.bar(x, [comp["models_test"][m]["test_metrics"]["f1_score"] for m in m_names], w, label="Held-Out Test", color="#2E7D32")
    ax1.bar(x + w, [comp["external_benchmark_url_phish_v2"]["models"][m]["metrics"]["f1_score"] for m in m_names], w, label="External URL-Phish V2", color="#EF6C00")
    ax1.set_xticks(x)
    ax1.set_xticklabels(m_labels, rotation=20, ha="right")
    ax1.set_ylim(0, 1.08)
    ax1.set_ylabel("Score")
    ax1.set_title("F1-Score (Locked Thresholds)")
    ax1.legend(loc="lower right")

    ax2.bar(x - w, [comp["models_validation"][m]["locked_val_metrics"]["pr_auc"] for m in m_names], w, label="Validation", color="#1565C0")
    ax2.bar(x, [comp["models_test"][m]["test_metrics"]["pr_auc"] for m in m_names], w, label="Held-Out Test", color="#2E7D32")
    ax2.bar(x + w, [comp["external_benchmark_url_phish_v2"]["models"][m]["metrics"]["pr_auc"] for m in m_names], w, label="External URL-Phish V2", color="#EF6C00")
    ax2.set_xticks(x)
    ax2.set_xticklabels(m_labels, rotation=20, ha="right")
    ax2.set_title("PR-AUC / Average Precision")
    ax2.legend(loc="lower right")
    fig.suptitle(f"Six-Model Generalization Comparison (Test n={len(y_test):,}; External Unseen n={comp['external_benchmark_url_phish_v2']['dataset_summary']['unseen_rows']:,})", y=1.02)
    fig.tight_layout()
    p3 = EVAL_CHARTS_DIR / "03_six_model_generalization_comparison.png"
    fig.savefig(p3, bbox_inches="tight")
    plt.close(fig)
    generated.append(p3.relative_to(PROJECT_ROOT).as_posix())

    # 4. Held-Out Test ROC & Precision-Recall Curves for all 6 models
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 5.0))
    for m in m_names:
        scores, _ = test_scores[m]
        fpr_c, tpr_c, _ = roc_curve(y_test, scores)
        prec_c, rec_c, _ = precision_recall_curve(y_test, scores)
        roc_val = comp["models_test"][m]["test_metrics"]["roc_auc"]
        pr_val = comp["models_test"][m]["test_metrics"]["pr_auc"]
        lw = 2.4 if m == champion else 1.4
        ax1.plot(fpr_c, tpr_c, linewidth=lw, label=f"{MODEL_LABELS[m]} (AUC={roc_val:.3f})")
        ax2.plot(rec_c, prec_c, linewidth=lw, label=f"{MODEL_LABELS[m]} (AP={pr_val:.3f})")

    ax1.plot([0, 1], [0, 1], "k--", alpha=0.4, label="Random (0.500)")
    ax1.set_xlabel("False Positive Rate")
    ax1.set_ylabel("True Positive Rate (Recall)")
    ax1.set_title(f"Held-Out Test ROC Curves (n={len(y_test):,})")
    ax1.legend(loc="lower right", fontsize=8)

    prev = float(np.mean(y_test == 1))
    ax2.axhline(prev, linestyle="--", color="black", alpha=0.4, label=f"No-Skill Prevalence ({prev:.3f})")
    ax2.set_xlabel("Recall (Phishing Detection Rate)")
    ax2.set_ylabel("Precision")
    ax2.set_title(f"Held-Out Test Precision-Recall Curves (n={len(y_test):,})")
    ax2.legend(loc="lower left", fontsize=8)
    fig.tight_layout()
    p4 = EVAL_CHARTS_DIR / "04_roc_and_pr_curves_test.png"
    fig.savefig(p4)
    plt.close(fig)
    generated.append(p4.relative_to(PROJECT_ROOT).as_posix())

    # 5. Confusion matrices (2x3 grid) with exact counts and percentages on Held-Out Test
    fig, axes = plt.subplots(2, 3, figsize=(13.5, 8.2))
    for ax, m in zip(axes.ravel(), m_names, strict=True):
        cm = comp["models_test"][m]["test_metrics"]["confusion_matrix"]
        mat = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]], dtype=float)
        pcts = np.array([[cm["tn_pct"], cm["fp_pct"]], [cm["fn_pct"], cm["tp_pct"]]], dtype=float)
        ax.imshow(pcts, cmap="Blues", vmin=0, vmax=75)
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Legit (0)", "Pred Phish (1)"], fontsize=8)
        ax.set_yticklabels(["True Legit (0)", "True Phish (1)"], fontsize=8)
        title_tag = " [CHAMPION]" if m == champion else ""
        ax.set_title(f"{MODEL_LABELS[m]}{title_tag}\n(thr={comp['models_test'][m]['locked_threshold']})", fontsize=9)
        for r in range(2):
            for c in range(2):
                txt_col = "white" if pcts[r, c] > 40 else "black"
                ax.text(c, r, f"{int(mat[r, c]):,}\n({pcts[r, c]:.2f}%)", ha="center", va="center", color=txt_col, fontsize=8.5)
    fig.suptitle(f"Held-Out Test Confusion Matrices Across All Six Models (n={len(y_test):,})", y=1.01)
    fig.tight_layout()
    p5 = EVAL_CHARTS_DIR / "05_confusion_matrices_test.png"
    fig.savefig(p5, bbox_inches="tight")
    plt.close(fig)
    generated.append(p5.relative_to(PROJECT_ROOT).as_posix())

    # 6. Validation threshold tradeoff curve for provisional champion
    champ_sweep = thr_res[champion]["sweep_table"]
    thrs = [r["threshold"] for r in champ_sweep]
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    ax.plot(thrs, [r["precision"] for r in champ_sweep], label="Precision", linewidth=2, color="#1565C0")
    ax.plot(thrs, [r["recall"] for r in champ_sweep], label="Recall", linewidth=2, color="#2E7D32")
    ax.plot(thrs, [r["f1_score"] for r in champ_sweep], label="F1-Score", linewidth=2.2, color="#6A1B9A")
    ax.plot(thrs, [r["false_positive_rate"] for r in champ_sweep], label="False Positive Rate (FPR)", linewidth=2, linestyle="--", color="#C62828")
    sel_t = thr_res[champion]["selected_threshold"]
    ax.axvline(sel_t, color="black", linestyle=":", linewidth=1.8, label=f"Locked Operating Threshold ({sel_t})")
    ax.set_xlabel("Operating Threshold")
    ax.set_ylabel("Metric Value")
    ax.set_ylim(0, 1.05)
    ax.set_title(f"Validation Threshold Trade-Off Curve — Provisional Champion ({MODEL_LABELS[champion]})")
    ax.legend(loc="best")
    fig.tight_layout()
    p6 = EVAL_CHARTS_DIR / "06_threshold_tradeoff_champion.png"
    fig.savefig(p6)
    plt.close(fig)
    generated.append(p6.relative_to(PROJECT_ROOT).as_posix())

    # 7. Validation Reliability Diagrams for Probabilistic Models
    fig, ax = plt.subplots(figsize=(8.0, 6.0))
    ax.plot([0, 1], [0, 1], "k--", alpha=0.6, label="Perfect Calibration")
    for m in m_names:
        cinfo = cal_val[m]
        if not cinfo.get("applicable"):
            continue
        bins = [b for b in cinfo["reliability_bins"] if b["count"] > 0]
        xs = [b["mean_predicted_score"] for b in bins]
        ys = [b["empirical_phishing_rate"] for b in bins]
        lw = 2.4 if m == champion else 1.5
        ax.plot(xs, ys, marker="o", linewidth=lw, label=f"{MODEL_LABELS[m]} (ECE={cinfo['ece_uniform_10bin']:.3f}, Brier={cinfo['brier_score']:.3f})")
    ax.set_xlabel("Mean Raw Predicted Score (10 Uniform Bins)")
    ax.set_ylabel("Empirical Phishing Fraction (Validation)")
    ax.set_title("Validation Reliability Diagrams (Raw Uncalibrated Scores; Linear SVM Omitted)")
    ax.legend(loc="upper left", fontsize=8)
    fig.tight_layout()
    p7 = EVAL_CHARTS_DIR / "07_calibration_reliability_diagrams.png"
    fig.savefig(p7)
    plt.close(fig)
    generated.append(p7.relative_to(PROJECT_ROOT).as_posix())

    # 8. Subgroup performance (Recall & FPR) on Held-Out Test for Champion
    champ_sub = sub_test[champion]["dimensions"]
    sub_plot_rows = []
    for dim in ("dataset_source", "scheme_group", "path_group", "query_group", "url_length_group", "tld_group", "domain_multiplicity"):
        for row in champ_sub.get(dim, []):
            if row["support_total"] >= 100:
                sub_plot_rows.append(
                    {
                        "label": f"{dim.replace('_group', '')}: {row['subgroup_value']} (n={row['support_total']:,})",
                        "recall": row["recall"] if row["recall"] is not None else 0.0,
                        "fpr": row["false_positive_rate"] if row["false_positive_rate"] is not None else 0.0,
                    }
                )
    if sub_plot_rows:
        fig, ax = plt.subplots(figsize=(11.5, max(6.2, len(sub_plot_rows) * 0.35)))
        y_pos = np.arange(len(sub_plot_rows))
        ax.barh(y_pos - 0.18, [r["recall"] for r in sub_plot_rows], 0.35, label="Recall (Phishing Detection)", color="#2E7D32")
        ax.barh(y_pos + 0.18, [r["fpr"] for r in sub_plot_rows], 0.35, label="False Positive Rate (FPR)", color="#C62828")
        ax.set_yticks(y_pos)
        ax.set_yticklabels([r["label"] for r in sub_plot_rows], fontsize=8)
        ax.invert_yaxis()
        ax.set_xlim(0, 1.06)
        ax.set_xlabel("Rate")
        ax.set_title(
            f"Held-Out Test Subgroup Recall & FPR — {MODEL_LABELS[champion]} (Locked Threshold={comp['models_test'][champion]['locked_threshold']})",
            pad=26,
        )
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.07), ncol=2, frameon=True)
        fig.tight_layout()
        p8 = EVAL_CHARTS_DIR / "08_subgroup_recall_and_fpr_champion.png"
        fig.savefig(p8)
        plt.close(fig)
        generated.append(p8.relative_to(PROJECT_ROOT).as_posix())

    # 9. Feature Importance: Champion Permutation Importance vs Logistic Regression |Coef|
    perm_key = f"{champion}_validation_permutation"
    perm_top = fi.get(perm_key, {}).get("features", [])[:15]
    lr_top = fi.get("logistic_regression", {}).get("features", [])[:15]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.5))
    if perm_top:
        y1 = np.arange(len(perm_top))
        ax1.barh(y1, [r["pr_auc_drop_mean"] for r in perm_top], xerr=[r["pr_auc_drop_std"] for r in perm_top], color="#1565C0", alpha=0.88)
        ax1.set_yticks(y1)
        ax1.set_yticklabels([r["feature"] for r in perm_top], fontsize=8.5)
        ax1.invert_yaxis()
        ax1.set_xlabel("Validation PR-AUC Drop Upon Permutation")
        ax1.set_title(f"{MODEL_LABELS[champion]} — Top 15 Permutation Importances")
    if lr_top:
        y2 = np.arange(len(lr_top))
        colors = ["#C62828" if r["coefficient"] >= 0 else "#2E7D32" for r in lr_top]
        ax2.barh(y2, [r["coefficient"] for r in lr_top], color=colors, alpha=0.88)
        ax2.axvline(0, color="black", linewidth=0.8)
        ax2.set_yticks(y2)
        ax2.set_yticklabels([r["feature"] for r in lr_top], fontsize=8.5)
        ax2.invert_yaxis()
        ax2.set_xlabel("Standardized Logistic Regression Coefficient (+Phish / -Legit)")
        ax2.set_title("Logistic Regression — Top 15 Feature Weights")
    fig.tight_layout()
    p9 = EVAL_CHARTS_DIR / "09_feature_importance_champion_vs_linear.png"
    fig.savefig(p9)
    plt.close(fig)
    generated.append(p9.relative_to(PROJECT_ROOT).as_posix())

    # 10. Held-Out Test Error Category Breakdown (FP & FN)
    fp_cats = err["test"]["fp_categories"]
    fn_cats = err["test"]["fn_categories"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 4.8))
    if fp_cats:
        keys = list(fp_cats.keys())
        vals = [fp_cats[k]["share_of_fps_pct"] for k in keys]
        ax1.barh(np.arange(len(keys)), vals, color="#C62828", alpha=0.85)
        ax1.set_yticks(np.arange(len(keys)))
        ax1.set_yticklabels([k.replace("_", " ") for k in keys], fontsize=8.5)
        ax1.invert_yaxis()
        ax1.set_xlabel("Share of False Positives (%)")
        ax1.set_title(f"False-Positive Patterns (Test FP n={err['test']['total_false_positives']:,})")
    if fn_cats:
        keys = list(fn_cats.keys())
        vals = [fn_cats[k]["share_of_fns_pct"] for k in keys]
        ax2.barh(np.arange(len(keys)), vals, color="#EF6C00", alpha=0.85)
        ax2.set_yticks(np.arange(len(keys)))
        ax2.set_yticklabels([k.replace("_", " ") for k in keys], fontsize=8.5)
        ax2.invert_yaxis()
        ax2.set_xlabel("Share of False Negatives (%)")
        ax2.set_title(f"False-Negative Patterns (Test FN n={err['test']['total_false_negatives']:,})")
    fig.tight_layout()
    p10 = EVAL_CHARTS_DIR / "10_error_analysis_categories_test.png"
    fig.savefig(p10)
    plt.close(fig)
    generated.append(p10.relative_to(PROJECT_ROOT).as_posix())

    return generated


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run WebKnit Block 3 feature extraction, six-model tuning, evaluation, and chart export."
    )
    parser.add_argument("--seed", type=int, default=42, help="Global random seed (default: 42).")
    parser.add_argument(
        "--knn-train-subset",
        type=int,
        default=40_000,
        help="Deterministic domain-grouped training subset size for KNN (default: 40000).",
    )
    parser.add_argument(
        "--n-bootstrap",
        type=int,
        default=200,
        help="Domain-grouped cluster bootstrap iterations on held-out test (default: 200).",
    )
    parser.add_argument(
        "--n-jobs",
        type=int,
        default=4,
        help="CPU worker count bounded for student laptop RAM (default: 4).",
    )
    parser.add_argument(
        "--force-feature-extract",
        action="store_true",
        help="Recompute cached feature Parquet files from scratch.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    results = run_block3_training_and_evaluation(
        seed=args.seed,
        knn_train_subset=args.knn_train_subset,
        n_bootstrap=args.n_bootstrap,
        n_jobs=args.n_jobs,
        force_feature_extract=args.force_feature_extract,
    )
    print("\n=== Rendering Model Evaluation Charts ===")
    charts = render_evaluation_charts(results)
    for c in charts:
        print(f"  Saved chart: {c}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
