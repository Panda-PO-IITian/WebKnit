"""Run from a private checkout with python -m experiments.phase3.evaluate."""

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, confusion_matrix

from ml.features.feature_schema import FEATURE_NAMES
from ml.features.url_extractor import extract_features_dataframe
from ml.training.split_manager import load_external_unseen_benchmark

out = Path(__file__).resolve().parent


def digest(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def features(name, frame):
    cache = Path("data/processed/features") / (name + "_url_features_v1.parquet")
    df = pd.read_parquet(cache)
    assert len(df) == len(frame) and list(df) == list(FEATURE_NAMES)
    idx = np.linspace(0, len(df) - 1, 200, dtype=int)
    np.testing.assert_allclose(
        df.iloc[idx].values,
        extract_features_dataframe(frame.original_url.iloc[idx]).values,
        atol=1e-5,
    )
    return df.to_numpy(dtype=np.float32)


def variants(rows, n):
    pattern = r"(?i)^(https?://)?www\."
    chosen = rows[rows.original_url.str.match(pattern, na=False)].sample(n, random_state=42)
    urls = chosen.original_url.str.replace(pattern, r"\1", regex=True)
    return extract_features_dataframe(urls).to_numpy(
        dtype=np.float32
    ), chosen.standard_label.to_numpy(dtype=int)


def train(x, y):
    model = HistGradientBoostingClassifier(
        max_iter=160,
        learning_rate=0.1,
        max_leaf_nodes=31,
        min_samples_leaf=30,
        l2_regularization=1,
        early_stopping=False,
        random_state=42,
    )
    return model.fit(x, y)


def main():
    manifest = "data/manifests/splits/split_manifest_v1.parquet"
    m = pd.read_parquet(
        manifest,
        columns=[
            "original_url",
            "standard_label",
            "split",
            "url_fingerprint",
            "registrable_domain",
        ],
    )
    assert m.groupby("registrable_domain").split.nunique().max() == 1
    x = features("webknit_url_corpus_v1", m)
    y = m.standard_label.to_numpy(dtype=int)
    tr, va, te = [m.split.eq(k).to_numpy() for k in ["train", "val", "test"]]
    print("Training split", tr.sum(), flush=True)
    extra, ey = variants(m[tr], 50000)
    stress, sy = variants(m[va], 10000)
    print("Training control", flush=True)
    control = train(x[tr], y[tr])
    joblib.dump(control, out / "control.joblib")
    print("Training candidate", flush=True)
    candidate = train(np.vstack([x[tr], extra]), np.r_[y[tr], ey])
    model_path = out / "candidate.joblib"
    joblib.dump(candidate, model_path, compress=3)
    candidate = joblib.load(model_path)
    evaluate(m, x, y, va, te, stress, sy, control, candidate, model_path, manifest)


def metrics(y, p, t, depth):
    pred = p >= t
    tn, fp, fn, tp = map(int, confusion_matrix(y, pred, labels=[0, 1]).ravel())
    result = dict(
        tn=tn,
        fp=fp,
        fn=fn,
        tp=tp,
        accuracy=(tp + tn) / len(y),
        precision=tp / (tp + fp),
        recall=tp / (tp + fn),
        f1=2 * tp / (2 * tp + fp + fn),
        fpr=fp / (tn + fp),
        average_precision=float(average_precision_score(y, p)),
    )
    for name, mask in [("zero", depth == 0), ("other", depth != 0)]:
        legit = mask & (y == 0)
        result[name] = dict(legitimate=int(legit.sum()), false_alarms=int(pred[legit].sum()))
    return result


def select(y, p, min_recall):
    # Maximize validation F1 within one percentage point of baseline recall or higher.
    options = []
    for i in range(1, 100):
        pred = p >= i / 100
        tp = int(y[pred].sum())
        if tp / y.sum() >= min_recall:
            options.append((2 * tp / (int(pred.sum()) + int(y.sum())), i / 100))
    return max(options)[1]


def evaluate(m, x, y, va, te, stress, sy, control, candidate, model_path, manifest):
    baseline = Path("artifacts/models/random_forest/model.joblib")
    rf = joblib.load(baseline)
    rf.named_steps["classifier"].n_jobs = 2
    models = {"baseline": rf, "control": control, "candidate": candidate}
    idx = list(FEATURE_NAMES).index("subdomain_count")
    val = {k: v.predict_proba(x[va])[:, 1] for k, v in models.items()}
    floor = float((val["baseline"][y[va] == 1] >= 0.4).mean()) - 0.01
    thresholds = {k: (0.4 if k == "baseline" else select(y[va], p, floor)) for k, p in val.items()}
    print("Locked thresholds", thresholds, flush=True)
    ext, _ = load_external_unseen_benchmark(set(m.registrable_domain), set(m.url_fingerprint))
    ex = features("external_url_phish_v2", ext)
    assert len(ex) == 88840
    results = {}
    for split, a, b in [
        ("validation", x[va], y[va]),
        ("synthetic", stress, sy),
        ("test", x[te], y[te]),
        ("external", ex, ext.standard_label.to_numpy(dtype=int)),
    ]:
        results[split] = {}
        for k, v in models.items():
            p = val[k] if split == "validation" else v.predict_proba(a)[:, 1]
            results[split][k] = metrics(b, p, thresholds[k], a[:, idx])
            if k != "baseline":
                results[split][k + "_fixed"] = metrics(b, p, 0.4, a[:, idx])
        print(split, flush=True)
    for k, expected in [
        ("test", [85184, 2279, 4983, 41032]),
        ("external", [57827, 25196, 261, 5556]),
    ]:
        assert [results[k]["baseline"][key] for key in ("tn", "fp", "fn", "tp")] == expected
    train_legit = m.split.eq("train").to_numpy() & (y == 0)
    record = dict(
        thresholds=thresholds,
        features=list(FEATURE_NAMES),
        results=results,
        training_legitimate=int(train_legit.sum()),
        training_no_subdomain=int((x[train_legit, idx] == 0).sum()),
        sha256={
            p.name: digest(p)
            for p in [baseline, model_path, out / "control.joblib", Path(manifest)]
        },
    )
    (out / "results.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
