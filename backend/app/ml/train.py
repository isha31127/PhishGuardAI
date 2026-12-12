import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier, GradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.config import model_path
from app.ml.features import extract, FEATURES


def normalize_label(value):
    value = str(value).strip().lower()
    if value in {"1", "phishing", "phish", "malicious"}:
        return "phishing"
    if value in {"0", "legitimate", "legit", "benign", "safe"}:
        return "legitimate"
    raise ValueError(f"Unknown label value: {value!r}")


def train(csv_path):
    df = pd.read_csv(csv_path)
    if "url" not in df.columns:
        raise ValueError("Dataset must contain a 'url' column.")
    label_column = "status" if "status" in df.columns else "label" if "label" in df.columns else None
    if label_column is None:
        raise ValueError("Dataset must contain a 'status' or 'label' target column.")

    original_rows = len(df)
    df = df.dropna(subset=["url", label_column]).copy()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].ne("")]
    df["target"] = df[label_column].map(normalize_label)
    df = df.drop_duplicates(subset=["url"])
    if df["target"].nunique() != 2 or df["target"].value_counts().min() < 2:
        raise ValueError("Need at least two samples from each class.")

    # Recalculate the same URL-only features used by the live scanner. The
    # dataset's page/HTML/WHOIS/reputation columns are deliberately excluded.
    feature_rows = []
    valid_indices = []
    for idx, value in df["url"].items():
        try:
            feature_rows.append(extract(value))
            valid_indices.append(idx)
        except (ValueError, TypeError):
            continue
    df = df.loc[valid_indices]
    X = pd.DataFrame(feature_rows, columns=FEATURES, index=df.index)
    y = df["target"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    models = {
        "logistic_regression": make_pipeline(
            SimpleImputer(), StandardScaler(),
            LogisticRegression(max_iter=2000, class_weight="balanced")
        ),
        "random_forest": make_pipeline(
            SimpleImputer(),
            RandomForestClassifier(n_estimators=180, max_depth=20, min_samples_leaf=2, class_weight="balanced", random_state=42, n_jobs=-1)
        ),
        "extra_trees": make_pipeline(
            SimpleImputer(),
            ExtraTreesClassifier(n_estimators=180, max_depth=20, min_samples_leaf=2, class_weight="balanced", random_state=42, n_jobs=-1)
        ),
        "gradient_boosting": make_pipeline(SimpleImputer(), GradientBoostingClassifier(random_state=42)),
    }

    results = {}
    best_name, best_model, best_f1 = None, None, -1
    for name, model in models.items():
        model.fit(X_train, y_train)
        predictions = model.predict(X_test)
        scores = {
            "accuracy": round(accuracy_score(y_test, predictions), 4),
            "precision_phishing": round(precision_score(y_test, predictions, pos_label="phishing", zero_division=0), 4),
            "recall_phishing": round(recall_score(y_test, predictions, pos_label="phishing", zero_division=0), 4),
            "f1_phishing": round(f1_score(y_test, predictions, pos_label="phishing", zero_division=0), 4),
        }
        results[name] = scores
        if scores["f1_phishing"] > best_f1:
            best_name, best_model, best_f1 = name, model, scores["f1_phishing"]

    artifact = model_path()
    artifact.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, artifact)
    metadata = {
        "selected_model": best_name,
        "features": FEATURES,
        "feature_count": len(FEATURES),
        "metrics": results,
        "rows_in_source": original_rows,
        "rows_used": len(df),
        "rows_skipped_or_removed": original_rows - len(df),
        "target_column": label_column,
        "class_distribution": y.value_counts().to_dict(),
        "evaluation": "Stratified 75/25 holdout split; random_state=42.",
        "feature_policy": "URL-only features recomputed from the URL; webpage, hyperlink, WHOIS and reputation columns are not used.",
        "classification_report": classification_report(y_test, best_model.predict(X_test), output_dict=True, zero_division=0),
        "warning": "Holdout metrics are an initial estimate, not proof of real-world performance. Validate on newer, independent URLs before deployment."
    }
    artifact.with_name("model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(json.dumps(metadata, indent=2))
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train PhishGuard AI from a URL/status CSV dataset.")
    parser.add_argument("--data", required=True, help="CSV path with url and status (or label) columns.")
    train(parser.parse_args().data)
