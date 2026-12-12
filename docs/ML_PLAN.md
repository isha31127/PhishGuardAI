# Machine-learning plan

## Dataset
The supplied `ml/datasets/phishing.csv` has 11,430 rows, a `url` column, a `status` target, and 87 additional engineered columns. The target is balanced in the source file (5,715 legitimate and 5,715 phishing).

## Training design
`backend/app/ml/train.py` accepts `url,status` and the starter `url,label` schema. It cleans missing/empty URLs, normalizes class labels, and removes duplicate URLs.

The app uses 44 URL-derived columns defined in `backend/app/ml/features.py`. Both training and inference call the same `extract()` function, avoiding a train/serve feature mismatch. Page/HTML, hyperlink, WHOIS, and external reputation fields are excluded because the live app does not collect them.

## Model selection
Four scikit-learn models are compared using a stratified 75/25 holdout split. The model with the best phishing F1 is persisted as a joblib pipeline. Metrics and feature metadata are saved in `model_metadata.json`.

## Current run
Random Forest selected; holdout accuracy 0.8838, phishing precision 0.8881, recall 0.8782, F1 0.8831.

These results are preliminary. Validate using a time-based split or group split by registrable domain/source to reduce near-duplicate/domain leakage, and evaluate on newer independently collected URLs before claiming production performance.

## Inference boundary
The scanner only parses the submitted URL. It does not fetch pages, parse DOM/HTML, inspect hyperlinks, query DNS/WHOIS, or consult third-party threat feeds. Its output is a model estimate, not a safety guarantee.
