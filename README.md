# PhishGuard AI

PhishGuard AI is a web application for classifying a submitted URL as **phishing** or **legitimate**. It uses FastAPI, HTML/CSS/JavaScript, SQLite and scikit-learn.

## Dataset integrated

The project includes `ml/datasets/phishing.csv` (the supplied dataset). It contains 11,430 records and 89 columns:
- `url`: URL string
- `status`: target label (`phishing` or `legitimate`)
- Remaining columns: precomputed URL, page-content, hyperlink, domain-registration and reputation features.

The training pipeline recognizes `status` automatically (it also supports the starter format `url,label`). It removes rows with missing/empty URLs and duplicate URLs.

### Important feature-design decision

A user scanning a URL only provides the URL string. The application does not visit that website, inspect its HTML, query WHOIS, or call reputation services. Therefore, the live model uses **44 URL-derived features** recalculated from the raw URL. It deliberately does not train on webpage/HTML, hyperlink, WHOIS, or reputation fields that cannot be reproduced during a normal scan.

The feature extraction code is shared between model training and live prediction:
`backend/app/ml/features.py`.

## Run locally (Windows PowerShell)

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python -m app.db_init
python -m app.ml.train --data ..\ml\datasets\phishing.csv
uvicorn app.main:app --reload
```

Open:
- App: http://127.0.0.1:8000
- API docs: http://127.0.0.1:8000/docs

Register at `/register.html`, log in, and submit a URL from the dashboard. The trained model is saved to `backend/app/ml/artifacts/phishing_pipeline.joblib`; training also writes `model_metadata.json` beside it.

## Model training and evaluation

The training script compares Logistic Regression, Random Forest, Extra Trees and Gradient Boosting. It uses a stratified 75/25 train/test split (`random_state=42`) and selects the model with the highest phishing-class F1 score.

Training run on the supplied CSV selected **Random Forest**:
- Accuracy: **88.38%**
- Phishing precision: **88.81%**
- Phishing recall: **87.82%**
- Phishing F1: **88.31%**

These are results from one random holdout split using URL-derived features. They are not a guarantee of performance on new URLs. The dataset may contain related URLs or collection-time patterns across the split; stronger evaluation should use a time-based or source/domain-grouped split and a separate recent test set.

To retrain after replacing the CSV:

```powershell
python -m app.ml.train --data ..\ml\datasets\phishing.csv
```

Restart the API after retraining so the application loads the new model.

## API overview

All API routes are under `/api/v1`:
- `GET /health`
- `POST /auth/register`
- `POST /auth/login`
- `GET /auth/me`
- `POST /scans`
- `GET /scans`
- `GET /scans/{scan_id}`
- `DELETE /scans/{scan_id}`
- `GET /dashboard/stats` (role-aware)
- `POST /scans/{scan_id}/feedback`
- `GET /admin/overview` (admin only)
- `GET /admin/scans` and `GET /admin/scans/{scan_id}` (admin only)
- `GET /admin/users` (admin only)

## Tests

From the `backend` directory:

```powershell
pytest
```

## Safety and limitations

- The app analyzes URL text only; it does **not** open or fetch the submitted website.
- A “legitimate” prediction is not proof that a website is safe. Do not use the result as the sole basis for security decisions.
- New accounts are users by default. An administrator must be explicitly provisioned with `ADMIN_EMAIL` or `set_admin.py`.
- Before deployment, configure a strong random `SECRET_KEY`, HTTPS, rate limiting, secure cookie/token handling, logging, and a security review.

## Role-based dashboards and explainability

PhishGuard AI now provides separate interfaces:

- **User dashboard** (`/dashboard.html`): shows only the signed-in user's scan totals, legitimate/phishing counts, recent scans and per-scan SHAP feature contributions.
- **Administrator console** (`/admin-dashboard.html`): shows platform-wide totals, registered users, all scans, filters, and a URL investigation view with parsed URL components, all 44 extracted model features, and SHAP contributions.

The API enforces administrator access on `/api/v1/admin/*`. Hiding the admin page is not the security boundary; the backend role check is. Normal users can only read or delete their own scans.

### Configure the first administrator

Do not make the first registrant an administrator. Set an explicit administrator email in `backend/.env` before registering that account:

```env
ADMIN_EMAIL=admin@example.com
SECRET_KEY=replace-with-a-long-random-secret
DATABASE_PATH=./data/phishguard.db
MODEL_PATH=./app/ml/artifacts/phishing_pipeline.joblib
```

Register using exactly that email address. Other registrations receive the `user` role. To promote an already registered account, run from the `backend` directory:

```powershell
python set_admin.py admin@example.com
```

### SHAP explanations

Install dependencies from `backend/requirements.txt`. The prediction pipeline uses TreeSHAP on the Random Forest estimator and returns per-feature SHAP values. Positive values move the model output toward the phishing class; negative values move it toward the legitimate class. SHAP output is computed for the scanned URL and stored with that scan's analysis. If SHAP cannot explain the current model, the UI explicitly reports that the explanation is unavailable rather than inventing values.

### URL investigation fields

The administrator detail view separates parsed URL parts (scheme, hostname, subdomain, domain label, TLD, port, path, query and fragment) from the numeric/categorical feature vector consumed by the model. The scanner still analyzes the submitted URL text only; it does not visit the destination website.

### Run locally

```powershell
cd backend
python -m venv .venv
.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/`, register/login, and the application redirects administrators and users to their respective dashboards.
