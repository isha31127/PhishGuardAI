from functools import lru_cache
from urllib.parse import urlsplit
import joblib
import pandas as pd
from app.config import model_path
from app.ml.features import extract, FEATURES

@lru_cache(maxsize=1)
def load_model():
    path = model_path()
    return joblib.load(path) if path.exists() else None

def url_components(url):
    parsed = urlsplit(url if "://" in url else "http://" + url)
    host = parsed.hostname or ""
    labels = host.split(".") if host else []
    domain = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
    tld = labels[-1] if len(labels) >= 2 else ""
    try: port = parsed.port
    except ValueError: port = "Invalid port"
    return {"scheme": parsed.scheme or "(none)", "username": parsed.username or "",
            "subdomain": ".".join(labels[:-2]) if len(labels)>2 else "",
            "domain": domain, "tld": "." + tld if tld else "", "hostname": host,
            "port": port if port is not None else "Default", "path": parsed.path or "/",
            "query": parsed.query, "fragment": parsed.fragment, "has_query": bool(parsed.query),
            "has_fragment": bool(parsed.fragment)}

def _shap_explanation(model, frame, features):
    """Return real TreeSHAP contributions when SHAP is installed; never fabricate values."""
    try:
        import shap
        estimator = model.steps[-1][1] if hasattr(model, "steps") else model
        transformed = model[:-1].transform(frame) if hasattr(model, "steps") and len(model.steps)>1 else frame
        explainer = shap.TreeExplainer(estimator)
        values = explainer.shap_values(transformed)
        classes = list(getattr(estimator, "classes_", []))
        idx = classes.index("phishing") if "phishing" in classes else (1 if len(classes)>1 else 0)
        if isinstance(values, list): row = values[idx][0]
        else:
            import numpy as np
            arr = np.asarray(values)
            if arr.ndim == 3: row = arr[0, :, idx]
            elif arr.ndim == 2: row = arr[0]
            else: row = arr.reshape(-1)
        result = [{"feature": name, "value": features[name], "shap_value": round(float(v), 6)} for name,v in zip(FEATURES,row)]
        result.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
        return {"available": True, "method": "TreeSHAP", "base_value": None, "contributions": result, "top_contributions": result[:10]}
    except Exception as exc:
        return {"available": False, "method": "TreeSHAP", "message": "SHAP explanation unavailable. Install dependencies and verify model compatibility.", "detail": str(exc)[:240], "contributions": [], "top_contributions": []}

def predict(url):
    model = load_model()
    features = extract(url)
    components = url_components(url)
    if model is None:
        return {"prediction":"unknown","confidence":0.0,"phishing_probability":0.0,"risk_level":"unavailable",
                "explanation":[],"mode":"model_missing","features":features,"url_components":components,
                "shap_analysis":{"available":False,"message":"No trained model found.","contributions":[]}}
    row = pd.DataFrame([[features[name] for name in FEATURES]], columns=FEATURES)
    prediction = str(model.predict(row)[0])
    probabilities = model.predict_proba(row)[0] if hasattr(model,"predict_proba") else []
    classes = list(model.classes_) if hasattr(model,"classes_") else []
    confidence = float(max(probabilities)) if len(probabilities) else 0.0
    phishing_probability = float(probabilities[classes.index("phishing")]) if "phishing" in classes else 0.0
    explanation=[]
    if features["ip"]: explanation.append("Hostname is an IP address.")
    if features["punycode"]: explanation.append("Hostname contains punycode.")
    if features["phish_hints"]: explanation.append("URL contains credential/account lure terms.")
    if features["nb_at"]: explanation.append("URL contains @, which can obscure the destination.")
    if features["shortening_service"]: explanation.append("Hostname is a known URL shortener.")
    if features["suspicious_tld"]: explanation.append("Hostname uses a TLD in the heuristic watchlist.")
    if not explanation: explanation.append("No listed high-signal URL indicators were detected.")
    return {"prediction":prediction,"confidence":round(confidence,4),"phishing_probability":round(phishing_probability,4),
            "risk_level":"high" if prediction=="phishing" else "lower","explanation":explanation,"mode":"trained_model",
            "features":features,"url_components":components,"shap_analysis":_shap_explanation(model,row,features)}
