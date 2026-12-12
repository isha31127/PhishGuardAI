"""URL-only feature extraction shared by training and live prediction.

These features are intentionally computable from the submitted URL string. We do
not fetch the website, inspect its HTML, query WHOIS, or rely on reputation APIs.
"""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

FEATURES = [
    "length_url", "length_hostname", "ip", "nb_dots", "nb_hyphens",
    "nb_at", "nb_qm", "nb_and", "nb_or", "nb_eq", "nb_underscore",
    "nb_tilde", "nb_percent", "nb_slash", "nb_colon", "nb_comma",
    "nb_semicolumn", "nb_dollar", "nb_www", "nb_com", "nb_dslash",
    "http_in_path", "https_token", "ratio_digits_url", "ratio_digits_host",
    "punycode", "port", "nb_subdomains", "prefix_suffix",
    "shortening_service", "path_extension", "length_words_raw",
    "char_repeat", "shortest_words_raw", "shortest_word_host",
    "shortest_word_path", "longest_words_raw", "longest_word_host",
    "longest_word_path", "avg_words_raw", "avg_word_host",
    "avg_word_path", "phish_hints", "suspicious_tld",
]

PHISH_HINTS = (
    "login", "signin", "verify", "verification", "update", "secure",
    "account", "password", "banking", "confirm", "paypal", "wallet",
)
SHORTENERS = {
    "bit.ly", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rb.gy", "shorturl.at",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "country", "gq",
    "tk", "ml", "cf", "ga", "rest", "fit",
}


def _word_stats(value):
    words = [w for w in re.split(r"[^a-zA-Z0-9]+", value.lower()) if w]
    if not words:
        return 0, 0, 0, 0.0
    lengths = [len(w) for w in words]
    return len(words), min(lengths), max(lengths), sum(lengths) / len(lengths)


def extract(url):
    raw = str(url).strip()
    if not raw:
        raise ValueError("URL cannot be empty")
    parsed = urlsplit(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("URL must contain a hostname")

    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0

    host_labels = [part for part in host.split(".") if part]
    path = parsed.path or ""
    lower = raw.lower()
    digits_url = sum(ch.isdigit() for ch in raw)
    digits_host = sum(ch.isdigit() for ch in host)
    raw_words = _word_stats(raw)
    host_words = _word_stats(host)
    path_words = _word_stats(path)
    tld = host_labels[-1] if host_labels else ""
    hostname_port = parsed.port  # validates malformed ports
    repeated = max((len(m.group(0)) for m in re.finditer(r"(.)\1+", raw)), default=0)

    return {
        "length_url": len(raw),
        "length_hostname": len(host),
        "ip": has_ip,
        "nb_dots": raw.count("."),
        "nb_hyphens": raw.count("-"),
        "nb_at": raw.count("@"),
        "nb_qm": raw.count("?"),
        "nb_and": raw.count("&"),
        "nb_or": raw.count("|"),
        "nb_eq": raw.count("="),
        "nb_underscore": raw.count("_"),
        "nb_tilde": raw.count("~"),
        "nb_percent": raw.count("%"),
        "nb_slash": raw.count("/"),
        "nb_colon": raw.count(":"),
        "nb_comma": raw.count(","),
        "nb_semicolumn": raw.count(";"),
        "nb_dollar": raw.count("$"),
        "nb_www": lower.count("www"),
        "nb_com": lower.count(".com"),
        "nb_dslash": lower.count("//"),
        "http_in_path": int("http" in path.lower()),
        "https_token": int("https" in host),
        "ratio_digits_url": digits_url / len(raw) if raw else 0.0,
        "ratio_digits_host": digits_host / len(host) if host else 0.0,
        "punycode": int("xn--" in host),
        "port": int(hostname_port is not None),
        "nb_subdomains": max(0, len(host_labels) - 2),
        "prefix_suffix": int("-" in host),
        "shortening_service": int(host in SHORTENERS or any(host.endswith("." + s) for s in SHORTENERS)),
        "path_extension": int(bool(re.search(r"\.[a-zA-Z0-9]{1,8}$", path))),
        "length_words_raw": raw_words[0],
        "char_repeat": repeated,
        "shortest_words_raw": raw_words[1],
        "shortest_word_host": host_words[1],
        "shortest_word_path": path_words[1],
        "longest_words_raw": raw_words[2],
        "longest_word_host": host_words[2],
        "longest_word_path": path_words[2],
        "avg_words_raw": raw_words[3],
        "avg_word_host": host_words[3],
        "avg_word_path": path_words[3],
        "phish_hints": sum(lower.count(word) for word in PHISH_HINTS),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
    }
