from app.ml.features import FEATURES, extract


def test_https_feature():
    assert extract("https://example.com")["https_token"] == 0


def test_ip_detection():
    assert extract("http://192.0.2.1/login")["ip"] == 1


def test_feature_schema_is_stable():
    values = extract("https://login.example.com/account?id=123")
    assert list(values) == FEATURES
    assert len(FEATURES) == 44
    assert values["phish_hints"] >= 1
    assert values["ratio_digits_url"] > 0


def test_url_without_scheme_is_supported():
    values = extract("example.com/login")
    assert values["length_hostname"] == len("example.com")


def test_known_shortener_flag():
    assert extract("https://bit.ly/abc")["shortening_service"] == 1
