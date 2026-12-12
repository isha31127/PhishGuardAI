from app.ml.predict import url_components


def test_url_components_are_separated():
    parts = url_components("https://login.verify.example.com:8443/account/reset?id=7#top")
    assert parts["scheme"] == "https"
    assert parts["subdomain"] == "login.verify"
    assert parts["domain"] == "example"
    assert parts["tld"] == ".com"
    assert parts["port"] == 8443
    assert parts["path"] == "/account/reset"
    assert parts["query"] == "id=7"
    assert parts["fragment"] == "top"
