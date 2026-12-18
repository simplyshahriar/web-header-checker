import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from header_checker import analyse, normalise_url

def test_normalise_url():
    assert normalise_url("example.com") == "https://example.com"
    assert normalise_url("http://example.com") == "http://example.com"

def test_analyse_missing_headers():
    report = analyse("https://example.com", 200, "https://example.com", {"Server": "Apache"})
    assert report["score"] == "0/6"
    assert report["info_leak_headers"][0]["header"] == "server"

def test_analyse_good_headers():
    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=()",
        "Set-Cookie": "session=abc; HttpOnly; Secure; SameSite=Lax",
    }
    report = analyse("https://example.com", 200, "https://example.com", headers)
    assert report["score"] == "6/6"
    assert all(report["cookies"][0]["flags"].values())
