#!/usr/bin/env python3
"""
Web Security Header Checker — a safe, public demo tool by Hasnain.

Checks a website's HTTP security headers and cookie flags and prints a
simple report with remediation advice. It only sends one normal GET
request, the same as a browser. Use it only on sites you own or have
permission to test.
"""
import argparse
import json
import sys
import urllib.request
import urllib.error

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "Forces HTTPS. Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "content-security-policy": ("CSP", "Mitigates XSS. Add a Content-Security-Policy suited to your site."),
    "x-content-type-options": ("X-Content-Type-Options", "Stops MIME sniffing. Add: X-Content-Type-Options: nosniff"),
    "x-frame-options": ("X-Frame-Options", "Prevents clickjacking. Add: X-Frame-Options: DENY (or use CSP frame-ancestors)."),
    "referrer-policy": ("Referrer-Policy", "Controls referrer leakage. Add: Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": ("Permissions-Policy", "Restricts browser features. Add a Permissions-Policy for camera/microphone/geolocation."),
}

INFO_LEAK_HEADERS = ["server", "x-powered-by", "x-aspnet-version"]


def normalise_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def fetch_headers(url: str, timeout: int = 10):
    req = urllib.request.Request(url, headers={"User-Agent": "WebHeaderChecker/1.0 (security demo tool)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.geturl(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.geturl(), dict(e.headers or {})


def analyse(url: str, status: int, final_url: str, headers: dict) -> dict:
    lower = {k.lower(): v for k, v in headers.items()}
    checks = []
    for header, (name, advice) in SECURITY_HEADERS.items():
        present = header in lower
        checks.append({"header": name, "present": present,
                       "value": lower.get(header), "advice": None if present else advice})
    leaks = [{"header": h, "value": lower[h]} for h in INFO_LEAK_HEADERS if h in lower]
    cookies = []
    raw_cookie = lower.get("set-cookie")
    if raw_cookie:
        flags = {f: (f in raw_cookie.lower()) for f in ("httponly", "secure", "samesite")}
        cookies.append({"flags": flags})
    score = sum(1 for c in checks if c["present"])
    return {
        "url": url, "final_url": final_url, "status": status,
        "https": final_url.startswith("https://"),
        "score": f"{score}/{len(checks)}",
        "checks": checks, "info_leak_headers": leaks, "cookies": cookies,
    }


def print_report(report: dict) -> None:
    print(f"\nTarget : {report['final_url']}")
    print(f"Status : {report['status']}   HTTPS: {'yes' if report['https'] else 'NO'}")
    print(f"Score  : {report['score']} security headers present\n")
    for c in report["checks"]:
        mark = "[+]" if c["present"] else "[-]"
        print(f"{mark} {c['header']}")
        if c["present"]:
            print(f"      {c['value']}")
        else:
            print(f"      Fix: {c['advice']}")
    if report["info_leak_headers"]:
        print("\nInformation disclosure headers (consider removing):")
        for leak in report["info_leak_headers"]:
            print(f"  ! {leak['header']}: {leak['value']}")
    for cookie in report["cookies"]:
        missing = [f for f, ok in cookie["flags"].items() if not ok]
        if missing:
            print(f"\nCookie missing flags: {', '.join(missing)}")
        else:
            print("\nCookie flags look good (HttpOnly, Secure, SameSite).")
    print()


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a website's HTTP security headers (demo tool).")
    parser.add_argument("url", help="Website to check, e.g. example.com")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--timeout", type=int, default=10)
    args = parser.parse_args()

    url = normalise_url(args.url)
    try:
        status, final_url, headers = fetch_headers(url, timeout=args.timeout)
    except Exception as exc:
        print(f"Error: could not reach {url} ({exc})", file=sys.stderr)
        return 1

    report = analyse(url, status, final_url, headers)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
