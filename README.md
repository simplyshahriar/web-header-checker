# Web Security Header Checker

A safe, public demo tool by **Hasnain** — penetration tester specialising in
web application security.

It checks a website's HTTP security headers and cookie flags, scores them,
and prints practical remediation advice. It sends a single normal GET
request, exactly like a browser — no exploitation, no scanning, no payloads.

## What it checks

- HSTS (`Strict-Transport-Security`)
- Content-Security-Policy
- `X-Content-Type-Options`
- `X-Frame-Options` (clickjacking protection)
- `Referrer-Policy`
- `Permissions-Policy`
- Information-disclosure headers (`Server`, `X-Powered-By`, ...)
- Cookie flags: `HttpOnly`, `Secure`, `SameSite`

## Usage

```bash
python3 header_checker.py example.com
python3 header_checker.py https://example.com --json
```

No dependencies — Python 3 standard library only.

## Tests

```bash
python3 -m pytest tests/
```

## Authorised use

Only run this against websites you own or have explicit permission to test.
This is a defensive/demo tool for learning and portfolio purposes.

## About the author

Ethical hacker and penetration tester specialising in web application
security, with programming skills in Python, Go, Java, and C++, and
expertise in AI-assisted development.
