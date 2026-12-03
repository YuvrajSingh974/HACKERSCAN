"""
HackerScan v1: passive, non-intrusive checks only.
Only scan websites you own or have explicit permission to assess.
No exploit payloads, brute force, crawling, or intrusive port scans.
"""
import ipaddress
import socket
import ssl
from urllib.parse import urlparse, urlunparse
import requests

TIMEOUT = 8
USER_AGENT = "HackerScan/1.0 (authorized passive security audit)"

def _public_host(hostname):
    try:
        records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("Could not resolve that domain name.")
    ips = {item[4][0] for item in records}
    if not ips:
        raise ValueError("No IP address was found for this domain.")
    for raw in ips:
        ip = ipaddress.ip_address(raw)
        if not ip.is_global:
            raise ValueError("Private, local, or reserved network targets are not allowed.")
    return ips

def _normalise_url(raw):
    if not raw:
        raise ValueError("Enter a website URL.")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Use a valid http:// or https:// website URL.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded usernames or passwords are not accepted.")
    if parsed.port and parsed.port not in (80, 443):
        raise ValueError("For this starter version, only standard web ports 80 and 443 are supported.")
    _public_host(parsed.hostname)
    path = parsed.path or "/"
    return urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))

def _safe_get(url):
    current = url
    for _ in range(4):
        p = urlparse(current)
        _public_host(p.hostname)
        response = requests.get(
            current, timeout=TIMEOUT, allow_redirects=False,
            headers={"User-Agent": USER_AGENT}, stream=True, verify=True
        )
        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location:
                break
            from urllib.parse import urljoin
            current = urljoin(current, location)
            np = urlparse(current)
            if np.scheme not in ("http", "https") or not np.hostname:
                raise ValueError("The website redirected to an unsupported address.")
            continue
        return response, current
    raise ValueError("Too many redirects. Scan stopped for safety.")

def _finding(title, severity, detail, fix):
    return {"title": title, "severity": severity, "detail": detail, "fix": fix}

def scan_website(raw_url):
    target = _normalise_url(raw_url)
    findings = []
    response = None
    try:
        response, final_url = _safe_get(target)
        headers = {k.lower(): v for k, v in response.headers.items()}
        status = response.status_code
        if urlparse(final_url).scheme != "https":
            findings.append(_finding("HTTPS is not enforced", "High",
                "The supplied URL completed without HTTPS. Data sent over plain HTTP may be exposed in transit.",
                "Enable HTTPS with a valid certificate and redirect all HTTP traffic to HTTPS."))
        if "strict-transport-security" not in headers:
            findings.append(_finding("HSTS header missing", "Medium",
                "Strict-Transport-Security was not observed in the response.",
                "After confirming HTTPS works across the site, configure an appropriate HSTS policy."))
        if "content-security-policy" not in headers:
            findings.append(_finding("Content-Security-Policy missing", "Medium",
                "A Content-Security-Policy response header was not observed.",
                "Define a restrictive CSP that matches the scripts, styles, images, and other resources your site needs."))
        if "x-content-type-options" not in headers:
            findings.append(_finding("X-Content-Type-Options missing", "Low",
                "The browser MIME-sniffing protection header was not observed.",
                "Set X-Content-Type-Options: nosniff."))
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
            findings.append(_finding("Clickjacking protection not observed", "Low",
                "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
                "Set an appropriate frame-ancestors CSP directive or X-Frame-Options."))
        if "referrer-policy" not in headers:
            findings.append(_finding("Referrer-Policy missing", "Low",
                "A Referrer-Policy header was not observed.",
                "Set a policy such as strict-origin-when-cross-origin after reviewing application needs."))
        set_cookie = response.headers.get("Set-Cookie", "")
        if set_cookie:
            low_cookie = set_cookie.lower()
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in low_cookie]
            if missing:
                findings.append(_finding("Cookie security attributes need review", "Medium",
                    "The sampled Set-Cookie response appears to omit: " + ", ".join(missing) + ". Multiple cookies may need separate review.",
                    "Set Secure on HTTPS cookies, HttpOnly where JavaScript access is unnecessary, and an appropriate SameSite value."))
        server = headers.get("server", "")
        if server and any(ch.isdigit() for ch in server):
            findings.append(_finding("Server banner may disclose version details", "Low",
                "The Server response header contains a possible version string: " + server[:100],
                "Consider suppressing detailed server version banners where supported."))
        if status >= 400:
            findings.append(_finding("Website returned an HTTP error", "Info",
                f"The page returned HTTP status {status}. This may be expected for some URLs.",
                "Confirm the URL is correct and review server/application logs if this is unexpected."))
        if not findings:
            findings.append(_finding("No issues detected by passive checks", "Info",
                "The limited checks in this starter scanner did not identify the listed configuration issues. This is not proof that the site is secure.",
                "Continue with authenticated, scope-approved testing and regular security reviews."))
        # Score is a heuristic for the checks in this starter version, not a certification.
        deductions = {"Critical": 30, "High": 20, "Medium": 10, "Low": 4, "Info": 0}
        score = max(0, 100 - sum(deductions.get(x["severity"], 0) for x in findings))
        high_count = sum(x["severity"] in ("Critical", "High") for x in findings)
        medium_count = sum(x["severity"] == "Medium" for x in findings)
        risk = "High" if high_count else ("Medium" if medium_count else "Low")
        return {"target": final_url, "score": score, "risk": risk, "findings": findings}
    except requests.exceptions.SSLError:
        raise ValueError("TLS certificate validation failed. Check the site's HTTPS certificate.")
    except requests.RequestException:
        raise ValueError("Could not connect to the website. It may be offline or blocking requests.")
    finally:
        if response is not None:
            response.close()
