from __future__ import annotations

import base64
import json
import re
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse

from bs4 import BeautifulSoup

from .client import LabClient
from .models import Finding, ReconState

ADMIN_PATHS = ["admin", "admin-panel", "admin_panel", "admin_controls", "admin-controls"]
FORGOT_PASSWORD_PATHS = [
    "forgotpassword",
    "new-password",
    "forgot-password",
    "newpassword",
    "new_password",
]
TRACKER_NEEDLE = '<img src="/resources/images/tracker.gif?searchTerms='
ADVANCED_SEARCH_PATHS = ["filteredsearch", "filtered_search"]
OAUTH_PATHS = ["auth", "social-login", "authenticate", "oauth-callback", "authorization"]
OAUTH_WELL_KNOWN_PATHS = [
    ".well-known/oauth-authorization-server",
    ".well-known/openid-configuration",
    ".well-known/jwks.json",
]
DOM_XSS_SCRIPTS = [
    ("resources/js/jqueryMigrate_1-4-1.js", "jQuery Migrate script present"),
    ("resources/js/jquery_1-8-2.js", "jQuery 1.8.2 script present"),
    ("resources/js/jquery_3-0-0.js", "jQuery 3.0.0 script present"),
    ("resources/js/jquery_1-7-1.js", "jQuery 1.7.1 script present"),
    ("resources/js/angular_1-7-7.js", "Angular 1.7.7 script present"),
    ("resources/js/loadCommentsWithVulnerableEscapeHtml.js", "Vulnerable comment escaping script present"),
]
WEB_CACHE_SCRIPTS = ["resources/js/tracking.js", "js/geolocate.js?callback=en"]
WEB_CACHE_HEADERS = ["X-Cache", "Vary", "Cache-Control"]
PROTOTYPE_POLLUTION_JS = [
    "searchLogger.js",
    "deparam.js",
    "deparamSanitised.js",
    "jquery_parseparams.js",
    "searchLoggerFiltered.js",
    "searchLoggerAlternative.js",
    "searchLoggerConfigurable.js",
    "ga.js",
    "jquery_ba_bbq.js",
    "store.js",
]
PROTOTYPE_SOURCE_KEYWORDS = ["prototype", "object"]
PROTOTYPE_SINK_KEYWORDS = ["eval", "createElement", "innerHTML"]
OAUTH_HOST_RE = re.compile(r"https://((?:oauth|[a-z]{5})-[a-z0-9]{32})(?:\.web-security-academy\.net)?")
META_REFRESH_OAUTH_HOST_RE = re.compile(
    r"content=['\"][0-9]+;url=https://([a-z]{5}-[a-z0-9]{32})",
    re.IGNORECASE,
)
WEBSOCKET_ENDPOINT_RE = re.compile(r'action="(wss://[a-f0-9]{32}\.web-security-academy\.net/chat)')
GRAPHQL_PATHS = ["graphql", "api/graphql", "graphql/v1", "graphiql", "api/graphiql"]
GRAPHQL_HINTS = [
    "graphql",
    "__schema",
    "__typename",
    "must provide query string",
    "syntax error",
    "introspectionquery",
]
API_PATHS = [
    "api",
    "api/user",
    "api/products/1",
    "api/products",
    "openapi.json",
    "swagger.json",
    "api-docs",
    "swagger",
]
HOST_HEADER_TEST_VALUE = "pwnbscp.attacker.invalid"
HOST_HEADER_NAMES = ["Host", "X-Forwarded-Host", "X-Host", "X-Original-Host"]
JWT_HEADER_KEYS = {"alg", "typ", "kid", "jku", "jwk"}
CAPTCHA_HINTS = ["captcha", "g-recaptcha", "hcaptcha", "cf-turnstile", "turnstile"]
BRUTE_FORCE_ERROR_HINTS = [
    "invalid username or password",
    "incorrect password",
    "invalid username",
    "invalid password",
    "incorrect security question",
]
SSTI_PROBES = [
    ("double-curly", "{{1338*2}}", "2676"),
    ("dollar-brace", "${1338*2}", "2676"),
    ("erb", "<%= 1338 * 2 %>", "2676"),
]
TEMPLATE_ERROR_HINTS = [
    "template syntax",
    "jinja",
    "twig",
    "freemarker",
    "velocity",
    "mustache",
    "handlebars",
    "liquid",
    "render_template",
]
SSPP_QUERY_PROBES = [
    ("__proto__[pwnbscp]", "2676"),
    ("constructor[prototype][pwnbscp]", "2676"),
]
SSPP_ERROR_HINTS = [
    "__proto__",
    "constructor",
    "cannot read properties",
    "typeerror",
    "internal server error",
    "merge",
    "lodash",
]
NODE_PLATFORM_HINTS = ["express", "node", "koa", "nestjs"]
ProgressFn = Callable[[str], None]


def _emit(report: ProgressFn | None, message: str) -> None:
    if report:
        report(message)


def _add_finding(
    findings: list[Finding],
    seen: set[str],
    finding_id: str,
    category: str,
    title: str,
    confidence: str,
    evidence: list[str] | None = None,
    context: dict[str, Any] | None = None,
) -> None:
    if finding_id in seen:
        return
    seen.add(finding_id)
    findings.append(
        Finding(
            finding_id=finding_id,
            category=category,
            title=title,
            confidence=confidence,
            evidence=evidence or [],
            context=context or {},
        )
    )


def _collect_form_inputs(form: BeautifulSoup) -> dict[str, str]:
    data: dict[str, str] = {}
    for input_tag in form.find_all("input"):
        name = input_tag.get("name")
        if not name:
            continue
        input_type = (input_tag.get("type") or "").lower()
        if input_type in {"submit", "button", "image"}:
            continue
        data[name] = input_tag.get("value", "")
    return data


def _discover_login_paths(client: LabClient, home_html: str) -> list[str]:
    soup = BeautifulSoup(home_html, "html.parser")
    paths: list[str] = []
    account_anchor = soup.find("a", string="My account")
    if account_anchor and account_anchor.get("href"):
        response = client.get(account_anchor["href"], allow_redirects=True)
        final_path = urlparse(response.url).path.strip("/")
        if final_path:
            paths.append(final_path)
    for fallback in ["login", "sign-in"]:
        if fallback not in paths:
            paths.append(fallback)
    return paths


def _find_login_form(soup: BeautifulSoup) -> BeautifulSoup | None:
    for form in soup.find_all("form"):
        has_user = form.find("input", attrs={"name": "username"})
        has_pass = form.find("input", attrs={"name": "password"})
        if has_user and has_pass:
            return form
    return None


def _login_successful(html: str) -> bool:
    soup = BeautifulSoup(html, "html.parser")
    if soup.find(id="account-content"):
        return True
    if soup.find("a", href="/logout"):
        return True
    return "Log out" in html


def _find_first_product_path(soup: BeautifulSoup) -> str | None:
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"]
        if href.startswith("/product?productId="):
            return href
    return None


def _find_next_product_path(soup: BeautifulSoup) -> str | None:
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"]
        if href.startswith("/product/nextProduct"):
            return href.split("?", 1)[0]
    return None


def _detect_lab_solved(html: str) -> bool:
    if "widgetcontainer-lab-status is-solved" in html:
        return True
    if "Not solved" in html:
        return False
    return ">Solved<" in html


def _safe_get(client: LabClient, path_or_url: str, **kwargs) -> Any | None:
    try:
        return client.get(path_or_url, **kwargs)
    except Exception:
        return None


def _safe_post(client: LabClient, path_or_url: str, **kwargs) -> Any | None:
    try:
        return client.post(path_or_url, **kwargs)
    except Exception:
        return None


def _safe_request(client: LabClient, method: str, path_or_url: str, **kwargs) -> Any | None:
    try:
        return client.request(method, path_or_url, **kwargs)
    except Exception:
        return None


def _preview(text: str, limit: int = 140) -> str:
    return " ".join(text.split())[:limit]


def _decode_base64url_text(segment: str) -> str | None:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        return base64.urlsafe_b64decode(padded.encode()).decode(errors="replace")
    except Exception:
        return None


def _json_dict(text: str | None) -> dict[str, Any] | None:
    if not text:
        return None
    try:
        data = json.loads(text)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _add_jwt_token_finding(
    findings: list[Finding],
    seen: set[str],
    finding_id: str,
    token: str,
    source: str,
) -> None:
    parts = token.split(".")
    if len(parts) != 3:
        return

    header = _json_dict(_decode_base64url_text(parts[0]))
    payload = _json_dict(_decode_base64url_text(parts[1]))
    if not header or not any(key in header for key in JWT_HEADER_KEYS):
        return

    evidence = [source, f"token={token[:80]}"]
    alg = str(header.get("alg", "")).strip()
    typ = str(header.get("typ", "")).strip()
    if alg:
        evidence.append(f"alg={alg}")
    if typ:
        evidence.append(f"typ={typ}")
    if payload:
        claim_keys = sorted(payload.keys())
        if claim_keys:
            evidence.append(f"claims={','.join(claim_keys[:8])}")

    _add_finding(
        findings,
        seen,
        finding_id,
        "jwt",
        f"JWT token observed in {source}",
        "high" if alg.lower() == "none" else "medium",
        evidence=evidence,
        context={
            "header": header,
            "payload_keys": sorted(payload.keys()) if payload else [],
        },
    )


def _scan_cookie_values_for_tokens(
    findings: list[Finding],
    seen: set[str],
    cookies: dict[str, str],
    source: str,
) -> None:
    for name, value in cookies.items():
        if not value:
            continue
        _add_jwt_token_finding(
            findings,
            seen,
            f"jwt-cookie:{name}",
            value,
            f"{source} cookie {name}",
        )


def _path_to_finding_id(path: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-")


def _find_oauth_hosts(*texts: str) -> set[str]:
    hosts: set[str] = set()
    for text in texts:
        for pattern in (OAUTH_HOST_RE, META_REFRESH_OAUTH_HOST_RE):
            for match in pattern.finditer(text):
                hosts.add(f"{match.group(1)}.{LabClient.LAB_DOMAIN}")
    return hosts


def _add_cors_header_findings(
    findings: list[Finding],
    seen: set[str],
    response: Any,
    source: str,
) -> None:
    for header in ["Access-Control-Allow-Credentials", "Access-Control-Allow-Origin"]:
        value = response.headers.get(header)
        if not value:
            continue
        _add_finding(
            findings,
            seen,
            f"cors-header:{source}:{header.lower()}",
            "cors",
            f"CORS response header present on {source}",
            "medium",
            evidence=[f"{header}: {value}"],
        )


def _add_session_cookie_findings(
    findings: list[Finding],
    seen: set[str],
    session_cookie: str | None,
) -> None:
    if not session_cookie:
        return

    serialized = unquote(session_cookie)
    decoded = ""
    try:
        decoded = base64.b64decode(serialized).decode(errors="replace")
    except Exception:
        pass

    if decoded.startswith("O:"):
        _add_finding(
            findings,
            seen,
            "serialized-cookie:php",
            "deserialization",
            "Session cookie decodes to a PHP serialized object",
            "high",
            evidence=[_preview(decoded)],
        )
    elif serialized.startswith("BAhv"):
        _add_finding(
            findings,
            seen,
            "serialized-cookie:ruby",
            "deserialization",
            "Session cookie looks like a Ruby Marshal object",
            "high",
            evidence=[serialized[:80]],
        )
    elif serialized.startswith("rO0"):
        _add_finding(
            findings,
            seen,
            "serialized-cookie:java",
            "deserialization",
            "Session cookie looks like a Java serialized object",
            "high",
            evidence=[serialized[:80]],
        )
    elif serialized.startswith("H4sIAAAAAAAA"):
        _add_finding(
            findings,
            seen,
            "serialized-cookie:java-gzip",
            "deserialization",
            "Session cookie looks like gzip-compressed Java serialization",
            "medium",
            evidence=[serialized[:80]],
        )

    _add_jwt_token_finding(
        findings,
        seen,
        "jwt-cookie:session",
        session_cookie,
        "session cookie",
    )


def _add_authenticated_page_findings(
    findings: list[Finding],
    seen: set[str],
    html: str,
) -> None:
    soup = BeautifulSoup(html, "html.parser")
    api_key = soup.find(id="apikey")
    if api_key and api_key.get_text(strip=True):
        _add_finding(
            findings,
            seen,
            "account-apikey-html",
            "auth",
            "API key rendered in account page HTML",
            "high",
            evidence=[api_key.get_text(strip=True)],
        )
    if soup.find("form", attrs={"id": "change-password"}):
        _add_finding(
            findings,
            seen,
            "change-password-form",
            "auth",
            "Password change form present after login",
            "medium",
        )
    if soup.find("input", attrs={"type": "file"}):
        _add_finding(
            findings,
            seen,
            "account-upload-form",
            "upload",
            "File upload input present after login",
            "medium",
        )


def _form_has_csrf(form: BeautifulSoup) -> bool:
    for input_tag in form.find_all("input"):
        name = (input_tag.get("name") or "").lower()
        if any(token in name for token in ["csrf", "authenticity", "token"]):
            return True
    return False


def _html_has_visible_captcha(html: str) -> bool:
    lowered = html.lower()
    if any(hint in lowered for hint in CAPTCHA_HINTS):
        return True
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup.find_all(["input", "div", "iframe", "script"]):
        attrs = " ".join(str(value) for value in tag.attrs.values()).lower()
        if any(hint in attrs for hint in CAPTCHA_HINTS):
            return True
    return False


def _detect_bruteforce_surface(
    findings: list[Finding],
    seen: set[str],
    page_html: str,
    login_path: str,
    action: str,
) -> None:
    soup = BeautifulSoup(page_html, "html.parser")
    login_form = _find_login_form(soup)
    if login_form is None:
        return

    has_captcha = _html_has_visible_captcha(page_html)
    has_csrf = _form_has_csrf(login_form)
    if has_captcha and has_csrf:
        return

    evidence = [f"action={action}"]
    if not has_captcha:
        evidence.append("no visible captcha")
    if not has_csrf:
        evidence.append("no csrf token")
    _add_finding(
        findings,
        seen,
        f"bruteforce-surface:{login_path}",
        "brute-force",
        "Login form lacks visible anti-automation controls",
        "medium" if not has_captcha and not has_csrf else "low",
        evidence=evidence,
    )


def _detect_csrf_forms(
    findings: list[Finding],
    seen: set[str],
    html: str,
    page_label: str,
) -> None:
    soup = BeautifulSoup(html, "html.parser")
    for form in soup.find_all("form"):
        method = (form.get("method") or "get").lower()
        if method != "post":
            continue
        action = form.get("action") or page_label
        action_lower = action.lower()
        if not any(token in action_lower for token in ["login", "account", "email", "password", "comment", "feedback", "avatar"]):
            continue
        if _form_has_csrf(form):
            continue
        _add_finding(
            findings,
            seen,
            f"csrf-missing:{page_label}:{action}",
            "csrf",
            f"POST form lacks obvious CSRF token on {page_label}",
            "medium" if any(token in action_lower for token in ["email", "password", "account"]) else "low",
            evidence=[f"action={action}", f"page={page_label}"],
        )


def _path_with_query(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _collect_upload_form_state(
    findings: list[Finding],
    seen: set[str],
    state: ReconState,
    html: str,
    page_url: str,
) -> None:
    soup = BeautifulSoup(html, "html.parser")
    for form in soup.find_all("form"):
        file_input = form.find("input", attrs={"type": "file"})
        if file_input is None:
            continue

        state.upload_page_path = _path_with_query(page_url)
        state.upload_action = form.get("action") or state.upload_page_path
        state.upload_field = file_input.get("name") or "file"
        state.upload_data = _collect_form_inputs(form)

        fields = ",".join(sorted(state.upload_data.keys())) if state.upload_data else "<none>"
        _add_finding(
            findings,
            seen,
            "upload-form",
            "upload",
            "Multipart file upload form present after login",
            "high",
            evidence=[f"action={state.upload_action}", f"file_field={state.upload_field}", f"fields={fields}"],
        )
        return


def _fetch_account_details(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    state: ReconState,
) -> None:
    response = client.get("/accountDetails")
    if response.status_code != 200:
        return
    try:
        details = response.json()
    except ValueError:
        return

    state.account_details = details
    keys = sorted(details.keys())
    _add_finding(
        findings,
        seen,
        "account-details",
        "auth",
        "Account details endpoint available after login",
        "high",
        evidence=[f"JSON keys: {', '.join(keys)}"],
        context={"keys": keys},
    )
    _add_cors_header_findings(findings, seen, response, "/accountDetails")
    if details.get("apikey"):
        _add_finding(
            findings,
            seen,
            "account-apikey",
            "auth",
            "API key present in account details",
            "high",
            evidence=[f"apikey={details['apikey']}"],
        )


def _attempt_login(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    state: ReconState,
    username: str | None,
    password: str | None,
    report: ProgressFn | None = None,
) -> None:
    user = username or "wiener"
    passwd = password or "peter"
    login_source = "custom" if username and password else "default"

    for forgot_path in FORGOT_PASSWORD_PATHS:
        _emit(report, f"Stage 2 | Password Reset | probe /{forgot_path}")
        forgot_response = client.get(f"/{forgot_path}")
        if forgot_response.status_code == 200:
            _add_finding(
                findings,
                seen,
                f"forgot-password:{forgot_path}",
                "password-reset",
                f"Forgot-password flow reachable on /{forgot_path}",
                "medium",
            )

    for login_path in state.login_paths:
        _emit(report, f"Stage 1 | Authentication | test /{login_path}")
        page = client.get(f"/{login_path}")
        if page.status_code != 200:
            continue

        _add_finding(
            findings,
            seen,
            "login-page",
            "auth",
            f"Login page reachable on /{login_path}",
            "high",
            evidence=[page.url],
        )

        soup = BeautifulSoup(page.text, "html.parser")
        _detect_csrf_forms(findings, seen, page.text, f"/{login_path}")
        if soup.find("input", attrs={"name": "stay-logged-in"}):
            _add_finding(
                findings,
                seen,
                "stay-logged-in",
                "auth",
                "Stay-logged-in input present on login form",
                "medium",
            )

        login_form = _find_login_form(soup)
        if login_form is None:
            continue

        data = _collect_form_inputs(login_form)
        data["username"] = user
        data["password"] = passwd
        action = login_form.get("action") or f"/{login_path}"
        _detect_bruteforce_surface(findings, seen, page.text, login_path, action)
        _emit(report, f"Stage 1 | Authentication | submit creds -> {action}")
        result = client.post(
            action,
            data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": page.url,
            },
            allow_redirects=True,
        )

        if not _login_successful(result.text):
            lowered = result.text.lower()
            error_hits = [hint for hint in BRUTE_FORCE_ERROR_HINTS if hint in lowered]
            if error_hits and "too many login attempts" not in lowered:
                _add_finding(
                    findings,
                    seen,
                    f"bruteforce-feedback:{login_path}",
                    "brute-force",
                    "Login flow returns reusable invalid-credential feedback",
                    "medium",
                    evidence=[f"POST target={action}", f"error={error_hits[0]}"],
                )
            continue

        state.logged_in = True
        state.username = user
        state.login_source = login_source
        state.session_cookie = client.session.cookies.get("session")

        _add_finding(
            findings,
            seen,
            f"login-success:{login_source}",
            "auth",
            f"Successful {login_source} login as {user}",
            "high",
            evidence=[f"POST target={action}"],
        )

        _add_session_cookie_findings(findings, seen, state.session_cookie)
        _scan_cookie_values_for_tokens(findings, seen, client.session.cookies.get_dict(), "authenticated")
        _add_authenticated_page_findings(findings, seen, result.text)
        _detect_csrf_forms(findings, seen, result.text, _path_with_query(result.url))
        _collect_upload_form_state(findings, seen, state, result.text, result.url)
        _emit(report, "Stage 2 | Authentication | harvest authenticated hints")
        _fetch_account_details(client, findings, seen, state)
        return

    _add_finding(
        findings,
        seen,
        f"login-failed:{login_source}",
        "auth",
        f"{login_source.capitalize()} login attempt did not succeed",
        "low",
        evidence=[f"tried={', '.join(f'/{path}' for path in state.login_paths)}"],
    )


def _detect_general_wsaar_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    home_html: str,
) -> None:
    robots = _safe_get(client, "/robots.txt", allow_redirects=False)
    if robots is not None and robots.status_code == 200:
        _add_finding(
            findings,
            seen,
            "robots-txt",
            "recon",
            "robots.txt reachable",
            "medium",
            evidence=[_preview(robots.text)],
        )

    register = _safe_get(client, "/register", allow_redirects=False)
    if register is not None and register.status_code == 200:
        _add_finding(
            findings,
            seen,
            "register-page",
            "auth",
            "Registration page reachable",
            "medium",
            evidence=["/register -> 200"],
        )

    for path in ADVANCED_SEARCH_PATHS:
        response = _safe_get(client, f"/{path}", allow_redirects=False)
        if response is None or response.status_code not in {200, 302}:
            continue
        _add_finding(
            findings,
            seen,
            f"advanced-search:{path}",
            "recon",
            f"Advanced search path reachable on /{path}",
            "medium" if response.status_code == 200 else "low",
            evidence=[f"/{path} -> {response.status_code}"],
        )

    if "Sign up to our newsletter" in home_html:
        _add_finding(
            findings,
            seen,
            "newsletter-form",
            "recon",
            "Newsletter form present",
            "low",
        )


def _detect_non_session_cookies(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    home_soup: BeautifulSoup,
) -> None:
    for anchor in home_soup.find_all("a", href=True)[:50]:
        href = anchor["href"]
        parsed = urlparse(href)
        if parsed.scheme or parsed.netloc or href.startswith("#"):
            continue
        _safe_get(client, href, allow_redirects=False)

    cookies = client.session.cookies.get_dict()
    cookies.pop("session", None)
    if not cookies:
        return
    _add_finding(
        findings,
        seen,
        "non-session-cookies",
        "recon",
        "Non-session cookies observed while crawling visible links",
        "medium",
        evidence=[", ".join(sorted(cookies.keys()))],
        context={"cookies": cookies},
    )
    _scan_cookie_values_for_tokens(findings, seen, cookies, "anonymous")


def _detect_cors_subdomain(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    stock_host = f"stock.{client.host}"
    client.register_allowed_web_security_academy_host(stock_host)
    response = _safe_get(client, f"http://{stock_host}/?storeId=1&productId=1", allow_redirects=False)
    if response is None or response.status_code != 200:
        return
    _add_finding(
        findings,
        seen,
        "cors-stock-subdomain",
        "cors",
        "Trusted stock subdomain reachable",
        "medium",
        evidence=[f"http://{stock_host}/?storeId=1&productId=1 -> 200"],
    )


def _detect_host_header_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    for header_name in HOST_HEADER_NAMES:
        response = _safe_get(client, "/", headers={header_name: HOST_HEADER_TEST_VALUE}, allow_redirects=False)
        if response is None:
            continue
        evidence = [f"{header_name}: {HOST_HEADER_TEST_VALUE}", f"/ -> {response.status_code}"]
        reflected = HOST_HEADER_TEST_VALUE in response.text
        if reflected:
            evidence.append("header value reflected in body")
        location = response.headers.get("Location")
        location_reflected = bool(location and HOST_HEADER_TEST_VALUE in location)
        if location_reflected:
            evidence.append(f"reflected in Location: {location}")
        if not reflected and not location_reflected:
            continue
        _add_finding(
            findings,
            seen,
            f"host-header:{header_name.lower()}",
            "host-header",
            f"Host header influence detected via {header_name}",
            "high" if reflected else "medium",
            evidence=evidence,
        )


def _detect_api_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    for path in API_PATHS:
        normalized = f"/{path}"
        response = _safe_get(
            client,
            normalized,
            headers={"Accept": "application/json"},
            allow_redirects=False,
        )
        if response is None or response.status_code not in {200, 401, 403}:
            continue
        content_type = (response.headers.get("Content-Type") or "").lower()
        body = response.text
        looks_api = (
            "application/json" in content_type
            or body.strip().startswith("{")
            or "openapi" in body.lower()
            or "swagger" in body.lower()
        )
        if not looks_api:
            continue
        evidence = [f"{normalized} -> {response.status_code}"]
        if content_type:
            evidence.append(f"content-type={content_type}")
        preview = _preview(body)
        if preview:
            evidence.append(preview)
        _add_finding(
            findings,
            seen,
            f"api:{path}",
            "api",
            f"API-like endpoint detected on {normalized}",
            "high" if "application/json" in content_type else "medium",
            evidence=evidence,
        )


def _detect_oauth_wsaar_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    login_paths: list[str],
) -> None:
    texts: list[str] = []
    for path in OAUTH_PATHS:
        response = _safe_get(client, f"/{path}", allow_redirects=False)
        if response is None:
            continue
        if response.status_code in {200, 400}:
            _add_finding(
                findings,
                seen,
                f"oauth-path:{path}",
                "oauth",
                f"OAuth-related path reachable on /{path}",
                "high",
                evidence=[f"/{path} -> {response.status_code}"],
            )
        texts.append(response.text)
        if response.headers.get("Location"):
            texts.append(response.headers["Location"])

    for login_path in login_paths:
        response = _safe_get(client, f"/{login_path}", allow_redirects=False)
        if response is None or response.status_code != 200:
            continue
        if "Login with social media" in response.text:
            _add_finding(
                findings,
                seen,
                "oauth-social-login",
                "oauth",
                "Login page offers social login",
                "high",
                evidence=[f"/{login_path}"],
            )
        texts.append(response.text)

    for oauth_host in sorted(_find_oauth_hosts(*texts)):
        _add_finding(
            findings,
            seen,
            f"oauth-host:{oauth_host}",
            "oauth",
            "OAuth server domain discovered",
            "high",
            evidence=[f"https://{oauth_host}"],
        )
        client.register_allowed_web_security_academy_host(oauth_host)
        for path in OAUTH_WELL_KNOWN_PATHS:
            response = _safe_get(client, f"https://{oauth_host}/{path}", allow_redirects=False)
            if response is None or response.status_code != 200:
                continue
            _add_finding(
                findings,
                seen,
                f"oauth-well-known:{oauth_host}:{path}",
                "oauth",
                f"OAuth well-known endpoint reachable on /{path}",
                "high",
                evidence=[f"https://{oauth_host}/{path} -> 200"],
            )
            if path.endswith("jwks.json"):
                _add_finding(
                    findings,
                    seen,
                    f"jwt-jwks:{oauth_host}",
                    "jwt",
                    "JWKS endpoint reachable on OAuth server",
                    "high",
                    evidence=[f"https://{oauth_host}/{path} -> 200"],
                )


def _detect_lfi_wsaar_probe(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    state: ReconState,
) -> None:
    response = _safe_get(client, "/image?filename=59.jpg", allow_redirects=False)
    if response is None or response.status_code not in {200, 400}:
        return
    if response.status_code == 200 and not state.image_paths:
        state.image_paths = ["/image?filename=59.jpg"]
    _add_finding(
        findings,
        seen,
        "image-file-endpoint-probe",
        "lfi",
        "Image filename endpoint responds to WSAAR probe",
        "high" if response.status_code == 200 else "medium",
        evidence=[f"/image?filename=59.jpg -> {response.status_code}"],
    )


def _detect_upload_business_logic(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    files = _safe_get(client, "/files", allow_redirects=False)
    if files is not None and files.status_code == 403:
        _add_finding(
            findings,
            seen,
            "files-path-upload",
            "upload",
            "Restricted /files path suggests upload feature",
            "medium",
            evidence=["/files -> 403"],
        )

    cart = _safe_get(client, "/cart", allow_redirects=False)
    if cart is not None and cart.status_code == 200:
        _add_finding(
            findings,
            seen,
            "cart-path",
            "business-logic",
            "Cart path reachable",
            "medium",
            evidence=["/cart -> 200"],
        )


def _detect_information_disclosure(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    git = _safe_get(client, "/.git", allow_redirects=False)
    if git is not None and git.status_code == 200:
        _add_finding(
            findings,
            seen,
            "git-exposed",
            "information-disclosure",
            ".git path reachable",
            "high",
            evidence=["/.git -> 200"],
        )

    trace = _safe_request(client, "TRACE", "/admin", allow_redirects=False)
    if trace is not None and trace.status_code == 200:
        _add_finding(
            findings,
            seen,
            "trace-admin",
            "information-disclosure",
            "TRACE method accepted on /admin",
            "high",
            evidence=["TRACE /admin -> 200"],
        )

    debug = _safe_get(client, "/cgi-bin/phpinfo.php", allow_redirects=False)
    if debug is not None and debug.status_code == 200:
        _add_finding(
            findings,
            seen,
            "phpinfo-debug-page",
            "information-disclosure",
            "phpinfo debug page reachable",
            "high",
            evidence=["/cgi-bin/phpinfo.php -> 200"],
        )

    error = _safe_get(client, "/product?productId='exemple'", allow_redirects=False)
    if error is not None and error.status_code == 500:
        _add_finding(
            findings,
            seen,
            "product-error-page",
            "information-disclosure",
            "Product parameter triggers server error",
            "medium",
            evidence=["/product?productId='exemple' -> 500"],
        )


def _detect_sqli_xxe_wsaar_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    sqli_filter = _safe_get(client, "/filter?category=sqli", allow_redirects=False)
    if sqli_filter is not None:
        soup = BeautifulSoup(sqli_filter.text, "html.parser")
        h1 = soup.find("h1")
        if h1 and h1.get_text(strip=True).lower() == "sqli":
            _add_finding(
                findings,
                seen,
                "sqli-category-filter",
                "sqli",
                "Category filter reflects filter parameter",
                "medium",
                evidence=["/filter?category=sqli"],
            )

    xml_stock_js = _safe_get(client, "/resources/js/xmlStockCheckPayload.js", allow_redirects=False)
    if xml_stock_js is not None and xml_stock_js.status_code == 200:
        _add_finding(
            findings,
            seen,
            "xml-stock-check-js",
            "xxe",
            "XML stock-check JavaScript present",
            "medium",
            evidence=["/resources/js/xmlStockCheckPayload.js -> 200"],
        )

    xxe_response = _safe_post(
        client,
        "/product/stock",
        data=b'<?xml version="1.0" encoding="UTF-8"?>',
        headers={"Content-Type": "application/xml"},
        allow_redirects=False,
    )
    if xxe_response is not None and "XML parser" in xxe_response.text:
        _add_finding(
            findings,
            seen,
            "xml-parser-error-stock",
            "xxe",
            "Stock endpoint returns XML parser errors",
            "high",
            evidence=[f"/product/stock -> {xxe_response.status_code}", _preview(xxe_response.text)],
        )


def _detect_ssrf_wsaar_probe(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    response = _safe_post(
        client,
        "/product/stock",
        data={"stockApi": "ssrf"},
        allow_redirects=False,
    )
    if response is None or response.status_code != 400:
        return
    _add_finding(
        findings,
        seen,
        "stock-endpoint-bad-url",
        "ssrf",
        "Stock endpoint rejects URL-like stockApi probe",
        "medium",
        evidence=["POST /product/stock stockApi=ssrf -> 400"],
    )


def _detect_web_cache_poisoning(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    home: Any,
) -> None:
    for header in WEB_CACHE_HEADERS:
        value = home.headers.get(header)
        if not value:
            continue
        _add_finding(
            findings,
            seen,
            f"cache-header:{header.lower()}",
            "web-cache-poisoning",
            f"Cache-related response header present: {header}",
            "high" if header == "X-Cache" else "medium",
            evidence=[f"{header}: {value}"],
        )

    for path in WEB_CACHE_SCRIPTS:
        response = _safe_get(client, f"/{path}", allow_redirects=False)
        if response is None or response.status_code != 200:
            continue
        _add_finding(
            findings,
            seen,
            f"cache-script:{_path_to_finding_id(path)}",
            "web-cache-poisoning",
            f"Cache-related script reachable on /{path}",
            "medium",
            evidence=[f"/{path} -> 200"],
        )

    pragma = _safe_get(client, "/", headers={"Pragma": "x-get-cache-key"}, allow_redirects=False)
    if pragma is None:
        return
    x_cache_key = pragma.headers.get("X-Cache-Key")
    if not x_cache_key:
        return
    _add_finding(
        findings,
        seen,
        "cache-key-disclosure",
        "web-cache-poisoning",
        "Server discloses cache key via Pragma request",
        "high",
        evidence=[f"X-Cache-Key: {x_cache_key}"],
    )


def _detect_xss_wsaar_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    home_html: str,
) -> None:
    not_found = _safe_get(client, "/foobar", allow_redirects=False)
    if not_found is not None and "foobar" in not_found.text:
        _add_finding(
            findings,
            seen,
            "xss-404-reflection",
            "xss",
            "404 response reflects path segment",
            "medium",
            evidence=["/foobar reflected"],
        )

    query_reflection = _safe_get(client, "/?foobar", allow_redirects=False)
    if query_reflection is not None and "foobar" in query_reflection.text:
        _add_finding(
            findings,
            seen,
            "xss-query-reflection",
            "xss",
            "Homepage reflects query string token",
            "medium",
            evidence=["/?foobar reflected"],
        )

    tracker = _safe_get(client, "/", params={"search": "foobar"}, allow_redirects=False)
    if tracker is not None and TRACKER_NEEDLE in tracker.text:
        _add_finding(
            findings,
            seen,
            "xss-tracker-script",
            "xss",
            "Search page includes tracker image with search terms",
            "medium",
            evidence=[TRACKER_NEEDLE],
        )

    if "addEventListener('message" in home_html:
        _add_finding(
            findings,
            seen,
            "xss-dom-message-listener",
            "xss",
            "Homepage contains postMessage event listener",
            "high",
            evidence=["addEventListener('message"],
        )

    for path, title in DOM_XSS_SCRIPTS:
        response = _safe_get(client, f"/{path}", allow_redirects=False)
        if response is None or response.status_code != 200:
            continue
        _add_finding(
            findings,
            seen,
            f"xss-script:{_path_to_finding_id(path)}",
            "xss",
            title,
            "medium",
            evidence=[f"/{path} -> 200"],
        )


def _detect_request_smuggling_wsaar_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    response = _safe_get(
        client,
        "/post?postId=1",
        headers={"User-Agent": "smuggy_request"},
        allow_redirects=False,
    )
    if response is not None and "smuggy_request" in response.text:
        _add_finding(
            findings,
            seen,
            "request-smuggling-user-agent-reflection",
            "request-smuggling",
            "Post page reflects User-Agent header",
            "high",
            evidence=["User-Agent smuggy_request reflected on /post?postId=1"],
        )

    analytics = _safe_get(client, "/resources/js/analyticsFetcher.js", allow_redirects=False)
    if analytics is not None and analytics.status_code == 200:
        _add_finding(
            findings,
            seen,
            "request-smuggling-analytics-fetcher",
            "request-smuggling",
            "HTTP/2 analytics fetcher script present",
            "medium",
            evidence=["/resources/js/analyticsFetcher.js -> 200"],
        )


def _detect_websocket_wsaar_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    response = _safe_get(client, "/chat", allow_redirects=False)
    if response is None or response.status_code != 200:
        return
    match = WEBSOCKET_ENDPOINT_RE.search(response.text)
    if not match:
        return
    _add_finding(
        findings,
        seen,
        "websocket-chat-endpoint",
        "websocket",
        "Live chat WebSocket endpoint present",
        "high",
        evidence=[match.group(1)],
    )


def _detect_prototype_pollution_wsaar_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
) -> None:
    for filename in PROTOTYPE_POLLUTION_JS:
        path = f"/resources/js/{filename}"
        response = _safe_get(client, path, allow_redirects=False)
        if response is None or response.status_code != 200:
            continue
        source_hits = [keyword for keyword in PROTOTYPE_SOURCE_KEYWORDS if keyword in response.text]
        sink_hits = [keyword for keyword in PROTOTYPE_SINK_KEYWORDS if keyword in response.text]
        if not source_hits and not sink_hits:
            continue
        evidence = [f"{path} -> 200"]
        if source_hits:
            evidence.append(f"sources={','.join(source_hits)}")
        if sink_hits:
            evidence.append(f"sinks={','.join(sink_hits)}")
        _add_finding(
            findings,
            seen,
            f"prototype-pollution:{filename}",
            "prototype-pollution",
            f"Prototype pollution keywords present in {filename}",
            "high" if source_hits and sink_hits else "medium",
            evidence=evidence,
        )


def _looks_like_graphql(text: str) -> bool:
    lowered = text.lower()
    return any(hint in lowered for hint in GRAPHQL_HINTS)


def _detect_ssti_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    state: ReconState,
) -> None:
    candidates: list[tuple[str, str, str]] = []
    if state.search_enabled:
        candidates.append(("/", state.search_param, "homepage search"))

    filter_probe = _safe_get(client, "/filter", params={"category": "latest"}, allow_redirects=False)
    if filter_probe is not None and filter_probe.status_code in {200, 400, 500}:
        candidates.append(("/filter", "category", "category filter"))

    for path, parameter, label in candidates:
        baseline = _safe_get(client, path, params={parameter: "pwnbscp-ssti-baseline"}, allow_redirects=False)
        if baseline is None or baseline.status_code not in {200, 400, 500}:
            continue
        baseline_text = baseline.text
        for probe_name, payload, expected in SSTI_PROBES:
            response = _safe_get(client, path, params={parameter: payload}, allow_redirects=False)
            if response is None:
                continue
            lowered = response.text.lower()
            error_hits = [hint for hint in TEMPLATE_ERROR_HINTS if hint in lowered]
            evaluated = expected in response.text and expected not in baseline_text and payload not in response.text
            if evaluated:
                _add_finding(
                    findings,
                    seen,
                    f"ssti-eval:{_path_to_finding_id(path)}:{parameter}:{probe_name}",
                    "ssti",
                    f"SSTI-style expression evaluated on {label}",
                    "high",
                    evidence=[
                        f"{path}?{parameter}={payload}",
                        f"rendered={expected}",
                        f"status={response.status_code}",
                    ],
                    context={"path": path, "parameter": parameter, "payload": payload},
                )
                break
            if error_hits:
                _add_finding(
                    findings,
                    seen,
                    f"ssti-error:{_path_to_finding_id(path)}:{parameter}:{probe_name}",
                    "ssti",
                    f"Template error hints observed on {label}",
                    "medium",
                    evidence=[
                        f"{path}?{parameter}={payload}",
                        f"hints={','.join(error_hits[:3])}",
                        _preview(response.text),
                    ],
                    context={"path": path, "parameter": parameter, "payload": payload},
                )
                break


def _collect_platform_hints(*responses: Any) -> list[str]:
    hints: list[str] = []
    for response in responses:
        if response is None:
            continue
        for header in ["X-Powered-By", "Server"]:
            value = (response.headers.get(header) or "").lower()
            for hint in NODE_PLATFORM_HINTS:
                if hint in value and hint not in hints:
                    hints.append(hint)
    return hints


def _detect_sspp_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    home: Any,
) -> None:
    candidate_responses: list[tuple[str, Any]] = []
    for path in API_PATHS:
        normalized = f"/{path}"
        response = _safe_get(
            client,
            normalized,
            headers={"Accept": "application/json"},
            allow_redirects=False,
        )
        if response is None or response.status_code not in {200, 401, 403}:
            continue
        content_type = (response.headers.get("Content-Type") or "").lower()
        body = response.text.strip()
        if "json" not in content_type and not body.startswith("{") and not body.startswith("["):
            continue
        candidate_responses.append((normalized, response))

    if not candidate_responses:
        return

    platform_hints = _collect_platform_hints(home, *(response for _, response in candidate_responses))
    for normalized, baseline in candidate_responses:
        for parameter, value in SSPP_QUERY_PROBES:
            response = _safe_get(
                client,
                normalized,
                params={parameter: value},
                headers={"Accept": "application/json"},
                allow_redirects=False,
            )
            if response is None:
                continue
            lowered = response.text.lower()
            error_hits = [hint for hint in SSPP_ERROR_HINTS if hint in lowered]
            reflected = value in response.text and value not in baseline.text
            status_shift = response.status_code >= 500 and baseline.status_code < 500
            if not reflected and not status_shift and not error_hits:
                continue
            evidence = [f"{normalized}?{parameter}={value} -> {response.status_code}"]
            if platform_hints:
                evidence.append(f"platform={','.join(platform_hints)}")
            if status_shift:
                evidence.append(f"baseline={baseline.status_code}")
            if reflected:
                evidence.append("marker reflected after prototype-style param")
            if error_hits:
                evidence.append(f"hints={','.join(error_hits[:3])}")
            preview = _preview(response.text)
            if preview:
                evidence.append(preview)
            _add_finding(
                findings,
                seen,
                f"sspp:{_path_to_finding_id(normalized)}:{_path_to_finding_id(parameter)}",
                "sspp",
                f"SSPP-style behavior detected on {normalized}",
                "high" if reflected else "medium",
                evidence=evidence,
                context={"path": normalized, "parameter": parameter, "value": value},
            )
            break


def _detect_graphql_features(
    client: LabClient,
    findings: list[Finding],
    seen: set[str],
    home_html: str,
) -> None:
    if "graphql" in home_html.lower():
        _add_finding(
            findings,
            seen,
            "graphql-home-ref",
            "graphql",
            "Homepage references GraphQL",
            "medium",
            evidence=["homepage contains 'graphql'"],
        )

    probe = {"query": "query { __typename }"}
    for path in GRAPHQL_PATHS:
        normalized = f"/{path}"
        get_response = _safe_get(client, normalized, allow_redirects=False)
        get_signal = False
        if get_response is not None:
            get_signal = get_response.status_code in {200, 400, 405} and _looks_like_graphql(get_response.text)
            if get_signal:
                _add_finding(
                    findings,
                    seen,
                    f"graphql-get:{path}",
                    "graphql",
                    f"GraphQL-like endpoint responds on {normalized}",
                    "medium",
                    evidence=[f"{normalized} -> {get_response.status_code}", _preview(get_response.text)],
                )

        post_response = _safe_post(
            client,
            normalized,
            json=probe,
            headers={"Content-Type": "application/json"},
            allow_redirects=False,
        )
        if post_response is None:
            continue
        body = post_response.text
        has_graphql_body = _looks_like_graphql(body)
        typename_ok = "__typename" in body or '"data"' in body.lower()
        if not has_graphql_body and not typename_ok and post_response.status_code not in {200, 400}:
            continue

        confidence = "high" if typename_ok else "medium"
        evidence = [f"POST {normalized} -> {post_response.status_code}"]
        preview = _preview(body)
        if preview:
            evidence.append(preview)
        _add_finding(
            findings,
            seen,
            f"graphql-post:{path}",
            "graphql",
            f"GraphQL endpoint behavior detected on {normalized}",
            confidence,
            evidence=evidence,
            context={"path": normalized, "probe": probe},
        )


def refresh_lab_status(client: LabClient, state: ReconState) -> bool:
    home = client.get("/", allow_redirects=False)
    state.lab_solved = _detect_lab_solved(home.text)
    return state.lab_solved


def run_recon(
    client: LabClient,
    username: str | None = None,
    password: str | None = None,
    report: ProgressFn | None = None,
) -> tuple[list[Finding], ReconState]:
    findings: list[Finding] = []
    seen: set[str] = set()
    state = ReconState()

    _emit(report, "Stage 1 | Content Discovery | fetch homepage")
    home = client.get("/", allow_redirects=False)
    if home.status_code == 504:
        raise RuntimeError("The lab appears to be finished")

    home_soup = BeautifulSoup(home.text, "html.parser")
    state.lab_solved = _detect_lab_solved(home.text)

    _emit(report, "Stage 1 | Content Discovery | robots/register/search/newsletter")
    _detect_general_wsaar_features(client, findings, seen, home.text)
    _emit(report, "Stage 1 | Content Discovery | non-session cookies")
    _detect_non_session_cookies(client, findings, seen, home_soup)
    _emit(report, "Stage 2 | JWT / Deserialization | cookie token scan")
    _scan_cookie_values_for_tokens(findings, seen, client.session.cookies.get_dict(), "current")
    _emit(report, "Stage 1 | Host Header | reflected host tests")
    _detect_host_header_features(client, findings, seen)
    _emit(report, "Stage 1 | API | common JSON/docs endpoints")
    _detect_api_features(client, findings, seen)
    _emit(report, "Stage 2 | CORS | trusted stock subdomain")
    _detect_cors_subdomain(client, findings, seen)
    _emit(report, "Stage 1 | Web Cache Poison | cache headers/scripts")
    _detect_web_cache_poisoning(client, findings, seen, home)
    _emit(report, "Stage 1 | XSS / DOM-XSS | reflection, tracker, assets, message listener")
    _detect_xss_wsaar_features(client, findings, seen, home.text)
    _emit(report, "Stage 2 | Access / Disclosure | .git TRACE phpinfo error page")
    _detect_information_disclosure(client, findings, seen)
    _emit(report, "Stage 3 | File Upload / Business Logic | files/cart")
    _detect_upload_business_logic(client, findings, seen)
    _emit(report, "Stage 2 | SQLi / XXE | filter/xml stock probes")
    _detect_sqli_xxe_wsaar_features(client, findings, seen)
    _emit(report, "Stage 3 | SSRF | stock probe")
    _detect_ssrf_wsaar_probe(client, findings, seen)
    _emit(report, "Stage 1 | Request Smuggling | UA reflection / analytics")
    _detect_request_smuggling_wsaar_features(client, findings, seen)
    _emit(report, "Stage 1 | WebSocket | chat endpoint")
    _detect_websocket_wsaar_features(client, findings, seen)
    _emit(report, "Stage 2 | Prototype Pollution | known JS sinks/sources")
    _detect_prototype_pollution_wsaar_features(client, findings, seen)
    _emit(report, "Stage 2 | GraphQL | common endpoints + __typename")
    _detect_graphql_features(client, findings, seen, home.text)
    _emit(report, "Stage 3 | SSPP | prototype-style API params")
    _detect_sspp_features(client, findings, seen, home)

    _emit(report, "Stage 1 | Content Discovery | exploit server link")
    exploit_anchor = home_soup.find("a", attrs={"id": "exploit-link"}, href=True)
    if exploit_anchor:
        exploit_url = exploit_anchor["href"]
        state.exploit_server_url = exploit_url
        client.register_allowed_host_from_url(exploit_url)
        evidence = [exploit_url]
        try:
            email_check = client.get(f"{exploit_url.rstrip('/')}/email")
            if email_check.status_code == 200:
                evidence.append(f"{exploit_url.rstrip('/')}/email")
        except Exception:
            pass
        _add_finding(
            findings,
            seen,
            "exploit-server",
            "lab",
            "Exploit server linked from homepage",
            "high",
            evidence=evidence,
        )

    _emit(report, "Stage 1 | XSS | search reflection")
    if home_soup.find("input", attrs={"name": "search"}):
        state.search_enabled = True
        _add_finding(
            findings,
            seen,
            "search-box",
            "xss",
            "Homepage search input present",
            "medium",
            evidence=["input[name=search]"],
        )
        search_probe = "pwnbscp-probe"
        search_response = client.get("/", params={state.search_param: search_probe})
        search_evidence: list[str] = []
        if search_probe in search_response.text:
            search_evidence.append("probe reflected in search response")
        if TRACKER_NEEDLE in search_response.text:
            search_evidence.append("tracking search snippet present")
        if search_evidence:
            _add_finding(
                findings,
                seen,
                "search-reflection",
                "xss",
                "Search flow reflects controllable input",
                "high" if "probe reflected in search response" in search_evidence else "medium",
                evidence=search_evidence,
                context={"parameter": state.search_param},
            )
    _emit(report, "Stage 3 | SSTI | reflected expression probes")
    _detect_ssti_features(client, findings, seen, state)

    _emit(report, "Stage 3 | LFI | image filename endpoint")
    image_sources: list[str] = []
    for image in home_soup.find_all("img", src=True):
        src = image["src"]
        if src.startswith("/image?filename="):
            image_sources.append(src)
    if image_sources:
        state.image_paths = image_sources
        decoded_paths: list[str] = []
        for src in image_sources[:5]:
            query = parse_qs(urlparse(src).query)
            filename = query.get("filename", [""])[0]
            if filename:
                decoded_paths.append(filename)
        _add_finding(
            findings,
            seen,
            "image-file-endpoint",
            "lfi",
            "Image endpoint exposes filename parameter",
            "high",
            evidence=decoded_paths or image_sources[:5],
        )

    _detect_lfi_wsaar_probe(client, findings, seen, state)

    _emit(report, "Stage 3 | SSRF | product stock form discovery")
    state.product_page_path = _find_first_product_path(home_soup)
    if state.product_page_path:
        product_page = client.get(state.product_page_path)
        if product_page.status_code == 200:
            product_soup = BeautifulSoup(product_page.text, "html.parser")
            state.next_product_path = _find_next_product_path(product_soup)
            for form in product_soup.find_all("form"):
                form_data = _collect_form_inputs(form)
                action = form.get("action") or ""
                has_stock_shape = (
                    "stock" in action
                    or {"productId", "storeId"}.issubset(form_data.keys())
                    or "stockApi" in form_data
                )
                if not has_stock_shape:
                    continue
                state.stock_check_action = action or "/product/stock"
                state.stock_check_data = form_data
                fields = ",".join(sorted(form_data.keys())) if form_data else "<none>"
                _add_finding(
                    findings,
                    seen,
                    "stock-check-form",
                    "ssrf",
                    "Stock check form discovered on product page",
                    "high",
                    evidence=[state.stock_check_action, f"fields={fields}"],
                )
                break

    _emit(report, "Stage 2 | Access Control | admin surface / transcript")
    admin_hits: list[str] = []
    for admin_path in ADMIN_PATHS:
        response = client.get(f"/{admin_path}")
        if response.status_code in {200, 401, 403}:
            admin_hits.append(f"/{admin_path} -> {response.status_code}")
            state.admin_paths.append(f"/{admin_path}")
    if admin_hits:
        _add_finding(
            findings,
            seen,
            "admin-surface",
            "access-control",
            "Admin surface detected",
            "high",
            evidence=admin_hits,
        )

    transcript = client.get("/resources/js/viewTranscript.js")
    if transcript.status_code == 200:
        _add_finding(
            findings,
            seen,
            "transcript-script",
            "access-control",
            "Transcript script present",
            "medium",
            evidence=["/resources/js/viewTranscript.js"],
        )

    _emit(report, "Stage 1 | XSS | comment workflow")
    comment_page = client.get("/post?postId=1")
    if comment_page.status_code == 200:
        _detect_csrf_forms(findings, seen, comment_page.text, "/post?postId=1")
        comment_soup = BeautifulSoup(comment_page.text, "html.parser")
        comment_box = comment_soup.find("textarea", attrs={"name": "comment"})
        if comment_box:
            state.comment_page_path = "/post?postId=1"
            comment_form = comment_box.find_parent("form")
            if comment_form:
                state.comment_action = comment_form.get("action") or "/post/comment"
                state.comment_fields = sorted(_collect_form_inputs(comment_form).keys())
                if "comment" not in state.comment_fields:
                    state.comment_fields.append("comment")
            _add_finding(
                findings,
                seen,
                "comment-form",
                "xss",
                "Comment form present on blog post page",
                "medium",
                evidence=[state.comment_action or "/post/comment"],
            )

    _emit(report, "Stage 3 | SSRF / XXE | stock JavaScript")
    stock_check = client.get("/resources/js/stockCheck.js")
    if stock_check.status_code == 200:
        if state.stock_check_action is None:
            state.stock_check_action = "/product/stock"
        _add_finding(
            findings,
            seen,
            "stock-check-js",
            "ssrf",
            "Stock check JavaScript present",
            "medium",
            evidence=["/resources/js/stockCheck.js", f"action={state.stock_check_action}"],
        )

    _emit(report, "Stage 3 | OS Command Injection | feedback workflow")
    feedback_page = client.get("/feedback")
    if feedback_page.status_code == 200:
        _detect_csrf_forms(findings, seen, feedback_page.text, "/feedback")
        feedback_soup = BeautifulSoup(feedback_page.text, "html.parser")
        feedback_form = feedback_soup.find("form", attrs={"id": "feedbackForm"}) or feedback_soup.find("form")
        if feedback_form:
            state.feedback_page_path = "/feedback"
            state.feedback_action = feedback_form.get("action") or "/feedback/submit"
            state.feedback_fields = sorted(_collect_form_inputs(feedback_form).keys())
            _add_finding(
                findings,
                seen,
                "feedback-form",
                "cmdi",
                "Feedback form present",
                "high",
                evidence=[state.feedback_action, f"fields={','.join(state.feedback_fields) or '<none>'}"],
            )
            submit_js = client.get("/resources/js/submitFeedback.js")
            if submit_js.status_code == 200:
                _add_finding(
                    findings,
                    seen,
                    "feedback-submit-js",
                    "cmdi",
                    "Feedback submission JavaScript present",
                    "medium",
                    evidence=["/resources/js/submitFeedback.js"],
                )

    _emit(report, "Stage 1 | Authentication | discover login paths")
    state.login_paths = _discover_login_paths(client, home.text)
    _emit(report, "Stage 2 | OAuth | paths, social login, well-known")
    _detect_oauth_wsaar_features(client, findings, seen, state.login_paths)
    _attempt_login(client, findings, seen, state, username, password, report=report)

    return findings, state
