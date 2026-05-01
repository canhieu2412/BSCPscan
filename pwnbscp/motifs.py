from __future__ import annotations

from collections import defaultdict

from .models import Finding, MotifHint, ReconState


def _append_unique(target: list[str], values: list[str]) -> None:
    for value in values:
        if not value or value in target:
            continue
        target.append(value)


def _confidence_for_score(score: int) -> str:
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _finding_map(findings: list[Finding]) -> dict[str, Finding]:
    return {finding.finding_id: finding for finding in findings}


def _add_signal(
    signals: dict[str, dict[str, list[str] | int]],
    category: str,
    score: int,
    reason: str,
    surfaces: list[str] | None = None,
    probes: list[str] | None = None,
) -> None:
    slot = signals.setdefault(
        category,
        {
            "score": 0,
            "reasons": [],
            "surfaces": [],
            "probes": [],
        },
    )
    slot["score"] = int(slot["score"]) + score
    _append_unique(slot["reasons"], [reason])
    _append_unique(slot["surfaces"], surfaces or [])
    _append_unique(slot["probes"], probes or [])


def _cookie_names(findings_by_id: dict[str, Finding]) -> list[str]:
    finding = findings_by_id.get("non-session-cookies")
    if not finding:
        return []
    cookies = finding.context.get("cookies", {})
    if not isinstance(cookies, dict):
        return []
    return sorted(str(name) for name in cookies.keys())


def _has_direct_category(findings: list[Finding], category: str) -> bool:
    for finding in findings:
        if finding.category == category and finding.category not in {"recon", "lab", "information-disclosure"}:
            return True
    return False


def build_motif_hints(findings: list[Finding], state: ReconState) -> list[MotifHint]:
    findings_by_id = _finding_map(findings)
    signals: dict[str, dict[str, list[str] | int]] = {}

    if state.search_enabled:
        _add_signal(
            signals,
            "sqli",
            3,
            "Search input present; PortSwigger often uses search/filter params as SQLi sinks.",
            surfaces=[f"/?{state.search_param}=..."],
            probes=["'-- -", "' UNION SELECT NULL-- -", "XML/JSON wrapper around search input"],
        )
        _add_signal(
            signals,
            "ssti",
            3,
            "Search rendering surface present; reflected content is a common SSTI foothold.",
            surfaces=[f"/?{state.search_param}=..."],
            probes=["{{7*7}}", "${7*7}", "<%= 7*7 %>"],
        )

    if any(finding.finding_id.startswith("advanced-search:") for finding in findings):
        _add_signal(
            signals,
            "sqli",
            2,
            "Advanced search/filter workflow discovered; these frequently hide SQL-backed filters.",
            probes=["sort/order/category tampering", "duplicate parameters", "quote-based syntax break"],
        )
        _add_signal(
            signals,
            "ssti",
            2,
            "Advanced search/filter workflow can indicate server-side templating or report generation.",
            probes=["{{7*7}}", "#{7*7}", "${7*7}"],
        )

    if state.comment_page_path:
        _add_signal(
            signals,
            "xss",
            2,
            "Comment workflow present; PortSwigger frequently places stored XSS in comments.",
            surfaces=[state.comment_action or state.comment_page_path],
            probes=['"><svg/onload=alert(1)>', "<img src=1 onerror=alert(1)>"],
        )

    if state.stock_check_action:
        stock_fields = [f"fields={','.join(sorted(state.stock_check_data.keys()))}"] if state.stock_check_data else []
        _add_signal(
            signals,
            "ssrf",
            5,
            "Stock-check workflow discovered; this is one of PortSwigger's strongest SSRF motifs.",
            surfaces=[state.stock_check_action, *stock_fields],
            probes=["http://127.0.0.1/admin", "http://192.168.0.1/admin", "allowed-domain open redirect"],
        )
        _add_signal(
            signals,
            "xxe",
            3,
            "Stock-check handlers often also accept XML or hidden parser input.",
            surfaces=[state.stock_check_action],
            probes=['<?xml version="1.0"?><foo>bar</foo>', "XInclude file:///etc/passwd"],
        )
        _add_signal(
            signals,
            "sqli",
            1,
            "Stock-check back-end integrations sometimes pass nested values into SQL.",
            surfaces=[state.stock_check_action],
            probes=["XML-escaped SELECT inside stock fields"],
        )

    if findings_by_id.get("xml-stock-check-js") or findings_by_id.get("xml-parser-error-stock"):
        _add_signal(
            signals,
            "xxe",
            4,
            "XML stock-check artifact observed; XXE hidden surface is very likely.",
            surfaces=["/product/stock", "/resources/js/xmlStockCheckPayload.js"],
            probes=["external entity", "XInclude", "blind XXE OAST"],
        )

    if state.upload_action and state.upload_field:
        _add_signal(
            signals,
            "upload",
            5,
            "Multipart upload surface present; PortSwigger repeatedly uses avatar/image upload for RCE and XSS.",
            surfaces=[state.upload_action, f"file_field={state.upload_field}"],
            probes=["web shell", "polyglot image", ".htaccess / extension bypass"],
        )
        _add_signal(
            signals,
            "xxe",
            2,
            "Upload parsers may accept SVG or Office XML formats, creating hidden XXE surface.",
            surfaces=[state.upload_action],
            probes=["malicious SVG", "DOCX/XML parser abuse"],
        )

    if state.image_paths:
        _add_signal(
            signals,
            "lfi",
            5,
            "Filename-based file loader observed; this is a classic PortSwigger path traversal surface.",
            surfaces=state.image_paths[:3],
            probes=["../../../etc/passwd", "..%2f..%2f..%2fetc/passwd", "/etc/passwd%00.png"],
        )

    if state.feedback_action:
        feedback_fields = [f"fields={','.join(state.feedback_fields)}"] if state.feedback_fields else []
        _add_signal(
            signals,
            "cmdi",
            5,
            "Feedback/email workflow present; PortSwigger often hides blind command injection here.",
            surfaces=[state.feedback_action, *feedback_fields],
            probes=["& ping -c 10 127.0.0.1 &", "& nslookup x.oast &", "& whoami > /var/www/static/whoami.txt &"],
        )

    if state.login_paths:
        _add_signal(
            signals,
            "brute-force",
            3,
            "Login workflow present; weak lockout and stay-logged-in logic are common PortSwigger auth motifs.",
            surfaces=[f"/{path}" for path in state.login_paths[:3]],
            probes=["credential stuffing", "username enumeration", "stay-logged-in cookie review"],
        )

    if state.logged_in:
        _add_signal(
            signals,
            "csrf",
            2,
            "Authenticated state reached; account-changing actions become meaningful CSRF targets.",
            surfaces=["/my-account", "/accountDetails"],
            probes=["auto-submit POST", "SameSite bypass check", "GraphQL mutation forgery"],
        )

    cookie_names = _cookie_names(findings_by_id)
    if cookie_names:
        lowered = [name.lower() for name in cookie_names]
        if any(token in name for name in lowered for token in ["track", "analytics"]):
            _add_signal(
                signals,
                "sqli",
                3,
                "Tracking/analytics cookie observed; PortSwigger blind SQLi often lives in tracking cookies.",
                surfaces=[f"cookies={','.join(cookie_names[:4])}"],
                probes=["TrackingId='", "conditional/time/OAST payload in cookie"],
            )
        if any(token in name for name in lowered for token in ["remember", "stay", "login"]):
            _add_signal(
                signals,
                "brute-force",
                2,
                "Persistent auth cookie present; PortSwigger auth labs often hide weak remember-me handling here.",
                surfaces=[f"cookies={','.join(cookie_names[:4])}"],
                probes=["hash format review", "username:password hash reuse", "cookie tampering"],
            )

    for finding in findings:
        if finding.finding_id.startswith("forgot-password:"):
            _add_signal(
                signals,
                "password-reset",
                5,
                "Forgot-password endpoint discovered; reset poisoning and token flaws become high priority.",
                surfaces=[finding.finding_id.split(":", 1)[1]],
                probes=["Host poisoning", "token predictability", "referer/origin bypass"],
            )

        if finding.finding_id == "account-details":
            _add_signal(
                signals,
                "cors",
                4,
                "Account JSON/API endpoint present; PortSwigger often chains this with permissive CORS.",
                surfaces=["/accountDetails"],
                probes=["Origin reflection", "credentials=true leak", "trusted null origin"],
            )
            _add_signal(
                signals,
                "access-control",
                2,
                "Structured account endpoint found; IDOR/BFLA checks often pay off on JSON account APIs.",
                surfaces=["/accountDetails"],
                probes=["swap username/id", "method tampering", "role/target user parameter review"],
            )

        if finding.finding_id in {"account-apikey", "account-apikey-html"}:
            _add_signal(
                signals,
                "cors",
                2,
                "API key material present in authenticated responses; CORS misconfig would make this high impact.",
                surfaces=["/accountDetails", "/my-account"],
                probes=["Origin reflection", "credentialed CORS"],
            )

        if finding.category == "api":
            surface = finding.evidence[:1]
            _add_signal(
                signals,
                "access-control",
                4,
                "API endpoint discovered; PortSwigger API labs heavily emphasize BFLA/IDOR and hidden methods.",
                surfaces=surface,
                probes=["ID swap", "unsupported method probe", "hidden parameter / mass assignment"],
            )
            _add_signal(
                signals,
                "sspp",
                3,
                "JSON-like API surface present; Node/Express APIs are prime server-side prototype pollution targets.",
                surfaces=surface,
                probes=['{"__proto__":{"status":510}}', '{"__proto__":{"json spaces":10}}'],
            )
            _add_signal(
                signals,
                "jwt",
                1,
                "APIs frequently rely on JWT/Bearer auth even when the UI does not expose it directly.",
                surfaces=surface,
                probes=["Authorization: Bearer <jwt>", "JWK/JKU/KID review"],
            )

        if finding.category == "graphql":
            surface = finding.context.get("path") if isinstance(finding.context, dict) else None
            _add_signal(
                signals,
                "access-control",
                4,
                "GraphQL arguments often map directly to objects, making IDOR/BFLA checks especially valuable.",
                surfaces=[surface] if surface else [],
                probes=["query other user IDs", "mutation role/id tampering", "aliases for brute-force"],
            )
            _add_signal(
                signals,
                "csrf",
                3,
                "GraphQL endpoints that accept GET or form-encoded requests often become CSRF sinks.",
                surfaces=[surface] if surface else [],
                probes=["GET query=", "x-www-form-urlencoded mutation", "SameSite bypass"],
            )

        if finding.category == "host-header":
            surface = finding.evidence[:2]
            _add_signal(
                signals,
                "password-reset",
                4,
                "Host header influence often chains into password reset poisoning on PortSwigger labs.",
                surfaces=surface,
                probes=["reset link generation", "Host/X-Forwarded-Host poisoning"],
            )
            _add_signal(
                signals,
                "web-cache-poisoning",
                3,
                "Host override behavior is a recurring unkeyed-input cache poisoning motif.",
                surfaces=surface,
                probes=["cache buster + Host override", "X-Forwarded-Host poisoning"],
            )
            _add_signal(
                signals,
                "ssrf",
                2,
                "Host routing discrepancies can imply routing-based SSRF.",
                surfaces=surface,
                probes=["internal hostnames", "ambiguous Host pairs"],
            )

        if finding.category == "request-smuggling":
            _add_signal(
                signals,
                "web-cache-poisoning",
                2,
                "Request smuggling frequently chains into cache poisoning on PortSwigger targets.",
                surfaces=finding.evidence[:1],
                probes=["desync -> cache poison", "H2 downgrade ambiguity"],
            )
            _add_signal(
                signals,
                "host-header",
                1,
                "Desync behavior can unlock Host confusion and routing attacks.",
                probes=["ambiguous Host", "prefix smuggled Host header"],
            )

        if finding.category == "oauth":
            _add_signal(
                signals,
                "jwt",
                3,
                "OAuth/OIDC surface discovered; ID tokens, JWKS, and JOSE header attacks become relevant.",
                surfaces=finding.evidence[:1],
                probes=["id_token review", "jwk/jku/kid injection", "alg:none / confusion"],
            )

        if finding.category == "prototype-pollution":
            _add_signal(
                signals,
                "sspp",
                4,
                "Prototype-pollution artifacts already found; server-side PP on JSON APIs should be prioritized.",
                surfaces=finding.evidence[:1],
                probes=['{"__proto__":{"status":510}}', '{"__proto__":{"json spaces":10}}'],
            )

        if finding.category == "access-control":
            _add_signal(
                signals,
                "ssrf",
                1,
                "Admin-only paths are high-value localhost SSRF targets.",
                surfaces=state.admin_paths[:2],
                probes=["http://127.0.0.1/admin", "http://localhost/admin"],
            )

    hints: list[MotifHint] = []
    for category, payload in signals.items():
        if _has_direct_category(findings, category):
            continue
        score = int(payload["score"])
        if score < 3:
            continue
        hints.append(
            MotifHint(
                category=category,
                score=score,
                confidence=_confidence_for_score(score),
                reasons=list(payload["reasons"])[:4],
                surfaces=list(payload["surfaces"])[:4],
                probes=list(payload["probes"])[:4],
            )
        )

    hints.sort(key=lambda hint: (-hint.score, hint.category))
    return hints
