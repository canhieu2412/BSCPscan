# pwnBSCP

Upgraded fork of `WSAAR` for Web Security Academy / BSCP-style labs:

Detailed usage guide (Vietnamese): [README_USAGE.md](/home/canhieu/pwnBSCP/README_USAGE.md)

- separate project folder
- renamed tooling/entrypoint
- normalized findings instead of print-only heuristics
- plan generation
- constrained exploit runners
- lab-only guardrails
- optional JSON reporting
- source provenance in `SOURCES.md`
- optional `--oast-domain` for blind OAST labs

## Scope

This fork is intentionally narrow. It only accepts a 32-character Web Security Academy lab id and only sends requests to:

- `<labid>.web-security-academy.net`
- WSA lab-related hosts needed by recon, such as `stock.<labid>.web-security-academy.net`
- OAuth Web Security Academy hosts discovered from lab pages
- exploit-server hosts explicitly discovered from that lab homepage

The current phase ports WSAAR-style detection into structured findings:

- homepage + exploit-server discovery
- admin surface detection
- WSAAR general recon checks: robots.txt, register, advanced search, newsletter, non-session cookies
- login discovery + default/custom login attempt
- authenticated `/accountDetails` harvesting
- authenticated account-page hints: API key, password-change form, upload form
- serialized session-cookie hints for PHP/Ruby/Java/gzip Java formats
- CORS header and trusted stock-subdomain checks
- OAuth paths, social login hints, discovered OAuth hosts, and well-known endpoints
- transcript script detection
- search reflection probe
- WSAAR XSS hints: 404/query reflection, tracker image, DOM-message listener, known vulnerable JS assets
- WSAAR SQLi/XXE hints: filter category reflection, XML stock JavaScript, XML parser errors
- WSAAR information-disclosure hints: `.git`, `TRACE /admin`, phpinfo, product error page
- WSAAR web-cache poisoning hints: cache headers, cache scripts, `X-Cache-Key`
- WSAAR request-smuggling hints: User-Agent reflection and analytics fetcher
- WSAAR WebSocket chat endpoint detection
- WSAAR prototype-pollution JavaScript keyword scan
- GraphQL endpoint/reference detection with read-only `__typename` probes
- `/files` upload and `/cart` business-logic hints
- stock-check form discovery
- SSRF stock probe
- image filename/path traversal probe
- comment workflow detection + XSS payload set
- lab solved verification after exploit runs
- feedback form blind OS command injection support
- file upload RCE support with reusable `?cmd=` webshell URL output
- PortSwigger exploit-server store/deliver helper
- live progress lines showing current BSCP stage, detector, and exploit step

## Modes

Interactive menu, easiest mode:

```bash
python3 pwnbscp.py
python3 pwnbscp.py menu
python3 pwnbscp.py --menu
```

Menu supports scan, recon, upload/RCE, XSS, SSRF, LFI, CMDi, exploit-server, autopwn, and focused detectors like SQLi/GraphQL/JWT/SSPP/SSTI.

List supported vuln names and aliases:

```bash
python3 pwnbscp.py --list
```

```bash
python3 pwnbscp.py --id <labid> --mode recon
python3 pwnbscp.py --id <labid> --mode suggest
python3 pwnbscp.py --id <labid> --mode exploit --category xss
python3 pwnbscp.py --id <labid> --mode autopwn-lab
```

Short form:

```bash
python3 pwnbscp.py scan <labid>
python3 pwnbscp.py upload <labid> --cmd id
python3 pwnbscp.py xss <labid>
python3 pwnbscp.py ssrf <labid>
python3 pwnbscp.py lfi <labid>
python3 pwnbscp.py cmdi <labid> --oast-domain <payload>.burpcollaborator.net
python3 pwnbscp.py scan <labid> --burp
python3 pwnbscp.py scan <labid> --proxy-url http://127.0.0.1:8080
python3 pwnbscp.py exploit-server <labid> --exploit-body '<script>alert(1)</script>' --deliver-exploit
python3 pwnbscp.py exploit-server <labid> --exploit-server-url https://exploit-<id>.exploit-server.net --exploit-body '<script>alert(1)</script>'
python3 pwnbscp.py auto <labid>
```

`--active` is required for active probes such as path traversal reads, SSRF stock checks, or comment submission. Without it, those plans stay in dry-run mode.

Shortcut actions like `upload`, `xss`, `ssrf`, `lfi`, `cmdi`, `exploit-server`, and `auto` enable active mode automatically.

`--report-json out.json` writes findings, state, plans, and results in machine-readable form.

`--oast-domain xxxxx.burpcollaborator.net` enables blind out-of-band command injection probes for feedback-form labs.

For reflected stock-check command injection labs and successful upload webshells, the tool now opens an interactive shell prompt with `history`, `!n`, `pwd`, and `cd <dir>` support so you can run multiple commands without restarting the tool.

Live progress is on by default. Use `--quiet-progress` to hide step-by-step detector/exploit lines.

`--burp` auto-tries `127.0.0.1:8080`, `localhost:8080`, then WSL gateway IP. Use `--proxy-url http://host:port` to force a specific proxy listener.

## Vuln Map

Stage 1 foothold aliases:

- `content-discovery`, `dom-xss`, `xss`, `web-cache-poison`, `host-header`, `request-smuggling`, `bruteforce`, `auth`

Stage 2 privilege escalation aliases:

- `csrf`, `password-reset`, `sqli`, `jwt`, `prototype-pollution`, `api`, `access-control`, `graphql`, `cors`

Stage 3 data exfiltration aliases:

- `xxe`, `ssrf`, `ssti`, `sspp`, `lfi`, `upload`, `deserialization`, `cmdi`

Not every alias has an exploit runner yet. `scan` may detect broader categories; exploit runners currently cover `auth`, `access-control`, `xss`, `lfi`, `ssrf`, `cmdi`, `upload`, and `exploit-server`.

## Implemented Plans

- `account-details-followup`
- `admin-panel-followup`
- `search-marker`
- `ssrf-stock-probe`
- `path-traversal-read`
- `comment-marker`
- `feedback-oast-cmdi`
- `lab-status-check` synthetic success result when lab flips to solved

## Examples

```bash
python3 pwnbscp.py --id 0ae7004d0475e2aec3077ab10088008a --mode suggest
python3 pwnbscp.py --id 0ae7004d0475e2aec3077ab10088008a --mode exploit --category search-marker
python3 pwnbscp.py --id 0ae7004d0475e2aec3077ab10088008a --mode exploit --category ssrf --active
python3 pwnbscp.py --id 0ae7004d0475e2aec3077ab10088008a --mode autopwn-lab --active --report-json report.json
python3 pwnbscp.py --id <labid> --mode exploit --category cmdi --active --oast-domain <payload>.burpcollaborator.net
python3 pwnbscp.py --id <labid> --mode exploit --category upload --active --cmd id
python3 pwnbscp.py --id <labid> --mode exploit --category exploit-server --active --exploit-file /exploit --exploit-body '<script>alert(1)</script>' --deliver-exploit
```

## Notes

- This is a fork under active development, not a drop-in replacement for the original script yet.
- The current exploit steps favor evidence collection and constrained lab-only automation over broad automation.
