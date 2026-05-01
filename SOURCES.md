# Sources

Payload and exploit families in `pwnBSCP` were prioritized from BSCP-relevant material, then adapted into lab-only automation:

## PortSwigger

- Basic SSRF against the local server:
  https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-localhost
- SSRF with blacklist-based input filter:
  https://portswigger.net/web-security/ssrf/lab-ssrf-with-blacklist-filter
- SSRF with whitelist-based input filter:
  https://portswigger.net/web-security/ssrf/lab-ssrf-with-whitelist-filter
- SSRF with filter bypass via open redirection vulnerability:
  https://portswigger.net/web-security/ssrf/lab-ssrf-filter-bypass-via-open-redirection
- Stored DOM XSS:
  https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-stored
- Stored XSS into anchor href attribute:
  https://portswigger.net/web-security/cross-site-scripting/contexts/lab-href-attribute-double-quotes-html-encoded
- URL validation bypass cheat sheet research:
  https://portswigger.net/research/introducing-the-url-validation-bypass-cheat-sheet

## PayloadsAllTheThings

- Directory Traversal:
  https://swisskyrepo.github.io/PayloadsAllTheThings/Directory%20Traversal/
- File Inclusion:
  https://swisskyrepo.github.io/PayloadsAllTheThings/File%20Inclusion/

## BSCP-oriented references

- Nishacid BSCP article:
  https://nishacid.guru/articles/bscp/
- A3h1nt BSCP review:
  https://a3h1nt.github.io/2024/04/15/Burp-Suite-Certified-Practitioner-Review.html

## User-provided source

- Notion cheatsheet URL provided by user:
  https://grove-spatula-fcc.notion.site/Cheatsheet-PortSwigger-224f42d015408089ad24f8527353bd9f
  Note: direct fetch exposed only Notion shell HTML in this environment, so payload extraction here relied mainly on the sources above.
