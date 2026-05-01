from __future__ import annotations

import os
import re
import socket
import warnings
from urllib.parse import urljoin, urlparse

import requests
import urllib3


class LabClient:
    LAB_DOMAIN = "web-security-academy.net"
    EXPLOIT_DOMAIN = "exploit-server.net"
    LAB_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
    DEFAULT_BURP_PROXY_URL = "http://127.0.0.1:8080"

    def __init__(
        self,
        lab_id: str,
        burp: bool = False,
        timeout: int = 10,
        proxy_url: str | None = None,
    ):
        if not self.LAB_ID_PATTERN.match(str(lab_id)):
            raise ValueError("Expected a 32-character Web Security Academy lab id")

        self.lab_id = lab_id
        self.host = f"{lab_id}.{self.LAB_DOMAIN}"
        self.base_url = f"https://{self.host}/"
        self.timeout = timeout
        self.session = requests.Session()
        self.allowed_hosts = {self.host}
        self.proxy_url = self._configure_proxy(burp=burp, proxy_url=proxy_url)

    @classmethod
    def _normalize_proxy_url(cls, raw_value: str) -> str:
        value = raw_value.strip()
        if not value:
            raise ValueError("Proxy URL cannot be blank")
        if "://" not in value:
            value = f"http://{value}"

        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("Proxy URL must start with http:// or https://")
        if not parsed.hostname or not parsed.port:
            raise ValueError("Proxy URL must include hostname and port, e.g. http://127.0.0.1:8080")
        if parsed.path not in {"", "/"} or parsed.params or parsed.query or parsed.fragment:
            raise ValueError("Proxy URL should only include scheme, host, and port")

        return f"{parsed.scheme}://{parsed.netloc}"

    @staticmethod
    def _is_wsl() -> bool:
        if os.environ.get("WSL_INTEROP"):
            return True
        try:
            with open("/proc/version", "r", encoding="utf-8") as handle:
                return "microsoft" in handle.read().lower()
        except OSError:
            return False

    @classmethod
    def _wsl_gateway_proxy_candidates(cls) -> list[str]:
        if not cls._is_wsl():
            return []
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.startswith("nameserver "):
                        continue
                    gateway = line.split()[1].strip()
                    if gateway and gateway != "127.0.0.1":
                        return [f"http://{gateway}:8080"]
        except OSError:
            return []
        return []

    @classmethod
    def _build_proxy_candidates(cls, burp: bool, proxy_url: str | None) -> list[str]:
        if proxy_url:
            return [cls._normalize_proxy_url(proxy_url)]
        if not burp:
            return []

        candidates = [
            cls.DEFAULT_BURP_PROXY_URL,
            "http://localhost:8080",
            *cls._wsl_gateway_proxy_candidates(),
        ]
        deduped: list[str] = []
        seen: set[str] = set()
        for candidate in candidates:
            if candidate in seen:
                continue
            deduped.append(candidate)
            seen.add(candidate)
        return deduped

    @staticmethod
    def _is_proxy_reachable(proxy_url: str) -> bool:
        parsed = urlparse(proxy_url)
        if not parsed.hostname or not parsed.port:
            return False
        try:
            with socket.create_connection((parsed.hostname, parsed.port), timeout=1.0):
                return True
        except OSError:
            return False

    @classmethod
    def _pick_proxy_url(cls, burp: bool, proxy_url: str | None) -> str | None:
        candidates = cls._build_proxy_candidates(burp=burp, proxy_url=proxy_url)
        if not candidates:
            return None

        for candidate in candidates:
            if cls._is_proxy_reachable(candidate):
                return candidate

        tried = ", ".join(candidates)
        if proxy_url:
            raise RuntimeError(
                f"Proxy unreachable at {candidates[0]}. Start the listener or pass a reachable --proxy-url."
            )

        hint = " Start Burp listener on 127.0.0.1:8080."
        if cls._is_wsl():
            hint += " If Burp runs on Windows, try --proxy-url http://<windows-host-ip>:8080 or bind Burp to 0.0.0.0:8080."
        raise RuntimeError(f"Burp proxy unreachable. Tried: {tried}.{hint}")

    def _configure_proxy(self, burp: bool, proxy_url: str | None) -> str | None:
        selected = self._pick_proxy_url(burp=burp, proxy_url=proxy_url)
        if not selected:
            return None
        self.session.verify = False
        self.session.proxies = {"http": selected, "https": selected}
        warnings.filterwarnings(
            "ignore",
            message="Unverified HTTPS request",
            category=urllib3.exceptions.InsecureRequestWarning,
        )
        return selected

    def register_allowed_host_from_url(self, raw_url: str) -> None:
        parsed = urlparse(raw_url)
        hostname = parsed.hostname
        if not hostname:
            return
        if hostname.endswith(self.EXPLOIT_DOMAIN):
            self.allowed_hosts.add(hostname)
            return
        if hostname == self.host:
            self.allowed_hosts.add(hostname)
            return
        raise ValueError(f"Refusing to allow non-lab host: {hostname}")

    def register_allowed_web_security_academy_host(self, hostname: str) -> None:
        if hostname == self.host or hostname.endswith(f".{self.LAB_DOMAIN}"):
            self.allowed_hosts.add(hostname)
            return
        raise ValueError(f"Refusing to allow non-Web-Security-Academy host: {hostname}")

    def _normalize_target(self, path_or_url: str) -> str:
        if path_or_url.startswith(("http://", "https://")):
            target = path_or_url
        else:
            target = urljoin(self.base_url, path_or_url.lstrip("/"))
        self._ensure_allowed(target)
        return target

    def _ensure_allowed(self, target: str) -> None:
        hostname = urlparse(target).hostname
        if hostname not in self.allowed_hosts:
            raise ValueError(f"Blocked request outside allowlist: {hostname}")

    def request(self, method: str, path_or_url: str, **kwargs) -> requests.Response:
        target = self._normalize_target(path_or_url)
        kwargs.setdefault("timeout", self.timeout)
        return self.session.request(method=method, url=target, **kwargs)

    def get(self, path_or_url: str, **kwargs) -> requests.Response:
        return self.request("GET", path_or_url, **kwargs)

    def post(self, path_or_url: str, **kwargs) -> requests.Response:
        return self.request("POST", path_or_url, **kwargs)
