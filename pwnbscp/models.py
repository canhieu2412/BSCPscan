from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    finding_id: str
    category: str
    title: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExploitPlan:
    plan_id: str
    category: str
    title: str
    summary: str
    requires_active: bool
    finding_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExploitResult:
    plan_id: str
    category: str
    status: str
    summary: str
    evidence: list[str] = field(default_factory=list)
    artifacts: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MotifHint:
    category: str
    score: int
    confidence: str
    reasons: list[str] = field(default_factory=list)
    surfaces: list[str] = field(default_factory=list)
    probes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReconState:
    login_paths: list[str] = field(default_factory=list)
    admin_paths: list[str] = field(default_factory=list)
    image_paths: list[str] = field(default_factory=list)
    product_page_path: str | None = None
    next_product_path: str | None = None
    stock_check_action: str | None = None
    stock_check_data: dict[str, str] = field(default_factory=dict)
    search_enabled: bool = False
    search_param: str = "search"
    comment_page_path: str | None = None
    comment_action: str | None = None
    comment_fields: list[str] = field(default_factory=list)
    feedback_page_path: str | None = None
    feedback_action: str | None = None
    feedback_fields: list[str] = field(default_factory=list)
    upload_page_path: str | None = None
    upload_action: str | None = None
    upload_field: str | None = None
    upload_data: dict[str, str] = field(default_factory=dict)
    logged_in: bool = False
    username: str | None = None
    login_source: str | None = None
    session_cookie: str | None = None
    account_details: dict[str, Any] = field(default_factory=dict)
    exploit_server_url: str | None = None
    lab_solved: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
