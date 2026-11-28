"""OSAK's authenticated, stateless Streamable HTTP MCP server.

This module is deliberately an adapter, not a second API implementation.  The
REST application supplies one typed ``MCPAccountGateway`` for account/auth,
quota, and usage handling and one typed ``MCPService`` for advisory operations.
The MCP process does not own keys, persistence, or matching logic.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Protocol, cast

from fastapi import FastAPI
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.fastmcp.tools.base import Tool
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import UrlElicitationRequiredError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from osak.core.models import (
    Asset,
    Identifier,
    MatchFilters,
    MatchResponse,
    ResolveRequest,
    ResolveResponse,
    Severity,
    Verdict,
)

logger = logging.getLogger(__name__)

MCP_PATH = "/mcp"
DEFAULT_MAX_ASSETS = 500
PAGE_SIZE = 100
DEFAULT_ALLOWED_HOSTS = [
    "localhost",
    "localhost:*",
    "127.0.0.1",
    "127.0.0.1:*",
    "[::1]",
    "[::1]:*",
    "osak.lab.scogo.ai",
]


class MCPModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _parse_iso8601(value: str) -> str:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))  # noqa: FURB162
    except ValueError:
        raise ValueError("since must be an ISO-8601 date or timestamp") from None
    return value


class ListNewAdvisoriesRequest(MCPModel):
    since: str
    vendors: list[str] | None = None
    min_severity: Severity | None = None
    page: int = Field(default=1, ge=1)

    @field_validator("since")
    @classmethod
    def _since_is_iso(cls, value: str) -> str:
        return _parse_iso8601(value)


class GetAdvisoryRequest(MCPModel):
    id: str


class MCPAsset(Asset):
    """Asset with agent-facing field documentation; identical wire shape to ``Asset``."""

    asset_ref: Identifier = Field(
        description="Your own label for this device; echoed back in results. Do not put secrets here.",
        examples=["edge-fw-01", "row-17"],
    )
    vendor: Identifier = Field(
        description='Vendor name or alias, case-insensitive: "cisco", "fortinet", "arista".',
        examples=["fortinet", "cisco", "arista"],
    )
    version: Identifier = Field(
        description="Software or firmware version actually running, as the device reports it.",
        examples=["7.2.4", "17.9.4a", "9.16(4)", "4.28.3M"],
    )
    product: Identifier | None = Field(
        default=None,
        description=(
            "Optional OSAK product id or family (see list_supported_products). "
            "Usually omit it and give os instead."
        ),
        examples=["fortigate", "cisco-ios-xe"],
    )
    model: Identifier | None = Field(
        default=None,
        description=(
            "Optional hardware model, e.g. FortiGate-70F or C9300-48P. Used to pick the product "
            "and check hardware support. An unknown model produces a warning, not a failure."
        ),
        examples=["FortiGate-70F", "C9300-48P"],
    )
    os: Identifier | None = Field(
        default=None,
        description='Optional operating system name or alias: "FortiOS", "IOS XE", "NX-OS", "ASA", "EOS".',
        examples=["FortiOS", "IOS XE", "NX-OS", "EOS"],
    )
    serial: Identifier | None = Field(
        default=None, description="Optional serial number. Not used for matching.", examples=["FGT70FTK12345678"]
    )
    features: list[Identifier] | None = Field(
        default=None,
        max_length=128,
        description=(
            "Optional enabled features/configuration, using the feature names that appear in "
            "findings' conditions (e.g. ssl_vpn, rest_api). A feature you do not list makes a "
            "condition on it `unknown`, not unsatisfied; omit the field to leave all conditions unknown."
        ),
        examples=[["ssl_vpn", "rest_api"]],
    )


def _default_verdicts() -> list[Verdict]:
    return ["affected", "unknown"]


class MCPFilters(MatchFilters):
    """Match filters with agent-facing examples; identical wire shape to ``MatchFilters``."""

    min_severity: Severity | None = Field(
        default=None,
        description="Drop findings whose severity is below this level.",
        examples=["high"],
    )
    kev_only: bool = Field(
        default=False, description="Keep only findings linked to a CISA KEV (known exploited) entry.", examples=[True]
    )
    verdicts: list[Verdict] = Field(
        default_factory=_default_verdicts,
        description=(
            "Verdicts to return; default affected and unknown only. Add not_affected to see cleared "
            "advisories. Omitted verdicts are counted in summary.hidden."
        ),
        examples=[["affected", "unknown", "not_affected"]],
    )
    include_data_gaps: bool = Field(
        default=False,
        description=(
            "Default false hides unknown findings caused only by a vendor data gap (unparseable range "
            "or no applicability evidence), except KEV-linked ones. Set true to see them."
        ),
        examples=[True],
    )
    provenance: Literal["compact", "full"] = Field(
        default="compact",
        description="compact keeps one source entry per unique (source, url); full keeps every entry.",
        examples=["full"],
    )


class CheckAssetsRequest(MCPModel):
    assets: list[Asset] = Field(min_length=1)
    filters: MatchFilters = Field(default_factory=MatchFilters)


class GetFixOptionsRequest(MCPModel):
    vendor: str
    product: str
    version: str
    advisory_id: str | None = None


class GetEOLRequest(MCPModel):
    vendor: str
    model: str | None = None
    os: str | None = None
    version: str | None = None
    page: int = Field(default=1, ge=1)


class ExplainVerdictRequest(MCPModel):
    asset: Asset
    advisory_id: str


class ListSupportedProductsRequest(MCPModel):
    vendor: str | None = None


RawInventoryString = Annotated[str, Field(min_length=1, max_length=2048)]


class MCPService(Protocol):
    """Typed service-layer contract shared by REST and MCP."""

    async def list_new_advisories(self, request: ListNewAdvisoriesRequest) -> Any: ...

    async def get_advisory(self, request: GetAdvisoryRequest) -> Any: ...

    async def check_assets(self, request: CheckAssetsRequest) -> Any: ...

    async def resolve_inventory(self, request: ResolveRequest) -> Any: ...

    async def get_fix_options(self, request: GetFixOptionsRequest) -> Any: ...

    async def get_eol(self, request: GetEOLRequest) -> Any: ...

    async def list_supported_products(self, request: ListSupportedProductsRequest) -> Any: ...

    async def explain_verdict(self, request: ExplainVerdictRequest) -> Any: ...


@dataclass(frozen=True)
class MCPPrincipal:
    """Account identity returned by the shared accounts gateway."""

    user_id: str
    key_id: str
    max_assets_per_request: int = DEFAULT_MAX_ASSETS


@dataclass(frozen=True)
class QuotaDecision:
    """Typed result from the shared account quota check."""

    allowed: bool
    retry_after: int | None = None


@dataclass(frozen=True)
class MCPUsageMetadata:
    """Metadata passed to accounts; no tool arguments or request body are included."""

    request_id: str
    principal: MCPPrincipal
    timestamp: datetime
    method: str
    route: str
    status: int
    latency_ms: float
    response_size: int | None
    asset_count: int | None
    mcp_tool: str
    user_agent: str | None
    client_ip: str | None


class MCPAccountGateway(Protocol):
    """Single explicit seam for accounts/auth, quota, and metadata-only usage.

    ``record_mcp_usage`` is responsible for applying the account subsystem's
    retention and IP hashing/truncation policy.  The MCP adapter never persists
    or logs this metadata itself.
    """

    async def authenticate_api_key(self, token: str) -> MCPPrincipal | None: ...

    async def check_mcp_quota(
        self,
        principal: MCPPrincipal,
        *,
        request_id: str,
        mcp_tool: str,
        asset_count: int | None,
        user_agent: str | None,
        client_ip: str | None,
    ) -> QuotaDecision: ...

    async def record_mcp_usage(self, metadata: MCPUsageMetadata) -> None: ...


@dataclass(frozen=True)
class _MCPRequest:
    request_id: str
    principal: MCPPrincipal | None
    method: str
    route: str
    user_agent: str | None
    client_ip: str | None


@dataclass
class _MCPState:
    request: _MCPRequest
    status: int = 200
    tool: str | None = None
    asset_count: int | None = None
    started: float = 0.0


_current_request: ContextVar[_MCPState | None] = ContextVar("osak_mcp_request", default=None)


class StaticAPIKeyAuth:
    """In-process account gateway for local tests and self-hosted examples only."""

    def __init__(self, keys: Mapping[str, MCPPrincipal | Mapping[str, Any]]) -> None:
        self._keys = dict(keys)
        self.usage: list[MCPUsageMetadata] = []

    async def authenticate_api_key(self, token: str) -> MCPPrincipal | None:
        account = self._keys.get(token)
        if account is None:
            return None
        if isinstance(account, MCPPrincipal):
            return account
        return MCPPrincipal(
            user_id=str(account.get("user_id", account.get("id", "unknown"))),
            key_id=str(account.get("key_id", "unknown")),
            max_assets_per_request=int(account.get("max_assets_per_request", DEFAULT_MAX_ASSETS)),
        )

    async def check_mcp_quota(
        self,
        principal: MCPPrincipal,
        *,
        request_id: str,
        mcp_tool: str,
        asset_count: int | None,
        user_agent: str | None,
        client_ip: str | None,
    ) -> QuotaDecision:
        return QuotaDecision(allowed=True)

    async def record_mcp_usage(self, metadata: MCPUsageMetadata) -> None:
        self.usage.append(metadata)


def _validation_message(exc: ValidationError) -> str:
    """Name failing field paths and error kinds; never echo submitted values."""

    seen: dict[str, None] = {}
    for error in exc.errors(include_input=False, include_url=False, include_context=False):
        path = ".".join(str(part) for part in error["loc"]) or "(root)"
        seen[f"{path} ({error['type']})"] = None
    shown = list(seen)[:10]
    more = f" and {len(seen) - 10} more" if len(seen) > 10 else ""
    return "invalid tool input: " + "; ".join(shown) + more


class _SafeTool(Tool):
    """Official SDK tool that does not echo invalid arguments in errors."""

    async def run(
        self,
        arguments: dict[str, Any],
        context: Any = None,
        convert_result: bool = False,
    ) -> Any:
        try:
            result = await self.fn_metadata.call_fn_with_arg_validation(
                self.fn,
                self.is_async,
                arguments,
                {self.context_kwarg: context} if self.context_kwarg is not None else None,
            )
            if convert_result:
                result = self.fn_metadata.convert_result(result)
            return result
        except UrlElicitationRequiredError:
            raise
        except ValidationError as exc:
            raise ToolError(_validation_message(exc)) from None
        except ToolError:
            raise
        except Exception:  # noqa: BLE001
            raise ToolError(f"Error executing tool {self.name}: service request failed") from None


def _harden_tool_validation(server: FastMCP) -> None:
    """Replace registered SDK tools with the safe-error subclass in place."""

    manager = server._tool_manager
    manager._tools = {
        name: _SafeTool.model_construct(**tool.__dict__)
        for name, tool in manager._tools.items()
    }


def _header_value(scope: Scope, name: str) -> str | None:
    value = Headers(scope=scope).get(name)
    return value.strip() if value else None


def _token_from_scope(scope: Scope) -> str | None:
    authorization = _header_value(scope, "authorization")
    if authorization:
        scheme, separator, credentials = authorization.partition(" ")
        if separator and scheme.lower() == "bearer" and credentials.strip():
            return credentials.strip()
        return None
    return _header_value(scope, "x-api-key")


def _client_ip(scope: Scope) -> str | None:
    client = scope.get("client")
    return str(client[0]) if client else None


def _as_json(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Mapping):
        return {str(key): _as_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_as_json(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    try:
        return json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError):
        return str(value)


_RAW_KEYS = frozenset({"raw", "raw_document", "raw_documents", "csaf", "csaf_document"})


def _compact(value: Any) -> Any:
    """Keep structured facts while dropping raw advisory documents."""

    value = _as_json(value)
    if isinstance(value, Mapping):
        return {
            key: _compact(item)
            for key, item in value.items()
            if key.casefold() not in _RAW_KEYS and not isinstance(item, bytes)
        }
    if isinstance(value, list):
        return [_compact(item) for item in value]
    return value


def _collect_links(value: Any) -> list[dict[str, str]]:
    links: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(rel: str, href: Any) -> None:
        if not isinstance(href, str) or not href.startswith(("https://", "http://")):
            return
        pair = (rel, href)
        if pair not in seen:
            seen.add(pair)
            links.append({"rel": rel, "href": href})

    def visit(item: Any, relation: str = "source") -> None:
        if isinstance(item, Mapping):
            existing = item.get("links")
            if isinstance(existing, list):
                for link in existing:
                    if isinstance(link, Mapping):
                        add(str(link.get("rel", relation)), link.get("href", link.get("url")))
            for key, child in item.items():
                normalized = str(key).casefold()
                if normalized in {"url", "source_url"}:
                    add(relation, child)
                elif normalized == "advisory_url":
                    add("advisory", child)
                elif normalized == "urls" and isinstance(child, list):
                    for url in child:
                        add("advisory", url)
                elif normalized == "provenance":
                    visit(child, "source")
                elif normalized not in _RAW_KEYS:
                    visit(child, relation)
        elif isinstance(item, list):
            for child in item:
                visit(child, relation)

    visit(value)
    return links


def _response(value: Any, *, links_enabled: bool = True) -> dict[str, Any]:
    compact = _compact(value)
    if not links_enabled:
        return compact if isinstance(compact, dict) else {"items": compact}
    links = _collect_links(compact)
    if isinstance(compact, dict):
        result = dict(compact)
        existing_links = result.get("links")
        if isinstance(existing_links, list):
            result["links"] = list(existing_links)
            existing_pairs = {
                (str(item.get("rel", "source")), str(item.get("href", "")))
                for item in existing_links
                if isinstance(item, Mapping)
            }
            result["links"].extend(
                link for link in links if (link["rel"], link["href"]) not in existing_pairs
            )
        else:
            result["links"] = links
        return result
    if isinstance(compact, list):
        return {"items": compact, "links": links}
    return {"value": compact, "links": links}


async def _record_usage(accounts: MCPAccountGateway, state: _MCPState, status: int) -> None:
    principal = state.request.principal
    if principal is None or state.tool is None:
        return
    metadata = MCPUsageMetadata(
        request_id=state.request.request_id,
        principal=principal,
        timestamp=datetime.now(UTC),
        method=state.request.method,
        route=state.request.route,
        status=status,
        latency_ms=round((time.perf_counter() - state.started) * 1000, 3),
        response_size=None,
        asset_count=state.asset_count,
        mcp_tool=state.tool,
        user_agent=state.request.user_agent,
        client_ip=state.request.client_ip,
    )
    try:
        await accounts.record_mcp_usage(metadata)
    except Exception:  # pragma: no cover - logging must not break a tool call  # noqa: BLE001
        logger.warning("MCP usage logger failed")


async def _execute(
    accounts: MCPAccountGateway,
    state: _MCPState,
    tool: str,
    asset_count: int | None,
    operation: Callable[[], Awaitable[Any]],
    *,
    links: bool = True,
) -> dict[str, Any]:
    state.tool = tool
    state.asset_count = asset_count
    principal = state.request.principal
    if principal is None:
        raise ToolError("authentication required")
    try:
        decision = await accounts.check_mcp_quota(
            principal,
            request_id=state.request.request_id,
            mcp_tool=tool,
            asset_count=asset_count,
            user_agent=state.request.user_agent,
            client_ip=state.request.client_ip,
        )
    except Exception:  # noqa: BLE001
        state.status = 503
        await _record_usage(accounts, state, 503)
        raise ToolError("quota check unavailable") from None
    if not decision.allowed:
        state.status = 429
        await _record_usage(accounts, state, 429)
        raise ToolError("quota exceeded")
    if tool == "check_assets" and asset_count is not None and asset_count > principal.max_assets_per_request:
        state.status = 422
        await _record_usage(accounts, state, 422)
        limit = principal.max_assets_per_request
        raise ToolError(
            f"account asset limit exceeded: {asset_count} assets sent, the limit is {limit} per request; "
            f"split the inventory into chunks of at most {limit} assets and call check_assets once per chunk"
        )
    try:
        result = await operation()
    except Exception:  # noqa: BLE001
        state.status = 500
        await _record_usage(accounts, state, 500)
        raise ToolError("service request failed") from None
    if result is None:
        result = {"found": False, "reason": "not_found", "message": "No result for this request."}
    response = _response(result, links_enabled=links)
    if response.get("found") is False:
        state.status = 404
        await _record_usage(accounts, state, 404)
        return response
    await _record_usage(accounts, state, 200)
    return response


class _MCPAuthApp:
    def __init__(self, app: ASGIApp, accounts: MCPAccountGateway) -> None:
        self.app = app
        self.accounts = accounts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = _MCPRequest(
            request_id=str(uuid.uuid4()),
            principal=None,
            method=str(scope.get("method", "")),
            route=MCP_PATH,
            user_agent=_header_value(scope, "user-agent"),
            client_ip=_client_ip(scope),
        )
        state = _MCPState(request=request, started=time.perf_counter())
        token = _current_request.set(state)
        try:
            api_key = _token_from_scope(scope)
            principal = None
            if api_key:
                try:
                    principal = await self.accounts.authenticate_api_key(api_key)
                except Exception:  # noqa: BLE001
                    principal = None
            if principal is None:
                await _send_unauthorized(send)
                return
            state.request = _MCPRequest(
                request_id=request.request_id,
                principal=principal,
                method=request.method,
                route=request.route,
                user_agent=request.user_agent,
                client_ip=request.client_ip,
            )
            await self.app(scope, receive, send)
        finally:
            _current_request.reset(token)


async def _send_unauthorized(send: Send) -> None:
    body = b'{"detail":"authentication required"}'
    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")],
        }
    )
    await send({"type": "http.response.body", "body": body})


_DEFAULT_FILTERS = MCPFilters()

_SINCE = Annotated[
    str,
    Field(
        description=(
            "Only advisories published or updated at or after this ISO-8601 date or timestamp, "
            "e.g. 2026-11-01 or 2026-11-01T00:00:00Z. A timestamp without a timezone is read as UTC."
        ),
        examples=["2026-11-01", "2026-11-01T00:00:00Z"],
    ),
]
_VENDORS = Annotated[
    list[str] | None,
    Field(
        description='Optional vendor names or aliases to include, e.g. ["cisco", "fortinet", "arista"]. Omit for all vendors.',
        examples=[["fortinet"], ["cisco", "arista"]],
    ),
]
_MIN_SEVERITY = Annotated[
    Severity | None,
    Field(description="Optional minimum advisory severity.", examples=["high"]),
]
_PAGE = Annotated[
    int,
    Field(
        ge=1,
        description=f"1-based page number; each page holds up to {PAGE_SIZE} items. Continue while has_more is true.",
        examples=[1, 2],
    ),
]
_ADVISORY_ID = Annotated[
    str,
    Field(
        description="Vendor advisory ID or CVE ID, e.g. FG-IR-23-139, cisco-sa-iosxe-webui-privesc-j22SaA4z or CVE-2023-33301.",
        examples=["FG-IR-23-139", "CVE-2023-33301"],
    ),
]
_ASSETS = Annotated[
    list[MCPAsset],
    Field(
        min_length=1,
        description=(
            "Devices to check, at least 1. The maximum per call is set by the account "
            f"(default {DEFAULT_MAX_ASSETS}); for larger inventories call this tool once per chunk."
        ),
        examples=[[{"asset_ref": "edge-fw-01", "vendor": "fortinet", "os": "FortiOS", "version": "7.2.4"}]],
    ),
]
_FILTERS = Annotated[
    MCPFilters,
    Field(
        description="Optional output filters. Defaults return only affected and unknown findings.",
        examples=[{"min_severity": "high", "kev_only": False}],
    ),
]
_RAW_STRINGS = Annotated[
    list[RawInventoryString],
    Field(
        min_length=1,
        max_length=500,
        description="1 to 500 free-text device or software strings, each up to 2048 characters.",
        examples=[["FortiGate-70F FortiOS v7.2.4", "Cisco IOS XE Software, Version 17.9.4a", "Arista EOS 4.28.3M"]],
    ),
]
_FIX_VENDOR = Annotated[str, Field(description='Vendor name or alias, e.g. "fortinet", "cisco", "arista".', examples=["fortinet"])]
_FIX_PRODUCT = Annotated[
    str,
    Field(
        description='Product or OS name or id, e.g. "FortiOS", "IOS XE" or an id from list_supported_products.',
        examples=["FortiOS", "IOS XE"],
    ),
]
_FIX_VERSION = Annotated[str, Field(description="Version currently running.", examples=["7.2.4", "17.9.4a"])]


def _tool_state() -> _MCPState:
    state = _current_request.get()
    if state is None:
        raise ToolError("request context unavailable")
    return state


def _register_tools(server: FastMCP, service: MCPService, accounts: MCPAccountGateway) -> None:
    @server.tool(
        name="check_assets",
        description=(
            "Check network and security devices against vendor security advisories (CVEs, PSIRT) and "
            "return, per device, whether its firmware/OS version is affected, not affected or unknown, "
            "with the fixed version to upgrade to (upgrade_target), KEV (known exploited), EPSS and CVSS "
            "priority, workarounds and vendor source links. Each finding also carries the publisher's "
            "summary and impact, threat context (attack_outcome: what a successful attack lets the attacker do, attack vector, complexity, privileges required, user "
            "interaction, CWE, exploited-in-the-wild status from KEV or the vendor, KEV required action "
            "and due date). Use these instead of guessing impact. OSAK deliberately provides no exploit "
            "code or exploit details. Use this first for any 'is this device "
            "vulnerable', 'which advisories affect our inventory' or 'what version should we upgrade to' "
            "question. Supports Cisco IOS XE, IOS, NX-OS and ASA, Fortinet FortiGate (FortiOS) and "
            "Arista EOS. Each device needs vendor and version; os, model and features sharpen the "
            "result. Inventory is processed in memory and never stored. Defaults return only affected "
            "and unknown findings; use filters for more. Send at most your account limit (default 500) "
            "assets per call."
        ),
        structured_output=True,
    )
    async def check_assets(assets: _ASSETS, filters: _FILTERS = _DEFAULT_FILTERS) -> MatchResponse:
        state = _tool_state()
        request = CheckAssetsRequest(assets=list(assets), filters=filters)
        data = await _execute(
            accounts,
            state,
            "check_assets",
            len(assets),
            lambda: service.check_assets(request),
            links=False,
        )
        return _typed(MatchResponse, data)

    @server.tool(
        name="resolve_inventory",
        description=(
            "Turn raw device or software strings (for example a 'show version' banner, CMDB entry or "
            "scanner output line) into a canonical vendor, product and version that check_assets can then check against security advisories. "
            "Use before check_assets when inventory is free text; skip it if you already know the "
            "vendor, OS and version. Recognises Cisco IOS XE, IOS, NX-OS and ASA, Fortinet FortiGate "
            "(FortiOS) and Arista EOS. Strings that cannot be identified come back unresolved with a "
            "reason. Up to 500 strings per call; input is never stored."
        ),
        structured_output=True,
    )
    async def resolve_inventory(raw_strings: _RAW_STRINGS) -> ResolveResponse:
        state = _tool_state()
        request = ResolveRequest(raw_strings=list(raw_strings))
        data = await _execute(
            accounts,
            state,
            "resolve_inventory",
            len(raw_strings),
            lambda: service.resolve_inventory(request),
            links=False,
        )
        return _typed(ResolveResponse, data)

    @server.tool(
        name="get_fix_options",
        description=(
            "Find which security advisories (CVEs, PSIRT) affect one specific firmware/OS version and what "
            "to upgrade to: per advisory the fixed versions, recommended_target, workaround and vendor "
            "URL, plus an overall upgrade_target that fixes every affected advisory with a published fix (summary.affected_without_fix counts the rest). Use for 'what should I "
            "upgrade to' or 'how do I fix CVE-X on version Y' questions about a single product version. "
            "Lists only affected and unknown advisories. Pass advisory_id to narrow to one advisory "
            "(then upgrade_target is omitted; use that finding's recommended_target). For many devices "
            "use check_assets."
        ),
        structured_output=True,
    )
    async def get_fix_options(
        vendor: _FIX_VENDOR,
        product: _FIX_PRODUCT,
        version: _FIX_VERSION,
        advisory_id: Annotated[
            str | None,
            Field(description="Optional advisory or CVE ID to narrow the result to one advisory.", examples=["CVE-2023-33301"]),
        ] = None,
    ) -> dict[str, Any]:
        request = GetFixOptionsRequest(vendor=vendor, product=product, version=version, advisory_id=advisory_id)
        return await _execute(
            accounts, _tool_state(), "get_fix_options", None, lambda: service.get_fix_options(request)
        )

    @server.tool(
        name="explain_verdict",
        description=(
            "Explain why one device got its affected, not_affected or unknown verdict for one named "
            "advisory or CVE: reasons, feature conditions, fixed versions, priority (KEV, EPSS, CVSS) and "
            "vendor sources. Use after check_assets when you need the evidence for a single finding. "
            "If nothing is returned, found is false and reason says whether the advisory id does not "
            "exist (advisory_not_found), does not apply to this asset (advisory_does_not_apply) or the "
            "asset could not be identified (asset_unresolved)."
        ),
        structured_output=True,
    )
    async def explain_verdict(
        asset: Annotated[
            MCPAsset,
            Field(
                description="The device to evaluate, same shape as one check_assets entry.",
                examples=[{"asset_ref": "edge-fw-01", "vendor": "fortinet", "os": "FortiOS", "version": "7.2.4"}],
            ),
        ],
        advisory_id: _ADVISORY_ID,
    ) -> dict[str, Any]:
        request = ExplainVerdictRequest(asset=asset, advisory_id=advisory_id)
        return await _execute(
            accounts, _tool_state(), "explain_verdict", 1, lambda: service.explain_verdict(request)
        )

    @server.tool(
        name="get_advisory",
        description=(
            "Look up one vendor security advisory (PSIRT) or CVE by ID and return its structured facts: "
            "title, publisher summary and impact, severity, CVSS and vector, CWE, exploited-in-the-wild "
            "status, CVE list, affected version ranges, remediation and vendor source "
            "links (no exploit code). Use when you already have an advisory or CVE ID and want its details, independent "
            "of any device. Covers Cisco, Fortinet and Arista advisories. An unknown ID returns "
            "found=false with reason advisory_not_found."
        ),
        structured_output=True,
    )
    async def get_advisory(id: _ADVISORY_ID) -> dict[str, Any]:
        return await _execute(
            accounts, _tool_state(), "get_advisory", None, lambda: service.get_advisory(GetAdvisoryRequest(id=id))
        )

    @server.tool(
        name="list_new_advisories",
        description=(
            "List security advisories (PSIRT, CVE) published or updated since a date. Use for 'what is "
            "new this week' style questions about Cisco, Fortinet or Arista. Optionally filter "
            "by vendor and minimum severity. Returns up to 100 advisories per page with severity, CVSS "
            "and vendor source links; request page 2, 3... while has_more is true. Not device-specific: "
            "to see whether a device is affected, use check_assets."
        ),
        structured_output=True,
    )
    async def list_new_advisories(
        since: _SINCE,
        vendors: _VENDORS = None,
        min_severity: _MIN_SEVERITY = None,
        page: _PAGE = 1,
    ) -> dict[str, Any]:
        request = ListNewAdvisoriesRequest(since=since, vendors=vendors, min_severity=min_severity, page=page)
        return await _execute(
            accounts, _tool_state(), "list_new_advisories", None, lambda: service.list_new_advisories(request)
        )

    @server.tool(
        name="get_eol",
        description=(
            "Look up end-of-life and end-of-support dates (end of sale, end of maintenance, end of "
            "security support, last support) for a vendor's hardware model or OS version, with vendor "
            "source links. Use for 'is this device or firmware end of life / still supported' questions "
            "about Cisco, Fortinet or Arista. Filter by os, model and version. Returns up to 100 "
            "records per page; request the next page while has_more is true."
        ),
        structured_output=True,
    )
    async def get_eol(
        vendor: _FIX_VENDOR,
        model: Annotated[
            str | None, Field(description="Optional hardware model.", examples=["FortiGate-70F", "C9300-48P"])
        ] = None,
        os: Annotated[
            str | None, Field(description='Optional OS name, e.g. "FortiOS", "IOS XE".', examples=["FortiOS"])
        ] = None,
        version: Annotated[
            str | None, Field(description="Optional OS version, e.g. 7.0.12.", examples=["7.0.12"])
        ] = None,
        page: _PAGE = 1,
    ) -> dict[str, Any]:
        request = GetEOLRequest(vendor=vendor, model=model, os=os, version=version, page=page)
        return await _execute(accounts, _tool_state(), "get_eol", None, lambda: service.get_eol(request))

    @server.tool(
        name="list_supported_products",
        description=(
            "List the vendors, products and operating systems OSAK covers (for example Cisco IOS XE, IOS, "
            "NX-OS and ASA, Fortinet FortiOS, Arista EOS), with the aliases accepted in vendor, os and "
            "product inputs and each product's version scheme. Use to discover valid input values or to "
            "check whether a platform is supported before calling check_assets. Optionally restrict to "
            "one vendor."
        ),
        structured_output=True,
    )
    async def list_supported_products(
        vendor: Annotated[
            str | None,
            Field(description='Optional vendor name or alias to restrict the list, e.g. "cisco".', examples=["cisco"]),
        ] = None,
    ) -> dict[str, Any]:
        request = ListSupportedProductsRequest(vendor=vendor)
        return await _execute(
            accounts, _tool_state(), "list_supported_products", None, lambda: service.list_supported_products(request)
        )


def _typed[M: BaseModel](model: type[M], data: dict[str, Any]) -> M:
    try:
        return model.model_validate(data)
    except ValidationError:
        raise ToolError("service returned an unexpected result shape") from None


_INSTRUCTIONS = (
    "OSAK checks Cisco (IOS XE, IOS, NX-OS, ASA), Fortinet (FortiGate/FortiOS) and Arista (EOS) devices "
    "against vendor security advisories (CVE, PSIRT) using only vendor-published facts, each with its "
    "source link. Inventory is processed in memory and never stored.\n"
    "Workflow: (1) If you only have raw strings (banners, CMDB lines) call resolve_inventory; otherwise pass "
    "vendor, os, model and version straight to check_assets. Call list_supported_products to see valid "
    "vendors, OS names and aliases. (2) Call check_assets in chunks of at most 500 assets (the account "
    "limit is stated in any limit error). (3) For each asset read summary and upgrade_target first, then "
    "findings, which are sorted by verdict (affected first), then exploited in the wild (KEV or vendor "
    "statement), severity, CVSS and EPSS. Each finding carries the publisher's summary, impact, threat "
    "(attack_outcome, attack vector, privileges required, user interaction, CWE, exploited-in-the-wild, KEV required "
    "action); quote these rather than inferring impact from titles. OSAK deliberately provides no exploit "
    "code or exploit details. (4) Treat `unknown` as 'not verified', "
    "never as safe: follow the hint in its reasons, for example supply a missing feature in "
    "assets[].features. (5) Use get_advisory for advisory details, explain_verdict for the evidence behind one "
    "verdict, get_fix_options for upgrade targets of a single version, get_eol for end-of-life dates.\n"
    "Defaults: only affected and unknown findings are returned and vendor data-gap unknowns are hidden "
    "(counted in summary.hidden). Set filters.verdicts, include_data_gaps, min_severity, kev_only or "
    "provenance=full to see more or less. Results match POST /api/v1/match, including null fields."
)


def build_mcp_server(
    service: MCPService,
    accounts: MCPAccountGateway,
    *,
    allowed_hosts: Sequence[str] = DEFAULT_ALLOWED_HOSTS,
) -> FastMCP:
    """Build the official SDK server using stateless Streamable HTTP."""

    server = FastMCP(
        "OSAK",
        instructions=_INSTRUCTIONS,
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(allowed_hosts=list(allowed_hosts)),
    )
    _register_tools(server, service, accounts)
    _harden_tool_validation(server)
    return server


def create_mcp_app(
    service: MCPService,
    accounts: MCPAccountGateway,
    *,
    allowed_hosts: Sequence[str] = DEFAULT_ALLOWED_HOSTS,
) -> FastAPI:
    """Create a standalone app exposing MCP at exactly ``/mcp``."""

    app = FastAPI(title="OSAK MCP", docs_url=None, redoc_url=None, openapi_url=None)
    mount_mcp(app, service, accounts, allowed_hosts=allowed_hosts)
    return app


def mount_mcp(
    app: FastAPI,
    service: MCPService,
    accounts: MCPAccountGateway,
    *,
    allowed_hosts: Sequence[str] = DEFAULT_ALLOWED_HOSTS,
) -> FastMCP:
    """Mount MCP after REST routes while reusing the same account gateway."""

    existing = getattr(app.state, "mcp_server", None)
    if existing is not None:
        return cast(FastMCP, existing)
    server = build_mcp_server(service, accounts, allowed_hosts=allowed_hosts)
    transport = _MCPAuthApp(server.streamable_http_app(), accounts)
    app.mount("/", transport)
    app.state.mcp_server = server
    original_lifespan = app.router.lifespan_context
    started = False

    @asynccontextmanager
    async def lifespan(target: FastAPI) -> AsyncIterator[None]:
        nonlocal started, server
        async with original_lifespan(target):
            # The SDK requires a fresh session manager for each ASGI startup.
            if started:
                server = build_mcp_server(service, accounts, allowed_hosts=allowed_hosts)
                transport.app = server.streamable_http_app()
                app.state.mcp_server = server
            started = True
            async with server.session_manager.run():
                yield

    app.router.lifespan_context = lifespan
    return server


__all__ = [
    "DEFAULT_ALLOWED_HOSTS",
    "DEFAULT_MAX_ASSETS",
    "MCP_PATH",
    "PAGE_SIZE",
    "CheckAssetsRequest",
    "ExplainVerdictRequest",
    "GetAdvisoryRequest",
    "GetEOLRequest",
    "GetFixOptionsRequest",
    "ListNewAdvisoriesRequest",
    "ListSupportedProductsRequest",
    "MCPAccountGateway",
    "MCPAsset",
    "MCPFilters",
    "MCPPrincipal",
    "MCPService",
    "MCPUsageMetadata",
    "QuotaDecision",
    "StaticAPIKeyAuth",
    "build_mcp_server",
    "create_mcp_app",
    "mount_mcp",
]
