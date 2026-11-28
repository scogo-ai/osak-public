from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from osak.core.db import Base
from osak.core.models import (
    Advisory,
    AffectedRange,
    Asset,
    EoLRecord,
    Product,
    Vendor,
    VersionRange,
)
from osak.core.repository import save_canonical_record
from osak.mcp import (
    APIServiceAdapter,
    ExplainVerdictRequest,
    GetAdvisoryRequest,
    GetEOLRequest,
    GetFixOptionsRequest,
    ListNewAdvisoriesRequest,
    ListSupportedProductsRequest,
)


def make_session() -> Session:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def seed(session: Session) -> None:
    for vendor in (Vendor(id="fortinet", name="Fortinet"), Vendor(id="cisco", name="Cisco")):
        save_canonical_record(session, vendor)
    for product in (
        Product(id="fortigate", vendor_id="fortinet", family="FortiGate", os="fortios", scheme="fortios", aliases=["FortiOS"]),
        Product(id="cisco-iosxe", vendor_id="cisco", family="IOS XE", os="iosxe", scheme="cisco_iosxe", aliases=["IOS XE"]),
    ):
        save_canonical_record(session, product)
    for advisory_id, vendor_id, product_id, train, upper, fixed in (
        ("FG-RELEVANT", "fortinet", "fortigate", "7.2", "7.2.8", ["7.2.8"]),
        ("CISCO-RELEVANT", "cisco", "cisco-iosxe", "17.9", "17.9.5", []),
    ):
        save_canonical_record(
            session,
            Advisory(
                id=advisory_id,
                vendor_id=vendor_id,
                title=advisory_id,
                ranges=[
                    AffectedRange(
                        advisory_id=advisory_id,
                        product_id=product_id,
                        versions=VersionRange(train=train, upper=upper),
                        status="affected",
                        fixed_versions=fixed,
                    )
                ],
            ),
        )
    for eol_id in ("eol-1", "eol-2"):
        save_canonical_record(session, EoLRecord(id=eol_id, vendor_id="fortinet", product_id="fortigate"))
    session.commit()
    session.expunge_all()


def _adapter() -> APIServiceAdapter:
    session = make_session()
    seed(session)
    return APIServiceAdapter(session_factory=lambda: session)


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_list_supported_products_filters_by_vendor_alias() -> None:
    adapter = _adapter()
    everything = run(adapter.list_supported_products(ListSupportedProductsRequest()))
    assert {vendor["id"] for vendor in everything["vendors"]} == {"fortinet", "cisco"}
    cisco = run(adapter.list_supported_products(ListSupportedProductsRequest(vendor="CISCO")))
    assert [product["id"] for product in cisco["products"]] == ["cisco-iosxe"]
    assert cisco["products"][0]["version_scheme"] == "cisco_iosxe"
    missing = run(adapter.list_supported_products(ListSupportedProductsRequest(vendor="nope")))
    assert missing["found"] is False and missing["reason"] == "vendor_not_found"


def test_not_found_distinguishes_missing_advisory_from_non_applicable() -> None:
    adapter = _adapter()
    asset = Asset(asset_ref="a", vendor="fortinet", product="fortigate", version="7.2.5")
    gone = run(adapter.get_advisory(GetAdvisoryRequest(id="FG-NOPE")))
    assert gone["reason"] == "advisory_not_found"
    absent = run(adapter.explain_verdict(ExplainVerdictRequest(asset=asset, advisory_id="FG-NOPE")))
    assert absent["reason"] == "advisory_not_found"
    other = run(adapter.explain_verdict(ExplainVerdictRequest(asset=asset, advisory_id="CISCO-RELEVANT")))
    assert other["reason"] == "advisory_does_not_apply"
    found = run(adapter.explain_verdict(ExplainVerdictRequest(asset=asset, advisory_id="FG-RELEVANT")))
    assert found.verdict == "affected"


def test_fix_options_is_a_concise_remediation_view() -> None:
    adapter = _adapter()
    view = run(adapter.get_fix_options(GetFixOptionsRequest(vendor="fortinet", product="fortigate", version="7.2.5")))
    assert view["status"] == "resolved"
    assert [fix["advisory_id"] for fix in view["fixes"]] == ["FG-RELEVANT"]
    assert view["fixes"][0]["fixed_versions"] == ["7.2.8"]
    assert view["upgrade_target"] == "7.2.8"
    assert "provenance" not in view["fixes"][0]
    one = run(
        adapter.get_fix_options(
            GetFixOptionsRequest(vendor="fortinet", product="fortigate", version="7.2.5", advisory_id="FG-NOPE")
        )
    )
    assert one["fixes"] == [] and "note" in one and one["upgrade_target"] is None


def test_list_new_and_eol_paginate() -> None:
    adapter = _adapter()
    first = run(adapter.list_new_advisories(ListNewAdvisoriesRequest(since="2000-01-01", page=1)))
    assert first["page"] == 1 and first["has_more"] is False
    assert run(adapter.list_new_advisories(ListNewAdvisoriesRequest(since="2000-01-01", page=2)))["items"] == []
    eol = run(adapter.get_eol(GetEOLRequest(vendor="fortinet")))
    assert eol["page"] == 1 and eol["has_more"] is False and len(eol["items"]) == 2
    assert run(adapter.get_eol(GetEOLRequest(vendor="fortinet", page=2)))["items"] == []
