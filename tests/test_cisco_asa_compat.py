from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from osak.connectors.base import RawDocument
from osak.connectors.cisco_asa_compat import (
    COMPATIBILITY_URL,
    CiscoAsaCompatibilityConnector,
    parse_asa_compatibility,
)
from osak.core import repository as core_repository
from osak.core.db import Base, SessionLocal, create_database_engine
from osak.core.models import (
    Advisory,
    AffectedRange,
    Asset,
    Dataset,
    MatchRequest,
    Product,
    Vendor,
    VersionRange,
)
from osak.ingest.core_adapter import CoreIngestRepository
from osak.ingest.merge import SourceContext
from osak.match import match_assets

FIXTURE = Path(__file__).parent / "fixtures" / "oem" / "cisco_asa_compatibility_922.html"
WHEN = datetime(2026, 11, 27, tzinfo=UTC)


def test_compatibility_projection_preserves_yes_dash_and_complete_release_set() -> None:
    product = parse_asa_compatibility(
        FIXTURE.read_bytes(),
        source="cisco_asa_compatibility",
        fetched_at=WHEN,
        source_url=COMPATIBILITY_URL,
        license_name="Cisco Support documentation terms pending",
    )
    assert product is not None
    assert product.id == "cisco-asa"
    assert product.supported_platforms_by_release["9.22(3)"] == [
        "Cisco Adaptive Security Virtual Appliance (ASAv)",
        "Cisco Firepower 1000 Series",
        "Cisco Secure Firewall 1200 Series",
        "Cisco Secure Firewall 3100 Series",
        "Cisco Firepower 4100 Series",
        "Cisco Secure Firewall 4200 Series",
        "Cisco Firepower 9000 Series",
        "Cisco 3000 Series Industrial Security Appliances (ISA)",
    ]
    assert product.supported_platforms_by_release["9.22(2)"] == product.supported_platforms_by_release[
        "9.22(3)"
    ]
    assert product.provenance[0].field == "supported_platforms_by_release"
    assert product.provenance[0].url == COMPATIBILITY_URL


def test_unknown_marker_rejects_completeness() -> None:
    content = FIXTURE.read_bytes().replace(b">YES</td><td>YES</td>", b">MAYBE</td><td>YES</td>", 1)
    assert (
        parse_asa_compatibility(
            content,
            source="cisco_asa_compatibility",
            fetched_at=WHEN,
            source_url=COMPATIBILITY_URL,
            license_name="Cisco Support documentation terms pending",
        )
        is None
    )


def test_connector_fetch_and_normalize_keeps_vendor_and_product() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == COMPATIBILITY_URL
        return httpx.Response(200, content=FIXTURE.read_bytes(), headers={"content-type": "text/html"})

    connector = CiscoAsaCompatibilityConnector(
        client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    raw = next(iter(connector.fetch(None)))
    records = list(connector.normalize(raw))
    assert any(isinstance(record, Vendor) and record.id == "cisco" for record in records)
    product = next(record for record in records if isinstance(record, Product))
    assert product.supported_platforms_by_release["9.22(3)"]


def test_successful_invalid_matrix_emits_field_marked_withdrawal_snapshot() -> None:
    connector = CiscoAsaCompatibilityConnector(
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, content=b"<html>changed</html>")
            )
        )
    )
    raw = RawDocument(url=COMPATIBILITY_URL, fetched_at=WHEN, content=b"<html>changed</html>")
    records = list(connector.normalize(raw))
    product = next(record for record in records if isinstance(record, Product))
    assert product.supported_platforms_by_release == {}
    assert product.provenance[0].field == "supported_platforms_by_release"


def test_connector_valid_then_invalid_persists_withdrawal_and_ignores_stale_withdrawal() -> None:
    engine = create_database_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    connector = CiscoAsaCompatibilityConnector(
        client=httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, content=FIXTURE.read_bytes())))
    )
    valid = next(iter(connector.fetch(None))).model_copy(update={"fetched_at": WHEN})
    changed = RawDocument(
        url=COMPATIBILITY_URL,
        fetched_at=WHEN + timedelta(days=1),
        content=b"<html>changed</html>",
    )
    stale = changed.model_copy(update={"fetched_at": WHEN - timedelta(days=1)})
    with SessionLocal(bind=engine) as session:
        repository = CoreIngestRepository(session)
        for record in connector.normalize(valid):
            repository.merge_record(record, SourceContext.from_record(record))
        session.commit()
        product = next(record for record in connector.normalize(valid) if isinstance(record, Product))
        assert product.supported_platforms_by_release

        for record in connector.normalize(changed):
            repository.merge_record(record, SourceContext.from_record(record))
        session.commit()
        assert core_repository.get_product(session, "cisco-asa").supported_platforms_by_release == {}

        # Replaying an older successful-but-invalid page cannot clear newer
        # withdrawal state (or resurrect a stale map).
        for record in connector.normalize(stale):
            repository.merge_record(record, SourceContext.from_record(record))
        session.commit()
        assert core_repository.get_product(session, "cisco-asa").supported_platforms_by_release == {}


def test_compatibility_never_overrides_an_explicit_affected_range() -> None:
    product = parse_asa_compatibility(
        FIXTURE.read_bytes(),
        source="cisco_asa_compatibility",
        fetched_at=WHEN,
        source_url=COMPATIBILITY_URL,
        license_name="Cisco Support documentation terms pending",
    )
    assert product is not None
    advisory = Advisory(
        id="cisco-test-asa-platform-scope",
        vendor_id="cisco",
        title="fixture",
        ranges=[
            AffectedRange(
                advisory_id="cisco-test-asa-platform-scope",
                product_id="cisco-asa",
                versions=VersionRange(exact="9.22(3)", train="9.22"),
                status="affected",
            )
        ],
    )
    dataset = Dataset(products=[product], advisories=[advisory])
    response = match_assets(
        dataset,
        MatchRequest(
            assets=[
                Asset(asset_ref="supported", vendor="cisco", product="cisco-asa", model="FPR4100", version="9.22(3)"),
                Asset(asset_ref="unsupported", vendor="cisco", product="cisco-asa", model="FWL1200-1230", version="9.22(3)"),
                Asset(asset_ref="unknown", vendor="cisco", product="cisco-asa", version="9.22(3)"),
            ]
        ),
    )
    findings = {result.asset_ref: result.findings[0] for result in response.results}
    assert findings["supported"].verdict == "affected"
    assert findings["unsupported"].verdict == "affected"
    assert findings["unknown"].verdict == "affected"
