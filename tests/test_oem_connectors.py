from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from osak.connectors.arista import AristaCsafConnector
from osak.connectors.base import RawDocument
from osak.connectors.cisco import (
    CiscoCsafConnector,
    CiscoEoxConnector,
    CiscoOpenVulnConnector,
    CiscoSoftwareCheckerQuery,
)
from osak.connectors.eol import EndOfLifeDateConnector
from osak.connectors.fortinet import (
    FortinetAdvisoryPageConnector,
    FortinetCnaConnector,
    FortinetRssConnector,
)
from osak.connectors.oem_common import (
    ConnectorFetchError,
    GocSafOptions,
    PublisherHTTPError,
    build_csaf_command,
    build_csaf_validator_command,
    normalize_csaf,
)
from osak.core.models import Advisory, Asset, Dataset, EoLRecord, MatchRequest, Product, Vendor
from osak.match import match_assets

FIXTURES = Path(__file__).parent / "fixtures" / "oem"
CISCO_CSAF_FIXTURES = Path(__file__).parent / "fixtures" / "cisco_csaf"
FETCHED_AT = datetime(2026, 11, 27, tzinfo=UTC)


def _raw(path: str, *, url: str | None = None, media_type: str = "application/json") -> RawDocument:
    fixture = FIXTURES / path
    return RawDocument(
        url=url or f"https://fixtures.invalid/{fixture.name}",
        fetched_at=FETCHED_AT,
        content=fixture.read_bytes(),
        media_type=media_type,
    )


def _json_raw(path: str, *, url: str | None = None) -> RawDocument:
    return _raw(path, url=url)


def _records_of_type(records: list[Any], cls: type[Any]) -> list[Any]:
    return [record for record in records if isinstance(record, cls)]


def test_fortinet_rss_normalizes_cve_score_and_links_without_description() -> None:
    records = list(
        FortinetRssConnector().normalize(
            _raw("fortinet_rss_item.xml", media_type="application/rss+xml")
        )
    )

    assert len(_records_of_type(records, Advisory)) == 1
    advisory = next(record for record in records if isinstance(record, Advisory))
    assert advisory.id == "FG-IR-26-188"
    assert advisory.vendor_id == "fortinet"
    assert advisory.cves == ["CVE-2026-98432"]
    assert advisory.cvss == 9.8
    assert advisory.severity == "critical"
    assert advisory.urls == [
        "https://fortiguard.fortinet.com/psirt/FG-IR-26-188",
        "https://filestore.fortinet.com/fortiguard/psirt/csaf_linux-kernel-rce-cve-2026-98432_fg-ir-26-188.json",
    ]
    assert advisory.provenance[0].license == "FortiGuard PSIRT RSS"
    assert advisory.provenance[0].field == "advisory"
    assert not hasattr(advisory, "description")


def test_fortinet_rss_fetches_bounded_page_fallback_documents() -> None:
    rss = (FIXTURES / "fortinet_rss_item.xml").read_bytes()
    page = (FIXTURES / "fortinet_page.html").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("ir.xml"):
            return httpx.Response(200, content=rss, headers={"content-type": "application/rss+xml"})
        return httpx.Response(200, content=page, headers={"content-type": "text/html"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    documents = list(FortinetRssConnector(client=client, page_fallback_limit=1).fetch(None))
    assert [document.media_type for document in documents] == ["application/rss+xml", "text/html"]
    fallback_records = list(FortinetRssConnector(client=client).normalize(documents[1]))
    assert any(
        isinstance(record, Advisory) and record.id == "FG-IR-26-188" for record in fallback_records
    )


def test_fortinet_cna_normalizes_train_aware_bounds_and_remediation() -> None:
    records = list(
        FortinetCnaConnector().normalize(
            _json_raw(
                "fortinet_cna_facts.json",
                url="https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/25xxx/CVE-2025-25250.json",
            )
        )
    )

    assert len(_records_of_type(records, Advisory)) == 1
    advisory = next(record for record in records if isinstance(record, Advisory))
    assert advisory.id == "FG-IR-24-257"
    assert advisory.cves == ["CVE-2025-25250"]
    assert advisory.cvss == 3.9
    assert advisory.severity == "low"
    assert advisory.remediation is not None
    assert advisory.remediation.targets == ["7.4.8", "7.6.1", "25.2.a"]
    assert len(advisory.ranges) == 3
    fortios_range = next(
        item
        for item in advisory.ranges
        if item.product_id == "fortinet-fortios" and item.versions.lower == "7.4.0"
    )
    assert fortios_range.versions.train == "7.4"
    assert fortios_range.versions.lower == "7.4.0"
    assert fortios_range.versions.upper == "7.4.7"
    assert fortios_range.versions.include_upper is True
    assert fortios_range.status == "affected"


def test_fortinet_page_fallback_extracts_only_structured_facts() -> None:
    records = list(
        FortinetAdvisoryPageConnector().normalize(
            _raw(
                "fortinet_page.html",
                url="https://fortiguard.fortinet.com/psirt/FG-IR-24-257",
                media_type="text/html",
            )
        )
    )

    assert len(_records_of_type(records, Advisory)) == 1
    advisory = next(record for record in records if isinstance(record, Advisory))
    assert advisory.id == "FG-IR-24-257"
    assert advisory.cves == ["CVE-2025-25250"]
    assert advisory.cvss == 9.8
    assert advisory.ranges[0].product_id == "fortinet-fortios"
    assert advisory.ranges[0].versions.lower == "7.4.0"
    assert advisory.ranges[0].versions.upper == "7.4.7"
    assert advisory.remediation is not None
    assert advisory.remediation.targets == ["7.4.8"]
    assert all("Upgrade" not in value for value in advisory.remediation.targets)


def test_fortinet_page_title_uses_heading_not_generic_site_title() -> None:
    records = list(
        FortinetAdvisoryPageConnector().normalize(
            _raw(
                "fortinet_page_generic_title.html",
                url="https://fortiguard.fortinet.com/psirt/FG-IR-24-257",
                media_type="text/html",
            )
        )
    )
    advisory = next(record for record in records if isinstance(record, Advisory))
    assert advisory.title == "Information Disclosure on SSLVPN endpoint"


def test_fortinet_page_projection_scopes_product_train_affected_and_fix_rows() -> None:
    records = list(
        FortinetAdvisoryPageConnector().normalize(
            _raw(
                "fortinet_fg_ir_24_255_fortios_rows.html",
                url="https://fortiguard.fortinet.com/psirt/FG-IR-24-255",
                media_type="text/html",
            )
        )
    )
    advisory = next(record for record in records if isinstance(record, Advisory))
    fortios_ranges = [item for item in advisory.ranges if item.product_id == "fortinet-fortios"]
    assert {item.versions.train for item in fortios_ranges} == {"6.4", "7.0", "7.2", "7.4", "7.6"}
    assert any(
        item.status == "affected"
        and item.versions.lower == "7.4.0"
        and item.versions.upper == "7.4.5"
        and item.fixed_versions == ["7.4.6"]
        for item in fortios_ranges
    )
    assert any(
        item.status == "fixed" and item.versions.lower == "7.4.6" and item.versions.train == "7.4"
        for item in fortios_ranges
    )
    assert any(
        item.status == "affected" and item.versions.train == "7.0" for item in fortios_ranges
    )
    assert advisory.remediation is None  # multiple trains must not share one fix
    assert all(item.product_id == "fortinet-fortios" for item in fortios_ranges)


def test_fortinet_page_not_affected_row_does_not_create_a_fix() -> None:
    records = list(
        FortinetAdvisoryPageConnector().normalize(
            _raw(
                "fortinet_page_not_affected.html",
                url="https://fortiguard.fortinet.com/psirt/FG-IR-24-255",
                media_type="text/html",
            )
        )
    )
    advisory = next(record for record in records if isinstance(record, Advisory))
    ranges = [item for item in advisory.ranges if item.product_id == "fortinet-fortios"]
    assert len(ranges) == 1
    assert ranges[0].status == "not_affected"
    assert ranges[0].versions.train == "7.5"
    assert ranges[0].fixed_versions == []
    assert advisory.remediation is None


@pytest.mark.skipif(
    not (Path("/tmp/osak-oracle") / "fg-24-255-publisher.html").exists(),
    reason="QA oracle is provided outside the repository",
)
def test_official_fortinet_page_table_projection_when_qa_oracle_is_present() -> None:
    oracle_path = Path("/tmp/osak-oracle/fg-24-255-publisher.html")
    raw = RawDocument(
        url="https://fortiguard.fortinet.com/psirt/FG-IR-24-255",
        fetched_at=FETCHED_AT,
        content=oracle_path.read_bytes(),
        media_type="text/html",
    )
    records = list(FortinetAdvisoryPageConnector().normalize(raw))
    advisory = next(record for record in records if isinstance(record, Advisory))
    fortios = [item for item in advisory.ranges if item.product_id == "fortinet-fortios"]
    assert len(fortios) >= 5
    assert any(item.versions.train == "7.4" and item.versions.upper == "7.4.5" for item in fortios)
    assert all(item.product_id == "fortinet-fortios" for item in fortios)


def test_csaf_normalizer_maps_product_tree_status_and_fixed_versions() -> None:
    records = normalize_csaf(
        json.loads((FIXTURES / "arista_csaf.json").read_text()),
        source="arista_csaf",
        source_url="https://www.arista.com/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_162_CSAF.json",
        fetched_at=FETCHED_AT,
        vendor_id="arista",
        vendor_name="Arista",
        product_id="arista_eos",
        product_family="EOS",
        scheme="arista_eos",
        license_name="Arista Security Advisories",
    )

    products = _records_of_type(records, Product)
    product = next(record for record in records if getattr(record, "id", "") == "arista-eos")
    advisory = next(
        record for record in records if getattr(record, "id", "").startswith("Arista SA")
    )
    assert product.family == "Arista EOS"
    assert advisory.id == "Arista SA 0162"
    assert advisory.cves == ["CVE-2026-73447"]
    assert advisory.cvss == 9.1
    affected = next(item for item in advisory.ranges if item.status == "affected")
    assert affected.product_id == "arista-eos"
    assert affected.versions.exact == "4.30.2"
    assert affected.versions.train == "4.30"
    assert sorted(advisory.remediation.targets) == ["4.34.8", "4.35.6"]
    assert products


def test_csaf_normalizer_resolves_installed_on_composite_product_ids() -> None:
    document = {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "title": "Cisco ASA structured applicability fixture",
            "tracking": {
                "id": "cisco-sa-asa-composite-fixture",
                "initial_release_date": "2026-01-01T00:00:00Z",
                "current_release_date": "2026-01-01T00:00:00Z",
                "status": "final",
            },
        },
        "product_tree": {
            "branches": [
                {
                    "category": "product_family",
                    "name": "Cisco ASA Software",
                    "branches": [
                        {
                            "category": "product_version",
                            "name": "9.20.2",
                            "product": {
                                "product_id": "CSAFPID-ASA-9202",
                                "name": "9.20.2",
                            },
                        }
                    ],
                }
            ],
            "relationships": [
                {
                    "category": "installed_on",
                    "product_reference": "CSAFPID-ASA-9202",
                    "relates_to_product_reference": "CSAFPID-FW-4200",
                    "full_product_name": {
                        "product_id": "CSAFPID-ASA-9202:CSAFPID-FW-4200",
                        "name": "Cisco ASA Software 9.20.2 when installed on Cisco Secure Firewall 4200 Series",
                    },
                }
            ],
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-20001",
                "product_status": {"known_affected": ["CSAFPID-ASA-9202:CSAFPID-FW-4200"]},
            }
        ],
    }

    records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-asa-composite.json",
        fetched_at=FETCHED_AT,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-asa",
        product_family="Cisco ASA Software",
        scheme="cisco_asa",
        license_name="Cisco CSAF",
    )
    advisory = next(record for record in records if isinstance(record, Advisory))

    assert advisory.ranges
    assert advisory.ranges[0].versions.exact == "9.20.2"
    assert advisory.ranges[0].status == "affected"
    assert advisory.ranges[0].hardware_models == ["Cisco Secure Firewall 4200 Series"]


def test_csaf_product_signature_does_not_fall_back_to_iosxe() -> None:
    document = {
        "document": {
            "tracking": {
                "id": "cisco-sa-ftd-product-signature",
                "initial_release_date": "2026-01-01T00:00:00Z",
                "current_release_date": "2026-01-01T00:00:00Z",
            }
        },
        "product_tree": {
            "relationships": [
                {
                    "category": "installed_on",
                    "full_product_name": {
                        "product_id": "CSAFPID-FTD-7400:FPR4200",
                        "name": "Cisco Secure Firewall Threat Defense (FTD) Software 7.4.0 when installed on Cisco Secure Firewall 4200 Series",
                    },
                }
            ]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-20002",
                "product_status": {"known_affected": ["CSAFPID-FTD-7400:FPR4200"]},
            }
        ],
    }

    records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-ftd-signature.json",
        fetched_at=FETCHED_AT,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-iosxe",
        product_family="Cisco IOS XE Software",
        scheme="cisco_iosxe",
        license_name="Cisco CSAF",
    )
    advisory = next(record for record in records if isinstance(record, Advisory))

    assert advisory.ranges[0].product_id == "cisco-ftd"


def test_cisco_csaf_producer_records_closed_nxos_platform_scope() -> None:
    document = {
        "document": {
            "notes": [
                {
                    "title": "Vulnerable Products",
                    "text": "This vulnerability affected Cisco Nexus 3000 Series Switches and Cisco Nexus 9000 Series Switches in standalone NX-OS mode.",
                },
                {
                    "title": "Products Confirmed Not Vulnerable",
                    "text": "Only products listed in the Vulnerable Products section are known to be affected. Cisco has confirmed that this vulnerability does not affect Firepower 1000 Series.",
                },
            ],
            "tracking": {"id": "cisco-sa-closed-nxos"},
        },
        "product_tree": {
            "branches": [
                {
                    "category": "product_family",
                    "name": "Cisco NX-OS Software",
                    "branches": [],
                }
            ],
            "relationships": [
                {
                    "category": "installed_on",
                    "product_reference": "SW-1034",
                    "relates_to_product_reference": "HW-3000",
                    "full_product_name": {
                        "product_id": "SW-1034:HW-3000",
                        "name": "Cisco NX-OS Software 10.3(4) when installed on Cisco Nexus 3000 Series Switches",
                    },
                },
                {
                    "category": "installed_on",
                    "product_reference": "SW-1034",
                    "relates_to_product_reference": "HW-9000",
                    "full_product_name": {
                        "product_id": "SW-1034:HW-9000",
                        "name": "Cisco NX-OS Software 10.3(4) when installed on Cisco Nexus 9000 Series Switches",
                    },
                },
            ],
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-29999",
                "product_status": {
                    "known_affected": ["SW-1034:HW-3000", "SW-1034:HW-9000"]
                },
            }
        ],
    }
    records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-sa-closed-nxos.json",
        fetched_at=FETCHED_AT,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-nxos",
        product_family="Cisco NX-OS Software",
        scheme="cisco_nxos",
        license_name="Cisco CSAF",
    )
    advisory = next(record for record in records if isinstance(record, Advisory))

    assert len(advisory.closed_scopes) == 1
    scope = advisory.closed_scopes[0]
    assert scope.product_id == "cisco-nxos"
    assert scope.hardware_models == [
        "Cisco Nexus 3000 Series Switches",
        "Cisco Nexus 9000 Series Switches",
    ]
    assert scope.complete is True
    assert scope.explicit is True
    assert scope.provenance[0].field == "closed_scope"

    document["vulnerabilities"][0]["product_status"]["known_affected"] = [
        "SW-1034:HW-3000"
    ]
    partial_records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-sa-closed-nxos.json",
        fetched_at=FETCHED_AT,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-nxos",
        product_family="Cisco NX-OS Software",
        scheme="cisco_nxos",
        license_name="Cisco CSAF",
    )
    partial = next(record for record in partial_records if isinstance(record, Advisory))
    assert partial.closed_scopes == []

    document["vulnerabilities"][0]["product_status"]["known_affected"] = [
        "SW-1034:HW-3000",
        "SW-1034:HW-9000",
    ]
    document["document"]["notes"][1]["text"] = (
        "It is not true that only products listed in the Vulnerable Products section "
        "are known to be affected."
    )
    negated_records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-sa-closed-nxos.json",
        fetched_at=FETCHED_AT,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-nxos",
        product_family="Cisco NX-OS Software",
        scheme="cisco_nxos",
        license_name="Cisco CSAF",
    )
    negated = next(record for record in negated_records if isinstance(record, Advisory))
    assert negated.closed_scopes == []

    document["document"]["notes"][1]["text"] = (
        "Only products listed in the Vulnerable Products section are known to be affected."
    )
    document["document"]["notes"][0]["text"] = (
        "This vulnerability affected Cisco Nexus 3000 Series Switches and "
        "Cisco Nexus 9000 Series Switches and Cisco Nexus 7000 Series Switches "
        "in standalone NX-OS mode."
    )
    extra_platform_records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-sa-closed-nxos.json",
        fetched_at=FETCHED_AT,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-nxos",
        product_family="Cisco NX-OS Software",
        scheme="cisco_nxos",
        license_name="Cisco CSAF",
    )
    extra_platform = next(
        record for record in extra_platform_records if isinstance(record, Advisory)
    )
    assert extra_platform.closed_scopes == []


def test_cisco_csaf_producer_rejects_ambiguous_asa_platform_prose() -> None:
    document = {
        "document": {
            "notes": [
                {"title": "Vulnerable Products", "text": "ASA Software is affected."},
                {
                    "title": "Products Confirmed Not Vulnerable",
                    "text": "Only products listed in the Vulnerable Products section are known to be affected.",
                },
            ],
            "tracking": {"id": "cisco-sa-ambiguous-asa"},
        },
        "product_tree": {
            "branches": [],
            "relationships": [
                {
                    "category": "installed_on",
                    "full_product_name": {
                        "product_id": "ASA:HW-1",
                        "name": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software 9.22.3 when installed on Cisco Secure Firewall 3100 Series",
                    },
                }
            ],
        },
        "vulnerabilities": [
            {"cve": "CVE-2026-29998", "product_status": {"known_affected": ["ASA:HW-1"]}}
        ],
    }
    records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-sa-ambiguous-asa.json",
        fetched_at=FETCHED_AT,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-asa",
        product_family="Cisco ASA Software",
        scheme="cisco_asa",
        license_name="Cisco CSAF",
    )
    advisory = next(record for record in records if isinstance(record, Advisory))

    assert advisory.closed_scopes == []


@pytest.mark.parametrize("fixture", sorted(CISCO_CSAF_FIXTURES.glob("*.json")), ids=lambda path: path.stem)
def test_reduced_cisco_csaf_fixtures_exercise_production_normalizer(fixture: Path) -> None:
    raw = RawDocument(
        url=f"https://fixtures.invalid/{fixture.name}",
        fetched_at=FETCHED_AT,
        content=fixture.read_bytes(),
    )
    records = list(CiscoCsafConnector().normalize(raw))
    advisory = next(record for record in records if isinstance(record, Advisory))

    assert advisory.ranges
    assert all(item.product_id != "cisco-csaf-unknown" for item in advisory.ranges)


def test_cisco_csaf_normalizer_and_openvuln_are_separate_sources() -> None:
    csaf_records = list(
        CiscoCsafConnector().normalize(
            _json_raw(
                "cisco_csaf.json",
                url="https://www.cisco.com/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json",
            )
        )
    )
    cisco_advisory = next(
        record for record in csaf_records if getattr(record, "id", "").startswith("cisco-sa")
    )
    assert cisco_advisory.id == "cisco-sa-iosxe-tls-dos-tvgldezl"
    assert cisco_advisory.cves == ["CVE-2026-20004"]
    assert cisco_advisory.severity == "high"
    assert cisco_advisory.ranges[0].product_id == "cisco-iosxe"
    assert cisco_advisory.ranges[0].versions.exact == "17.9.4"

    openvuln_records = list(
        CiscoOpenVulnConnector(access_token="test-token").normalize(
            _json_raw("cisco_openvuln.json")
        )
    )
    openvuln_advisory = next(record for record in openvuln_records if isinstance(record, Advisory))
    assert openvuln_advisory.id == cisco_advisory.id
    # No authenticated Cisco response was available for firstFixed; the
    # documentation-shape fixture must not manufacture a remediation target.
    assert openvuln_advisory.remediation is None
    assert openvuln_advisory.provenance[0].source == "cisco_openvuln"
    assert (
        "firstFixed"
        not in json.loads((FIXTURES / "cisco_openvuln.json").read_text())["advisories"][0]
    )


def test_cisco_openvuln_checker_uses_explicit_first_fixed_only() -> None:
    payload = {
        "advisories": [
            {
                "advisoryId": "cisco-sa-heldout-iosxe",
                "cves": ["CVE-2026-29991"],
                "firstFixed": ["17.9.3a"],
                "revisionNumber": "17.9.99",
                "productNames": ["Cisco IOS XE Software"],
            }
        ]
    }
    raw = RawDocument(
        url="https://apix.cisco.com/security/advisories/v2/OSType/iosxe?version=17.9.3",
        fetched_at=FETCHED_AT,
        content=json.dumps(payload).encode(),
    )

    advisory = next(
        record
        for record in CiscoOpenVulnConnector(access_token="test-token").normalize(raw)
        if isinstance(record, Advisory)
    )

    assert advisory.ranges[0].versions.exact == "17.9.3"
    assert advisory.ranges[0].fixed_versions == ["17.9.3a"]
    assert advisory.ranges[0].hardware_models == []
    assert advisory.remediation is not None
    assert advisory.remediation.targets == ["17.9.3a"]
    assert "17.9.99" not in advisory.ranges[0].fixed_versions


def test_cisco_openvuln_checker_scopes_platform_first_fixed_versions() -> None:
    payload = {
        "advisories": [
            {
                "advisoryId": "cisco-sa-heldout-asa",
                "cves": ["CVE-2026-29992"],
                "platforms": [
                    {
                        "name": "Cisco Firepower 2100 Series",
                        "firstFixes": [{"name": "9.18.4.52"}],
                        "vulnerabilityState": "vulnerable",
                    },
                    {
                        "name": "Cisco Firepower 4100 Series",
                        "firstFixes": [{"name": "9.20.3.13"}],
                        "vulnerabilityState": "vulnerable",
                    },
                ],
                "revisionNumber": "9.99.99",
            }
        ]
    }
    raw = RawDocument(
        url=(
            "https://apix.cisco.com/security/advisories/v2/OSType/asa"
            "?version=9.18.3&platformAlias=FPR2100"
        ),
        fetched_at=FETCHED_AT,
        content=json.dumps(payload).encode(),
    )

    advisory = next(
        record
        for record in CiscoOpenVulnConnector(access_token="test-token").normalize(raw)
        if isinstance(record, Advisory)
    )

    affected_range = advisory.ranges[0]
    assert affected_range.fixed_versions == ["9.18.4.52"]
    assert set(affected_range.hardware_models) == {"Cisco Firepower 2100 Series", "FPR2100"}
    assert "9.20.3.13" not in affected_range.fixed_versions
    assert "9.99.99" not in affected_range.fixed_versions


def test_cisco_connectors_require_credentials_without_contacting_api() -> None:
    connector = CiscoOpenVulnConnector()
    with pytest.raises(ConnectorFetchError, match="credentials unavailable"):
        list(connector.fetch(None))
    assert connector.healthcheck().available is False

    eox = CiscoEoxConnector()
    with pytest.raises(ConnectorFetchError, match="credentials unavailable"):
        list(eox.fetch(None))
    assert eox.healthcheck().available is False


def test_cisco_openvuln_fetch_uses_configured_credentials_without_persisting_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CISCO_CLIENT_ID", "client-id-for-test")
    monkeypatch.setenv("CISCO_CLIENT_SECRET", "secret-for-test")
    requests: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "id.cisco.com":
            return httpx.Response(200, json={"access_token": "token-only-in-memory"})
        requests.append((request.url.path, request.headers.get("authorization")))
        return httpx.Response(200, json={"advisories": []})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    connector = CiscoOpenVulnConnector(client=client)
    documents = list(connector.fetch(None))
    assert len(documents) == 1
    assert requests == [("/security/advisories/v2/all", "Bearer token-only-in-memory")]
    assert "token-only-in-memory" not in documents[0].url


def test_cisco_client_credentials_refresh_before_expires_in_deadline() -> None:
    now = [0.0]
    token_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "id.cisco.com":
            token_calls.append("token")
            return httpx.Response(
                200,
                json={"access_token": f"minted-{len(token_calls)}", "expires_in": 100},
            )
        return httpx.Response(200, json={"advisories": []})

    connector = CiscoOpenVulnConnector(
        client_id="client",
        client_secret="secret",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        clock=lambda: now[0],
    )
    list(connector.fetch(None))
    now[0] = 50.0  # expires at 100; 60-second pre-expiry window applies
    list(connector.fetch(None))
    assert token_calls == ["token", "token"]


def test_explicit_bearer_is_not_replaced_by_expiry_clock() -> None:
    token_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "id.cisco.com":
            token_calls.append("token")
            return httpx.Response(200, json={"access_token": "should-not-be-used", "expires_in": 1})
        assert request.headers["authorization"] == "Bearer explicit-token"
        return httpx.Response(200, json={"advisories": []})

    connector = CiscoOpenVulnConnector(
        access_token="explicit-token",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        clock=lambda: 10_000.0,
    )
    list(connector.fetch(None))
    list(connector.fetch(None))
    assert token_calls == []


def test_cisco_403_entitlement_denial_is_not_retried() -> None:
    token_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "id.cisco.com":
            token_calls.append("token")
            return httpx.Response(200, json={"access_token": "minted", "expires_in": 3600})
        return httpx.Response(403, text="forbidden")

    connector = CiscoOpenVulnConnector(
        client_id="client",
        client_secret="secret",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(PublisherHTTPError) as exc_info:
        list(connector.fetch(None))
    assert exc_info.value.status == 403
    assert token_calls == ["token"]


@pytest.mark.parametrize("family", ["ios", "iosxe", "nxos", "asa", "fmc", "ftd", "fxos"])
def test_checker_ranges_use_the_queried_product(family: str) -> None:
    # This synthetic shape checks identity routing, independently of release grammar.
    raw = RawDocument(
        url=f"https://apix.cisco.com/security/advisories/v2/OSType/{family}?version=1.0",
        fetched_at=FETCHED_AT,
        content=json.dumps({"advisories": [{"advisoryId": "unit-bulletin", "firstFixed": ["1.1"]}]}).encode(),
    )
    records = list(CiscoOpenVulnConnector().normalize(raw))
    product = next(record for record in records if isinstance(record, Product))
    advisory = next(record for record in records if isinstance(record, Advisory))
    assert product.id == f"cisco-{family}"
    assert {item.product_id for item in advisory.ranges} == {product.id}


def test_cisco_persists_the_advisory_title_and_base_score() -> None:
    bulletin = {"advisoryId": "cisco-example", "advisoryTitle": "Published title",
                "summary": "<p>" + "Vendor prose. " * 300 + "</p>", "cvssBaseScore": "8.6"}
    raw = RawDocument(url="https://apix.cisco.com/security/advisories/v2/all",
                      fetched_at=FETCHED_AT, content=json.dumps({"advisories": [bulletin]}).encode())
    advisory = next(r for r in CiscoOpenVulnConnector().normalize(raw) if isinstance(r, Advisory))
    assert advisory.title == "Published title"
    assert advisory.cvss == 8.6
    assert "Vendor prose" not in advisory.model_dump_json()
    assert advisory.summary is None


def test_empty_first_checker_page_does_not_clear_assets_or_skip_a_sibling() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(("/lastpublished", "/fxos")):
            return httpx.Response(404, json={"errorCode": "NO_DATA_FOUND", "errorMessage": "No advisories found"})
        return httpx.Response(200, json={"advisories": [{"advisoryId": "unit-sibling"}], "paging": {"next": "NA"}})

    connector = CiscoOpenVulnConnector(
        access_token="fixture-token", client=httpx.Client(transport=httpx.MockTransport(handler)),
        software_checker_queries=[CiscoSoftwareCheckerQuery("fxos", "2.17.0.537", "FPR4100"),
                                  CiscoSoftwareCheckerQuery("fmc", "7.4.1")],
    )
    documents = list(connector.fetch(FETCHED_AT))
    assert len(documents) == 1
    assert "/OSType/fmc" in documents[0].url
    advisory = next(r for r in connector.normalize(documents[0]) if isinstance(r, Advisory))
    assert [item.product_id for item in advisory.ranges] == ["cisco-fmc"]


def test_cisco_empty_incremental_window_still_polls_the_software_checker() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/lastpublished"):
            return httpx.Response(404, json={"errorCode": "NO_DATA_FOUND", "errorMessage": "No data found"})
        if "/OSType/" in request.url.path:
            return httpx.Response(200, json={"advisories": [], "paging": {"next": "NA"}})
        return httpx.Response(404, json={"errorCode": "UNKNOWN_RESOURCE"})

    connector = CiscoOpenVulnConnector(
        access_token="fixture-token",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        software_checker_queries=[CiscoSoftwareCheckerQuery("iosxe", "17.9.3")],
    )
    documents = list(connector.fetch(FETCHED_AT))
    assert len(documents) == 1
    assert "/OSType/iosxe" in documents[0].url
    with pytest.raises(ConnectorFetchError, match="404"):
        list(connector.fetch(None))


def test_cisco_openvuln_pages_incremental_window_and_checker_query() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "id.cisco.com":
            return httpx.Response(200, json={"access_token": "token"})
        requests.append(request)
        if request.url.path.endswith("lastpublished"):
            page = int(request.url.params.get("pageIndex", "1"))
            if page == 1:
                return httpx.Response(200, json={"advisories": [{"advisoryId": "one"}], "pagination": {"lastPage": 2}})
            return httpx.Response(200, json={"advisories": [{"advisoryId": "two"}], "pagination": {"lastPage": 2}})
        return httpx.Response(200, json={"advisories": [{"advisoryId": "checker"}], "paging": {"next": "NA"}})

    connector = CiscoOpenVulnConnector(
        access_token="token",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        page_size=1,
        software_checker_queries=[CiscoSoftwareCheckerQuery("iosxe", "17.9.4")],
    )
    documents = list(connector.fetch(datetime(2026, 11, 1, tzinfo=UTC)))
    assert len(documents) == 3
    assert [request.url.path for request in requests] == [
        "/security/advisories/v2/all/lastpublished",
        "/security/advisories/v2/all/lastpublished",
        "/security/advisories/v2/OSType/iosxe",
    ]
    assert requests[0].url.params["startDate"] == "2026-11-01"
    assert requests[0].url.params["pageSize"] == "1"
    assert requests[2].url.params["version"] == "17.9.4"


def test_cisco_eox_pages_last_modified_window_with_oauth_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CISCO_CLIENT_ID", "client-id-for-test")
    monkeypatch.setenv("CISCO_CLIENT_SECRET", "secret-for-test")
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "id.cisco.com":
            return httpx.Response(200, json={"access_token": "token"})
        requests.append(request)
        page = int(request.url.path.split("/")[-3])
        return httpx.Response(
            200,
            json={
                "PaginationResponseRecord": {"PageIndex": page, "LastIndex": 2},
                "EOXRecord": [],
            },
        )

    monkeypatch.setattr(
        "osak.connectors.cisco._now", lambda: datetime(2026, 11, 27, 12, tzinfo=UTC)
    )
    connector = CiscoEoxConnector(client=httpx.Client(transport=httpx.MockTransport(handler)))
    documents = list(connector.fetch(datetime(2026, 11, 1, tzinfo=UTC)))
    assert len(documents) == 2
    assert [request.url.path for request in requests] == [
        "/supporttools/eox/rest/5/EOXByDates/1/2026-11-01/2026-11-27",
        "/supporttools/eox/rest/5/EOXByDates/2/2026-11-01/2026-11-27",
    ]
    assert all(request.url.params["eoxAttrib"] == "UPDATE_TIMESTAMP" for request in requests)
    assert all("serial" not in str(request.url).lower() for request in requests)


def test_gocsaf_command_is_pinned_by_infra_without_own_crawler() -> None:
    options = GocSafOptions(
        binary="csaf_downloader",
        worker=2,
        rate="0.5",
        client_timeout="30s",
        trusted_only=True,
    )
    command = build_csaf_command(
        options,
        output_dir="/var/lib/osak/cisco-csaf",
        provider_url="https://www.cisco.com/.well-known/csaf/provider-metadata.json",
        since=datetime(2026, 11, 1, tzinfo=UTC),
    )
    assert command[:2] == ["csaf_downloader", "--directory"]
    assert "--trusted_only" in command
    assert "--time_range=2026-11-01T00:00:00Z" in command
    assert command[-1] == "https://www.cisco.com/.well-known/csaf/provider-metadata.json"


def test_gocsaf_validator_command_is_explicit_and_read_only() -> None:
    command = build_csaf_validator_command("csaf_validator", "/var/lib/osak/arista-sa-0162.json")
    assert command == ["csaf_validator", "/var/lib/osak/arista-sa-0162.json"]


def test_known_arista_redundant_id_can_be_repaired_only_after_validation() -> None:
    document = json.loads((FIXTURES / "arista_csaf.json").read_text())
    document["vulnerabilities"][0]["id"] = {"system_name": "Arista Bug ID", "text": "1602632"}
    original = json.dumps(document, separators=(",", ":")).encode()
    calls: list[bytes] = []

    def validator(_command: list[str], path: Path) -> tuple[int, str]:
        content = path.read_bytes()
        calls.append(content)
        parsed = json.loads(content)
        if "id" in parsed["vulnerabilities"][0]:
            return 2, "additional properties 'id' not allowed"
        return 0, ""

    connector = AristaCsafConnector(validator=validator)
    repaired = connector.validate_document(
        RawDocument(
            url="https://www.arista.com/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_162_CSAF.json",
            fetched_at=FETCHED_AT,
            content=original,
        )
    )
    assert repaired.ok is True
    assert repaired.repair == "removed vulnerabilities[].id"
    assert repaired.raw_sha256 != repaired.validated_sha256
    assert calls[0] == original
    repaired_payload = json.loads(calls[1])
    assert "id" not in repaired_payload["vulnerabilities"][0]


def test_unknown_csaf_validation_error_is_quarantined() -> None:
    def validator(_command: list[str], _path: Path) -> int:
        return 2

    connector = AristaCsafConnector(validator=validator)
    result = connector.validate_document(
        RawDocument(
            url="https://www.arista.com/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_162_CSAF.json",
            fetched_at=FETCHED_AT,
            content=b"{}",
        )
    )
    assert result.ok is False
    assert result.repair is None
    assert connector.quarantined


def test_arista_index_extracts_only_csaf_json_links() -> None:
    html = b"""
      <a href="/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_162_CSAF.json">CSAF</a>
      <a href="/assets/data/SecurityAdvisories/CSAF/not-json.txt">ignore</a>
    """
    raw = RawDocument(
        url="https://www.arista.com/en/support/advisories-notices/securityadvisory",
        fetched_at=FETCHED_AT,
        content=html,
        media_type="text/html",
    )
    connector = AristaCsafConnector(max_advisories=5)
    assert connector.extract_csaf_urls(raw) == [
        "https://www.arista.com/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_162_CSAF.json"
    ]


def test_arista_index_extracts_advisory_pages_before_csaf() -> None:
    raw = RawDocument(
        url="https://www.arista.com/en/support/advisories-notices/securityadvisory",
        fetched_at=FETCHED_AT,
        content=(
            b'<a href="/en/support/advisories-notices/security-advisory/24718-security-advisory-0162">Read More</a>'
        ),
        media_type="text/html",
    )
    assert AristaCsafConnector().extract_advisory_urls(raw) == [
        "https://www.arista.com/en/support/advisories-notices/security-advisory/24718-security-advisory-0162"
    ]


def test_arista_fetch_covers_index_page_and_csaf_chain() -> None:
    index = b'<a href="/en/support/advisories-notices/security-advisory/24718-security-advisory-0162">Read More</a>'
    page = b'<a href="/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_162_CSAF.json">CSAF</a>'
    csaf = (FIXTURES / "arista_csaf.json").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("securityadvisory"):
            return httpx.Response(200, content=index, headers={"content-type": "text/html"})
        if request.url.path.endswith("security-advisory-0162"):
            return httpx.Response(200, content=page, headers={"content-type": "text/html"})
        return httpx.Response(200, content=csaf, headers={"content-type": "application/json"})

    connector = AristaCsafConnector(
        max_advisories=1,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        validator=lambda _command, _path: (0, ""),
    )
    documents = list(connector.fetch(None))
    assert len(documents) == 2
    assert documents[0].media_type == "text/html"
    assert documents[0].url.endswith("security-advisory-0162")
    assert documents[1].url.endswith("arista_networks_security_advisory_162_CSAF.json")


def test_arista_page_normalizes_introduced_release_and_preserves_unknown_scope() -> None:
    records = list(
        AristaCsafConnector().normalize(
            _raw(
                "arista87_page_facts.html",
                url="https://www.arista.com/en/support/advisories-notices/security-advisory/17445-security-advisory-0087",
                media_type="text/html",
            )
        )
    )
    advisory = next(record for record in records if isinstance(record, Advisory))
    assert advisory.id == "Arista SA 0087"
    assert advisory.cves == ["CVE-2023-24510"]
    assert len(advisory.ranges) == 1
    affected_range = advisory.ranges[0]
    assert affected_range.product_id == "arista-eos"
    assert affected_range.versions.exact == "4.20.5"
    assert affected_range.status == "affected"
    assert len(affected_range.conditions) == 2
    assert all(
        condition.method == "parsed" and condition.reviewed
        for condition in affected_range.conditions
    )
    assert affected_range.conditions[0].feature == "dhcp_relay_multiple_helpers_on_same_interface"
    assert affected_range.conditions[1].feature == "dhcp_relay_mixed_source_interface_or_vrf"
    assert affected_range.provenance[0].source == "arista_psirt_page"

    vendors = [record for record in records if isinstance(record, Vendor)]
    products = [record for record in records if isinstance(record, Product)]
    dataset = Dataset(vendors=vendors, products=products, advisories=[advisory])
    features = [condition.feature for condition in affected_range.conditions]
    response = match_assets(
        dataset,
        MatchRequest(
            assets=[
                Asset(
                    asset_ref="introduced",
                    vendor="arista",
                    product="arista-eos",
                    version="4.20.5",
                    features=features,
                ),
                Asset(
                    asset_ref="helpers-only",
                    vendor="arista",
                    product="arista-eos",
                    version="4.20.5",
                    features=[features[0]],
                ),
                Asset(
                    asset_ref="later-unsupported",
                    vendor="arista",
                    product="arista-eos",
                    version="4.25.1",
                    features=features,
                ),
            ]
        ),
    )
    findings = {result.asset_ref: result.findings[0] for result in response.results}
    assert findings["introduced"].verdict == "affected"
    assert findings["introduced"].provenance
    assert findings["helpers-only"].verdict == "unknown"
    assert findings["later-unsupported"].verdict == "unknown"


def test_arista_page_refuses_incomplete_required_configuration_evidence() -> None:
    content = (
        (FIXTURES / "arista87_page_facts.html")
        .read_bytes()
        .replace(
            b"Scenario Two: one command is run inside of a VRF and the second command does not use a source-interface and does not use a VRF.",
            b"",
        )
    )
    raw = RawDocument(
        url="https://www.arista.com/en/support/advisories-notices/security-advisory/17445-security-advisory-0087",
        fetched_at=FETCHED_AT,
        content=content,
        media_type="text/html",
    )
    assert list(AristaCsafConnector().normalize(raw)) == []


def test_cisco_eox_normalizes_lifecycle_milestones() -> None:
    records = list(
        CiscoEoxConnector(access_token="test-token").normalize(
            _json_raw(
                "cisco_eox.json",
                url="https://apix.cisco.com/supporttools/eox/rest/5/EOXByProductID/1/WIC-1T=?responseencoding=json",
            )
        )
    )
    assert len(_records_of_type(records, EoLRecord)) == 1
    record = next(record for record in records if isinstance(record, EoLRecord))
    assert record.vendor_id == "cisco"
    assert record.product_id == "cisco_hardware"
    assert record.model == "WIC-1T="
    assert record.eos.isoformat() == "2010-12-28"
    assert record.end_maintenance.isoformat() == "2011-12-28"
    assert record.end_security.isoformat() == "2012-12-28"
    assert record.last_support.isoformat() == "2013-12-28"


def test_endoflife_date_maps_fortios_support_and_eol() -> None:
    records = list(
        EndOfLifeDateConnector().normalize(
            _json_raw("endoflife_fortios.json", url="https://endoflife.date/api/fortios.json")
        )
    )
    eol_records = _records_of_type(records, EoLRecord)
    assert [record.version for record in eol_records] == ["8.0", "7.6", "7.4"]
    assert eol_records[0].vendor_id == "fortinet"
    assert eol_records[0].product_id == "fortinet-fortios"
    assert eol_records[0].end_maintenance.isoformat() == "2029-04-21"
    assert eol_records[0].last_support.isoformat() == "2030-10-21"
    assert eol_records[0].provenance[0].license == "MIT"


def test_source_metadata_flags_unresolved_license_terms() -> None:
    assert FortinetRssConnector().license.redistribution == "restricted"
    assert AristaCsafConnector().license.redistribution == "review"
    assert CiscoCsafConnector().license.redistribution == "review"
    assert EndOfLifeDateConnector().license.redistribution == "facts"


def test_empty_query_sources_do_not_report_successful_coverage() -> None:
    assert CiscoEoxConnector().healthcheck().available is False
    assert FortinetCnaConnector().healthcheck().available is False
    assert FortinetAdvisoryPageConnector().healthcheck().available is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [("critical", "critical"), ("SIR: High", "high"), ("medium", "medium"), ("unknown", "unknown")],
)
def test_severity_normalization_is_conservative(value: str, expected: str) -> None:
    assert FortinetRssConnector.severity_from_value(value) == expected


@pytest.mark.parametrize(
    ("code", "stdout", "stderr", "valid"),
    [
        (
            4,
            '"/tmp/document.json" passes the schema validation.',
            "warn: no remote validator specified",
            True,
        ),
        (4, "", "error: loading document", False),
        (
            4,
            '"/tmp/document.json" passes the schema validation.',
            "filename does not match document/tracking/id",
            False,
        ),
        (
            6,
            "schema validation errors: additional properties 'id' not allowed",
            "warn: no remote validator specified",
            False,
        ),
    ],
)
def test_gocsaf_local_validation_requires_explicit_pass(monkeypatch, code, stdout, stderr, valid):
    from subprocess import CompletedProcess

    from osak.connectors import oem_common

    path = Path("/tmp/document.json")
    monkeypatch.setattr(
        oem_common.subprocess,
        "run",
        lambda *args, **kwargs: CompletedProcess([], code, stdout, stderr),
    )
    status, detail = oem_common._default_csaf_validator(["csaf_validator", str(path)], path)
    assert (status == 0) is valid
    if code == 6:
        assert "additional properties" in detail
