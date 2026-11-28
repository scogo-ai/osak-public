"""Publisher-stated threat context: connector fields, CVSS parsing and Finding.threat assembly."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from osak.connectors.base import RawDocument
from osak.connectors.cisa_kev import CisaKevConnector
from osak.connectors.cisco import CiscoOpenVulnConnector
from osak.connectors.common import clean_text, cwe_label
from osak.connectors.cvelistv5 import CveListV5Connector
from osak.connectors.fortinet import FortinetAdvisoryPageConnector
from osak.connectors.nvd import NvdConnector
from osak.core.cvss import parse_vector
from osak.core.models import Advisory, Dataset, Enrichment, MatchFilters, MatchRequest, Provenance
from osak.match import match_assets

FIXTURES = Path(__file__).parent / "fixtures"
FETCHED = datetime(2026, 11, 28, tzinfo=UTC)
CVE = "CVE-2026-24858"


def _fortinet_page() -> list[Any]:
    raw = RawDocument(
        url="https://fortiguard.fortinet.com/psirt/FG-IR-26-060",
        fetched_at=FETCHED,
        content=(FIXTURES / "oem" / "fortinet_page_fg_ir_26_060.html").read_bytes(),
        media_type="text/html",
    )
    return list(FortinetAdvisoryPageConnector().normalize(raw))


def _page_advisory() -> Advisory:
    return next(r for r in _fortinet_page() if isinstance(r, Advisory))


def _cve_advisory() -> Advisory:
    connector = CveListV5Connector()
    url = f"https://example.test/{CVE}.json"
    body = (FIXTURES / "connectors" / "cve_fortinet_2026_24858.json").read_bytes()
    response = httpx.Response(200, content=body, request=httpx.Request("GET", url))
    records = connector.normalize(connector.document_from_response(response, url=url))
    return next(r for r in records if isinstance(r, Advisory))


def test_parse_cvss_v31_and_v40_vectors() -> None:
    assert parse_vector("CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H") == {
        "attack_vector": "adjacent",
        "attack_complexity": "high",
        "privileges_required": "low",
        "user_interaction": "required",
        "confidentiality": "high",
        "integrity": "high",
        "availability": "high",
        "scope": "changed",
    }
    assert parse_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == {
        "attack_vector": "network",
        "attack_complexity": "low",
        "privileges_required": "none",
        "user_interaction": "passive",
        "confidentiality": "high",
        "integrity": "high",
        "availability": "high",
    }
    assert parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N")["integrity"] == "low"
    assert parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N")["availability"] == "none"
    assert parse_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:H/SC:N/SI:N/SA:N")["availability"] == "high"
    assert parse_vector("AV:N/AC:L") == {}
    assert parse_vector("CVSS:2.0/AV:N") == {}
    assert parse_vector(None) == {}


def test_clean_text_collapses_whitespace_and_cuts_on_a_word_boundary() -> None:
    assert clean_text("  a \n\t b  ") == "a b"
    assert clean_text("   ") is None
    text = clean_text("word " * 600)
    assert text is not None and len(text) <= 1500 and text.endswith("word…")
    assert cwe_label("787", "Out-of-bounds Write") == "CWE-787: Out-of-bounds Write"
    assert cwe_label("NVD-CWE-Other") is None


def test_fortinet_page_impact_vector_cwe_and_vendor_exploitation() -> None:
    advisory = _page_advisory()
    assert advisory.summary is None
    assert advisory.impact == "Improper access control"
    assert advisory.cwes == ["CWE-288"]
    assert advisory.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:H/RL:O/RC:C"
    assert advisory.exploited_in_wild is True
    assert any(p.field == "exploited_in_wild" and p.source == "fortinet_psirt_page" for p in advisory.provenance)
    assert "Synthetic fixture text" not in advisory.model_dump_json()
    assert advisory.remediation is None or advisory.remediation.workaround is None


def test_fortinet_page_without_an_exploitation_statement_stays_unknown() -> None:
    raw = RawDocument(
        url="https://fortiguard.fortinet.com/psirt/FG-IR-24-257",
        fetched_at=FETCHED,
        content=(FIXTURES / "oem" / "fortinet_page.html").read_bytes(),
        media_type="text/html",
    )
    advisory = next(r for r in FortinetAdvisoryPageConnector().normalize(raw) if isinstance(r, Advisory))
    assert advisory.exploited_in_wild is None
    assert advisory.summary is None and advisory.impact is None and advisory.cvss_vector is None


def test_fortinet_negated_exploitation_sentence_is_not_a_statement() -> None:
    html = (
        "<html><body><h1>FG-IR-26-001 Test</h1><div><h2>Summary</h2>"
        "<p>Fortinet has not observed this to be exploited in the wild.</p></div></body></html>"
    )
    raw = RawDocument(
        url="https://fortiguard.fortinet.com/psirt/FG-IR-26-001",
        fetched_at=FETCHED,
        content=html.encode(),
        media_type="text/html",
    )
    advisory = next(r for r in FortinetAdvisoryPageConnector().normalize(raw) if isinstance(r, Advisory))
    assert advisory.exploited_in_wild is None


def test_cvelist_description_cwe_and_vector_come_from_the_cna() -> None:
    advisory = _cve_advisory()
    assert advisory.summary is not None and advisory.summary.startswith("An Authentication Bypass Using")
    assert advisory.cwes == ["CWE-288"]
    assert advisory.cvss_vector is not None and advisory.cvss_vector.startswith("CVSS:3.1/AV:N/AC:L/PR:N")
    assert advisory.exploited_in_wild is None


def test_cvelist_uses_the_scored_metric_vector_and_excludes_exploit_references() -> None:
    record = {
        "cveMetadata": {"cveId": "CVE-2026-9999", "assignerShortName": "fortinet", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "title": "t",
                "descriptions": [
                    {"lang": "fr", "value": "bonjour"},
                    {"lang": "en", "value": "An  issue\n in   FortiOS."},
                ],
                "problemTypes": [{"descriptions": [{"lang": "en", "cweId": "CWE-787", "description": "Out-of-bounds Write"}]}],
                "metrics": [
                    {"cvssV4_0": {"baseScore": 9.3, "baseSeverity": "CRITICAL", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}},
                    {"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
                ],
                "references": [
                    {"url": "https://fortiguard.fortinet.com/psirt/FG-IR-26-999", "tags": ["vendor-advisory"]},
                    {"url": "https://example.test/poc/run", "tags": ["exploit", "vendor-advisory"]},
                    {"url": "https://example.test/advisory/exploit-writeup", "name": "Exploit writeup"},
                ],
            }
        },
    }
    url = "https://example.test/CVE-2026-9999.json"
    connector = CveListV5Connector()
    response = httpx.Response(200, content=json.dumps(record).encode(), request=httpx.Request("GET", url))
    advisory = next(
        r
        for r in connector.normalize(connector.document_from_response(response, url=url))
        if isinstance(r, Advisory)
    )
    assert advisory.summary == "An issue in FortiOS."
    assert advisory.cwes == ["CWE-787"]
    assert advisory.cvss_vector is not None and advisory.cvss_vector.startswith("CVSS:4.0/")
    assert advisory.urls == ["https://fortiguard.fortinet.com/psirt/FG-IR-26-999"]


def test_kev_connector_keeps_publisher_action_and_due_date() -> None:
    connector = CisaKevConnector()
    response = httpx.Response(
        200,
        content=(FIXTURES / "connectors" / "cisa_kev.json").read_bytes(),
        request=httpx.Request("GET", connector.url),
    )
    enrichment = next(iter(connector.normalize(connector.document_from_response(response))))
    assert enrichment.kev_short_description == "redacted source prose"
    assert enrichment.kev_required_action == "redacted operational guidance"
    assert enrichment.kev_due_date == date(2024, 7, 3)
    assert enrichment.ransomware == "Unknown"


def test_nvd_enrichment_carries_vector_and_cwe() -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-1111",
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 8.8,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                }
                            }
                        ]
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-79"}, {"lang": "en", "value": "NVD-CWE-Other"}]}
                    ],
                }
            }
        ]
    }
    raw = RawDocument(
        url="https://services.nvd.nist.gov/rest/json/cves/2.0",
        fetched_at=FETCHED,
        content=json.dumps(payload).encode(),
        media_type="application/json",
    )
    enrichment = next(iter(NvdConnector(api_key="x").normalize(raw)))
    assert enrichment.cvss == 8.8
    assert enrichment.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert enrichment.cwes == ["CWE-79"]


def test_cisco_openvuln_keeps_cwe_and_vector_but_no_prose() -> None:
    payload = {
        "advisories": [
            {
                "advisoryId": "cisco-sa-x",
                "advisoryTitle": "X",
                "sir": "High",
                "cves": ["CVE-2026-2222"],
                "cvssBaseScore": "8.6",
                "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H",
                "cwe": ["CWE-20", "CWE-400"],
                "summary": "<p>Vendor prose about the web UI.</p>",
                "workarounds": "Disable the HTTP server feature.",
                "publicationUrl": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x",
            },
            {"advisoryId": "cisco-sa-y", "cves": [], "workarounds": "There are no workarounds that address this vulnerability."},
        ]
    }
    raw = RawDocument(
        url="https://apix.cisco.com/security/advisories/v2/all",
        fetched_at=FETCHED,
        content=json.dumps(payload).encode(),
        media_type="application/json",
    )
    advisories = {r.id: r for r in CiscoOpenVulnConnector(access_token="t").normalize(raw) if isinstance(r, Advisory)}
    first = advisories["cisco-sa-x"]
    assert first.summary is None
    assert "Vendor prose" not in first.model_dump_json()
    assert first.cwes == ["CWE-20", "CWE-400"]
    assert first.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H"
    assert first.remediation is None
    assert advisories["cisco-sa-y"].remediation is None


def _kev(cve: str = CVE, *, ransomware: str = "Known") -> Enrichment:
    return Enrichment(
        cve_id=cve,
        kev=True,
        kev_date=date(2026, 1, 27),
        ransomware=ransomware,
        kev_required_action="Apply mitigations per vendor instructions.",
        kev_due_date=date(2026, 2, 17),
        provenance=[Provenance(source="cisa_kev", fetched_at=FETCHED, url="https://example.test/kev", license="x", field="kev")],
    )


def _dataset(*advisories: Advisory, enrichments: list[Enrichment] | None = None) -> Dataset:
    catalog = [r for r in _fortinet_page() if not isinstance(r, Advisory)]
    return Dataset(
        vendors=[r for r in catalog if r.__class__.__name__ == "Vendor"],  # type: ignore[misc]
        products=[r for r in catalog if r.__class__.__name__ == "Product"],  # type: ignore[misc]
        advisories=list(advisories),
        enrichments=enrichments or [],
    )


def _finding(dataset: Dataset, provenance: str = "compact"):
    request = MatchRequest.model_validate(
        {
            "assets": [{"asset_ref": "fw1", "vendor": "fortinet", "product": "FortiOS", "version": "7.4.5"}],
            "filters": MatchFilters(provenance=provenance).model_dump(),  # type: ignore[arg-type]
        }
    )
    result = match_assets(dataset, request).results[0]
    assert result.status == "resolved", result.reason
    return result.findings


def test_threat_prefers_vendor_vector_then_kev_and_vendor_exploitation_sources() -> None:
    findings = {f.advisory_id: f for f in _finding(_dataset(_page_advisory(), _cve_advisory(), enrichments=[_kev()]))}
    page = findings["FG-IR-26-060"]
    assert page.verdict == "affected"
    assert page.summary == _cve_advisory().summary and page.impact == "Improper access control"
    threat = page.threat
    assert (threat.attack_vector, threat.privileges_required, threat.user_interaction) == ("network", "none", "none")
    assert (threat.attack_complexity, threat.scope) == ("low", "unchanged")
    assert threat.cwes == ["CWE-288"]
    assert threat.exploited_in_wild is True
    assert threat.exploitation_sources == ["cisa_kev", "fortinet_psirt_page"]
    assert threat.ransomware is True
    assert threat.kev_required_action == "Apply mitigations per vendor instructions."
    assert threat.kev_due_date == date(2026, 2, 17)
    cve = findings[CVE]
    assert cve.threat.exploited_in_wild is True and cve.threat.exploitation_sources == ["cisa_kev"]
    assert cve.threat.cwes == ["CWE-288"]


def test_threat_falls_back_to_cna_then_nvd_and_keeps_unknowns_null() -> None:
    bare = _page_advisory().model_copy(
        update={"summary": None, "impact": None, "cwes": [], "cvss_vector": None, "exploited_in_wild": None}
    )
    nvd = Enrichment(
        cve_id=CVE,
        cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
        cwes=["CWE-79"],
        provenance=[Provenance(source="nvd", fetched_at=FETCHED, url="https://example.test/nvd", license="x", field="cvss/cpes")],
    )
    cna = _cve_advisory()
    with_cna = {f.advisory_id: f for f in _finding(_dataset(bare, cna))}["FG-IR-26-060"]
    assert with_cna.summary == cna.summary
    assert with_cna.threat.cvss_vector == cna.cvss_vector
    assert any(p.source == "cvelistv5" for p in with_cna.provenance)
    only_nvd = _finding(_dataset(bare, enrichments=[nvd]))[0]
    assert only_nvd.summary is None
    assert (only_nvd.threat.attack_vector, only_nvd.threat.privileges_required) == ("local", "high")
    assert only_nvd.threat.cwes == ["CWE-79"]
    assert only_nvd.threat.exploited_in_wild is None
    assert only_nvd.threat.exploitation_sources == [] and only_nvd.threat.ransomware is None


def test_exploited_in_wild_sorts_before_severity() -> None:
    low = _page_advisory().model_copy(
        update={"id": "FG-IR-26-061", "severity": "low", "exploited_in_wild": True, "cves": ["CVE-2026-0002"]}
    )
    critical = _page_advisory().model_copy(
        update={"id": "FG-IR-26-062", "severity": "critical", "exploited_in_wild": None, "cves": ["CVE-2026-0003"]}
    )
    order = [f.advisory_id for f in _finding(_dataset(critical, low))]
    assert order[:2] == ["FG-IR-26-061", "FG-IR-26-062"]


def test_compact_finding_payload_stays_small() -> None:
    typical = _page_advisory().model_copy(update={"summary": clean_text("A typical vendor description. " * 20, 600)})
    finding = _finding(_dataset(typical, enrichments=[_kev()]))[0]
    assert finding.summary is not None and len(finding.summary) <= 600
    size = len(finding.model_dump_json(exclude_none=False).encode())
    assert size < 3072, size


def test_csaf_keeps_cwe_and_vector_but_no_prose() -> None:
    from osak.connectors.oem_common import normalize_csaf

    document = {
        "document": {
            "title": "Cisco IOS XE DoS",
            "notes": [{"category": "summary", "title": "Summary", "text": "A flaw\n in IOS XE   could cause a reload."}],
            "tracking": {"id": "cisco-sa-test", "initial_release_date": "2026-03-25T16:00:00Z"},
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-3333",
                "cwe": {"id": "CWE-400", "name": "Uncontrolled Resource Consumption"},
                "scores": [{"cvss_v3": {"version": "3.1", "baseScore": 8.6, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H"}}],
                "remediations": [
                    {"category": "workaround", "details": "Disable the affected feature."},
                    {"category": "workaround", "details": "There are no workarounds that address this vulnerability."},
                ],
            }
        ],
    }
    records = normalize_csaf(
        document,
        source="cisco_csaf",
        source_url="https://example.test/cisco-sa-test.json",
        fetched_at=FETCHED,
        vendor_id="cisco",
        vendor_name="Cisco",
        product_id="cisco-iosxe",
        product_family="Cisco IOS XE Software",
        scheme="cisco_iosxe",
        license_name="x",
    )
    advisory = next(r for r in records if isinstance(r, Advisory))
    assert advisory.summary is None and "A flaw" not in advisory.model_dump_json()
    assert advisory.cwes == ["CWE-400: Uncontrolled Resource Consumption"]
    assert advisory.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H"
    assert advisory.remediation is None


def test_kev_short_description_is_the_summary_when_no_cna_text_exists() -> None:
    bare = _page_advisory()
    kev = _kev().model_copy(update={"kev_short_description": "CISA catalog description."})
    finding = _finding(_dataset(bare, enrichments=[kev]))[0]
    assert finding.summary == "CISA catalog description."
    assert any(p.source == "cisa_kev" for p in finding.provenance)


def _merged_enrichment() -> Enrichment:
    """KEV, NVD and EPSS enrichments for one CVE, merged the way ingestion does."""
    from osak.ingest.merge import Merger, SourceContext

    def prov(source: str, field: str, day: int) -> Provenance:
        return Provenance(source=source, fetched_at=FETCHED.replace(day=day), url=f"https://example.test/{source}", license="x", field=field)

    records = [
        _kev().model_copy(update={"provenance": [prov("cisa_kev", "kev", 27)]}),
        Enrichment(cve_id=CVE, cvss=9.8, cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L", cwes=["CWE-79"], provenance=[prov("nvd", "cvss/cpes", 28)]),
        Enrichment(cve_id=CVE, epss=0.5, percentile=0.9, provenance=[prov("first_epss", "epss", 28)]),
    ]
    merger, current = Merger(), None
    for record in records:
        current = merger.merge(current, record, SourceContext.from_record(record)).record
    assert isinstance(current, Enrichment)
    return current


def test_kev_fields_and_sources_survive_kev_nvd_epss_enrichment_for_one_cve() -> None:
    merged = _merged_enrichment()
    assert {p.source for p in merged.provenance} >= {"cisa_kev", "nvd", "first_epss"}
    threat = _finding(_dataset(_page_advisory(), enrichments=[merged]))[0].threat
    assert threat.exploitation_sources == ["cisa_kev", "fortinet_psirt_page"]
    assert threat.kev_required_action == "Apply mitigations per vendor instructions."
    assert threat.kev_due_date == date(2026, 2, 17)
    assert threat.ransomware is True


def test_non_asserting_sources_never_appear_in_exploitation_sources() -> None:
    merged = _merged_enrichment().model_copy(update={"kev": None})
    threat = _finding(_dataset(_page_advisory().model_copy(update={"exploited_in_wild": None}), enrichments=[merged]))[0].threat
    assert threat.exploited_in_wild is None and threat.exploitation_sources == []


def test_kev_fields_persist_through_core_repository_with_other_enrichments() -> None:
    from osak.core import repository as core
    from osak.core.db import Base, SessionLocal, create_database_engine

    engine = create_database_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = SessionLocal(bind=engine)
    core.save_canonical_record(session, _merged_enrichment(), source_id="merge")
    session.commit()
    from osak.core.db_models import EnrichmentRow

    stored = core._enrichment_from_row(session.get(EnrichmentRow, CVE))  # type: ignore[arg-type]
    assert stored.kev_required_action == "Apply mitigations per vendor instructions."
    assert stored.kev_due_date == date(2026, 2, 17)
    assert stored.cwes == ["CWE-79"]


def test_cve_finding_borrows_impact_from_vendor_advisory_and_exposes_cia() -> None:
    page = _page_advisory()
    finding = {f.advisory_id: f for f in _finding(_dataset(page, _cve_advisory()))}[CVE]
    assert finding.impact == page.impact == "Improper access control"
    assert any(p.source == "fortinet_psirt_page" for p in finding.provenance)
    threat = finding.threat
    assert (threat.confidentiality, threat.integrity, threat.availability) == ("high", "high", "high")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            ("An Authentication Bypass Using an Alternate Path or Channel vulnerability [CWE-288] vulnerability in "
            "Fortinet FortiOS 7.6.0 through 7.6.5 may allow an attacker with a FortiCloud account and a registered "
            "device to log into other devices registered to other accounts, if FortiCloud SSO authentication is "
            "enabled on those devices."),
            ("May allow an attacker with a FortiCloud account and a registered device to log into other devices "
            "registered to other accounts, if FortiCloud SSO authentication is enabled on those devices"),
        ),
        (
            ("Fortinet FortiOS contains a heap-based buffer overflow vulnerability that allows a remote "
            "unauthenticated attacker to execute arbitrary code via crafted requests."),
            "Allows a remote unauthenticated attacker to execute arbitrary code via crafted requests",
        ),
        ("A heap-based buffer overflow vulnerability in Fortinet FortiOS 7.6.0 through 7.6.3.", None),
        (None, None),
    ],
)
def test_attack_outcome_is_the_description_outcome_clause(text: str | None, expected: str | None) -> None:
    from osak.match.engine import _attack_outcome

    assert _attack_outcome(text) == expected
