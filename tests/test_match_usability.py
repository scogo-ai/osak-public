"""Match response usability: model hints, filters, enrichment, ordering, targets, resolve."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest

from osak.core.catalog import resolve_product, resolve_vendor
from osak.core.models import (
    Advisory,
    AffectedRange,
    Asset,
    Condition,
    Dataset,
    Enrichment,
    MatchFilters,
    MatchRequest,
    Provenance,
    ResolveRequest,
    VersionRange,
)
from osak.match import match_assets, resolve_inventory

NOW = datetime(2026, 11, 27, tzinfo=UTC)
ALL = MatchFilters(verdicts=["affected", "unknown", "not_affected"], include_data_gaps=True)


def _prov(source: str, url: str) -> Provenance:
    return Provenance(source=source, fetched_at=NOW, url=url, license="test")


def _affected(advisory_id: str, upper: str, fixes: list[str], product: str = "fortinet-fortios") -> AffectedRange:
    return AffectedRange(
        advisory_id=advisory_id,
        product_id=product,
        versions=VersionRange(lower="7.2.0", upper=upper),
        status="affected",
        fixed_versions=fixes,
        provenance=[_prov("feed", "https://feed.example/a"), _prov("feed", "https://feed.example/a").model_copy(update={"field": "ranges"})],
    )


def _advisory(advisory_id: str, **kwargs: object) -> Advisory:
    base: dict[str, object] = {
        "id": advisory_id,
        "vendor_id": "fortinet",
        "title": f"title {advisory_id}",
        "cves": [f"CVE-{advisory_id}"],
        "urls": [],
    }
    return Advisory.model_validate(base | kwargs)


def _dataset(*advisories: Advisory, enrichments: list[Enrichment] | None = None) -> Dataset:
    fortinet = resolve_vendor("fortinet")
    cisco = resolve_vendor("cisco")
    assert fortinet is not None and cisco is not None
    fortinet = fortinet.model_copy(update={"psirt_urls": ["https://fortiguard.fortinet.com/psirt"]})
    products = [
        resolve_product("fortinet", "fortios"),
        resolve_product("cisco", "iosxe"),
        resolve_product("cisco", "ios"),
        resolve_product("cisco", "asa"),
    ]
    return Dataset(
        vendors=[fortinet, cisco],
        products=[product for product in products if product is not None],
        advisories=list(advisories),
        enrichments=enrichments or [],
    )


def _match(dataset: Dataset, asset: Asset, filters: MatchFilters | None = None):  # type: ignore[no-untyped-def]
    request = MatchRequest(assets=[asset], filters=filters or MatchFilters())
    return match_assets(dataset, request).results[0]


def _fg(version: str = "7.2.4", **kwargs: object) -> Asset:
    return Asset.model_validate(
        {"asset_ref": "fg", "vendor": "fortinet", "os": "FortiOS", "version": version} | kwargs
    )


# --- model handling -----------------------------------------------------------------


def test_unrecognised_model_resolves_via_os_with_warning() -> None:
    result = _match(_dataset(), _fg(model="FortiGate-70F"))
    assert result.status == "resolved"
    assert result.product_id == "fortinet-fortios"
    assert any("FortiGate-70F" in warning for warning in result.warnings)


def test_model_prefix_selects_product_when_product_and_os_absent() -> None:
    asset = Asset(asset_ref="a", vendor="cisco", model="C9300-24P", version="17.9.4a")
    result = _match(_dataset(), asset)
    assert result.product_id == "cisco-iosxe"
    assert result.warnings


@pytest.mark.parametrize(
    ("vendor", "model", "product_id"),
    [("fortinet", "FG-100F", "fortinet-fortios"), ("cisco", "ASA5516-X", "cisco-asa"), ("cisco", "ISR4431", "cisco-iosxe")],
)
def test_model_prefix_map(vendor: str, model: str, product_id: str) -> None:
    result = _match(_dataset(), Asset(asset_ref="a", vendor=vendor, model=model, version="9.16.4"))
    assert result.product_id == product_id


def test_unknown_model_without_hint_or_product_is_unresolved_with_reason() -> None:
    result = _match(_dataset(), Asset(asset_ref="a", vendor="cisco", model="ZZZ-1", version="1.0"))
    assert result.status == "unresolved"
    assert "unknown hardware model" in (result.reason or "")
    assert result.findings == [] and result.summary is None


def test_model_conflicting_with_product_warns_but_resolves() -> None:
    result = _match(_dataset(), Asset(asset_ref="a", vendor="cisco", product="iosxe", model="ASA5516-X", version="17.9.4a"))
    assert result.product_id == "cisco-iosxe"
    assert any("cisco-asa" in warning for warning in result.warnings)


# --- filters, enrichment, severity, ordering --------------------------------------------


def test_default_filters_hide_not_affected_and_data_gaps_but_keep_kev() -> None:
    gap = AffectedRange(
        advisory_id="GAP",
        product_id="fortinet-fortios",
        versions=VersionRange(lower="garbage", upper="more garbage"),
        status="affected",
    )
    kev_gap = gap.model_copy(update={"advisory_id": "KEVGAP"})
    dataset = _dataset(
        _advisory("HIT", ranges=[_affected("HIT", "7.2.5", ["7.2.5"])]),
        _advisory("MISS", ranges=[_affected("MISS", "7.2.9", []).model_copy(update={"status": "not_affected"})]),
        _advisory("GAP", ranges=[gap]),
        _advisory("NORANGE"),
        _advisory("KEVGAP", cves=["CVE-K"], ranges=[kev_gap]),
        enrichments=[Enrichment(cve_id="CVE-K", kev=True)],
    )
    result = _match(dataset, _fg())
    assert {f.advisory_id for f in result.findings} == {"HIT", "KEVGAP"}
    assert result.summary is not None
    assert (result.summary.affected, result.summary.unknown) == (1, 3)
    assert result.summary.hidden == len(dataset.advisories) - 2
    everything = _match(dataset, _fg(), ALL)
    assert len(everything.findings) == len(dataset.advisories)
    assert everything.summary is not None and everything.summary.hidden == 0


def test_severity_is_derived_from_cvss_and_used_for_filtering() -> None:
    dataset = _dataset(
        _advisory("CRIT", cvss=9.6, ranges=[_affected("CRIT", "7.2.5", ["7.2.5"])]),
        _advisory("LOW", severity="low", ranges=[_affected("LOW", "7.2.5", ["7.2.5"])]),
    )
    result = _match(dataset, _fg(), MatchFilters(min_severity="high"))
    assert [f.advisory_id for f in result.findings] == ["CRIT"]
    assert result.findings[0].priority.severity == "critical"
    assert result.summary is not None and result.summary.highest_severity == "critical"
    assert result.summary.max_cvss == 9.6 and result.summary.hidden == 1


def test_findings_are_enriched_and_use_vendor_url() -> None:
    dataset = _dataset(
        _advisory(
            "A",
            cves=["CVE-1"],
            urls=["https://nvd.nist.gov/vuln/detail/CVE-1", "https://fortiguard.fortinet.com/psirt/A"],
            published=NOW,
            updated=NOW,
            ranges=[_affected("A", "7.2.5", ["7.2.5"])],
        ),
        enrichments=[
            Enrichment(
                cve_id="CVE-1", kev=True, kev_date=date(2026, 1, 2), ransomware="Known",
                epss=0.5, percentile=0.97,
            )
        ],
    )
    finding = _match(dataset, _fg()).findings[0]
    assert (finding.title, finding.cves, finding.published, finding.updated) == ("title A", ["CVE-1"], NOW, NOW)
    assert finding.url == "https://fortiguard.fortinet.com/psirt/A"
    priority = finding.priority
    assert (priority.kev, priority.kev_date_added, priority.ransomware) == (True, date(2026, 1, 2), True)
    assert (priority.epss, priority.epss_percentile) == (0.5, 0.97)


def test_findings_sort_affected_then_kev_severity_cvss_epss_id() -> None:
    rng = [_affected("x", "7.2.5", [])]
    dataset = _dataset(
        _advisory("B-LOW", severity="low", ranges=rng),
        _advisory("A-HIGH", severity="high", ranges=rng),
        _advisory("C-KEV", severity="low", cves=["CVE-K"], ranges=rng),
        _advisory("D-CRIT", cvss=9.1, ranges=rng),
        _advisory("E-HIGH-EPSS", severity="high", cves=["CVE-E"], ranges=rng),
        enrichments=[Enrichment(cve_id="CVE-K", kev=True), Enrichment(cve_id="CVE-E", epss=0.9)],
    )
    ids = [f.advisory_id for f in _match(dataset, _fg()).findings]
    assert ids == ["C-KEV", "D-CRIT", "E-HIGH-EPSS", "A-HIGH", "B-LOW"]


def test_compact_provenance_dedupes_source_url_and_full_keeps_all() -> None:
    dataset = _dataset(_advisory("A", ranges=[_affected("A", "7.2.5", [])]))
    compact = _match(dataset, _fg()).findings[0].provenance
    assert [(p.source, p.url) for p in compact] == [("feed", "https://feed.example/a")]
    full = _match(dataset, _fg(), MatchFilters(provenance="full")).findings[0].provenance
    assert len(full) == 2


# --- targets and reasons ---------------------------------------------------------------


def test_recommended_target_is_lowest_higher_fix_in_train_and_upgrade_target_covers_all() -> None:
    dataset = _dataset(
        _advisory("A", ranges=[_affected("A", "7.2.9", ["7.4.1", "7.2.9", "7.2.6", "7.2.2"])]),
        _advisory("B", ranges=[_affected("B", "7.2.8", ["7.2.8", "7.0.20"])]),
    )
    result = _match(dataset, _fg("7.2.4"))
    by_id = {f.advisory_id: f for f in result.findings}
    assert by_id["A"].recommended_target == "7.2.6"
    assert by_id["A"].fixed_versions == ["7.2.6", "7.2.9"]
    assert by_id["B"].recommended_target == "7.2.8"
    assert result.upgrade_target == "7.2.8"


def test_upgrade_target_covers_fixable_findings_and_counts_the_rest() -> None:
    dataset = _dataset(
        _advisory("A", ranges=[_affected("A", "7.2.9", ["7.2.9"])]),
        _advisory("B", ranges=[_affected("B", "7.2.9", ["7.4.1"])]),
    )
    result = _match(dataset, _fg("7.2.4"))
    assert result.upgrade_target == "7.2.9"
    assert result.summary is not None and result.summary.affected_without_fix == 1


def test_upgrade_target_is_null_when_no_affected_finding_has_an_in_train_fix() -> None:
    dataset = _dataset(_advisory("B", ranges=[_affected("B", "7.2.9", ["7.4.1"])]))
    result = _match(dataset, _fg("7.2.4"))
    assert result.upgrade_target is None


def test_reasons_do_not_contradict_and_unknowns_carry_hints() -> None:
    hardware = AffectedRange(
        advisory_id="HW", product_id="fortinet-fortios", versions=VersionRange(lower="7.2.0", upper="7.3.0"),
        hardware_models=["FG-100F"], status="affected",
    )
    cond = _affected("COND", "7.2.5", [])
    cond = cond.model_copy(update={"conditions": [Condition(feature="ssl-vpn")]})
    dataset = _dataset(
        _advisory("HIT", ranges=[_affected("OLD", "7.0.1", []), _affected("HIT", "7.2.5", [])]),
        _advisory("HW", ranges=[hardware]),
        _advisory("COND", ranges=[cond]),
        _advisory("NONE"),
    )
    by_id = {f.advisory_id: f for f in _match(dataset, _fg(), ALL).findings}
    assert by_id["HIT"].reasons == ["version is within an affected advisory range"]
    assert any(reason.startswith("supply model") for reason in by_id["HW"].reasons)
    assert by_id["COND"].reasons == ["supply feature 'ssl-vpn' in assets[].features"]
    assert by_id["NONE"].reasons == ["no applicability evidence for the resolved product"]


def test_resolved_asset_without_advisories_has_zero_summary_and_no_reason() -> None:
    result = _match(_dataset(), _fg())
    assert result.status == "resolved" and result.reason is None
    assert result.summary is not None and result.summary.model_dump() == {
        "affected": 0, "unknown": 0, "not_affected": 0, "hidden": 0,
        "kev_affected": 0, "affected_without_fix": 0, "highest_severity": "unknown", "max_cvss": None,
    }


def test_unresolved_asset_has_reason_and_no_findings() -> None:
    result = _match(_dataset(), Asset(asset_ref="x", vendor="acme", version="1.0"))
    assert result.status == "unresolved"
    assert result.reason == "unknown vendor identity: acme"
    assert result.findings == [] and result.summary is None and result.upgrade_target is None


def test_invalid_version_for_scheme_is_unresolved_with_reason() -> None:
    result = _match(_dataset(), _fg("7.6.-1"))
    assert result.status == "unresolved"
    assert result.reason == (
        "version '7.6.-1' is not a valid FortiOS version; supply the running version as the device reports it"
    )
    assert result.findings == [] and result.summary is None


# --- resolve -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "product_id", "version"),
    [
        ("Cisco IOS XE Software, Version 17.09.04a", "cisco-iosxe", "17.9.4a"),
        ("FortiGate-100F v7.2.4 build1396", "fortinet-fortios", "7.2.4"),
        ("FortiOS v7.4.3,build2573", "fortinet-fortios", "7.4.3"),
        ("Fortinet FortiOS Software, Version 7.2.5", "fortinet-fortios", "7.2.5"),
    ],
)
def test_resolve_common_raw_formats(raw: str, product_id: str, version: str) -> None:
    result = resolve_inventory(_dataset(), ResolveRequest(raw_strings=[raw])).results[0]
    assert (result.status, result.product_id, result.version) == ("resolved", product_id, version)
    assert result.reason is None


def test_resolve_model_prefix_and_unresolved_reasons() -> None:
    dataset = _dataset()
    results = resolve_inventory(
        dataset,
        ResolveRequest(raw_strings=["FG-100F 7.2.4", "FortiOS unknown", "totally unrelated words"]),
    ).results
    assert (results[0].status, results[0].product_id, results[0].version) == ("resolved", "fortinet-fortios", "7.2.4")
    assert results[1].status == "unresolved" and "version" in (results[1].reason or "")
    assert results[2].status == "unresolved" and "no known product" in (results[2].reason or "")
