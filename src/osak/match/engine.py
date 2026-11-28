"""Deterministic advisory correlation and inventory identity resolution."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cmp_to_key
from pathlib import Path
from typing import Literal, cast
from urllib.parse import parse_qs, urlparse

from osak.core.cvss import parse_vector
from osak.core.models import (
    Advisory,
    AffectedRange,
    Asset,
    AssetResult,
    Condition,
    ConditionResult,
    Dataset,
    Enrichment,
    EoLRecord,
    Finding,
    HardwareModel,
    MatchFilters,
    MatchRequest,
    MatchResponse,
    Priority,
    Product,
    Provenance,
    Resolution,
    ResolveRequest,
    ResolveResponse,
    Severity,
    SourceAvailability,
    Summary,
    Threat,
    Verdict,
    VersionRange,
)
from osak.versions.base import ParsedVersion, VersionScheme

from .dataset import load_dataset_jsonl

DatasetSource = Dataset | str | Path

_VERSION_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])"
    r"\d+(?:\.\d+){1,3}"
    r"(?:\([^)]*\))?"
    r"(?:[A-Za-z][A-Za-z0-9]*)?"
    r"(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?"
    r"(?![A-Za-z0-9])"
)

_SEVERITY_ORDER: dict[str, int] = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class _Identity:
    product: Product
    vendor_id: str


RangeVerdict = Literal["affected", "not_affected", "unknown", "no_match"]


@dataclass(frozen=True)
class _RangeResult:
    verdict: RangeVerdict
    reasons: tuple[str, ...]
    conditions: tuple[ConditionResult, ...]
    matched: bool
    # Why an unknown result is unknown; "gap" marks missing/unparseable vendor data.
    cause: Literal["gap", "hardware", "condition", "other"] = "other"


def _key(value: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", value.casefold()))


def _compact_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _matches_label(value: str, labels: Iterable[str]) -> bool:
    value_key = _key(value)
    value_compact = _compact_key(value)
    if not value_key:
        return False
    for label in labels:
        label_key = _key(label)
        if label_key == value_key or _compact_key(label) == value_compact:
            return True
    return False


def _contains_label(text: str, labels: Iterable[str]) -> bool:
    text_key = _key(text)
    if not text_key:
        return False
    text_tokens = text_key.split()
    for label in labels:
        label_key = _key(label)
        if not label_key:
            continue
        label_tokens = label_key.split()
        if label_key == text_key or any(
            text_tokens[index : index + len(label_tokens)] == label_tokens
            for index in range(len(text_tokens) - len(label_tokens) + 1)
        ):
            return True
        # Permit punctuation differences within one token (for example
        # ``FG-100F`` versus ``FG100F``) without allowing a short label such
        # as ``os`` to match an unrelated word.
        compact_label = _compact_key(label)
        if len(label_tokens) == 1 and compact_label in {
            _compact_key(token) for token in text_tokens
        }:
            return True
    return False


def _product_labels(product: Product) -> tuple[str, ...]:
    vendor_only = _compact_key(product.vendor_id)
    vendor_names = tuple(
        name for name in product.vendor_names if _compact_key(name) != vendor_only
    )
    return (product.id, product.family, product.os, *product.aliases, *vendor_names)


def _vendor_labels(dataset: Dataset, vendor_id: str) -> tuple[str, ...]:
    labels: list[str] = [vendor_id]
    labels.extend(
        alias
        for vendor in dataset.vendors
        if vendor.id == vendor_id
        for alias in (vendor.name, *vendor.aliases)
    )
    return tuple(labels)


def _vendor_ids(dataset: Dataset, value: str) -> list[str]:
    matches: list[str] = []
    for vendor in dataset.vendors:
        if _matches_label(value, (vendor.id, vendor.name, *vendor.aliases)):
            matches.append(vendor.id)
    # A producer may export products without a vendor catalog line.  The
    # product's vendor_id remains usable as an exact canonical identity, but a
    # free-text product match never bypasses vendor ambiguity.
    if not matches:
        product_vendor_ids = {
            product.vendor_id for product in dataset.products if _matches_label(value, (product.vendor_id,))
        }
        matches.extend(sorted(product_vendor_ids))
    return list(dict.fromkeys(matches))


def _model_records(dataset: Dataset, product: Product, model: str) -> list[HardwareModel]:
    return [
        record
        for record in dataset.models
        if record.product_id == product.id
        and _matches_label(model, (record.id, record.family, *record.aliases))
    ]


def _model_matches(dataset: Dataset, product: Product, model: str) -> bool:
    if _model_records(dataset, product, model):
        return True
    # The canonical product may have no model catalog entry.  In that case a
    # range's hardware_models are still compared directly below.
    return _matches_label(model, (product.id, product.family)) if not dataset.models else False


# Hardware model prefixes (compact, upper-case) to the product they normally run.
_MODEL_PREFIXES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), product_id)
    for pattern, product_id in (
        (r"^(FORTIGATE|FGT|FG)", "fortinet-fortios"),
        (r"^(ASA55|ASA|FPR)", "cisco-asa"),
        (r"^(C92|C93|C94|C95|C9800|ISR4|ASR1|C8\d00)", "cisco-iosxe"),
        (r"^N[3579]K", "cisco-nxos"),
        (r"^(DCS|CCS)", "arista-eos"),
    )
)


def _model_hint(model: str) -> str | None:
    compact = re.sub(r"[^A-Z0-9]", "", model.upper())
    for pattern, product_id in _MODEL_PREFIXES:
        if pattern.match(compact):
            return product_id
    return None


def _resolve_product(
    dataset: Dataset,
    *,
    vendor: str,
    product: str | None,
    model: str | None,
    os: str | None,
) -> tuple[_Identity | None, str, list[str]]:
    vendor_matches = _vendor_ids(dataset, vendor)
    if len(vendor_matches) != 1:
        if not vendor_matches:
            return None, f"unknown vendor identity: {vendor}", []
        return None, f"ambiguous vendor identity: {vendor}", []
    vendor_id = vendor_matches[0]
    candidates = [item for item in dataset.products if item.vendor_id == vendor_id]

    if product is not None:
        exact_id = [item for item in candidates if _matches_label(product, (item.id,))]
        if exact_id:
            candidates = exact_id
        else:
            candidates = [item for item in candidates if _matches_label(product, _product_labels(item))]
        if not candidates:
            return None, f"unknown product identity: {product}", []

    if os is not None:
        candidates = [item for item in candidates if _matches_label(os, (item.os, item.family))]
        if not candidates:
            return None, f"product and OS identity do not agree: {os}", []

    warnings: list[str] = []
    if model is not None:
        if any(len(_model_records(dataset, item, model)) > 1 for item in candidates):
            return None, f"ambiguous hardware model identity: {model}", []
        model_candidates = [item for item in candidates if _model_matches(dataset, item, model)]
        if model_candidates:
            candidates = model_candidates
        else:
            hint = _model_hint(model)
            hinted = [item for item in candidates if item.id == hint]
            if len(candidates) > 1 and hinted:
                candidates = hinted
            if len(candidates) != 1:
                return None, f"unknown hardware model identity: {model}", []
            if hint is not None and hint != candidates[0].id:
                warnings.append(
                    f"model '{model}' normally runs {hint}, but the asset resolved to "
                    f"{candidates[0].id}; check the model or product"
                )
            else:
                warnings.append(
                    f"model '{model}' is not in the catalog; resolved from vendor/product/os, "
                    "hardware-scoped advisories may be unknown"
                )

    if len(candidates) != 1:
        if not candidates:
            return None, "no product identity matched the asset", []
        return None, "ambiguous product identity", []
    return _Identity(product=candidates[0], vendor_id=vendor_id), "product identity resolved", warnings


def _get_scheme(name: str) -> VersionScheme | None:
    try:
        from osak import versions

        factory = getattr(versions, "get_scheme", None)
        if not callable(factory):
            return None
        scheme = factory(name)
    except (ImportError, KeyError, ValueError, TypeError):
        return None
    if scheme is None:
        return None
    return cast(VersionScheme, scheme)


def _safe_in_range(scheme: VersionScheme, value: str, bounds: VersionRange) -> bool | None:
    try:
        return scheme.in_range(value, bounds)
    except (AttributeError, AssertionError, IndexError, RuntimeError, TypeError, ValueError):
        return None


def _safe_normalize(scheme: VersionScheme, value: str) -> str | None:
    try:
        return scheme.normalize(value)
    except (AttributeError, AssertionError, IndexError, RuntimeError, TypeError, ValueError):
        return None


def _safe_parse(scheme: VersionScheme, value: str) -> ParsedVersion | None:
    try:
        return scheme.parse(value)
    except (AttributeError, AssertionError, IndexError, RuntimeError, TypeError, ValueError):
        return None


def _safe_compare(scheme: VersionScheme, left: str, right: str) -> int | None:
    try:
        return scheme.compare(left, right)
    except (AttributeError, AssertionError, IndexError, RuntimeError, TypeError, ValueError):
        return None


def _extract_normalized_version(scheme: VersionScheme, value: str) -> str | None:
    direct = _safe_normalize(scheme, value.strip())
    if direct is not None:
        return direct
    for match in _VERSION_TOKEN.finditer(value):
        normalized = _safe_normalize(scheme, match.group(0))
        if normalized is not None:
            return normalized
    return None


def _condition_status(condition: Condition, features: Sequence[str] | None) -> ConditionResult:
    if not condition.reviewed and condition.method == "llm_extracted":
        return ConditionResult(feature=condition.feature, status="unknown")
    if not condition.required:
        return ConditionResult(feature=condition.feature, status="satisfied")
    if features is None:
        return ConditionResult(feature=condition.feature, status="unknown")
    feature_key = _compact_key(condition.feature)
    feature_keys = {_compact_key(feature) for feature in features}
    status = "satisfied" if feature_key in feature_keys else "unsatisfied"
    if status == "unsatisfied" and condition.method == "parsed":
        # Parsed configuration evidence is scoped and may not describe the
        # caller's complete configuration. Missing a parsed feature therefore
        # preserves unknown instead of clearing an advisory finding.
        status = "unknown"
    return ConditionResult(
        feature=condition.feature,
        status=cast(Literal["satisfied", "unsatisfied"], status),
    )


def _evaluate_range(
    scheme: VersionScheme | None,
    asset: Asset,
    affected_range: AffectedRange,
) -> _RangeResult:
    if scheme is None:
        return _RangeResult(
            "unknown",
            ("version scheme is unavailable",),
            (),
            False,
        )
    in_range = _safe_in_range(scheme, asset.version, affected_range.versions)
    if in_range is None:
        return _RangeResult(
            "unknown",
            (
                ("vendor data has no parseable range for this version",)
                if _safe_parse(scheme, asset.version) is not None
                else (f"version '{asset.version}' could not be parsed by the product's version scheme",)
            ),
            (),
            False,
            "gap",
        )
    if not in_range:
        return _RangeResult(
            "no_match",
            ("version does not match the advisory range",),
            (),
            False,
        )

    conditions = tuple(_condition_status(condition, asset.features) for condition in affected_range.conditions)
    condition_reasons = tuple(
        f"condition '{condition.feature}' is {condition.status}" for condition in conditions
    )
    unknown_features = [condition.feature for condition in conditions if condition.status == "unknown"]
    if unknown_features:
        return _RangeResult(
            "unknown",
            tuple(f"supply feature '{feature}' in assets[].features" for feature in unknown_features),
            conditions,
            True,
            "condition",
        )
    if any(condition.status == "unsatisfied" for condition in conditions):
        return _RangeResult(
            "not_affected",
            (*condition_reasons, "an advisory prerequisite is not satisfied"),
            conditions,
            True,
        )
    if affected_range.status == "affected":
        return _RangeResult(
            "affected",
            (*condition_reasons, "version is within an affected advisory range"),
            conditions,
            True,
        )
    if affected_range.status in {"fixed", "not_affected"}:
        return _RangeResult(
            "not_affected",
            (*condition_reasons, f"advisory range is marked {affected_range.status}"),
            conditions,
            True,
        )
    return _RangeResult(
        "unknown",
        (*condition_reasons, "advisory applicability is under investigation"),
        conditions,
        True,
        "other",
    )


def _hardware_range_applies(dataset: Dataset, asset: Asset, affected_range: AffectedRange) -> bool | None:
    if not affected_range.hardware_models:
        return True
    if asset.model is None:
        return None
    matching_models = [
        model
        for model in dataset.models
        if _matches_label(asset.model, (model.id, model.family, *model.aliases))
    ]
    if len(matching_models) > 1:
        return None
    model_key = _compact_key(asset.model)
    for hardware_model in affected_range.hardware_models:
        if model_key == _compact_key(hardware_model):
            return True
        for model in dataset.models:
            if model.id == hardware_model and model_key in {
                _compact_key(model.id),
                _compact_key(model.family),
                *(_compact_key(alias) for alias in model.aliases),
            }:
                return True
    return False


def _advisory_enrichments(dataset: Dataset, advisory: Advisory) -> list[Enrichment]:
    by_cve = {enrichment.cve_id.casefold(): enrichment for enrichment in dataset.enrichments}
    return [by_cve[cve.casefold()] for cve in advisory.cves if cve.casefold() in by_cve]


_CVSS_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def _effective_severity(severity: str, cvss: float | None) -> Severity:
    if severity != "unknown" or cvss is None:
        return cast(Severity, severity)
    for floor, name in _CVSS_BANDS:
        if cvss >= floor:
            return cast(Severity, name)
    return "unknown"


def _priority(
    advisory: Advisory,
    enrichments: Sequence[Enrichment],
    blocked_fields: set[str] | None = None,
) -> Priority:
    blocked = blocked_fields or set()
    kev_set = [e for e in enrichments if e.kev is not None and "kev" not in blocked]
    epss_set = [e for e in enrichments if e.epss is not None and "epss" not in blocked]
    cvss_values = [
        enrichment.cvss
        for enrichment in enrichments
        if enrichment.cvss is not None and "cvss" not in blocked
    ]
    kev_dates = [e.kev_date for e in kev_set if e.kev and e.kev_date is not None]
    ransomware = [e.ransomware for e in kev_set if e.ransomware is not None]
    percentiles = [e.percentile for e in epss_set if e.percentile is not None]
    cvss = advisory.cvss if advisory.cvss is not None else max(cvss_values) if cvss_values else None
    return Priority(
        kev=any(e.kev for e in kev_set) if kev_set else None,
        kev_date_added=min(kev_dates) if kev_dates else None,
        ransomware=any(value.casefold() == "known" for value in ransomware) if ransomware else None,
        epss=max(e.epss for e in epss_set if e.epss is not None) if epss_set else None,
        epss_percentile=max(percentiles) if percentiles else None,
        cvss=cvss,
        severity=_effective_severity(advisory.severity, cvss),
    )


@dataclass(frozen=True)
class _Context:
    summary: str | None
    impact: str | None
    threat: Threat
    provenance: tuple[Provenance, ...]


def _context(
    advisory: Advisory,
    enrichments: Sequence[Enrichment],
    blocked_fields: set[str],
    cve_records: Mapping[str, Advisory],
    impact_records: Mapping[str, Sequence[Advisory]] = {},
) -> _Context:
    """Assemble publisher-stated threat context.

    The advisory's own vendor facts win. For a single-CVE advisory, the CNA's CVE record
    fills gaps, then NVD enrichment. Summaries exist only from CVE List V5 CNA descriptions and CISA KEV; multi-CVE advisories never borrow another record's text.
    """
    fallbacks: list[Advisory] = []
    if len(advisory.cves) == 1:
        record = cve_records.get(advisory.cves[0].casefold())
        if record is not None and record is not advisory:
            fallbacks.append(record)
    used: list[Provenance] = []

    def first(attr: str) -> object:
        for record in (advisory, *fallbacks):
            value = getattr(record, attr)
            if value:
                if record is not advisory:
                    used.extend(record.provenance)
                return value
        return None

    summary = cast(str | None, first("summary"))
    if summary is None:
        summary = next(
            (e.kev_short_description for e in enrichments if e.kev and e.kev_short_description and "kev" not in blocked_fields),
            None,
        )
    impact = cast(str | None, first("impact"))
    if impact is None and len(advisory.cves) == 1:
        # A CVE record borrows the impact label of a vendor advisory that lists the same CVE.
        for record in impact_records.get(advisory.cves[0].casefold(), ()):
            if record is not advisory and record.impact:
                impact = record.impact
                used.extend(record.provenance)
                break
    vector = cast(str | None, first("cvss_vector"))
    cwes = cast(list[str] | None, first("cwes")) or []
    if "cvss" not in blocked_fields:
        vector = vector or next((e.cvss_vector for e in enrichments if e.cvss_vector), None)
        cwes = cwes or next((e.cwes for e in enrichments if e.cwes), [])
    kev = [e for e in enrichments if e.kev and "kev" not in blocked_fields]
    sources = [p.source for e in kev for p in e.provenance if p.field.casefold().startswith("kev")]
    if advisory.exploited_in_wild:
        sources.extend(p.source for p in advisory.provenance if p.field == "exploited_in_wild")
    ransomware = [e.ransomware for e in enrichments if e.kev is not None and e.ransomware is not None and "kev" not in blocked_fields]
    due = [e.kev_due_date for e in kev if e.kev_due_date is not None]
    threat = Threat.model_validate(
        {
            **parse_vector(vector),
            "cvss_vector": vector,
            # Ids only: source CWE names are inconsistent (some carry impact labels).
            "cwes": list(dict.fromkeys(cwe.split(":", 1)[0].strip() for cwe in cwes)),
            "exploited_in_wild": True if kev or advisory.exploited_in_wild else None,
            "exploitation_sources": list(dict.fromkeys(sources)),
            "ransomware": any(value.casefold() == "known" for value in ransomware) if ransomware else None,
            "kev_required_action": next((e.kev_required_action for e in kev if e.kev_required_action), None),
            "kev_due_date": min(due) if due else None,
            "attack_outcome": _attack_outcome(summary)
            or _attack_outcome(next((e.kev_short_description for e in kev if e.kev_short_description), None)),
        }
    )
    return _Context(summary, impact, threat, tuple(used))


_OUTCOME = re.compile(
    r"\b((?:may|might|could|can|would)\s+(?:potentially\s+)?allows?\b.+?|allows?\s+(?:an?\s+)?(?:remote|local|unauthenticated|authenticated|attacker|privileged).+?)(?:\.(?:\s|$)|$)",
    re.IGNORECASE | re.DOTALL,
)


def _attack_outcome(text: str | None) -> str | None:
    """Return the outcome clause of a vulnerability description, if it states one."""

    if not text:
        return None
    matched = _OUTCOME.search(" ".join(text.split()))
    if not matched:
        return None
    clause = matched.group(1).rstrip(" .…")
    if len(clause) > 400:
        clause = clause[:400].rsplit(" ", 1)[0] + "…"
    return clause[0].upper() + clause[1:]


def _provenance(*groups: Iterable[Provenance]) -> list[Provenance]:
    result: list[Provenance] = []
    seen: set[tuple[str, str, str, str, str, str]] = set()
    for group in groups:
        for item in group:
            marker = (
                item.source,
                item.fetched_at.isoformat(),
                item.url,
                item.license,
                item.field,
                item.confidence,
            )
            if marker not in seen:
                seen.add(marker)
                result.append(item)
    return result


def _eol_records(dataset: Dataset, identity: _Identity, asset: Asset) -> list[EoLRecord]:
    records: list[EoLRecord] = []
    for record in dataset.eol:
        if record.product_id != identity.product.id:
            continue
        if record.model is not None and (
            asset.model is None or not _matches_label(asset.model, (record.model,))
        ):
            continue
        if record.version is not None and not eol_version_matches(
            identity.product.scheme, record.version, asset.version
        ):
            continue
        records.append(record)
    return records


def eol_version_matches(
    scheme_name: str,
    record_version: str | None,
    requested_version: str | None,
) -> bool:
    """Match exact lifecycle versions or a scheme-defined release train.

    Lifecycle feeds such as endoflife.date publish FortiOS records by cycle
    (for example ``7.2``), while callers provide a concrete release
    (``7.2.5``).  A scheme's ``normalize_train`` method is the shared source
    of truth for that relationship; unsupported/unparseable values remain
    unmatched rather than producing a false lifecycle result.
    """

    if record_version is None or requested_version is None:
        return True
    if record_version.strip().casefold() == requested_version.strip().casefold():
        return True
    scheme = _get_scheme(scheme_name)
    if scheme is None:
        return False
    parser = getattr(scheme, "parse", None)
    train_normalizer = getattr(scheme, "normalize_train", None)
    if parser is None or train_normalizer is None:
        return False
    parsed = parser(requested_version)
    record_train = train_normalizer(record_version)
    return parsed is not None and record_train is not None and parsed.train == record_train


_SOURCE_UNAVAILABLE_STATES = {
    "stale",
    "unavailable",
    "never_synced",
    "unknown",
    "failed",
    "running",
    "idle",
}


@dataclass(frozen=True)
class _SourceImpact:
    advisory: tuple[SourceAvailability, ...]
    enrichment: tuple[SourceAvailability, ...]
    eol: tuple[SourceAvailability, ...]


@dataclass(frozen=True)
class _ScopeClosure:
    reason: str
    provenance: tuple[Provenance, ...]


def _source_statuses(dataset: Dataset) -> list[SourceAvailability]:
    statuses = {status.source_id: status for status in dataset.source_statuses}
    for source_id in dataset.unavailable_sources:
        statuses.setdefault(
            source_id,
            SourceAvailability(source_id=source_id, state="unknown"),
        )
    return list(statuses.values())


def _source_is_relevant(status: SourceAvailability, vendor_id: str) -> bool:
    if status.operator_excluded or status.state in {"disabled", "unapproved"}:
        return False
    if status.state not in _SOURCE_UNAVAILABLE_STATES:
        return False
    if not status.vendor_scope or "*" in status.vendor_scope:
        return True
    scope = {_compact_key(vendor) for vendor in status.vendor_scope}
    return _compact_key(vendor_id) in scope


def _source_impact(dataset: Dataset, vendor_id: str) -> _SourceImpact:
    advisory: list[SourceAvailability] = []
    enrichment: list[SourceAvailability] = []
    eol: list[SourceAvailability] = []
    for status in _source_statuses(dataset):
        if not _source_is_relevant(status, vendor_id):
            continue
        if status.kind == "enrichment":
            enrichment.append(status)
        elif status.kind == "eol":
            eol.append(status)
        else:
            # A source with no known kind is legacy metadata.  Treat it as
            # applicability coverage so an unknown failure cannot clear a
            # device through an inferred not-affected result.
            advisory.append(status)
    return _SourceImpact(tuple(advisory), tuple(enrichment), tuple(eol))


def _source_reason(prefix: str, statuses: Sequence[SourceAvailability]) -> tuple[str, ...]:
    return tuple(f"{prefix} unavailable: {status.source_id}" for status in statuses)


def _blocked_enrichment_fields(
    enrichments: Sequence[Enrichment],
    statuses: Sequence[SourceAvailability],
) -> set[str]:
    blocked: set[str] = set()
    for enrichment in enrichments:
        if not statuses:
            continue
        if not enrichment.provenance:
            blocked.update({"kev", "epss", "cvss"})
            continue
        for provenance in enrichment.provenance:
            matching = [status for status in statuses if status.source_id == provenance.source]
            for status in matching:
                field = provenance.field.casefold()
                if field == "*":
                    blocked.update({"kev", "epss", "cvss"})
                if field.startswith("kev"):
                    blocked.add("kev")
                if field.startswith("epss"):
                    blocked.add("epss")
                if field.startswith("cvss") or "cpes" in field:
                    blocked.add("cvss")
    return blocked


def _fixed_scope_closure(
    advisory: Advisory,
    identity: _Identity,
    asset: Asset,
    scheme: VersionScheme,
    models: Sequence[str],
    scope_provenance: Sequence[Provenance],
    range_results: Sequence[_RangeResult],
    source_impact: _SourceImpact,
    reason: str,
) -> _ScopeClosure | None:
    """Require exact fixed evidence for every model in a closed universe."""

    if asset.model is not None or source_impact.advisory or not scope_provenance:
        return None
    if any(result.verdict in {"affected", "not_affected"} for result in range_results):
        return None
    if any(
        result.verdict == "unknown"
        and not any("hardware scope" in item for item in result.reasons)
        for result in range_results
    ):
        return None
    caller = _safe_parse(scheme, asset.version)
    if caller is None:
        return None
    normalized_models = [_compact_key(model) for model in models]
    if (
        not normalized_models
        or len(normalized_models) != len(set(normalized_models))
        or any(model in {"", "*", "unknown", "other"} for model in normalized_models)
    ):
        return None
    fixes_by_model: dict[str, set[str]] = {model: set() for model in normalized_models}
    fix_provenance: list[Provenance] = list(scope_provenance)
    for affected_range in advisory.ranges:
        if affected_range.product_id != identity.product.id:
            continue
        applicability = _safe_in_range(scheme, asset.version, affected_range.versions)
        if applicability is False:
            continue
        range_models = {_compact_key(model) for model in affected_range.hardware_models}
        query_aliases = {
            _compact_key(alias)
            for provenance in affected_range.provenance
            for key, values in parse_qs(urlparse(provenance.url).query).items()
            if key.casefold() in {"platformalias", "platform_alias"}
            for alias in values
        }
        unknown_models = set(range_models) - set(normalized_models) - query_aliases
        if unknown_models:
            return None
        range_models &= set(normalized_models)
        if affected_range.status in {"affected", "under_investigation"}:
            return None
        if affected_range.status not in {"fixed", "not_affected"}:
            continue
        if affected_range.conditions:
            return None
        if not affected_range.provenance or applicability is not True:
            continue
        fixed_values = list(affected_range.fixed_versions)
        if not fixed_values and affected_range.status == "fixed" and affected_range.versions.exact:
            fixed_values = [affected_range.versions.exact]
        parsed_fixes = [_safe_parse(scheme, fix) for fix in fixed_values]
        if not parsed_fixes or any(parsed is None for parsed in parsed_fixes):
            return None
        normalized_fixes = {parsed.normalized for parsed in parsed_fixes if parsed is not None}
        if normalized_fixes != {caller.normalized}:
            return None
        fix_provenance.extend(affected_range.provenance)
        for model in range_models:
            fixes_by_model[model].update(normalized_fixes)
    if any(fixes != {caller.normalized} for fixes in fixes_by_model.values()):
        return None
    return _ScopeClosure(reason=reason, provenance=tuple(fix_provenance))


def _closed_scope_not_affected(
    advisory: Advisory,
    identity: _Identity,
    asset: Asset,
    scheme: VersionScheme | None,
    range_results: Sequence[_RangeResult],
    source_impact: _SourceImpact,
) -> _ScopeClosure | None:
    """Use a producer-proven finite platform list and actual fixed ranges."""

    if asset.model is not None or scheme is None or source_impact.advisory:
        return None
    scopes = [
        scope
        for scope in advisory.closed_scopes
        if scope.vendor_id == identity.vendor_id and scope.product_id == identity.product.id
    ]
    if len(scopes) != 1:
        return None
    scope = scopes[0]
    if not scope.explicit or not scope.complete:
        return None
    return _fixed_scope_closure(
        advisory,
        identity,
        asset,
        scheme,
        scope.hardware_models,
        scope.provenance,
        range_results,
        source_impact,
        "closed platform scope proves the exact target applies to every listed model",
    )


def _supported_release_not_affected(
    identity: _Identity,
    asset: Asset,
    advisory: Advisory,
    scheme: VersionScheme | None,
    range_results: Sequence[_RangeResult],
    source_impact: _SourceImpact,
) -> _ScopeClosure | None:
    """Use an independently complete product release set conservatively."""

    if asset.model is not None or scheme is None or source_impact.advisory:
        return None
    if any(
        result.verdict in {"affected", "not_affected"}
        or (
            result.verdict == "unknown"
            and not any("hardware scope" in reason for reason in result.reasons)
        )
        for result in range_results
    ):
        return None
    caller = _safe_parse(scheme, asset.version)
    if caller is None:
        return None
    candidates: list[tuple[str, list[str]]] = []
    for release, models in identity.product.supported_platforms_by_release.items():
        parsed_release = _safe_parse(scheme, release)
        if parsed_release is not None and parsed_release.normalized == caller.normalized:
            candidates.append((parsed_release.normalized, models))
    if len(candidates) != 1:
        return None
    _, models = candidates[0]
    if (
        not models
        or len(models) != len(set(models))
        or any(model.casefold() in {"*", "unknown", "other"} for model in models)
    ):
        return None
    return _fixed_scope_closure(
        advisory,
        identity,
        asset,
        scheme,
        models,
        tuple(
            item
            for item in identity.product.provenance
            if item.field == "supported_platforms_by_release"
        ),
        range_results,
        source_impact,
        "complete product release platform set and unanimous exact fixes prove the target is safe",
    )


def _publisher_default(ranges: Sequence[AffectedRange]) -> Literal["affected", "not_affected"] | None:
    defaults = {item.default_status for item in ranges if item.default_status is not None}
    if len(defaults) != 1:
        return None
    default = next(iter(defaults))
    without_default = [item for item in ranges if item.default_status is None]
    if not without_default:
        return default

    # A CVE record can repeat the CNA's applicability in an ADP container.
    # Only an exact duplicate from the same record can use the CNA's default.
    excluded = {"default_status", "provenance"}
    explicit_evidence = {
        (item.model_dump_json(exclude=excluded), source.url, source.fetched_at)
        for item in ranges
        if item.default_status is not None
        for source in item.provenance
        if source.source == "cvelistv5"
    }
    for item in without_default:
        facts = item.model_dump_json(exclude=excluded)
        if not any(
            source.source == "cvelistv5"
            and (facts, source.url, source.fetched_at) in explicit_evidence
            for source in item.provenance
        ):
            return None
    return default


def _finding(
    dataset: Dataset,
    identity: _Identity,
    asset: Asset,
    advisory: Advisory,
    cve_records: Mapping[str, Advisory] | None = None,
    impact_records: Mapping[str, Sequence[Advisory]] | None = None,
) -> tuple[Finding, bool]:
    ranges = [item for item in advisory.ranges if item.product_id == identity.product.id]
    scheme = _get_scheme(identity.product.scheme)
    range_results: list[_RangeResult] = []
    applicable_ranges: list[AffectedRange] = []
    default_blocked = False
    for affected_range in ranges:
        # A model restriction on an unrelated release cannot make the
        # applicability of an otherwise explicit fix indeterminate.
        if scheme is not None and _safe_in_range(scheme, asset.version, affected_range.versions) is False:
            if affected_range.hardware_models:
                default_blocked = True
            range_results.append(_RangeResult("no_match", ("version is outside this range",), (), False))
            continue
        hardware_applies = _hardware_range_applies(dataset, asset, affected_range)
        if hardware_applies is None:
            range_results.append(
                _RangeResult(
                    "unknown",
                    ("supply model: advisory hardware scope cannot be resolved without an unambiguous model",),
                    (),
                    False,
                    "hardware",
                )
            )
            continue
        if not hardware_applies:
            if affected_range.default_status is not None:
                default_blocked = True
            range_results.append(
                _RangeResult(
                    "no_match",
                    ("hardware model does not match the advisory scope",),
                    (),
                    False,
                )
            )
            continue
        result = _evaluate_range(scheme, asset, affected_range)
        range_results.append(result)
        if result.matched:
            applicable_ranges.append(affected_range)

    enrichments = _advisory_enrichments(dataset, advisory)
    source_impact = _source_impact(dataset, identity.vendor_id)
    blocked_fields = _blocked_enrichment_fields(enrichments, source_impact.enrichment)
    eol = [] if source_impact.eol else _eol_records(dataset, identity, asset)
    advisory_reasons = _source_reason("relevant advisory source", source_impact.advisory)
    enrichment_reasons = _source_reason("relevant enrichment source", source_impact.enrichment)
    eol_reasons = _source_reason("lifecycle source", source_impact.eol)
    closure = _closed_scope_not_affected(
        advisory,
        identity,
        asset,
        scheme,
        range_results,
        source_impact,
    )
    if closure is None:
        closure = _supported_release_not_affected(
            identity,
            asset,
            advisory,
            scheme,
            range_results,
            source_impact,
        )
    verdict: Verdict
    default_applied = False
    if source_impact.advisory:
        verdict = "unknown"
    elif any(result.verdict == "affected" for result in range_results):
        verdict = "affected"
    elif closure is not None:
        verdict = "not_affected"
    elif any(result.verdict == "unknown" for result in range_results):
        verdict = "unknown"
    elif (
        ranges
        and not default_blocked
        and identity.product.scheme != "cisco_literal"
        and all(result.verdict == "no_match" for result in range_results)
    ):
        default = _publisher_default(ranges)
        verdict = default or "unknown"
        default_applied = default is not None
    elif any(result.verdict == "not_affected" for result in range_results):
        verdict = "not_affected"
    else:
        verdict = "unknown"

    # Only the evidence that decided the verdict is reported.
    reasons: list[str] = []
    if closure is not None and verdict == "not_affected":
        reasons.append(closure.reason)
    if default_applied:
        reasons.append("publisher default status applies outside explicit ranges")
    if verdict in {"affected", "not_affected"}:
        for result in range_results:
            if result.verdict == verdict:
                reasons.extend(result.reasons)
    else:
        if not ranges:
            reasons.append("no applicability evidence for the resolved product")
        unknown_results = [result for result in range_results if result.verdict == "unknown"]
        for result in unknown_results:
            reasons.extend(result.reasons)
        if ranges and not unknown_results and not default_applied:
            reasons.append(
                "version is outside every published range and the vendor published no default status"
            )
    reasons.extend(advisory_reasons)
    reasons.extend(enrichment_reasons)
    reasons.extend(eol_reasons)
    conditions: list[ConditionResult] = []
    seen_conditions: set[tuple[str, str]] = set()
    for result in range_results:
        for condition in result.conditions:
            marker = (condition.feature, condition.status)
            if marker not in seen_conditions:
                seen_conditions.add(marker)
                conditions.append(condition)

    fixed_versions: list[str] = []
    scheme = _get_scheme(identity.product.scheme)
    source_version = _safe_parse(scheme, asset.version) if scheme is not None else None
    candidate_versions: list[str] = []
    for affected_range in applicable_ranges:
        for version in affected_range.fixed_versions:
            if version not in candidate_versions:
                candidate_versions.append(version)
    if applicable_ranges and advisory.remediation is not None:
        for version in advisory.remediation.targets:
            if version not in candidate_versions:
                candidate_versions.append(version)
    if source_version is not None and scheme is not None:
        for candidate in candidate_versions:
            target_version = _safe_parse(scheme, candidate)
            if target_version is None or target_version.train != source_version.train:
                continue
            comparison = _safe_compare(scheme, asset.version, candidate)
            if comparison is not None and comparison < 0 and target_version.normalized not in fixed_versions:
                fixed_versions.append(target_version.normalized)
        def _order(left: str, right: str) -> int:
            return _safe_compare(scheme, left, right) or 0

        fixed_versions.sort(key=cmp_to_key(_order))

    priority = _priority(advisory, enrichments, blocked_fields)
    context = _context(advisory, enrichments, blocked_fields, cve_records or {}, impact_records or {})
    # A data gap needs a parseable caller version; otherwise the caller's input is the cause.
    data_gap = verdict == "unknown" and source_version is not None and not source_impact.advisory and (
        not ranges
        or (
            any(result.cause == "gap" for result in range_results)
            and all(result.cause == "gap" for result in range_results if result.verdict == "unknown")
        )
    )
    confidence = "high" if verdict in {"affected", "not_affected"} else "low"
    remediation = advisory.remediation
    return Finding(
        advisory_id=advisory.id,
        title=advisory.title,
        summary=context.summary,
        impact=context.impact,
        threat=context.threat,
        cves=list(advisory.cves),
        url=_primary_url(dataset, advisory),
        published=advisory.published,
        updated=advisory.updated,
        verdict=verdict,
        confidence=cast(Literal["high", "medium", "low"], confidence),
        reasons=list(dict.fromkeys(reasons)),
        conditions=conditions,
        fixed_versions=fixed_versions,
        recommended_target=fixed_versions[0] if fixed_versions else None,
        workaround=remediation.workaround if remediation is not None else None,
        priority=priority,
        eol=eol,
        provenance=_provenance(
            advisory.provenance,
            closure.provenance if closure is not None else (),
            *(affected_range.provenance for affected_range in ranges),
            *(enrichment.provenance for enrichment in enrichments),
            context.provenance,
            *(record.provenance for record in eol),
        ),
    ), data_gap


_AGGREGATOR_HOSTS = ("nvd.nist.gov", "cve.org", "mitre.org", "cisa.gov", "first.org", "github.com", "osv.dev")


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").casefold()


def _primary_url(dataset: Dataset, advisory: Advisory) -> str | None:
    """Prefer the vendor's PSIRT page over feeds and aggregators."""

    psirt_hosts = {
        _host(url)
        for vendor in dataset.vendors
        if vendor.id == advisory.vendor_id
        for url in vendor.psirt_urls
    }

    def rank(url: str) -> int:
        host = _host(url)
        if host in psirt_hosts:
            return 0
        return 2 if any(host == h or host.endswith("." + h) for h in _AGGREGATOR_HOSTS) else 1

    urls = [url for url in advisory.urls if url.startswith(("http://", "https://"))]
    if urls:
        return min(urls, key=rank)
    return advisory.remediation.url if advisory.remediation is not None else None


def _coerce_dataset(dataset: DatasetSource) -> Dataset:
    if isinstance(dataset, Dataset):
        return dataset
    return load_dataset_jsonl(dataset)


def _compact_provenance(items: Sequence[Provenance]) -> list[Provenance]:
    seen: set[tuple[str, str]] = set()
    result: list[Provenance] = []
    for item in items:
        marker = (item.source, item.url)
        if marker not in seen:
            seen.add(marker)
            result.append(item)
    return result


def _sort_key(finding: Finding) -> tuple[object, ...]:
    rank = {"affected": 0, "unknown": 1, "not_affected": 2}[finding.verdict]
    priority = finding.priority
    return (
        rank,
        finding.threat.exploited_in_wild is not True,
        -_SEVERITY_ORDER[priority.severity],
        -(priority.cvss or 0.0),
        -(priority.epss or 0.0),
        finding.advisory_id,
    )


def _upgrade_target(scheme: VersionScheme | None, affected: Sequence[Finding]) -> str | None:
    if scheme is None or not affected:
        return None
    best: str | None = None
    for finding in affected:
        target = finding.recommended_target
        if target is None:
            continue
        if best is None or (_safe_compare(scheme, best, target) or 0) < 0:
            best = target
    return best


def _evaluate_asset(
    loaded: Dataset, identity: _Identity, asset: Asset, filters: MatchFilters
) -> tuple[list[Finding], Summary, str | None]:
    scheme = _get_scheme(identity.product.scheme)
    evaluated: list[tuple[Finding, bool]] = []
    cve_records = {
        item.id.casefold(): item
        for item in loaded.advisories
        if item.vendor_id == identity.vendor_id and item.id.upper().startswith("CVE-")
    }
    impact_records: dict[str, list[Advisory]] = {}
    for item in loaded.advisories:
        if item.vendor_id == identity.vendor_id and item.impact:
            for cve in item.cves:
                impact_records.setdefault(cve.casefold(), []).append(item)
    for advisory in loaded.advisories:
        if advisory.vendor_id == identity.vendor_id:
            evaluated.append(_finding(loaded, identity, asset, advisory, cve_records, impact_records))
    counts = {"affected": 0, "unknown": 0, "not_affected": 0}
    findings: list[Finding] = []
    for finding, data_gap in evaluated:
        counts[finding.verdict] += 1
        priority = finding.priority
        if finding.verdict not in filters.verdicts:
            continue
        if filters.kev_only and priority.kev is not True:
            continue
        if filters.min_severity not in (None, "unknown") and (
            _SEVERITY_ORDER[priority.severity] < _SEVERITY_ORDER[filters.min_severity or "unknown"]
        ):
            continue
        if data_gap and not filters.include_data_gaps and priority.kev is not True:
            continue
        if filters.provenance == "compact":
            finding = finding.model_copy(update={"provenance": _compact_provenance(finding.provenance)})
        findings.append(finding)
    findings.sort(key=_sort_key)
    affected = [finding for finding in findings if finding.verdict == "affected"]
    cvss_values = [finding.priority.cvss for finding in affected if finding.priority.cvss is not None]
    summary = Summary(
        **counts,
        hidden=len(evaluated) - len(findings),
        kev_affected=sum(1 for finding in affected if finding.priority.kev is True),
        affected_without_fix=sum(1 for finding in affected if finding.recommended_target is None),
        highest_severity=max(
            (finding.priority.severity for finding in affected),
            key=_SEVERITY_ORDER.__getitem__,
            default="unknown",
        ),
        max_cvss=max(cvss_values) if cvss_values else None,
    )
    return findings, summary, _upgrade_target(scheme, affected)


def _unresolved_result(asset: Asset, reason: str) -> AssetResult:
    return AssetResult(asset_ref=asset.asset_ref, status="unresolved", reason=reason)


def match_assets(dataset: DatasetSource, request: MatchRequest) -> MatchResponse:
    """Correlate assets against a normalized dataset without external I/O."""

    loaded = _coerce_dataset(dataset)
    results: list[AssetResult] = []
    for asset in request.assets:
        identity, reason, warnings = _resolve_product(
            loaded,
            vendor=asset.vendor,
            product=asset.product,
            model=asset.model,
            os=asset.os,
        )
        if identity is None:
            results.append(_unresolved_result(asset, reason))
            continue
        scheme = _get_scheme(identity.product.scheme)
        if scheme is not None and _safe_parse(scheme, asset.version) is None:
            results.append(
                _unresolved_result(
                    asset,
                    f"version '{asset.version}' is not a valid {identity.product.os} version; "
                    "supply the running version as the device reports it",
                )
            )
            continue
        findings, summary, upgrade_target = _evaluate_asset(loaded, identity, asset, request.filters)
        results.append(
            AssetResult(
                asset_ref=asset.asset_ref,
                status="resolved",
                product_id=identity.product.id,
                warnings=warnings,
                upgrade_target=upgrade_target,
                summary=summary,
                findings=findings,
            )
        )
    return MatchResponse(results=results)


_BUILD = re.compile(r"[,;\s]*\(?\bbuild\s*\d+\)?", re.IGNORECASE)
_V_PREFIX = re.compile(r"(?<![A-Za-z0-9])[vV](?=\d)")


def _matched_labels(text: str, product: Product) -> set[str]:
    return {_key(label) for label in _product_labels(product) if _contains_label(text, [label])}


def _best_products(text: str, products: Sequence[Product]) -> list[Product]:
    """Matching products, dropping one that only matches a shorter phrase of another.

    "Cisco IOS XE Software" also contains the bare label "IOS"; the longer, more
    specific product wins unless both share a label, which stays ambiguous.
    """

    matched = {product.id: _matched_labels(text, product) for product in products}
    matched = {key: value for key, value in matched.items() if value}
    longest = {key: max(len(label.split()) for label in labels) for key, labels in matched.items()}
    own = {product.id: {_key(label) for label in _product_labels(product)} for product in products}
    return [
        product
        for product in products
        if product.id in matched
        and not any(
            longest[other] > longest[product.id] and not (matched[product.id] & own[other])
            for other in matched
        )
    ]


def _resolve_raw_string(dataset: Dataset, raw: str) -> Resolution:
    text = _V_PREFIX.sub("", _BUILD.sub("", raw))
    product_candidates = _best_products(text, dataset.products)
    if not product_candidates:
        hints = {
            hint
            for token in re.findall(r"[A-Za-z][A-Za-z0-9-]*\d[A-Za-z0-9-]*", text)
            if (hint := _model_hint(token)) is not None
        }
        product_candidates = [product for product in dataset.products if product.id in hints]
    if not product_candidates:
        return Resolution(status="unresolved", reason="no known product or hardware model found in the string")
    if len({product.id for product in product_candidates}) != 1:
        ids = ", ".join(sorted(product.id for product in product_candidates))
        return Resolution(status="unresolved", reason=f"ambiguous product: matches {ids}")
    product = product_candidates[0]
    vendor_matches = _vendor_ids(dataset, product.vendor_id)
    if len(vendor_matches) != 1:
        return Resolution(status="unresolved", reason=f"ambiguous vendor for product {product.id}")
    scheme = _get_scheme(product.scheme)
    if scheme is None:
        return Resolution(status="unresolved", reason=f"version scheme {product.scheme} is unavailable")
    version = _extract_normalized_version(scheme, text)
    if version is None:
        return Resolution(
            status="unresolved",
            reason=f"no {product.scheme} version found in the string for {product.id}",
        )
    return Resolution(status="resolved", vendor=product.vendor_id, product_id=product.id, version=version)


def resolve_inventory(dataset: DatasetSource, request: ResolveRequest) -> ResolveResponse:
    """Resolve raw inventory descriptions to canonical product and version IDs."""

    loaded = _coerce_dataset(dataset)
    return ResolveResponse(results=[_resolve_raw_string(loaded, raw) for raw in request.raw_strings])
