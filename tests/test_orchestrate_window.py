"""Fenêtre du rapport, comparaison avec la semaine passée et chiffres indisponibles."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import fsspec
import polars as pl
import pytest

from beesint_threat_report import orchestrate
from beesint_threat_report.extract.kev import filter_new_entries

END = datetime(2026, 12, 28, 6, tzinfo=UTC)
ALL_OK = dict.fromkeys(
    ["nvd", "kev", "feodo", "threatfox", "urlhaus", "openphish", "ransomware_live", "hibp"],
    "ok",
)


def _entry(days_ago: float, length_days: int = 7, status: str = "success", **extra) -> dict:
    end = END - timedelta(days=days_ago)
    return {
        "status": status,
        "period_start": (end - timedelta(days=length_days)).isoformat(),
        "period_end": end.isoformat(),
        "sources_status": ALL_OK,
        "counting_version": orchestrate.COUNTING_VERSION,
        **extra,
    }


def test_period_starts_where_the_last_report_stopped():
    index = [_entry(21), _entry(14), _entry(3), _entry(10, status="failed")]
    # celui d'il y a 3 jours est un run de test : il ne raccourcit pas la semaine
    assert orchestrate._resolve_period_start(index, END, 7) == END - timedelta(days=14)


def test_period_is_seven_days_on_first_run_and_never_over_35():
    assert orchestrate._resolve_period_start([], END, 7) == END - timedelta(days=7)
    assert orchestrate._resolve_period_start([_entry(70)], END, 7) == END - timedelta(days=35)


def test_previous_weekly_entry_ignores_other_ages():
    assert orchestrate._previous_weekly_entry([_entry(70), _entry(2)], END) is None
    week_ago = _entry(7.1)
    assert orchestrate._previous_weekly_entry([_entry(2), week_ago, _entry(14)], END) is week_ago


def test_trends_kept_between_two_comparable_weeks():
    assert orchestrate._untrusted_trends(ALL_OK, _entry(7), END - timedelta(days=7), END) == frozenset()


def test_trends_dropped_without_a_comparable_week():
    start = END - timedelta(days=7)
    assert orchestrate._untrusted_trends(ALL_OK, None, start, END) == frozenset(orchestrate._METRIC_SOURCES)
    source_down = {**ALL_OK, "threatfox": "failed"}
    assert {"threatfox", "c2"} == orchestrate._untrusted_trends(source_down, _entry(7), start, END)
    was_down = _entry(7, sources_status={**ALL_OK, "kev": "failed"})
    assert {"kev"} == orchestrate._untrusted_trends(ALL_OK, was_down, start, END)
    assert "cve" in orchestrate._untrusted_trends(ALL_OK, _entry(7, counting_version=1), start, END)
    assert "ransomware" in orchestrate._untrusted_trends(ALL_OK, _entry(7, length_days=21), start, END)


def test_unavailable_metric_only_when_every_source_is_missing():
    assert orchestrate._unavailable_metrics(ALL_OK) == []
    assert orchestrate._unavailable_metrics({**ALL_OK, "threatfox": "failed"}) == ["threatfox"]
    down = {**ALL_OK, "threatfox": "skipped:no_auth_key", "feodo": "failed"}
    assert orchestrate._unavailable_metrics(down) == ["c2", "threatfox"]


def test_s3_error_while_reading_the_index_is_not_an_empty_index(monkeypatch):
    """Prise pour un index absent, une panne S3 passagère faisait réécrire l'historique à vide."""

    class BrokenFs:
        def open(self, *_args, **_kwargs):
            raise PermissionError("503 Slow Down")

    monkeypatch.setattr(fsspec, "filesystem", lambda *_args, **_kwargs: BrokenFs())
    with pytest.raises(PermissionError):
        orchestrate._read_json("bucket", {"key": "x"}, "runs/index.json")


def test_kev_added_on_the_first_day_of_the_period_is_kept():
    """La CISA date au jour près : comparer à 6 h du matin perdait les ajouts du premier jour."""
    entry = SimpleNamespace(cve_id="CVE-2026-1", date_added=datetime(2026, 12, 21, tzinfo=UTC))
    assert filter_new_entries([entry], END - timedelta(days=7), END)


def test_column_empty_for_a_long_time_then_filled_does_not_break_the_source():
    """polars devinait les types sur 100 lignes : un vendeur renseigné plus loin perdait tout le NVD."""
    vendors = [None] * 150 + ["sixapart"]
    records = [SimpleNamespace(model_dump=lambda v=v: {"cve_id": "CVE-2026-1", "vendor": v}) for v in vendors]
    frame = orchestrate._records_to_frame(records, {"cve_id": pl.Utf8, "vendor": pl.Utf8})
    assert frame["vendor"].to_list() == vendors
