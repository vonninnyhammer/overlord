from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

from overlord.handshakes import Baseline, HandshakeProfiler, Thresholds
from overlord.pipeline import OverlordPipeline

SERVER = "10.0.0.5"
T0 = 1_794_600_000.0


def ssl(i, *, ts, src, established=True, resumed=True, ja3="normalclient"):
    return {
        "source": "zeek",
        "_path": "ssl",
        "ts": ts,
        "uid": f"C{i}",
        "id.orig_h": src,
        "id.resp_h": SERVER,
        "id.resp_p": 443,
        "version": "TLSv13",
        "established": established,
        "resumed": resumed,
        "ja3": ja3,
    }


def normal_window(start, n=60, seconds=59.0):
    """About one handshake a second from 20 clients, mostly resumed, all completed."""
    return [
        ssl(i, ts=start + i * seconds / n, src=f"192.168.1.{i % 20}", resumed=(i % 10) < 6)
        for i in range(n)
    ]


def tls_flood(start, n=3000, seconds=59.0):
    """Many sources, full handshakes only, most never finish: handshake exhaustion."""
    return [
        ssl(
            i,
            ts=start + i * seconds / n,
            src=f"203.0.{i // 250}.{i % 250}",
            established=(i % 5 == 0),
            resumed=False,
            ja3="botkit",
        )
        for i in range(n)
    ]


def internal_cascade(start, n=60, seconds=59.0):
    """Normal clients at a normal rate, but the server stops finishing handshakes."""
    return [
        ssl(
            i,
            ts=start + i * seconds / n,
            src=f"192.168.1.{i % 20}",
            established=(i % 4 == 0),
            resumed=(i % 10) < 6,
        )
        for i in range(n)
    ]


def syn_flood(start, n=500, seconds=10.0):
    return [
        {
            "source": "zeek",
            "_path": "conn",
            "ts": start + i * seconds / n,
            "uid": f"S{i}",
            "id.orig_h": "198.51.100.7",
            "id.resp_h": SERVER,
            "id.resp_p": 443,
            "conn_state": "S0",
        }
        for i in range(n)
    ]


def trained(path=None, windows=3):
    profiler = HandshakeProfiler(baseline_path=path)
    for w in range(windows):
        assert profiler.summarise(normal_window(T0 + w * 200)) == []
    return profiler


def test_normal_traffic_builds_a_baseline_and_reports_nothing():
    profiler = trained()
    baseline = profiler.baselines[SERVER]
    assert baseline.windows == 3
    assert 0.9 < baseline.rate < 1.1
    assert baseline.resumed_share == 0.6
    assert baseline.incomplete_share == 0.0


def test_tls_flood_after_baseline_reports_every_signal_in_one_summary():
    profiler = trained()
    summaries = profiler.summarise(tls_flood(T0 + 1000))
    assert len(summaries) == 1
    summary = summaries[0]
    assert set(summary["findings"]) == {
        "rate_spike",
        "incomplete_handshakes",
        "resumption_collapse",
    }
    assert summary["shape"] == "distributed"
    assert summary["metrics"]["top_ja3_share"] == 1.0
    assert summary["_path"] == "handshake_profile"


def test_internal_cascade_is_told_apart_from_an_attack():
    """The Microsoft question: same symptom (handshakes failing), different cause.
    No rate spike and no resumption collapse means the load did not change; the server did."""
    profiler = trained()
    summary = profiler.summarise(internal_cascade(T0 + 1000))[0]
    assert summary["findings"] == ["incomplete_handshakes"]
    assert summary["shape"] == "mixed"


def test_syn_flood_from_one_source():
    profiler = HandshakeProfiler()
    summary = profiler.summarise(syn_flood(T0))[0]
    assert "half_open_connections" in summary["findings"]
    assert summary["shape"] == "single_source"
    assert summary["metrics"]["top_source"] == "198.51.100.7"


def test_without_a_baseline_only_absolute_signals_fire():
    profiler = HandshakeProfiler()
    summary = profiler.summarise(tls_flood(T0))[0]
    assert summary["findings"] == ["incomplete_handshakes"]
    assert summary["metrics"]["baseline_rate"] is None


def test_an_attack_window_does_not_teach_the_baseline():
    profiler = trained()
    before = Baseline(**vars(profiler.baselines[SERVER]))
    profiler.summarise(tls_flood(T0 + 1000))
    assert vars(profiler.baselines[SERVER]) == vars(before)


def test_small_windows_are_ignored():
    profiler = HandshakeProfiler(thresholds=Thresholds(min_records=50))
    assert profiler.profile(tls_flood(T0, n=49)) == []
    assert profiler.baselines == {}


def test_baseline_survives_a_restart(tmp_path):
    path = tmp_path / "handshake_baseline.json"
    trained(path)
    reloaded = HandshakeProfiler(baseline_path=path)
    assert reloaded.baselines[SERVER].windows == 3


def test_corrupt_baseline_starts_clean(tmp_path):
    path = tmp_path / "handshake_baseline.json"
    path.write_text("{not json")
    assert HandshakeProfiler(baseline_path=path).baselines == {}


def test_summary_is_stable_for_the_same_window():
    a = trained().summarise(tls_flood(T0 + 1000))[0]
    b = trained().summarise(tls_flood(T0 + 1000))[0]
    assert a["uid"] == b["uid"]


# --- pipeline -----------------------------------------------------------------------


def pipeline(profiler):
    return OverlordPipeline(
        auto_sensors=True,
        handshake_profiler=profiler,
        clock=lambda: datetime.fromtimestamp(T0 + 2000, tz=timezone.utc),
    )


def test_pipeline_turns_a_flood_into_one_impact_fact():
    flood = tls_flood(T0 + 1000)
    result = pipeline(trained()).run_incident(flood, stop_after="S4")
    assert len(result.facts) == 1
    fact = next(iter(result.facts.values()))
    assert fact.normalized_tags == ["connection_flood"]
    assert fact.confidence == 0.85
    payload = json.loads(base64.b64decode(fact.raw_payload))
    assert "rate_spike" in payload["findings"]
    # One minute of flood is one fact; impact needs three, so it stops here.
    assert result.blocked_at == "S4"


def test_sustained_flood_gives_one_fact_per_minute_and_reaches_impact():
    flood = [*tls_flood(T0 + 1000), *tls_flood(T0 + 1060), *tls_flood(T0 + 1120)]
    result = pipeline(trained()).run_incident(flood, stop_after="S5")
    assert len(result.facts) == 3
    assert {c.hypothesis.value for c in result.conclusions.values()} == {"impact"}
    assert result.blocked_at is None


def test_flood_alone_cannot_pass_two_sensor_triangulation(monkeypatch):
    monkeypatch.setenv("OVERLORD_MIN_INDEPENDENT_SOURCES", "2")
    flood = [*tls_flood(T0 + 1000), *tls_flood(T0 + 1060), *tls_flood(T0 + 1120)]
    result = pipeline(trained()).run_incident(flood, stop_after="S5")
    assert result.blocked_at == "S5"


def test_pipeline_keeps_other_telemetry_alongside_the_summary():
    other = {"source": "falco", "rule": "Terminal shell in container", "time": "2026-11-13T08:00:00Z",
             "output": "shell spawned", "priority": "Warning"}
    result = pipeline(trained()).run_incident([*tls_flood(T0 + 1000), other], stop_after="S1")
    sources = sorted(f.source.value for f in result.facts.values())
    assert sources == ["falco", "zeek"]


def test_pipeline_passes_small_windows_through_unchanged():
    records = normal_window(T0, n=10)
    result = pipeline(HandshakeProfiler()).run_incident(records, stop_after="S1")
    assert len(result.facts) == 10


def test_pipeline_without_profiler_is_unchanged():
    result = pipeline(None).run_incident(tls_flood(T0, n=60), stop_after="S1")
    assert len(result.facts) == 60
