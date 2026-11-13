"""Handshake profiler: turns a window of Zeek ssl/conn records into flood findings.

A flood is thousands of near-identical connections. Ingested one by one they collapse
into a few facts, so the flood itself disappears. The profiler looks at the whole window
instead and asks how it differs from normal:

- rate:        handshakes per second against the learned baseline
- incomplete:  share of TLS handshakes that never finished (handshake exhaustion)
- resumption:  share of resumed sessions. Real clients resume a lot; floods force full,
               expensive handshakes, so a collapse in resumption is a strong signal
- half-open:   share of TCP connections left at SYN (conn_state S0) or refused (REJ)
- shape:       one source, a few, or many (distributed)

A batch is cut into fixed time slices (60 s by default). Each slice emits at most one
summary record per targeted responder, listing every finding together: findings from one
slice are not independent evidence, so they are never split into separate facts. A flood
that lasts three minutes gives three facts, one per minute.

The baseline learns only from windows with no finding, so an attack cannot teach the
profiler that the attack is normal.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

log = logging.getLogger(__name__)

PROFILE_PATH = "handshake_profile"
PROFILED_PATHS = frozenset({"ssl", "conn"})
HALF_OPEN_STATES = frozenset({"S0", "REJ", "RSTOS0", "SH"})
TOP_SOURCES_REPORTED = 5


@dataclass
class Thresholds:
    window_seconds: float = 60.0  # a batch is cut into slices this long
    min_records: int = 50  # below this a slice is too small to say anything
    rate_multiplier: float = 5.0  # rate this many times baseline is a spike
    incomplete_share: float = 0.5  # absolute floor for unfinished TLS handshakes
    incomplete_over_baseline: float = 0.3  # and this far above the baseline share
    resumption_collapse: float = 0.25  # resumed share fell below this fraction of baseline
    resumption_min_baseline: float = 0.2  # only meaningful if resumption is normally common
    half_open_share: float = 0.5
    single_source_share: float = 0.5
    distributed_min_sources: int = 50
    distributed_max_top_share: float = 0.1
    baseline_alpha: float = 0.2  # weight of a new normal window in the moving average


@dataclass
class Baseline:
    windows: int = 0
    rate: float = 0.0
    incomplete_share: float = 0.0
    resumed_share: float = 0.0
    half_open_share: float = 0.0

    def update(self, metrics: Mapping[str, float], alpha: float) -> None:
        if self.windows == 0:
            self.rate = metrics["rate"]
            self.incomplete_share = metrics["incomplete_share"]
            self.resumed_share = metrics["resumed_share"]
            self.half_open_share = metrics["half_open_share"]
        else:
            for name in ("rate", "incomplete_share", "resumed_share", "half_open_share"):
                old = getattr(self, name)
                setattr(self, name, old + alpha * (metrics[name] - old))
        self.windows += 1


@dataclass
class ResponderProfile:
    responder: str
    window_start: float
    window_end: float
    metrics: dict[str, Any]
    findings: list[str] = field(default_factory=list)
    shape: str = "mixed"

    def to_record(self, sensor: str) -> dict[str, Any]:
        key = f"{self.responder}:{self.window_start:.3f}:{self.window_end:.3f}"
        uid = "hp-" + hashlib.sha256(key.encode()).hexdigest()[:16]
        return {
            "source": "zeek",
            "_path": PROFILE_PATH,
            "ts": self.window_end,
            "uid": uid,
            "id.resp_h": self.responder,
            "sensor": sensor,
            "findings": self.findings,
            "shape": self.shape,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "metrics": self.metrics,
        }


def _ts(record: Mapping[str, Any]) -> float | None:
    try:
        return float(record.get("ts"))
    except (TypeError, ValueError):
        return None


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"t", "true", "1", "yes"}
    return bool(value)


def is_profiled(record: Mapping[str, Any]) -> bool:
    return str(record.get("_path") or "") in PROFILED_PATHS


def _share(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


class HandshakeProfiler:
    def __init__(
        self,
        baseline_path: str | Path | None = None,
        thresholds: Thresholds | None = None,
        sensor: str = "handshake-profiler",
    ) -> None:
        self.thresholds = thresholds or Thresholds()
        self.baseline_path = Path(baseline_path) if baseline_path else None
        self.sensor = sensor
        self.baselines: dict[str, Baseline] = {}
        self._load()

    # --- persistence -------------------------------------------------------------

    def _load(self) -> None:
        if not self.baseline_path or not self.baseline_path.exists():
            return
        try:
            data = json.loads(self.baseline_path.read_text())
            self.baselines = {key: Baseline(**value) for key, value in data.items()}
        except (OSError, ValueError, TypeError) as exc:
            log.error("handshake baseline unreadable (%s); starting clean", type(exc).__name__)
            self.baselines = {}

    def _save(self) -> None:
        if not self.baseline_path:
            return
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.baseline_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({k: asdict(v) for k, v in self.baselines.items()}, indent=2))
        tmp.replace(self.baseline_path)

    # --- profiling ---------------------------------------------------------------

    def profile(self, records: Iterable[Mapping[str, Any]]) -> list[ResponderProfile]:
        """Profile one window. Returns a profile per responder with enough records,
        with or without findings. Updates the baseline from responders with none."""
        selected = [r for r in records if is_profiled(r)]
        stamps = [s for s in (_ts(r) for r in selected) if s is not None]
        origin = min(stamps) if stamps else 0.0
        width = self.thresholds.window_seconds
        groups: dict[tuple[str, int], list[Mapping[str, Any]]] = {}
        for record in selected:
            responder = str(record.get("id.resp_h") or "unknown")
            stamp = _ts(record)
            slot = int((stamp - origin) // width) if stamp is not None else 0
            groups.setdefault((responder, slot), []).append(record)

        profiles: list[ResponderProfile] = []
        changed = False
        for responder, slot in sorted(groups):
            group = groups[(responder, slot)]
            if len(group) < self.thresholds.min_records:
                continue
            profile = self._profile_responder(responder, group)
            profiles.append(profile)
            if not profile.findings:
                baseline = self.baselines.setdefault(responder, Baseline())
                baseline.update(profile.metrics, self.thresholds.baseline_alpha)
                changed = True
        if changed:
            self._save()
        return profiles

    def _profile_responder(
        self, responder: str, group: list[Mapping[str, Any]]
    ) -> ResponderProfile:
        t = self.thresholds
        stamps = [s for s in (_ts(r) for r in group) if s is not None]
        start, end = (min(stamps), max(stamps)) if stamps else (0.0, 0.0)
        duration = max(end - start, 1.0)

        ssl = [r for r in group if r.get("_path") == "ssl"]
        conn = [r for r in group if r.get("_path") == "conn"]
        incomplete = sum(1 for r in ssl if "established" in r and not _truthy(r["established"]))
        resumed = sum(1 for r in ssl if _truthy(r.get("resumed")))
        half_open = sum(1 for r in conn if str(r.get("conn_state") or "") in HALF_OPEN_STATES)

        sources = Counter(str(r.get("id.orig_h") or "unknown") for r in group)
        top_source, top_count = sources.most_common(1)[0]
        top_share = _share(top_count, len(group))
        fingerprints = Counter(str(r["ja3"]) for r in ssl if r.get("ja3"))
        versions = Counter(str(r["version"]) for r in ssl if r.get("version"))

        metrics: dict[str, Any] = {
            "records": len(group),
            "ssl_records": len(ssl),
            "conn_records": len(conn),
            "duration_s": round(duration, 3),
            "rate": round(len(group) / duration, 3),
            "incomplete_share": round(_share(incomplete, len(ssl)), 4),
            "resumed_share": round(_share(resumed, len(ssl)), 4),
            "half_open_share": round(_share(half_open, len(conn)), 4),
            "unique_sources": len(sources),
            "top_source_share": round(top_share, 4),
            "top_sources": [s for s, _ in sources.most_common(TOP_SOURCES_REPORTED)],
            "top_ja3_share": round(_share(fingerprints.most_common(1)[0][1], len(ssl)), 4)
            if fingerprints
            else None,
            "tls_versions": dict(versions.most_common(4)),
        }

        findings: list[str] = []
        baseline = self.baselines.get(responder)
        if baseline and baseline.windows:
            metrics["baseline_rate"] = round(baseline.rate, 3)
            metrics["baseline_resumed_share"] = round(baseline.resumed_share, 4)
            if baseline.rate > 0 and metrics["rate"] >= t.rate_multiplier * baseline.rate:
                findings.append("rate_spike")
            if (
                baseline.resumed_share >= t.resumption_min_baseline
                and ssl
                and metrics["resumed_share"] < t.resumption_collapse * baseline.resumed_share
            ):
                findings.append("resumption_collapse")
        else:
            metrics["baseline_rate"] = None

        incomplete_floor = t.incomplete_share
        if baseline and baseline.windows:
            incomplete_floor = max(
                incomplete_floor, baseline.incomplete_share + t.incomplete_over_baseline
            )
        if ssl and metrics["incomplete_share"] >= incomplete_floor:
            findings.append("incomplete_handshakes")
        if conn and metrics["half_open_share"] >= t.half_open_share:
            findings.append("half_open_connections")

        if top_share >= t.single_source_share:
            shape = "single_source"
        elif len(sources) >= t.distributed_min_sources and top_share < t.distributed_max_top_share:
            shape = "distributed"
        else:
            shape = "mixed"
        if shape == "single_source":
            metrics["top_source"] = top_source

        return ResponderProfile(responder, start, end, metrics, findings, shape)

    def summarise(self, records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Profile a window and return one summary record per responder with findings."""
        return [p.to_record(self.sensor) for p in self.profile(records) if p.findings]


def confidence_for(findings: list[str], shape: str) -> float:
    """More independent signals in one window raise confidence, capped below a human's."""
    score = 0.5 + 0.1 * len(set(findings))
    if shape in {"distributed", "single_source"}:
        score += 0.05
    return round(min(score, 0.85), 2)
