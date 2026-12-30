from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import NAMESPACE_URL, uuid5

from ..models import Fact, Provenance, Source
from ..handshakes import PROFILE_PATH, confidence_for
from .wazuh import encode_payload

PATH_TAGS: dict[str, str] = {
    "conn": "network_connection",
    "dns": "network_connection",
    "http": "network_connection",
    "ssl": "network_connection",
    "files": "file_access",
    "notice": "network_connection",
    "weird": "network_connection",
    "handshake_profile": "connection_flood",
}

# Notices that say something more specific than "network activity".
NOTICE_TAGS: dict[str, str] = {
    "SSH::Password_Guessing": "suspicious_login",
    "SSH::Login_By_Password_Guesser": "suspicious_login",
    "FTP::Bruteforcing": "suspicious_login",
    "SSH::Interesting_Hostname_Login": "authentication",
    "TeamCymruMalwareHashRegistry::Match": "file_access",
}
# Zeek reporting on its own capture, not on the network.
SENSOR_HEALTH_NOTICES = ("CaptureLoss::", "PacketFilter::")
# Both sit below the analyst's 0.7 floor: recorded, but never support for a response.
WEIRD_CONFIDENCE = 0.5
SENSOR_HEALTH_CONFIDENCE = 0.3


def _tag(path: str, raw: Mapping[str, Any]) -> str:
    if path == "notice":
        return NOTICE_TAGS.get(str(raw.get("note") or ""), PATH_TAGS["notice"])
    return PATH_TAGS.get(path, "network_connection")


def _timestamp(value: Any, default: datetime) -> datetime:
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return default


def _confidence(path: str, raw: Mapping[str, Any]) -> float:
    if path == PROFILE_PATH:
        findings = raw.get("findings")
        return confidence_for(list(findings) if isinstance(findings, list) else [], str(raw.get("shape")))
    if path == "notice":
        health = str(raw.get("note") or "").startswith(SENSOR_HEALTH_NOTICES)
        return SENSOR_HEALTH_CONFIDENCE if health else 0.8
    return WEIRD_CONFIDENCE if path == "weird" else 0.6


class ZeekAdapter:
    def normalize(self, raw: Mapping[str, Any], now: datetime) -> Fact:
        path = str(raw.get("_path") or "conn")
        uid = str(raw.get("uid") or "")
        origin = str(raw.get("id.orig_h") or raw.get("src") or raw.get("host") or "zeek")
        identity = uid or f"{raw.get('ts', '')}:{origin}:{raw.get('id.resp_h', '')}"
        # One connection can raise several different notices; each is its own fact.
        kind = raw.get({"notice": "note", "weird": "name"}.get(path, ""))
        if kind:
            identity = f"{identity}:{kind}"
        return Fact(
            fact_id=uuid5(NAMESPACE_URL, f"zeek:{path}:{identity}"),
            source=Source.ZEEK,
            timestamp=_timestamp(raw.get("ts"), now),
            raw_payload=encode_payload(raw),
            normalized_tags=[_tag(path, raw)],
            confidence=_confidence(path, raw),
            provenance=Provenance(
                collector_id=str(raw.get("sensor") or "zeek"),
                host_id=origin,
                sensor_uid=str(raw.get("uid") or "zeek"),
            ),
            created_by="zeek-s1-ingest",
        )
