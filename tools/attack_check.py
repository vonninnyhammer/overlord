#!/usr/bin/env python3
"""Check Overlord's tag -> ATT&CK mappings against MITRE's official ATT&CK dataset.

Read-only: parses src/overlord/pipeline.py as text (no Overlord import), downloads the
Enterprise ATT&CK STIX bundle once into ~/.cache/overlord-attack/, and reports for each tag:
technique name, tactics, revoked/deprecated status, and whether Overlord's hypothesis
for that tag matches one of the technique's tactics.

Run without touching Overlord's venv:
  uv run --python 3.12 --with mitreattack-python tools/attack_check.py [--refresh]
"""
from __future__ import annotations

import ast
import sys
import urllib.request
from pathlib import Path

from mitreattack.stix20 import MitreAttackData

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")
CACHE = Path.home() / ".cache/overlord-attack/enterprise-attack.json"
SRC = Path(__file__).resolve().parents[1] / "src/overlord/pipeline.py"


def literal_dict(tree: ast.Module, name: str) -> dict[str, str]:
    """Return a module-level dict assignment as {key: value-source-text}."""
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else (
            node.targets[0] if isinstance(node, ast.Assign) else None)
        if isinstance(target, ast.Name) and target.id == name and isinstance(node.value, ast.Dict):
            return {ast.literal_eval(k): ast.unparse(v) for k, v in zip(node.value.keys, node.value.values)}
    raise SystemExit(f"{name} not found in {SRC}")


def main() -> int:
    if "--refresh" in sys.argv or not CACHE.exists():
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        print(f"downloading {STIX_URL}", file=sys.stderr)
        urllib.request.urlretrieve(STIX_URL, CACHE)
    attack = MitreAttackData(str(CACHE))
    tree = ast.parse(SRC.read_text())
    tag_tech = {k: ast.literal_eval(v) for k, v in literal_dict(tree, "TAG_TO_ATTCK").items()}
    tag_hyp = literal_dict(tree, "TAG_HYPOTHESIS")

    problems = 0
    print(f"{'tag':22s} {'technique':10s} {'name':42s} tactics  |  overlord hypothesis")
    for tag, tid in tag_tech.items():
        obj = attack.get_object_by_attack_id(tid, "attack-pattern")
        hyp = tag_hyp.get(tag, "-").replace("Hypothesis.", "").lower().replace("_", "-")
        if obj is None:
            problems += 1
            print(f"{tag:22s} {tid:10s} !! NOT FOUND in ATT&CK")
            continue
        tactics = [p.phase_name for p in obj.get("kill_chain_phases", []) if p.kill_chain_name == "mitre-attack"]
        flags = []
        if obj.get("revoked"):
            flags.append("REVOKED")
        if obj.get("x_mitre_deprecated"):
            flags.append("DEPRECATED")
        if hyp != "-" and hyp not in tactics:
            flags.append(f"hypothesis '{hyp}' not among tactics")
        problems += bool(flags)
        print(f"{tag:22s} {tid:10s} {obj['name'][:42]:42s} {','.join(tactics)}  |  {hyp}"
              + (f"   <-- {'; '.join(flags)}" if flags else ""))
    print(f"\n{problems} mapping(s) need review", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
