#!/usr/bin/env python3
"""Show how SigmaHQ detection rules cover Overlord's ATT&CK techniques.

Read-only. Parses src/overlord/pipeline.py as text (TAG_TO_ATTCK) and the Sigma rule
library cloned at ~/projects/sigma (refresh with `git -C ~/projects/sigma pull`).
Counts stable/test Linux and Zeek rules per technique (sub-techniques roll up to
their parent), and lists the log sources each needs, so you can see which ones
Falco (process/file/network events) or Zeek (network logs) could feed.

  uv run --python 3.12 --with pyyaml tools/sigma_coverage.py [--examples N] [--sigma PATH]
"""
from __future__ import annotations

import argparse
import ast
import re
from collections import Counter, defaultdict
from pathlib import Path

import yaml

SRC = Path(__file__).resolve().parents[1] / "src/overlord/pipeline.py"
SCOPES = ("rules/linux", "rules/network/zeek")
TECH = re.compile(r"^attack\.(t\d{4})(?:\.\d{3})?$", re.I)


def tag_to_attck() -> dict[str, str]:
    tree = ast.parse(SRC.read_text())
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else (
            node.targets[0] if isinstance(node, ast.Assign) else None)
        if isinstance(target, ast.Name) and target.id == "TAG_TO_ATTCK":
            return ast.literal_eval(node.value)
    raise SystemExit("TAG_TO_ATTCK not found")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigma", default=str(Path.home() / "projects/sigma"))
    ap.add_argument("--examples", type=int, default=3)
    args = ap.parse_args()
    root = Path(args.sigma)
    by_tech: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for scope in SCOPES:
        for f in sorted((root / scope).rglob("*.yml")):
            try:
                rule = yaml.safe_load(f.read_text())
            except yaml.YAMLError:
                continue
            if not isinstance(rule, dict) or rule.get("status") not in ("stable", "test"):
                continue
            ls = rule.get("logsource") or {}
            source = "/".join(str(ls[k]) for k in ("product", "category", "service") if ls.get(k))
            for tag in rule.get("tags") or []:
                m = TECH.match(str(tag))
                if m:
                    by_tech[m.group(1).upper()].append((rule.get("title", f.stem), source, rule.get("level", "?")))
    print(f"Sigma rules from {root} ({', '.join(SCOPES)}; status stable/test)\n")
    for tag, tid in tag_to_attck().items():
        rules = by_tech.get(tid, [])
        sources = Counter(s for _, s, _ in rules)
        print(f"{tag:22s} {tid}  {len(rules):3d} rules   sources: "
              + (", ".join(f"{s} ({n})" for s, n in sources.most_common(4)) or "-"))
        for title, source, level in rules[: args.examples]:
            print(f"{'':28s}- [{level}] {title}  <{source}>")
    print("\nFalco covers linux/process_creation, file_event, network_connection; Zeek covers zeek/* sources.")


if __name__ == "__main__":
    main()
