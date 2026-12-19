#!/usr/bin/env python3
"""Convert Volatility ThreadPoolObjects JSON output into an evidence graph."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Iterable, Mapping

from threadpool_inspector_v09.evidence_graph import graph_from_rows


def rows_in(value: object) -> Iterable[Mapping[str, object]]:
    if isinstance(value, list):
        for item in value:
            yield from rows_in(item)
    elif isinstance(value, dict):
        if "PID" in value and ("Object" in value or "Timer" in value):
            yield value
        for key, child in value.items():
            if key != "__children" and isinstance(child, (dict, list)):
                yield from rows_in(child)
        children = value.get("__children")
        if isinstance(children, (dict, list)):
            yield from rows_in(children)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path, help="Volatility JSON renderer output")
    parser.add_argument(
        "--format", choices=("json", "graphml", "mermaid"), default="json"
    )
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()

    document = json.loads(arguments.input.read_text(encoding="utf-8"))
    graph = graph_from_rows(rows_in(document))
    rendered = {
        "json": graph.to_json,
        "graphml": graph.to_graphml,
        "mermaid": graph.to_mermaid,
    }[arguments.format]()
    if arguments.output:
        arguments.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
