"""Validate the public JSON contract and all three evidence-graph exports."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as element_tree

from threadpool_inspector_v09.evidence_graph import graph_from_rows


ENGINES = ("stable", "develop")
VIEWS = (
    "Objects",
    "Integrity",
    "Graph",
    "CallbackFlow",
    "ProfileInfo",
    "Summary",
)
TYPE_MAP = {"array": list, "boolean": bool, "integer": int, "string": str}


class ContractError(ValueError):
    """Raised when an output violates the frozen public contract."""


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _validate_scalar(value: object, rule: dict, location: str) -> None:
    expected = rule["type"]
    expected_type = TYPE_MAP[expected]
    if expected == "integer":
        valid = type(value) is int
    else:
        valid = isinstance(value, expected_type)
    if not valid:
        raise ContractError(
            f"{location}: expected {expected}, observed {type(value).__name__}"
        )
    if "minimum" in rule and value < rule["minimum"]:
        raise ContractError(f"{location}: value is below minimum")
    if "maximum" in rule and value > rule["maximum"]:
        raise ContractError(f"{location}: value is above maximum")
    if "minLength" in rule and len(value) < rule["minLength"]:
        raise ContractError(f"{location}: string is shorter than minLength")
    if "enum" in rule and value not in rule["enum"]:
        raise ContractError(f"{location}: value is outside enum: {value!r}")


def validate_rows(document: object, view: str, schema: dict) -> int:
    """Validate exact field names, field order, JSON types, and constraints."""

    if view not in VIEWS:
        raise ContractError(f"unsupported view: {view}")
    if not isinstance(document, list):
        raise ContractError(f"{view}: top-level JSON value must be an array")
    view_schema = schema["$defs"][view]
    if "minItems" in view_schema and len(document) < view_schema["minItems"]:
        raise ContractError(f"{view}: row count is below minItems")
    if "maxItems" in view_schema and len(document) > view_schema["maxItems"]:
        raise ContractError(f"{view}: row count is above maxItems")
    row_schema = schema["$defs"][f"{view}Row"]
    required = row_schema["required"]
    properties = row_schema["properties"]
    for index, row in enumerate(document):
        location = f"{view}[{index}]"
        if not isinstance(row, dict):
            raise ContractError(f"{location}: row must be an object")
        observed = list(row)
        if observed != required:
            missing = sorted(set(required) - set(observed))
            extra = sorted(set(observed) - set(required))
            raise ContractError(
                f"{location}: field contract changed; missing={missing}, "
                f"extra={extra}, order_matches={observed == required}"
            )
        for field in required:
            _validate_scalar(row[field], properties[field], f"{location}.{field}")
        if view == "Graph":
            try:
                attributes = json.loads(row["AttributesJSON"])
            except json.JSONDecodeError as error:
                raise ContractError(
                    f"{location}.AttributesJSON: invalid nested JSON"
                ) from error
            if not isinstance(attributes, dict):
                raise ContractError(
                    f"{location}.AttributesJSON: expected JSON object"
                )
    return len(document)


def _validate_graph_exports(rows: list[dict]) -> dict:
    graph = graph_from_rows(rows)
    json_text = graph.to_json()
    graphml_text = graph.to_graphml()
    mermaid_text = graph.to_mermaid()

    if json_text != graph.to_json():
        raise ContractError("graph JSON export is not deterministic")
    if graphml_text != graph.to_graphml():
        raise ContractError("GraphML export is not deterministic")
    if mermaid_text != graph.to_mermaid():
        raise ContractError("Mermaid export is not deterministic")

    graph_json = json.loads(json_text)
    if graph_json.get("schema") != "threadpool-evidence-graph/v1":
        raise ContractError("graph JSON schema marker is missing or changed")
    node_ids = {node["node_id"] for node in graph_json["nodes"]}
    if len(node_ids) != len(graph_json["nodes"]):
        raise ContractError("graph JSON contains duplicate node identifiers")
    for edge in graph_json["edges"]:
        if edge["source"] not in node_ids or edge["target"] not in node_ids:
            raise ContractError("graph JSON edge references a missing node")

    xml_root = element_tree.fromstring(graphml_text)
    if not xml_root.tag.endswith("graphml"):
        raise ContractError("GraphML root element is not graphml")
    if not mermaid_text.startswith("flowchart LR\n"):
        raise ContractError("Mermaid export has an unexpected header")
    if re.search(r"\bn_[0-9a-f]{12}\[", mermaid_text) is None and node_ids:
        raise ContractError("Mermaid export contains no deterministic node aliases")

    return {
        "source_rows": len(rows),
        "nodes": len(graph_json["nodes"]),
        "edges": len(graph_json["edges"]),
        "json_sha256": _sha256_bytes(json_text.encode("utf-8")),
        "graphml_sha256": _sha256_bytes(graphml_text.encode("utf-8")),
        "mermaid_sha256": _sha256_bytes(mermaid_text.encode("utf-8")),
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--schema", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    project_root = args.project_root.resolve()
    index = json.loads(args.index.read_text(encoding="utf-8"))
    schema = json.loads(args.schema.read_text(encoding="utf-8"))
    if index.get("complete") is not True:
        raise SystemExit("replay index is not complete")
    if schema.get("$id") != "urn:threadpool-inspector:public-output:v1":
        raise SystemExit("unexpected public output schema identity")

    records = []
    graph_records = []
    failures = []
    for profile, profile_entry in sorted(index["profiles"].items()):
        for case_name, case_entry in sorted(profile_entry["cases"].items()):
            for view, view_entry in sorted(case_entry["views"].items()):
                for engine in ENGINES:
                    authority = view_entry[engine]
                    path = project_root / authority["path"]
                    record = {
                        "profile": profile,
                        "case": case_name,
                        "view": view,
                        "engine": engine,
                        "path": authority["path"],
                        "expected_sha256": authority["sha256"],
                    }
                    try:
                        observed_sha256 = _sha256_file(path)
                        if observed_sha256 != authority["sha256"]:
                            raise ContractError("output SHA-256 differs from replay index")
                        document = json.loads(path.read_text(encoding="utf-8"))
                        rows = validate_rows(document, view, schema)
                        record.update(
                            {
                                "status": "PASS",
                                "rows": rows,
                                "observed_sha256": observed_sha256,
                            }
                        )
                        if view == "Objects":
                            graph_result = _validate_graph_exports(document)
                            graph_records.append(
                                {
                                    "profile": profile,
                                    "case": case_name,
                                    "engine": engine,
                                    "status": "PASS",
                                    **graph_result,
                                }
                            )
                    except Exception as error:  # report every planned scope
                        record["status"] = "FAIL"
                        record["error"] = f"{type(error).__name__}: {error}"
                        failures.append(record.copy())
                    records.append(record)

    total_rows = sum(record.get("rows", 0) for record in records)
    result = {
        "schema": "threadpool-public-output-validation/v1",
        "status": "PASS" if not failures else "FAIL",
        "contract": {
            "path": str(args.schema),
            "sha256": _sha256_file(args.schema),
            "id": schema["$id"],
        },
        "index": {
            "path": str(args.index),
            "sha256": _sha256_file(args.index),
        },
        "summary": {
            "output_executions": len(records),
            "output_executions_passed": sum(
                record["status"] == "PASS" for record in records
            ),
            "rows_validated": total_rows,
            "graph_export_scopes": len(graph_records),
            "graph_export_formats_per_scope": 3,
            "graph_export_checks": len(graph_records) * 3,
            "failures": len(failures),
        },
        "records": records,
        "graph_exports": graph_records,
        "failures": failures,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"{result['status']}: {len(records)} outputs, {total_rows} rows, "
        f"{len(graph_records) * 3} graph exports",
        flush=True,
    )
    print(f"result: {args.output}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
