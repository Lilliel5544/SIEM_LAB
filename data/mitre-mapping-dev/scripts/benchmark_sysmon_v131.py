import os
import json
import ntpath
import statistics
import time

from pathlib import Path
from copy import deepcopy
from collections import Counter

from mitre_mapper.pipeline import MappingPipeline
from mitre_mapper.settings import Settings
from mitre_mapper.database import read_json
from mitre_mapper.normalization import build_retrieval_text

DATASET = Path(
    r"D:\SIEM_LAB\enpoint\dataset\sysmon_alerts.json"
)

OUTPUT = DATASET.with_name(
    "sysmon_full_benchmark_v131.jsonl"
)

settings = Settings.load()

assert settings.collection_name == "attack_techniques_v131"
assert not settings.local_fallback

pipeline = MappingPipeline(settings)

assert pipeline.manifest["index_version"] == "1.3.1"
assert len(pipeline.documents) == 26

raw_alerts = read_json(DATASET)

if isinstance(raw_alerts, dict):
    raw_alerts = [raw_alerts]

def expected_labels(name, command):
    cmd = command.lower()

    if name in {"net.exe", "net1.exe"}:
        if " accounts" in cmd:
            return ["T1201"]

        if " user " in cmd:
            return ["T1087.001", "T1087"]

    if name == "whoami.exe":
        return ["T1033"]

    if name == "cmd.exe":
        if "/c" in cmd or "/k" in cmd:
            return ["T1059.003", "T1059"]

        if cmd.strip() in {"cmd", "cmd.exe"}:
            return []

    return None

def normalize(raw):
    raw = raw.get("_source", raw)

    win = raw.get("data", {}).get("win", {})
    data = win.get("eventdata", {})
    system = win.get("system", {})

    if str(system.get("eventID")) != "1":
        return None

    image = str(data.get("image") or "")
    parent = str(data.get("parentImage") or "")
    command = str(data.get("commandLine") or "")

    name = ntpath.basename(image).lower()

    alert = {
        "schema_version": "1.3",
        "alert_id": raw.get("id"),
        "producer": {
            "type": "endpoint",
            "name": "sysmon",
            "rule_name": raw.get(
                "rule", {}
            ).get("description", "")
        },
        "data_source": {
            "category": "process",
            "subcategory": "process_creation"
        },
        "event": {
            "type": "process_execution",
            "action": "execute",
            "code": "1",
            "outcome": "unknown"
        },
        "host": {
            "os": "windows"
        },
        "process": {
            "name": name,
            "image": image,
            "command_line": command,
            "parent_name": ntpath.basename(parent).lower(),
            "integrity_level": data.get("integrityLevel")
        },
        "derived": {
            "renderer_version": "benchmark-1.3.1"
        }
    }

    alert["derived"]["retrieval_text"] = (
        build_retrieval_text(alert)
    )

    return alert

alerts = [
    alert
    for raw in raw_alerts
    if (alert := normalize(raw)) is not None
]

assert len(alerts) == 43

ids = [str(a["alert_id"]) for a in alerts]

assert len(set(ids)) == len(ids)

rows = []

def percentile(values, p):
    values = sorted(values)

    if not values:
        return None

    pos = (len(values) - 1) * p
    lo = int(pos)
    hi = min(lo + 1, len(values) - 1)

    return values[lo] + (
        values[hi] - values[lo]
    ) * (pos - lo)

print("WARM-UP")

for mode in ["standard", "evidence_guided"]:
    os.environ["RERANK_MODE"] = mode

    result = pipeline.map_alert(
        deepcopy(alerts[0])
    )

    assert not result["pipeline"]["degraded_modes"]

print("WARM-UP FINISHED")

started = time.perf_counter()

with OUTPUT.open("w", encoding="utf-8") as file:

    for i, alert in enumerate(alerts):

        process = alert["process"]

        expected = expected_labels(
            process["name"],
            process["command_line"]
        )

        modes = (
            ["standard", "evidence_guided"]
            if i % 2 == 0
            else ["evidence_guided", "standard"]
        )

        for mode in modes:

            os.environ["RERANK_MODE"] = mode

            try:
                result = pipeline.map_alert(
                    deepcopy(alert)
                )

                metrics = result["pipeline"]

                primary = (
                    result.get("primary_mapping") or {}
                )

                predicted = primary.get("technique_id")
                status = result["mapping_status"]

                if expected is None:
                    correct = None
                elif expected:
                    correct = (
                        status == "mapped"
                        and predicted in expected
                    )
                else:
                    correct = (
                        status == "insufficient_evidence"
                        and predicted is None
                    )

                row = {
                    "alert_id": alert["alert_id"],
                    "process": process["name"],
                    "command": process["command_line"],
                    "parent": process["parent_name"],
                    "mode": mode,
                    "expected": expected,
                    "primary": predicted,
                    "score": primary.get("confidence"),
                    "status": status,
                    "correct": correct,
                    "retrieved": metrics["retrieved_candidates"],
                    "valid": metrics["valid_candidates"],
                    "reranker_pairs": metrics["reranker_pairs"],
                    "retrieval_ms": metrics["retrieval_ms"],
                    "reranking_ms": metrics["reranking_ms"],
                    "prefilter_ms": metrics["evidence_prefilter_ms"],
                    "latency_ms": metrics["latency_ms"],
                    "degraded_modes": metrics["degraded_modes"],
                    "candidate_trace": result.get("candidate_trace", [])
                }

            except Exception as exc:

                row = {
                    "alert_id": alert["alert_id"],
                    "process": process["name"],
                    "command": process["command_line"],
                    "mode": mode,
                    "expected": expected,
                    "status": "error",
                    "error": str(exc)
                }

            rows.append(row)

            file.write(
                json.dumps(
                    row,
                    ensure_ascii=False
                ) + "\n"
            )

            file.flush()

            print(
                f"[{i+1}/43]",
                mode,
                row["status"],
                row.get("primary"),
                "pairs=", row.get("reranker_pairs"),
                "ms=", row.get("latency_ms"),
                flush=True
            )

print("=" * 65)
print("FULL SYSMON BENCHMARK SUMMARY")
print("=" * 65)

summary = {}

for mode in ["standard", "evidence_guided"]:

    attempted = [
        row for row in rows
        if row["mode"] == mode
    ]

    valid = [
        row for row in attempted
        if row["status"] != "error"
        and not row.get("degraded_modes")
    ]

    labeled = [
        row for row in valid
        if row.get("expected") is not None
    ]

    positive = [
        row for row in labeled
        if row["expected"]
    ]

    abstention = [
        row for row in labeled
        if not row["expected"]
    ]

    latency = [
        row["latency_ms"] for row in valid
    ]

    if not valid:
        print(mode, "NO SUCCESSFUL RUNS")
        continue

    mapped = sum(
        row["status"] == "mapped"
        for row in valid
    )

    metrics = {
        "attempted": len(attempted),
        "successful": len(valid),
        "failed_or_degraded": len(attempted) - len(valid),
        "mapped": mapped,
        "mapping_coverage": mapped / len(valid),
        "status_distribution": dict(
            Counter(row["status"] for row in valid)
        ),
        "reference_agreement": (
            sum(bool(row["correct"]) for row in labeled)
            / len(labeled)
            if labeled else None
        ),
        "positive_agreement": (
            sum(bool(row["correct"]) for row in positive)
            / len(positive)
            if positive else None
        ),
        "abstention_agreement": (
            sum(bool(row["correct"]) for row in abstention)
            / len(abstention)
            if abstention else None
        ),
        "reranker_pairs": sum(
            row["reranker_pairs"] for row in valid
        ),
        "mean_latency_ms": statistics.mean(latency),
        "p50_latency_ms": percentile(latency, 0.50),
        "p95_latency_ms": percentile(latency, 0.95),
        "p99_latency_ms": percentile(latency, 0.99),
        "mean_retrieval_ms": statistics.mean(
            row["retrieval_ms"] for row in valid
        ),
        "mean_reranking_ms": statistics.mean(
            row["reranking_ms"] for row in valid
        ),
        "total_latency_ms": sum(latency)
    }

    summary[mode] = metrics

    print(mode)
    print(json.dumps(metrics, indent=2))

if len(summary) == 2:
    s = summary["standard"]
    g = summary["evidence_guided"]

    if s["successful"] == g["successful"] == len(alerts):

        print(
            "Workload reduction:",
            round(
                100 * (
                    1 - g["reranker_pairs"]
                    / s["reranker_pairs"]
                ), 2
            ), "%"
        )

        print(
            "Mean latency reduction:",
            round(
                100 * (
                    1 - g["mean_latency_ms"]
                    / s["mean_latency_ms"]
                ), 2
            ), "%"
        )

        print(
            "Speedup:",
            round(
                s["mean_latency_ms"]
                / g["mean_latency_ms"], 3
            ), "x"
        )

    else:
        print("WARNING: Incomplete paired benchmark")

summary_path = OUTPUT.with_suffix(".summary.json")

summary_path.write_text(
    json.dumps(summary, indent=2),
    encoding="utf-8"
)

print("Wall time seconds:", time.perf_counter() - started)
print("Results:", OUTPUT)
print("Summary:", summary_path)
print("BENCHMARK FINISHED")
