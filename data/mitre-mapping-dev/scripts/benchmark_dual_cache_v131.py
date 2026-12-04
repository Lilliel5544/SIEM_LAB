import ast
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

BASELINE = DATASET.with_name(
    "sysmon_full_benchmark_v131.jsonl"
)

OUTPUT = DATASET.with_name(
    "sysmon_dual_cache_benchmark_v131.jsonl"
)

SCRIPT = Path(
    "scripts/benchmark_sysmon_v131.py"
)

assert BASELINE.exists()
assert SCRIPT.exists()

# Reuse the previous benchmark normalizer.

tree = ast.parse(
    SCRIPT.read_text(encoding="utf-8-sig")
)

functions = [
    node
    for node in tree.body
    if isinstance(node, ast.FunctionDef)
    and node.name in {
        "normalize",
        "expected_labels"
    }
]

assert len(functions) == 2

namespace = {
    "ntpath": ntpath,
    "build_retrieval_text": build_retrieval_text
}

exec(
    compile(
        ast.Module(
            body=functions,
            type_ignores=[]
        ),
        str(SCRIPT),
        "exec"
    ),
    namespace
)

normalize = namespace["normalize"]
expected_labels = namespace["expected_labels"]

# Load original benchmark results.

baseline_rows = [
    json.loads(line)
    for line in BASELINE.read_text(
        encoding="utf-8-sig"
    ).splitlines()
    if line.strip()
]

standard = [
    row for row in baseline_rows
    if row["mode"] == "standard"
]

guided = {
    str(row["alert_id"]): row
    for row in baseline_rows
    if row["mode"] == "evidence_guided"
}

assert len(standard) == 43
assert len(guided) == 43

assert all(
    row["status"] != "error"
    and not row.get("degraded_modes")
    for row in baseline_rows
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

alerts = [
    alert
    for raw in raw_alerts
    if (alert := normalize(raw)) is not None
]

assert len(alerts) == 43

# Warm up AI services, then clear the cache.
# Warm-up is excluded from the benchmark.

print("WARM-UP")

warmup = pipeline.map_alert(
    deepcopy(alerts[0])
)

assert not warmup["pipeline"]["degraded_modes"]

pipeline.retrieval_cache.clear()
pipeline.reranker.clear()

assert pipeline.retrieval_cache.stats()["size"] == 0

print("WARM-UP FINISHED")
print("CACHE CLEARED")

rows = []
timings = []
differences = []
score_differences = []

started = time.perf_counter()

with OUTPUT.open("w", encoding="utf-8") as file:

    for i, alert in enumerate(alerts):

        alert_id = str(alert["alert_id"])
        old = guided[alert_id]

        loop_started = time.perf_counter()
        before_copy = time.perf_counter()
        copied_alert = deepcopy(alert)
        copy_ms = (time.perf_counter() - before_copy) * 1000
        cache_before = pipeline.reranker.stats()
        call_started = time.perf_counter()
        result = pipeline.map_alert(copied_alert)
        external_ms = (time.perf_counter() - call_started) * 1000
        cache_after = pipeline.reranker.stats()
        reranker_hit = cache_after['hits'] > cache_before['hits']
        reranker_miss = cache_after['misses'] > cache_before['misses']


        metrics = result["pipeline"]

        assert not metrics["degraded_modes"]

        primary = result.get("primary_mapping") or {}

        predicted = primary.get("technique_id")
        score = primary.get("confidence")
        status = result["mapping_status"]

        same_mapping = (
            predicted == old["primary"]
            and status == old["status"]
        )

        if not same_mapping:

            differences.append({
                "alert_id": alert_id,
                "old_primary": old["primary"],
                "new_primary": predicted,
                "old_status": old["status"],
                "new_status": status
            })

        if score is not None and old["score"] is not None:
            delta = abs(score - old["score"])

            if delta > 0.00001:
                score_differences.append({
                    "alert_id": alert_id,
                    "score_delta": delta
                })

        row = {
            "alert_id": alert_id,
            "mode": "evidence_guided_dual_cache",
            "process": alert["process"]["name"],
            "command": alert["process"]["command_line"],
            "primary": predicted,
            "score": score,
            "status": status,
            "expected": old["expected"],
            "same_mapping": same_mapping,
            "cache_hit": metrics["retrieval_cache_hit"],
            "reranker_cache_hit": reranker_hit,
            "reranker_cache_miss": reranker_miss,
            "actual_inference_pairs": metrics["reranker_pairs"] if reranker_miss else 0,
            "external_call_ms": external_ms,
            "copy_ms": copy_ms,
            "retrieved": metrics["retrieved_candidates"],
            "valid": metrics["valid_candidates"],
            "reranker_pairs": metrics["reranker_pairs"],
            "retrieval_ms": metrics["retrieval_ms"],
            "reranking_ms": metrics["reranking_ms"],
            "latency_ms": metrics["latency_ms"],
            "degraded_modes": metrics["degraded_modes"]
        }

        rows.append(row)

        write_started = time.perf_counter()
        file.write(
            json.dumps(
                row,
                ensure_ascii=False
            ) + "\n"
        )

        file.flush()
        write_ms = (time.perf_counter() - write_started) * 1000
        print_started = time.perf_counter()

        print(
            f"[{i+1}/43]",
            "HIT" if row["cache_hit"] else "MISS",
            status,
            predicted,
            "retrieval_ms=",
            round(row["retrieval_ms"], 3),
            "total_ms=",
            round(row["latency_ms"], 3),
            "CONSISTENT" if same_mapping else "DIFFERENT",
            flush=True
        )
        print_ms = (time.perf_counter() - print_started) * 1000
        timings.append({
            "copy_ms": copy_ms,
            "external_call_ms": external_ms,
            "write_ms": write_ms,
            "print_ms": print_ms,
            "loop_ms": (time.perf_counter() - loop_started) * 1000
        })

def percentile(values, p):

    values = sorted(values)

    pos = (len(values) - 1) * p
    lo = int(pos)
    hi = min(lo + 1, len(values) - 1)

    return (
        values[lo]
        + (values[hi] - values[lo]) * (pos - lo)
    )

def summarize(items):

    latency = [
        row["latency_ms"]
        for row in items
    ]

    return {
        "alerts": len(items),
        "mapped": sum(
            row["status"] == "mapped"
            for row in items
        ),
        "status_distribution": dict(
            Counter(
                row["status"] for row in items
            )
        ),
        "reranker_pairs": sum(
            row["reranker_pairs"]
            for row in items
        ),
        "mean_latency_ms": statistics.mean(latency),
        "p50_latency_ms": percentile(latency, 0.50),
        "p95_latency_ms": percentile(latency, 0.95),
        "p99_latency_ms": percentile(latency, 0.99),
        "mean_retrieval_ms": statistics.mean(
            row["retrieval_ms"]
            for row in items
        ),
        "mean_reranking_ms": statistics.mean(
            row["reranking_ms"]
            for row in items
        ),
        "total_latency_ms": sum(latency)
    }

summary = {
    "standard": summarize(standard),
    "evidence_guided": summarize(
        list(guided.values())
    ),
    "evidence_guided_dual_cache": summarize(rows),
    "cache_stats": pipeline.retrieval_cache.stats(),
    "reranker_cache_stats": pipeline.reranker.stats(),
    "actual_inference_pairs": sum(r["actual_inference_pairs"] for r in rows),
    "actual_inference_calls": sum(r["reranker_cache_miss"] for r in rows),
    "timing_breakdown_ms": {k: sum(t[k] for t in timings) for k in timings[0]},
    "measured_wall_ms": (time.perf_counter() - started) * 1000,
    "mapping_consistency": (
        sum(row["same_mapping"] for row in rows)
        / len(rows)
    ),
    "mapping_differences": differences,
    "score_differences": score_differences
}

hits = [
    row for row in rows
    if row["cache_hit"]
]

misses = [
    row for row in rows
    if not row["cache_hit"]
]

summary["hit_latency_ms"] = {
    "mean_retrieval": (
        statistics.mean(
            row["retrieval_ms"] for row in hits
        ) if hits else None
    ),
    "mean_total": (
        statistics.mean(
            row["latency_ms"] for row in hits
        ) if hits else None
    )
}

summary["miss_latency_ms"] = {
    "mean_retrieval": (
        statistics.mean(
            row["retrieval_ms"] for row in misses
        ) if misses else None
    ),
    "mean_total": (
        statistics.mean(
            row["latency_ms"] for row in misses
        ) if misses else None
    )
}

print("=" * 65)
print("DUAL CACHE BENCHMARK SUMMARY")
print("=" * 65)

print(json.dumps(summary, indent=2))

s = summary["standard"]["mean_latency_ms"]
g = summary["evidence_guided"]["mean_latency_ms"]
c = summary[
    "evidence_guided_dual_cache"
]["mean_latency_ms"]

print("=" * 65)
print("PERFORMANCE COMPARISON")
print("=" * 65)

print(
    "Reduction vs guided:",
    round(100 * (1 - c / g), 2),
    "%"
)

print(
    "Reduction vs standard:",
    round(100 * (1 - c / s), 2),
    "%"
)

print(
    "Speedup vs guided:",
    round(g / c, 3),
    "x"
)

print(
    "Speedup vs standard:",
    round(s / c, 3),
    "x"
)

print(
    "Mapping consistency:",
    round(summary["mapping_consistency"] * 100, 2),
    "%"
)

print(
    "Wall time seconds:",
    round(time.perf_counter() - started, 3)
)

summary_path = OUTPUT.with_suffix(".summary.json")

summary_path.write_text(
    json.dumps(summary, indent=2),
    encoding="utf-8"
)

print("Results:", OUTPUT)
print("Summary:", summary_path)
print("BENCHMARK FINISHED")
