from __future__ import annotations

import time
import os
import hashlib
from typing import Any

from .baselines.sanitize import sanitize_alert
from .clients import CrossEncoderReranker, HybridRetriever
from .database import read_json
from .evidence import evaluate_evidence
from .normalization import normalize_alert
from .settings import Settings
from .retrieval_cache import RetrievalCache
from .reranker_cache import CachedReranker


class MappingPipeline:
    FINAL_CANDIDATE_LIMIT = 5

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings.load()
        self.retriever = HybridRetriever(self.settings)
        self.reranker = CrossEncoderReranker(self.settings)
        self.manifest = read_json(self.settings.manifest_path)
        self.documents = self.retriever.by_id

        self.reranker = CachedReranker(
            self.reranker,
            self.settings,
            self.manifest,
            max_size=int(os.getenv('RERANKER_CACHE_SIZE', '512'))
        )

        self.retrieval_cache = RetrievalCache(
            max_size=int(
                os.getenv(
                    "RETRIEVAL_CACHE_SIZE", "512"
                )
            )
        )

    def map_alert(self, raw_alert: Any) -> dict[str, Any]:
        started = time.perf_counter()
        alert = normalize_alert(raw_alert)
        mapping_mode = os.getenv(
            "MAPPING_MODE",
            "metadata_assisted"
        ).strip().lower()

        if mapping_mode not in {
            "independent",
            "metadata_assisted"
        }:
            raise ValueError(
                f"Unsupported mapping mode: {mapping_mode}"
            )

        if mapping_mode == "independent":
            alert, _ = sanitize_alert(alert)
        else:
            metadata_result = self._map_declared_metadata(
                alert, started
            )

            if metadata_result is not None:
                metadata_result["mapping_mode"] = mapping_mode
                return metadata_result
        alert_text = (alert.get("derived") or {}).get("retrieval_text", "")
        if not alert_text.strip():
            raise ValueError("Normalized alert has no retrieval_text")
        rerank_mode = os.getenv(
            "RERANK_MODE", "standard"
        ).strip().lower()

        if rerank_mode not in {
            "standard", "evidence_guided"
        }:
            raise ValueError(
                f"Unsupported rerank mode: {rerank_mode}"
            )

        retrieval_started = time.perf_counter()

        cache_enabled = os.getenv(
            "RETRIEVAL_CACHE_ENABLED", "false"
        ).strip().lower() in {
            "1", "true", "yes"
        }

        retrieval_cache_hit = False
        cached_candidates = None

        if cache_enabled:

            cache_namespace = (
                "retrieval-cache-v1",
                self.settings.collection_name,
                self.manifest.get("index_version"),
                self.manifest.get("attack_final_sha256"),
                repr(self.settings),
                os.getenv("RETRIEVAL_CACHE_EPOCH", "1")
            )

            cache_key = hashlib.sha256(
                repr(
                    (cache_namespace, alert_text)
                ).encode("utf-8")
            ).hexdigest()

            cached_candidates = (
                self.retrieval_cache.get(cache_key)
            )

        if cached_candidates is not None:

            candidates = cached_candidates
            degraded = []

            retrieval_cache_hit = True

        else:

            candidates, degraded = self.retriever.retrieve(
                alert_text
            )

            if cache_enabled and not degraded and candidates:

                self.retrieval_cache.put(
                    cache_key,
                    candidates
                )

        retrieval_ms = round(
            (time.perf_counter() - retrieval_started) * 1000,
            3
        )

        retrieved_count = len(candidates)
        evidence_prefilter_ms = 0.0
        reranking_ms = 0.0
        reranker_pairs = 0

        if rerank_mode == "standard":

            rerank_started = time.perf_counter()

            reranker_pairs = len(candidates)

            ranked, reranker_degraded, reranker_version = (
                self.reranker.rerank(
                    alert_text,
                    candidates,
                    limit=len(candidates)
                )
            )

            reranking_ms = round(
                (time.perf_counter() - rerank_started) * 1000,
                3
            )

            degraded.extend(reranker_degraded)

            evaluated = [
                self._evaluate_candidate(candidate, alert)
                for candidate in ranked
            ]

            self._add_parent_fallbacks(evaluated, alert)

        else:

            prefilter_started = time.perf_counter()

            evaluated = []

            for candidate in candidates:

                provisional = {
                    **candidate,
                    "reranker_score": 0.0,
                    "reranker_raw_score": 0.0,
                    "rank_after_rerank": 10**9
                }

                evaluated.append(
                    self._evaluate_candidate(
                        provisional, alert
                    )
                )

            self._add_parent_fallbacks(evaluated, alert)

            valid_candidates = [
                candidate
                for candidate in evaluated
                if candidate["valid"]
            ]

            invalid_candidates = [
                candidate
                for candidate in evaluated
                if not candidate["valid"]
            ]

            evidence_prefilter_ms = round(
                (
                    time.perf_counter()
                    - prefilter_started
                ) * 1000,
                3
            )

            reranker_pairs = len(valid_candidates)

            for candidate in invalid_candidates:
                candidate["candidate_score"] = 0.0

            if valid_candidates:

                rerank_started = time.perf_counter()

                ranked, reranker_degraded, reranker_version = (
                    self.reranker.rerank(
                        alert_text,
                        valid_candidates,
                        limit=len(valid_candidates)
                    )
                )

                reranking_ms = round(
                    (
                        time.perf_counter()
                        - rerank_started
                    ) * 1000,
                    3
                )

                degraded.extend(reranker_degraded)

                if len(ranked) == 1:
                    ranked[0]["reranker_score"] = 0.5

                valid_evaluated = []

                for candidate in ranked:

                    fallback_from = candidate.get(
                        "fallback_from"
                    )

                    result = self._evaluate_candidate(
                        candidate, alert
                    )

                    result["fallback_from"] = fallback_from

                    valid_evaluated.append(result)

                evaluated = (
                    valid_evaluated
                    + invalid_candidates
                )

            else:

                reranker_version = (
                    "not_used_no_valid_candidates"
                )

                evaluated = invalid_candidates
        self._apply_confusion_guard(evaluated)
        final_pool = self._select_final_pool(evaluated, self.FINAL_CANDIDATE_LIMIT)
        final_pool.sort(key=lambda value: (-value["candidate_score"], value["technique_id"]))
        final_ids = {value["technique_id"] for value in final_pool}
        for value in evaluated:
            value["selected_for_final_pool"] = value["technique_id"] in final_ids
        evaluated.sort(key=lambda value: (-value["candidate_score"], value["technique_id"]))

        valid = final_pool
        status = "insufficient_evidence"
        primary = None
        if valid:
            winner = valid[0]
            runner_up = valid[1] if len(valid) > 1 else None
            margin = winner["candidate_score"] - (runner_up["candidate_score"] if runner_up else 0.0)
            if winner["candidate_score"] >= self.settings.decision_threshold:
                status = "mapped" if margin >= self.settings.uncertainty_margin else "uncertain"
                primary = {
                    "technique_id": winner["technique_id"],
                    "name": winner["name"],
                    "confidence": winner["candidate_score"],
                }

        chosen = valid[0] if primary else None
        alternatives = []
        for value in final_pool:
            if chosen and value["technique_id"] == chosen["technique_id"]:
                continue
            reason = value["rejection_reason"]
            if not reason and primary:
                reason = "Lower final score than the primary mapping."
            elif not reason:
                reason = "Candidate did not satisfy the final decision threshold."
            alternatives.append({
                "technique_id": value["technique_id"],
                "name": value["name"],
                "confidence": value["candidate_score"],
                "rejection_reason": reason,
            })

        rejected_candidates = []
        for value in evaluated:
            if value["technique_id"] in final_ids:
                continue
            rejected_candidates.append({
                "technique_id": value["technique_id"],
                "name": value["name"],
                "confidence": value["candidate_score"],
                "rejection_reason": value["rejection_reason"] or (
                    "Candidate was outside the final top-5 valid pool."
                ),
            })

        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        return {
            "mapping_mode": mapping_mode,
            "mapping_source": "hybrid_retrieval_evidence",
            "mapping_status": status,
            "primary_mapping": primary,
            "supporting_evidence": chosen["supporting_evidence"] if chosen else [],
            "contradictory_evidence": chosen["contradictory_evidence"] if chosen else [],
            "alternative_candidates": alternatives,
            "rejected_candidates": rejected_candidates,
            "candidate_trace": [self._trace(value) for value in evaluated],
            "normalized_alert": alert,
            "pipeline": {
                "retriever_version": "hybrid-bm25-attackbert-1.0.0",
                "reranker_version": reranker_version,
                "rule_engine_version": "1.0.0",
                "final_candidate_limit": self.FINAL_CANDIDATE_LIMIT,
                "attack_index_version": self.manifest["index_version"],
                "attack_final_sha256": self.manifest["attack_final_sha256"],
                "collection": self.settings.collection_name,
                "degraded_modes": degraded,
                "rerank_mode": rerank_mode,
                "retrieved_candidates": retrieved_count,
                "reranker_pairs": reranker_pairs,
                "valid_candidates": sum(
                    int(item["valid"])
                    for item in evaluated
                ),
                "retrieval_ms": retrieval_ms,
                "retrieval_cache_enabled": cache_enabled,
                "retrieval_cache_hit": retrieval_cache_hit,
                "retrieval_cache_stats": (
                    self.retrieval_cache.stats()
                    if cache_enabled else None
                ),
                "evidence_prefilter_ms": evidence_prefilter_ms,
                "reranking_ms": reranking_ms,
                "reranker_score_formula": (
                    "per_query_minmax_with_singleton_neutral"
                    if rerank_mode == "evidence_guided"
                    else "per_query_minmax(raw_reranker_score)"
                ),
                "latency_ms": elapsed_ms,
            },
        }

    def _map_declared_metadata(
        self, alert: dict[str, Any], started: float,
    ) -> dict[str, Any] | None:
        mitre = alert.get("mitre") if isinstance(alert.get("mitre"), dict) else {}
        declared = mitre.get("technique_ids")
        if not isinstance(declared, list):
            return None
        technique_ids: list[str] = []
        for value in declared:
            technique_id = str(value).strip().upper()
            if technique_id in self.documents and technique_id not in technique_ids:
                technique_ids.append(technique_id)
        if not technique_ids:
            return None

        mappings = [
            {
                "technique_id": technique_id,
                "name": self.documents[technique_id]["name"],
                "confidence": 1.0,
            }
            for technique_id in technique_ids
        ]
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        return {
            "mapping_status": "mapped",
            "mapping_source": "sensor_rule_metadata",
            "primary_mapping": mappings[0],
            "mappings": mappings,
            "supporting_evidence": [{
                "rule_id": "META-MITRE-001",
                "field": "mitre.technique_ids",
                "value": technique_ids,
                "weight": 1.0,
                "reason": "The originating IDS rule declares MITRE ATT&CK technique metadata.",
            }],
            "contradictory_evidence": [],
            "alternative_candidates": [],
            "candidate_trace": [],
            "normalized_alert": alert,
            "pipeline": {
                "retriever_version": "metadata-direct-1.0.0",
                "reranker_version": "not_used",
                "rule_engine_version": "1.0.0",
                "attack_index_version": self.manifest["index_version"],
                "attack_final_sha256": self.manifest["attack_final_sha256"],
                "collection": self.settings.collection_name if hasattr(self, "settings") else None,
                "degraded_modes": [],
                "latency_ms": elapsed_ms,
            },
        }

    def _evaluate_candidate(self, candidate: dict[str, Any], alert: dict[str, Any]) -> dict[str, Any]:
        payload = candidate["document"]["payload"]
        evidence = evaluate_evidence(payload, alert)
        score = (
            self.settings.retrieval_weight * candidate["fusion_score"]
            + self.settings.reranker_weight * candidate["reranker_score"]
            + self.settings.evidence_weight * evidence["evidence_score"]
        )
        return {
            **candidate,
            **evidence,
            "candidate_score": round(max(0.0, min(1.0, score)), 6),
            "rejection_reason": "; ".join(evidence["rejection_reasons"]),
            "fallback_from": None,
        }

    def _add_parent_fallbacks(self, evaluated: list[dict[str, Any]], alert: dict[str, Any]) -> None:
        present = {value["technique_id"] for value in evaluated}
        additions = []
        for candidate in list(evaluated):
            parent_id = candidate["document"]["payload"].get("parent_id")
            if candidate["valid"] or not parent_id or parent_id in present or parent_id not in self.documents:
                continue
            parent_document = self.documents[parent_id]
            inherited = {
                "technique_id": parent_id,
                "name": parent_document["name"],
                "dense_score": candidate["dense_score"],
                "bm25_score": candidate["bm25_score"],
                "fusion_score": round(candidate["fusion_score"] * 0.95, 6),
                "matched_terms": candidate["matched_terms"],
                "document": parent_document,
                "rank_before_rerank": candidate["rank_before_rerank"],
                "rank_after_rerank": candidate["rank_after_rerank"],
                "reranker_raw_score": candidate["reranker_raw_score"],
                "reranker_score": round(candidate["reranker_score"] * 0.95, 6),
            }
            result = self._evaluate_candidate(inherited, alert)
            result["fallback_from"] = candidate["technique_id"]
            additions.append(result)
            present.add(parent_id)
        evaluated.extend(additions)

    @staticmethod
    def _select_final_pool(
        evaluated: list[dict[str, Any]], limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Backfill by reranker rank until the final pool has only valid candidates."""
        ranked_valid = sorted(
            (value for value in evaluated if value["valid"]),
            key=lambda value: (
                value.get("rank_after_rerank", 10**9),
                value.get("rank_before_rerank", 10**9),
                value["technique_id"],
            ),
        )
        return ranked_valid[:limit]

    @staticmethod
    def _apply_confusion_guard(evaluated: list[dict[str, Any]]) -> None:
        by_id = {value["technique_id"]: value for value in evaluated}
        for candidate in evaluated:
            if not candidate["valid"]:
                continue
            relations = candidate["document"]["payload"].get("confusable_techniques", [])
            for relation in relations:
                other = by_id.get(relation.get("technique_id"))
                if not other or not other["valid"]:
                    continue
                if other["evidence_score"] >= candidate["evidence_score"] + 0.2:
                    penalty = 0.2 if relation.get("hard_negative") else 0.1
                    candidate["candidate_score"] = round(max(0.0, candidate["candidate_score"] - penalty), 6)
                    candidate["contradictory_evidence"].append({
                        "rule_id": "CONFUSION-GUARD",
                        "field": "candidate_comparison",
                        "value": other["technique_id"],
                        "weight": -penalty,
                        "reason": f"Confusable candidate {other['technique_id']} has materially stronger structured evidence.",
                    })

    @staticmethod
    def _trace(value: dict[str, Any]) -> dict[str, Any]:
        return {
            "technique_id": value["technique_id"],
            "name": value["name"],
            "bm25_score": value["bm25_score"],
            "dense_score": value["dense_score"],
            "fusion_score": value["fusion_score"],
            "matched_terms": value["matched_terms"],
            "rank_before_rerank": value["rank_before_rerank"],
            "reranker_raw_score": round(value["reranker_raw_score"], 6),
            "reranker_score": round(value["reranker_score"], 6),
            "rank_after_rerank": value["rank_after_rerank"],
            "required_passed": value["required_passed"],
            "event_signal_present": value["event_signal_present"],
            "excluded": value["excluded"],
            "evidence_score": value["evidence_score"],
            "candidate_score": value["candidate_score"],
            "selected_for_final_pool": value.get("selected_for_final_pool", False),
            "fallback_from": value["fallback_from"],
            "rejection_reason": value["rejection_reason"],
        }
