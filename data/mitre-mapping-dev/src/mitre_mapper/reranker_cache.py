import os
import json
import hashlib

from .retrieval_cache import RetrievalCache


class CachedReranker:

    def __init__(
        self,
        reranker,
        settings,
        manifest,
        max_size=512
    ):

        self.reranker = reranker
        self.settings = settings
        self.manifest = manifest

        self.cache = RetrievalCache(
            max_size=max_size
        )

    def __getattr__(self, name):

        return getattr(self.reranker, name)

    def build_key(self, query, candidates, limit):

        data = {
            "cache_version": "reranker-batch-v1",
            "collection": self.settings.collection_name,
            "index_version": self.manifest.get(
                "index_version"
            ),
            "index_sha256": self.manifest.get(
                "attack_final_sha256"
            ),
            "settings": repr(self.settings),
            "model_revision": os.getenv(
                "RERANKER_MODEL_REVISION",
                "unknown"
            ),
            "epoch": os.getenv(
                "RERANKER_CACHE_EPOCH", "1"
            ),
            "query": query,
            "candidates": candidates,
            "limit": limit
        }

        serialized = json.dumps(
            data,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":")
        )

        return hashlib.sha256(
            serialized.encode("utf-8")
        ).hexdigest()

    def rerank(self, query, candidates, limit):

        enabled = os.getenv(
            "RERANKER_CACHE_ENABLED", "false"
        ).strip().lower() in {
            "1", "true", "yes"
        }

        if not enabled or not candidates:

            return self.reranker.rerank(
                query,
                candidates,
                limit=limit
            )

        key = self.build_key(
            query,
            candidates,
            limit
        )

        cached = self.cache.get(key)

        if cached is not None:

            return (
                cached["ranked"],
                [],
                cached["version"]
            )

        ranked, degraded, version = (
            self.reranker.rerank(
                query,
                candidates,
                limit=limit
            )
        )

        if not degraded and ranked:

            self.cache.put(
                key,
                {
                    "ranked": ranked,
                    "version": version
                }
            )

        return ranked, degraded, version

    def clear(self):

        self.cache.clear()

    def stats(self):

        return self.cache.stats()
