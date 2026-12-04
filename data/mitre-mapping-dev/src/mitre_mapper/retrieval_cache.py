from collections import OrderedDict
from copy import deepcopy
from threading import RLock


class RetrievalCache:

    def __init__(self, max_size=512):

        if max_size < 1:
            raise ValueError("Cache size must be positive")

        self.max_size = max_size
        self._data = OrderedDict()
        self._lock = RLock()

        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key):

        with self._lock:

            if key not in self._data:
                self.misses += 1
                return None

            self.hits += 1

            self._data.move_to_end(key)

            return deepcopy(self._data[key])

    def put(self, key, candidates):

        with self._lock:

            self._data[key] = deepcopy(candidates)

            self._data.move_to_end(key)

            while len(self._data) > self.max_size:

                self._data.popitem(last=False)

                self.evictions += 1

    def clear(self):

        with self._lock:

            self._data.clear()

            self.hits = 0
            self.misses = 0
            self.evictions = 0

    def stats(self):

        with self._lock:

            total = self.hits + self.misses

            return {
                "size": len(self._data),
                "capacity": self.max_size,
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
                "hit_rate": (
                    self.hits / total
                    if total else 0.0
                )
            }
