"""Flajolet-Martin distinct-count sketch (syllabus Module 4).

One independent hash function per "hash function" slot. For each slot we keep
R = the maximum number of trailing zero bits seen. The canonical estimator is

    estimate = 2^(mean R) / phi,   phi = 0.77351

which is the original FM estimator. Averaging the R values (not averaging the
powers 2^R) is important: 2^R is heavy-tailed, so a single unlucky hash can
inflate a mean-of-powers estimate by 10x, while R itself is bounded by 32.

``estimate_median_of_means`` is the stochastic-averaging variant: split the
hash slots into groups, estimate each group, and take the median. It is more
robust than a single mean and is what the benchmark compares against.
"""
import math

try:
    import mmh3
    HAS_MMH3 = True
except ImportError:
    HAS_MMH3 = False
    import hashlib


class FlajoletMartin:
    PHI = 0.77351

    def __init__(self, num_hashes=10):
        self.num_hashes = max(1, num_hashes)
        self.max_trailing_zeros = [0] * self.num_hashes

    def _hash(self, item, seed):
        if HAS_MMH3:
            # mmh3 returns a 32-bit signed int, we want unsigned for bit ops
            return mmh3.hash(item, seed) & 0xFFFFFFFF
        h = hashlib.md5(f"{seed}_{item}".encode())
        return int(h.hexdigest()[:8], 16)

    def _trailing_zeros(self, num):
        if num == 0:
            return 32
        return (num & -num).bit_length() - 1

    def add(self, item):
        for i in range(self.num_hashes):
            value = self._hash(item, i)
            zeros = self._trailing_zeros(value)
            if zeros > self.max_trailing_zeros[i]:
                self.max_trailing_zeros[i] = zeros

    @classmethod
    def _estimate_from(cls, rs):
        if not rs:
            return 0.0
        mean_r = sum(rs) / len(rs)
        return (2 ** mean_r) / cls.PHI

    def estimate(self):
        """Canonical FM estimate: 2^(mean R) / phi."""
        return self._estimate_from(self.max_trailing_zeros)

    def estimate_median_of_hashes(self):
        """Median of the per-hash FM estimates 2^R / phi.

        This is the robust large-cardinality variant used in the synthetic
        benchmark: a single unlucky register cannot pull the median, unlike the
        arithmetic mean of 2^R, and it is less biased than 2^(mean R).
        """
        estimates = sorted((2 ** r) / self.PHI for r in self.max_trailing_zeros)
        if not estimates:
            return 0.0
        mid = len(estimates) // 2
        if len(estimates) % 2:
            return estimates[mid]
        return (estimates[mid - 1] + estimates[mid]) / 2

    def estimate_median_of_means(self, groups: int = 4):
        """Median of per-group 2^(mean R)/phi estimates (stochastic averaging)."""
        n = self.num_hashes
        groups = max(1, min(groups, n))
        chunk = max(1, n // groups)
        estimates = []
        for start in range(0, n, chunk):
            rs = self.max_trailing_zeros[start:start + chunk]
            if rs:
                estimates.append(self._estimate_from(rs))
        if not estimates:
            return 0.0
        estimates.sort()
        mid = len(estimates) // 2
        if len(estimates) % 2:
            return estimates[mid]
        return (estimates[mid - 1] + estimates[mid]) / 2


if __name__ == "__main__":
    fm = FlajoletMartin(num_hashes=10)
    for i in range(1000):
        fm.add(f"192.168.1.{i}")
        if i % 2 == 0:
            fm.add(f"192.168.1.{i}")
    print(f"Actual: 1000, Estimated: {fm.estimate():.2f}")
