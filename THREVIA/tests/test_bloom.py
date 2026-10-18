import math

from streaming.bloom_filter import BloomFilter


def test_no_false_negatives():
    bloom = BloomFilter(items_count=500, fp_prob=0.01)
    items = [f"10.1.0.{i}" for i in range(500)]
    for item in items:
        bloom.add(item)
    assert all(bloom.check(item) for item in items)


def test_empirical_fpr_tracks_theoretical_bound():
    n = 2000
    bloom = BloomFilter(items_count=n, fp_prob=0.02)
    for i in range(n):
        bloom.add(f"172.16.1.{i}")

    negatives = [f"192.0.2.{i}" for i in range(10000)]
    false_positives = sum(1 for ip in negatives if bloom.check(ip))
    measured = false_positives / len(negatives)
    theoretical = bloom.theoretical_fp_rate(n)
    # 10k samples resolve a 2% rate to roughly +/-0.5%; allow a generous band.
    assert abs(measured - theoretical) < 0.01


def test_explicit_size_and_hash_count_are_honoured():
    bloom = BloomFilter(items_count=10, fp_prob=0.01, size=1234, hash_count=7)
    assert bloom.size == 1234
    assert bloom.hash_count == 7


def test_theoretical_rate_matches_formula():
    bloom = BloomFilter(items_count=1000, fp_prob=0.01, size=1000, hash_count=3)
    expected = (1 - math.exp(-3 * 1000 / 1000)) ** 3
    assert abs(bloom.theoretical_fp_rate(1000) - expected) < 1e-12
