import random

from streaming.dgim import DGIMCounter, DecayingWindow
from streaming.flajolet_martin import FlajoletMartin


def exact_last_n(bits, n):
    return sum(bits[-n:])


def test_dgim_stays_within_the_50_percent_error_bound():
    rng = random.Random(7)
    bits = [1 if rng.random() < 0.3 else 0 for _ in range(4000)]
    counter = DGIMCounter(window_size=256)
    for bit in bits:
        if bit:
            counter.add_one()
        else:
            counter.add_zero()
    estimate = counter.count()
    exact = exact_last_n(bits, 256)
    assert exact > 0
    assert abs(estimate - exact) <= 0.5 * exact


def test_dgim_memory_is_logarithmic():
    counter = DGIMCounter(window_size=4096)
    for _ in range(4096):
        counter.add_one()
    # at most two buckets per power of two -> bounded by 2*log2(N)
    assert counter.memory_used() <= 2 * 13


def test_dgim_sparse_positions_pad_gaps():
    counter = DGIMCounter(window_size=10)
    counter.advance_to(0, bit=1)
    counter.advance_to(5, bit=1)
    assert counter.count() == 1.5  # two size-1 buckets minus half the oldest
    counter.advance_to(20, bit=1)  # both old 1s fall out of the 10-slot window
    assert 0.5 <= counter.count() <= 1.0


def test_fm_estimate_is_in_the_right_ballpark():
    fm = FlajoletMartin(num_hashes=32)
    for i in range(2000):
        fm.add(f"10.0.0.{i}")
    estimate = fm.estimate()
    assert 500 <= estimate <= 8000  # catches order-of-magnitude bugs
    median = fm.estimate_median_of_means(groups=4)
    assert 200 <= median <= 12000


def test_decaying_window_widely_used_by_simulator():
    window = DecayingWindow(decay_rate=0.5)
    host = "10.0.0.1"
    counts = [window.add_event(host, float(i)) for i in range(3)]
    assert counts == [1, 1.5, 1.75]
    assert window.get_count(host, 4.0) < window.get_count(host, 2.0)
