import time
from collections import deque


class DGIMCounter:
    """True DGIM counter: count 1s in the last ``window_size`` bit positions.

    Uses exponentially sized buckets with at most two buckets per size (one
    bucket per power-of-two size plus the carry rule), so memory is
    O(log^2 N) and the estimate is never off by more than 50%. Positions are
    explicit so a caller can feed sparse per-host event streams: gaps are
    padded with zeros by ``advance_to``.

    Only the *ending* position of a bucket is stored; its start is implied by
    the bucket size.
    """

    def __init__(self, window_size: int = 64):
        if window_size < 1:
            raise ValueError("window_size must be >= 1")
        self.window_size = window_size
        self.buckets = deque()  # (size, end_position), oldest first
        self.position = -1

    def _expire(self):
        cutoff = self.position - self.window_size + 1
        while self.buckets and self.buckets[0][1] < cutoff:
            self.buckets.popleft()

    def _add_one_at(self, position: int):
        self.position = position
        self.buckets.append((1, position))
        # Carry rule: whenever a size has three buckets, merge its two oldest
        # into one bucket of double size. The carry can cascade to larger
        # sizes, so repeat until every size has <= 2 buckets.
        while True:
            counts = {}
            for size, _ in self.buckets:
                counts[size] = counts.get(size, 0) + 1
            overflowing = next((s for s, c in sorted(counts.items()) if c > 2), None)
            if overflowing is None:
                break
            idx = [i for i, (size, _) in enumerate(self.buckets) if size == overflowing][:2]
            end_new = self.buckets[idx[1]][1]
            del self.buckets[idx[1]]
            del self.buckets[idx[0]]
            self.buckets.append((overflowing * 2, end_new))
            self.buckets = deque(sorted(self.buckets, key=lambda b: b[1]))
        self._expire()

    def advance_to(self, position: int, bit: int = 0):
        """Consume positions up to ``position``; a 1 only at ``position``."""
        if position <= self.position:
            return
        if bit == 1:
            self._add_one_at(position)
        else:
            self.position = position
            self._expire()

    def add_one(self):
        """Convenience for dense streams: consume the next position as a 1."""
        self._add_one_at(self.position + 1)

    def add_zero(self):
        self.advance_to(self.position + 1, bit=0)

    def count(self) -> float:
        """Estimated number of 1s in the current window.

        Kept as a float: a single bucket of size 1 estimates 0.5, which is the
        honest DGIM answer (the bucket may straddle the window boundary) and
        is within the 50% error bound. Integer truncation would turn that into
        a 100% error.
        """
        if not self.buckets:
            return 0.0
        total = sum(size for size, _ in self.buckets)
        oldest_size = self.buckets[0][0]
        return total - oldest_size / 2

    def memory_used(self) -> int:
        """Number of buckets currently held (the algorithm's memory metric)."""
        return len(self.buckets)


class DecayingWindow:
    """
    Decaying window for detecting attack-rate spikes.
    Instead of keeping exact counts over a sliding window, we decay the count over time.
    """
    def __init__(self, decay_rate=0.9):
        # decay_rate (c) determines how much of the old count is kept each time unit
        # 1 means no decay, 0 means total decay
        self.decay_rate = decay_rate
        self.counts = {} # host -> (decayed_count, last_update_time)
        
    def add_event(self, host, timestamp, is_attack=True):
        if not is_attack:
            return 0
            
        # For simulation, timestamp should be an epoch float or similar.
        # We assume timestamp is passed as a float (seconds).
        current_time = timestamp
        
        if host in self.counts:
            old_count, last_time = self.counts[host]
            # calculate time diff
            time_diff = current_time - last_time
            if time_diff < 0: 
                time_diff = 0
                
            # Decay formula: count * (decay_rate ^ time_diff)
            # This smoothly decays the count over time
            decayed = old_count * (self.decay_rate ** time_diff)
            new_count = decayed + 1
        else:
            new_count = 1
            
        self.counts[host] = (new_count, current_time)
        return new_count
        
    def get_count(self, host, current_time):
        if host not in self.counts:
            return 0
        old_count, last_time = self.counts[host]
        time_diff = current_time - last_time
        if time_diff < 0:
            time_diff = 0
        return old_count * (self.decay_rate ** time_diff)

if __name__ == "__main__":
    window = DecayingWindow(decay_rate=0.5)
    
    # Simulate a spike
    host = "10.0.0.1"
    for i in range(5):
        c = window.add_event(host, float(i), is_attack=True)
        print(f"Time {i}, Count: {c}")
        
    # Wait
    print(f"Time 10, Count: {window.get_count(host, 10.0)}")
