import math

try:
    import mmh3
    HAS_MMH3 = True
except ImportError:
    HAS_MMH3 = False
    import hashlib

class FlajoletMartin:
    """
    Estimates the number of distinct elements (e.g., attacker IPs) in a stream.
    """
    def __init__(self, num_hashes=10):
        self.num_hashes = num_hashes
        self.max_trailing_zeros = [0] * num_hashes
        
    def _hash(self, item, seed):
        if HAS_MMH3:
            # mmh3 returns a 32-bit signed int, we want unsigned for bit operations
            return mmh3.hash(item, seed) & 0xFFFFFFFF
        else:
            h = hashlib.md5(f"{seed}_{item}".encode())
            # taking first 8 hex chars (32 bits)
            return int(h.hexdigest()[:8], 16)
            
    def _trailing_zeros(self, num):
        if num == 0:
            return 32
        zeros = 0
        while (num & 1) == 0:
            zeros += 1
            num >>= 1
        return zeros

    def add(self, item):
        for i in range(self.num_hashes):
            h_val = self._hash(item, i)
            tz = self._trailing_zeros(h_val)
            if tz > self.max_trailing_zeros[i]:
                self.max_trailing_zeros[i] = tz

    def estimate(self):
        # Average the values (or use median of averages for better accuracy)
        # Using simple average for basic estimation
        avg_r = sum(self.max_trailing_zeros) / self.num_hashes
        # Formula: 2^R / phi, where phi ~ 0.77351
        phi = 0.77351
        return (2 ** avg_r) / phi

if __name__ == "__main__":
    fm = FlajoletMartin(num_hashes=10)
    # Add 1000 distinct items
    for i in range(1000):
        fm.add(f"192.168.1.{i}")
        # Add some duplicates
        if i % 2 == 0:
            fm.add(f"192.168.1.{i}")
            
    print(f"Actual: 1000, Estimated: {fm.estimate():.2f}")
