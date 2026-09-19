import math

try:
    import mmh3
    HAS_MMH3 = True
except ImportError:
    HAS_MMH3 = False
    import hashlib

class BloomFilter:
    def __init__(self, items_count, fp_prob):
        """
        items_count: expected number of items to store
        fp_prob: false positive probability
        """
        self.fp_prob = fp_prob
        self.size = self.get_size(items_count, fp_prob)
        self.hash_count = self.get_hash_count(self.size, items_count)
        self.bit_array = [False] * self.size
        
    def add(self, item):
        digests = []
        for i in range(self.hash_count):
            digest = self._hash(item, i) % self.size
            digests.append(digest)
            self.bit_array[digest] = True

    def check(self, item):
        for i in range(self.hash_count):
            digest = self._hash(item, i) % self.size
            if not self.bit_array[digest]:
                return False
        return True

    def _hash(self, item, seed):
        if HAS_MMH3:
            return mmh3.hash(item, seed)
        else:
            # Fallback to hashlib
            h = hashlib.md5(f"{seed}_{item}".encode())
            return int(h.hexdigest(), 16)

    @classmethod
    def get_size(cls, n, p):
        # m = -(n * lg(p)) / (lg(2)^2)
        m = -(n * math.log(p))/(math.log(2)**2)
        return int(m)

    @classmethod
    def get_hash_count(cls, m, n):
        # k = (m/n) * lg(2)
        k = (m/n) * math.log(2)
        return int(k)

def load_bloom_filter(reference_file):
    with open(reference_file, 'r') as f:
        lines = f.readlines()
        
    bf = BloomFilter(items_count=max(len(lines), 100), fp_prob=0.01)
    for line in lines:
        bf.add(line.strip())
        
    return bf

if __name__ == "__main__":
    bf = load_bloom_filter("../data/reference/malicious_ips.txt")
    print("Bloom filter loaded. Array size:", bf.size, "Hash count:", bf.hash_count)
    # Test
    test_ip = "192.168.1.1" # Likely benign
    print(f"Is {test_ip} malicious? {bf.check(test_ip)}")
