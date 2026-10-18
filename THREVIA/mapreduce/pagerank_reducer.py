"""PageRank reducer: sums one row of M*v (all contributions to a node)."""
import sys


def main():
    current, total = None, 0.0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            node, value = line.split("\t")
        except ValueError:
            continue
        if node != current:
            if current is not None:
                print(f"{current}\t{total:.12f}")
            current, total = node, 0.0
        total += float(value)
    if current is not None:
        print(f"{current}\t{total:.12f}")


if __name__ == "__main__":
    main()
