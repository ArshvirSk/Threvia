"""Hadoop Streaming reducer for the per-IP traffic summary benchmark."""
import sys


def main():
    current, total_bytes, flows, destinations = None, 0, 0, set()

    def emit():
        if current is not None:
            print(f"{current}\t{total_bytes}\t{flows}\t{len(destinations)}")

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            key, value = line.split("\t", 1)
            byte_count, dst = value.split(",", 1)
        except ValueError:
            continue
        if key != current:
            emit()
            current, total_bytes, flows, destinations = key, 0, 0, set()
        total_bytes += int(byte_count)
        flows += 1
        destinations.add(dst)
    emit()


if __name__ == "__main__":
    main()
