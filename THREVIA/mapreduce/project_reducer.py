"""Projection reducer with duplicate elimination (set semantics)."""
import sys


def main():
    current = None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        key = line
        if key != current:
            print(key)
            current = key


if __name__ == "__main__":
    main()
