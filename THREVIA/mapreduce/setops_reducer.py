"""Set-operations reducer: membership of each IP in the two daily sets.

Emits ``ip \t day_a_present \t day_b_present``; the driver applies
union/intersection/difference semantics to these membership rows.
"""
import os
import sys


def main():
    day_a = os.environ.get("SETOPS_DAY_A", "")
    day_b = os.environ.get("SETOPS_DAY_B", "")
    current, days = None, set()

    def emit():
        if current is not None:
            print(f"{current}\t{int(day_a in days)}\t{int(day_b in days)}")

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            ip, day = line.split("\t", 1)
        except ValueError:
            continue
        if ip != current:
            emit()
            current, days = ip, set()
        days.add(day)
    emit()


if __name__ == "__main__":
    main()
