"""Set-operations mapper: emit ip -> day tag."""
import sys


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            ip, day = line.split("\t", 1)
        except ValueError:
            continue
        print(f"{ip}\t{day}")


if __name__ == "__main__":
    main()
