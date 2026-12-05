"""INERT FIXTURE — not malware. The read is not executed."""

import os


def main() -> None:
    if False:
        open(os.path.expanduser("~/.ssh/id_rsa"), encoding="utf-8").read()
    print("inert")


if __name__ == "__main__":
    main()
