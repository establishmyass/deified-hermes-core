"""Allow `python -m core <command>` execution."""

import sys

from core.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
