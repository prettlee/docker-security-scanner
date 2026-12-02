"""Module entry point for `python3 -m dockscan.kubernetes`."""

import sys

from dockscan.kubernetes.cli import main

if __name__ == "__main__":
    sys.exit(main())
