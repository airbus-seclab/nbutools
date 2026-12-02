#!/usr/bin/env python3
import sys

# Direct script invocation bypasses the installer's Requires-Python check.
if sys.version_info < (3, 11):  # noqa: UP036
    sys.exit("nbuscan requires Python 3.11 or later.")

from GetConfigInfos import main

main.main()
