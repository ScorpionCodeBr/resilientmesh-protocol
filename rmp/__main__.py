"""Allow ``python -m rmp`` as an alias for ``python -m rmp.cli``."""

import sys

from rmp.cli import main

if __name__ == "__main__":
    sys.exit(main())
