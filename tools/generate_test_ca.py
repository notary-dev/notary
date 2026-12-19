"""Generates a CA and test certificates (the code lives in ``notary.testca``).

Run it from a checkout with ``python -m tools.generate_test_ca``.
"""

from notary.testca import *  # noqa: F403
from notary.testca import main

if __name__ == "__main__":
    main()
