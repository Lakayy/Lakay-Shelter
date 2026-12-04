import os

import pytest

from lakayshelter.crypto import KdfParams


@pytest.fixture
def fast_kdf() -> KdfParams:
    """Cheap (but still above the minimum) Argon2id params for fast tests."""
    return KdfParams(salt=os.urandom(16), memory_kib=65536, iterations=1, lanes=1)
