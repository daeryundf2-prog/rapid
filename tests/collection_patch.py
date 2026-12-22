"""Replace a collection index lookup for its callers inside and outside the package."""

from collections.abc import Iterator
from contextlib import contextmanager
from unittest.mock import DEFAULT, patch

from rapidtriage.core import collection_index


@contextmanager
def patch_lookup(name: str, new=DEFAULT, **options) -> Iterator[object]:
    """``patch.object(collection_index, name, ...)``, also seen by the functions of its ``lookup`` module."""
    with patch.object(collection_index, name, new, **options) as replaced:
        with patch.object(collection_index.lookup, name, getattr(collection_index, name)):
            yield replaced
