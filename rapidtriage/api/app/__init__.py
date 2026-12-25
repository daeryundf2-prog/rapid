"""The local web API: the application served to the console, and the factory that builds it."""

from .factory import create_app

__all__ = ["app", "create_app"]

# The served app builds the search index after each run (RAPIDTRIAGE_SEARCH_AUTO_INDEX=0 turns it off).
app = create_app(auto_search_index=True)
