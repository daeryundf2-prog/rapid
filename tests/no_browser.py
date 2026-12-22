"""Tests never open a real browser (shared GUI Mac: a token tab once stole focus from GUI tests).

``rapidtriage web`` on a loopback host opens the console in the default browser once the server answers,
unless ``RAPIDTRIAGE_NO_BROWSER`` is set. Importing this module sets that default for the process
and replaces ``webbrowser.open*`` with a recorder, so even a test that clears the environment can
only record the URL. Import it in every test module that starts the web server.
"""

from __future__ import annotations

import os
import webbrowser

os.environ.setdefault("RAPIDTRIAGE_NO_BROWSER", "1")

OPENED: list[str] = []


def _record(url: str, *_args: object, **_kwargs: object) -> bool:
    OPENED.append(url)
    return True


webbrowser.open = _record  # type: ignore[assignment]
webbrowser.open_new = _record  # type: ignore[assignment]
webbrowser.open_new_tab = _record  # type: ignore[assignment]
