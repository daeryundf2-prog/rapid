import functools
import importlib.abc
import importlib.util
import os
import sys

# WHY: E01 extraction tests compare copied evidence files; on-demand trees are opted into by the tests that cover them.
os.environ.setdefault("RAPIDTRIAGE_E01_MATERIALIZE", "full")
# WHY: extraction leaves 20 GB of the drive free and takes no evidence out of an image below that; the synthetic images need
# a few MB, and the tests of the reserve set it themselves.
os.environ.setdefault("RAPIDTRIAGE_NATIVE_MIN_FREE_GB", "0")

from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

LOOPBACK_TEST_BASE_URL = "http://127.0.0.1"


def _default_loopback_base_url(client_class: type) -> None:
    """Make ``TestClient(app)`` send ``Host: 127.0.0.1`` instead of starlette's ``testserver``.

    The API only answers loopback hosts; ``testserver`` is not one in production, so test
    clients present the loopback host the console really uses. An explicit ``base_url``
    still wins (the host-allowlist test passes ``http://testserver`` on purpose).
    """
    original = client_class.__init__

    @functools.wraps(original)
    def __init__(self, app, base_url=LOOPBACK_TEST_BASE_URL, *args, **kwargs):
        original(self, app, base_url, *args, **kwargs)

    client_class.__init__ = __init__


class _LoopbackTestClientFinder(importlib.abc.MetaPathFinder):
    """Applies :func:`_default_loopback_base_url` when a test first imports ``starlette.testclient``.

    Patching at import time keeps test modules that never use the API from paying for the
    httpx/starlette import.
    """

    def find_spec(self, fullname, path, target=None):
        if fullname != "starlette.testclient":
            return None
        sys.meta_path.remove(self)
        spec = importlib.util.find_spec(fullname)
        if spec is None or spec.loader is None:
            return spec
        load = spec.loader.exec_module

        def exec_module(module):
            load(module)
            _default_loopback_base_url(module.TestClient)

        spec.loader.exec_module = exec_module
        return spec


if "starlette.testclient" in sys.modules:
    _default_loopback_base_url(sys.modules["starlette.testclient"].TestClient)
else:
    sys.meta_path.insert(0, _LoopbackTestClientFinder())
