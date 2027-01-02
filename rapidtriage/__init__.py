import os
import sys

if sys.argv[:1] == ["-m"] and sys.path and not getattr(sys.flags, "safe_path", False):
    # WHY: modules come from the installation, not from the working folder, which may hold evidence; a source checkout
    # keeps its own root. With safe_path set the first entry is the standard library and stays.
    _checkout = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if os.path.normcase(os.path.realpath(sys.path[0])) != os.path.normcase(os.path.realpath(_checkout)):
        del sys.path[0]

import csv
import ctypes
import shutil

from .core.image_io import IMAGE_MAX_PIXELS

if sys.platform == "win32":
    # WHY: tools and libraries are found through PATH and the system folders only, as on the other platforms, so the
    # result for the same evidence does not depend on the folder the program is started in.
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    ctypes.WinDLL("kernel32").SetDllDirectoryW("")
    _stdlib_which = shutil.which

    def _which(cmd, mode=os.F_OK | os.X_OK, path=None):
        """``shutil.which`` in the absolute folders of the search path."""
        if os.path.dirname(cmd):
            return _stdlib_which(cmd, mode, path)
        search = os.environ.get("PATH", os.defpath) if path is None else path
        folders = [folder for folder in search.split(os.pathsep) if os.path.isabs(folder)]
        # WHY: a relative or empty entry means the working folder, often the evidence, in every Python version. Python 3.11
        # also adds that folder first unless the path names it: name it last, refuse a hit there.
        found = _stdlib_which(cmd, mode, os.pathsep.join([*folders, os.curdir]))
        return None if found is not None and os.path.dirname(found) == os.curdir else found

    shutil.which = _which

__all__ = ["cli"]
__version__ = "0.2.3"

# WHY: OpenCV reads this ceiling once, when cv2 loads (default about 1G pixels); every cv2 import in
# rapidtriage runs after this package init, so no evidence image header can make it allocate more
# than the decode ceiling Pillow and the media guard use. An operator's own value is kept.
os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", str(IMAGE_MAX_PIXELS))
# WHY: OpenCV writes an English error to the console for every damaged or unsupported picture of the evidence; the rows of
# those pictures say so themselves. An operator's own value is kept.
os.environ.setdefault("OPENCV_LOG_LEVEL", "FATAL")
# WHY: OpenBLAS reserves about 32 million bytes of commit per CPU thread when numpy loads (measured: 672 MB on a
# 20-thread PC, 61 MB with one), and rapidtriage calls no linear algebra. An operator's own value is kept.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

# WHY: the csv module refuses fields over 131,072 characters, and one long message or event payload then ended the
# whole evidence file. The limit belongs to the process; it still bounds the field that an unclosed quote opens.
csv.field_size_limit(16 * 1024 * 1024)

if "RAPIDTRIAGE_ON_DEMAND_TREES" in os.environ:
    # WHY: a collection process reads the evidence of an on-demand E01 tree that its parent serves.
    from .core.on_demand_open import attach_inherited

    attach_inherited()
