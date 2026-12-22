import os

from .core.image_io import IMAGE_MAX_PIXELS

__all__ = ["cli"]
__version__ = "0.2.0"

# WHY: OpenCV reads this ceiling once, when cv2 loads (default about 1G pixels); every cv2 import in
# rapidtriage runs after this package init, so no evidence image header can make it allocate more
# than the decode ceiling Pillow and the media guard use. An operator's own value is kept.
os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", str(IMAGE_MAX_PIXELS))
# WHY: OpenBLAS reserves about 32 million bytes of commit per CPU thread when numpy loads (measured: 672 MB on a
# 20-thread PC, 61 MB with one), and rapidtriage calls no linear algebra. An operator's own value is kept.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
