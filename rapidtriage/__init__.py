import csv
import os

from .core.image_io import IMAGE_MAX_PIXELS

__all__ = ["cli"]
__version__ = "0.2.0"

# WHY: OpenCV reads this ceiling once, when cv2 loads (default about 1G pixels); every cv2 import in
# rapidtriage runs after this package init, so no evidence image header can make it allocate more
# than the decode ceiling Pillow and the media guard use. An operator's own value is kept.
os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", str(IMAGE_MAX_PIXELS))

# WHY: the csv module refuses fields over 131,072 characters, and one long message or event payload then ended the
# whole evidence file. The limit belongs to the process; it still bounds the field that an unclosed quote opens.
csv.field_size_limit(16 * 1024 * 1024)
