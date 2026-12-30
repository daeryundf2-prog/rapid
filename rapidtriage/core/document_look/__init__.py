"""How a document begins, for a small picture of it, and how its first pages, slides or a sheet look beside its text.

Nothing is calculated, no macro runs and nothing that the document links to is read."""

from .look import DOCUMENT_LOOK_EXTENSIONS, TOOK_TOO_LONG, document_look
from .pane import document_pane
from .stored_picture import stored_picture

__all__ = ["DOCUMENT_LOOK_EXTENSIONS", "TOOK_TOO_LONG", "document_look", "document_pane", "stored_picture"]
