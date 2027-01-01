"""Whether an evidence file with a known name begins as files of that name do.

A collector passes over a file that is not of its format. That is right for a chance name, but the file can also be the
evidence itself with its first bytes lost, and then the examiner has to know that no record was made of it.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..core.collector_errors import has_only_a_log, is_recycle_record
from ..core.doc_text import OLE_SIGNATURE
from ..core.pst.errors import OtherMsgError, PstError
from ..core.pst.msg import MsgFile

HEAD_BYTES = 512
# WHY: format: these begin with zeros when they are whole: raw volumes and memory, a login table indexed by user number, the
# sparse change journal of NTFS, and the preallocated logs of SQLite, ESE and the registry.
_ZEROS_ARE_NORMAL = re.compile(
    r"(?:\.(?:iso|img|dd|raw|bin|\d{3}|vhd|vmdk|vdi|qcow2|dmg|mem|dmp|vmem|tar|jrs|jtx|jfm|blf|regtrans-ms|log[12]|etl|tmp|swp)"
    r"|/(?:system volume information|\$extend)/.*|-(?:journal|wal|shm)|(?:^|/)(?:lastlog|\$j|\$logfile|\$badclus|pagefile\.sys|hiberfil\.sys|swapfile\.sys))$"
)
_STARTS = tuple(
    (re.compile(pattern), re.compile(start, re.DOTALL))
    for pattern, start in (
        (r"\.odl(?:gz)?$", rb"\x1f\x8b|EBFGONED"),
        (r"/(?:current|last) (?:session|tabs)$|/sessions/(?:session|tabs)_\d+$", rb"SNSS"),
        (r"/cache(?:_data)?/index$", rb"\xc3\xca\x03\xc1|\x30\x5c\x72\xa7"),
        (r"cache(?:/cache_data)?/data_[0-3]$", rb"\xc3\xca\x04\xc1"),
        (r"/\$mft(?:mirr)?$", rb"FILE|BAAD"),
        (r"/\$boot$", rb"...(?:NTFS    |EXFAT   )"),
        # WHY: format: the header of a write-ahead log has 32 bytes, that of a tracev3 file 224; SQLite and macOS ignore less.
        (r"-wal$", rb"\x37\x7f\x06[\x82\x83]|.{0,31}\Z"),
        (r"/skype/[^/]+/main\.db$|/zoomus\.db$", rb"SQLite format 3\0"),
        (r"\.tracev3$", rb"\x00\x10\x00\x00|.{0,223}\Z"),
        # WHY: evidence: of 24 files of Windows 7 and 10 each is compressed (MEM0, MAM) or begins with a small number.
        (r"/prefetch/ag[^/]*\.db$", rb"MEM0|MAM|[^\0]\0\0\0"),
    )
)
# WHY: format: an .xml file can hold a compiled view (XBF) or the binary XML of Android, so only known ones are listed.
_TEXT = re.compile(
    r"\.(?:csv|jsonl?|ini|reg|conf|cfg|service|timer|pub|ppk|vmls|vmx|vbox|dpl|html?|mht|eml|emlx|mbox|ics|vcf|rdp)$"
    r"|/etc/(?:passwd|group|shadow|hostname|os-release|cron\.d/[^/]+|crontab)$|/\.(?:bash|zsh|sh)_history$|/winevt/logs/[^/]*\.xml$|/virtualbox\.xml$|/consolehost_history\.txt$|/prefs\.js$|/meeting_saved_[^/]*\.txt$"
    r"|/\.?ssh/(?:config|known_hosts|authorized_keys|id_[a-z0-9]+|[a-z_0-9]*_key)$|/var/log/(?:.*/)?[^/]*(?:log|messages|syslog|secure)$|/var/lib/dpkg/status$"
    r"|/logfiles/firewall/[^/]*\.log(?:\.old)?$|/teamviewer/(?:[^/]+/)*(?:connections[^/]*\.txt|teamviewer[^/]*\.log)$|/anydesk/(?:[^/]+/)*[^/]*trace(?:\.txt)?$"
    r"|/dropbox/(?:instance\d+/)?host\.db$|/emule/(?:[^/]+/)*ac_searchstrings\.dat$"
    r"|/setupapi\.[a-z.]*log$|/(?:imap)?mail/(?:[^/]+/)+[^/.]+$|/(?:mcafee|ahnlab|windows defender)/.*\.(?:log|txt)$"
)
_BINARY_NAMES = re.compile(r"/var/log/(?:journal/.*|wtmp.*|btmp.*|lastlog|faillog|sa/.*)$|\.(?:gz|xz|bz2|zst)$")
_MBOX = re.compile(r"\.mbox$|/(?:imap)?mail/(?:[^/]+/)+(?:inbox|sent|trash|drafts|archives?|junk)$")
_CONTROLS = bytes(set(range(32)) - set(b"\t\n\f\r\x1b"))


def begins_wrong(path: Path, head: bytes) -> bool:
    """Whether ``head``, the first :data:`HEAD_BYTES` of the file at ``path``, cannot be the start of a whole one."""
    if not head:
        return has_only_a_log(path)
    if head[4:7] == b"PA3":
        # WHY: format: Windows keeps the older versions of its own text files as differences (PA30, PA31) under their names;
        # one Windows 11 PC has more than 600 of them in WinSxS.
        return False
    place = "/" + path.as_posix().lower().lstrip("/")
    if is_recycle_record(path):
        return False
    if not any(head):
        return (len(head) == HEAD_BYTES or _TEXT.search(place) is not None) and not _ZEROS_ARE_NORMAL.search(place)
    if place.endswith(".msg") and not head.startswith(OLE_SIGNATURE):
        return _is_outlook_item(path)
    for pattern, start in _STARTS:
        if pattern.search(place):
            return start.match(head) is None
    if head.startswith(b"\x1f\x8b") and place.endswith((".htm", ".html")):
        return False
    if _MBOX.search(place) and not head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"From "):
        return True
    return bool(_TEXT.search(place)) and not _BINARY_NAMES.search(place) and not _may_be_text(head)


def _is_outlook_item(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            MsgFile(stream)
    except OtherMsgError:
        return False
    except PstError:
        pass
    return True


def _may_be_text(head: bytes) -> bool:
    """WHY: format: text holds next to no control characters; UTF-16 is told by its zero in every other byte. Zeros behind the text are room
    that a program reserved, or what a power failure left, and say nothing of the start."""
    text = head.rstrip(b"\0")
    head = text + bytes(len(text) % 2) if len(head) - len(text) > 1 else head
    if head.startswith((b"\xff\xfe", b"\xfe\xff")) or max(head[::2].count(0), head[1::2].count(0)) > len(head) // 5 > min(head[::2].count(0), head[1::2].count(0)):
        return True
    return len(head) - len(head.translate(None, _CONTROLS)) <= len(head) // 25
