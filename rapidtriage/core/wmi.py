"""Identify command-shaped strings in carved WMI consumer candidates."""

import re

# ExecutablePath can contain an unquoted absolute path with spaces.
# CommandLineTemplate can quote its executable or follow it with arguments.
_SUFFIX = r"\.(?:exe|com|bat|cmd)"
WMI_COMMAND = re.compile(
    r"^\s*(?:"
    rf'(?:[a-z]:\\|\\\\)[^:"<>|\r\n]+{_SUFFIX}\s*$'
    rf'|"[^"]+{_SUFFIX}"'
    rf"|'[^']+{_SUFFIX}'"
    rf"""|[^\s"']+{_SUFFIX}"""
    r")(?=\s|$)",
    re.IGNORECASE,
)
