"""Identify command-shaped strings in carved WMI consumer candidates."""

import re
from collections.abc import Iterable

# ExecutablePath can contain an unquoted absolute path with spaces.
# CommandLineTemplate can quote its executable or follow it with arguments.
_SUFFIX = r"\.(?:exe|com|bat|cmd)"
WMI_COMMAND = re.compile(
    r"^\s*(?:"
    rf'(?:[a-z]:\\|\\\\)[^:"<>|\r\n]+?{_SUFFIX}'
    rf'|"[^"]+{_SUFFIX}"'
    rf"|'[^']+{_SUFFIX}'"
    rf"""|[^\s"']+{_SUFFIX}"""
    r")(?=\s|$)",
    re.IGNORECASE,
)


def wmi_command_candidates(values: Iterable[str], properties: Iterable[object]) -> list[str]:
    """Interpret executable suffixes in the context of a carved consumer window."""
    fields = {str(field).casefold() for field in properties}
    has_path = "executablepath" in fields
    has_template = "commandlinetemplate" in fields
    if has_path and not has_template:
        return [value for value in values if WMI_COMMAND.fullmatch(value)]
    if has_template and not has_path:
        return [value for value in values if WMI_COMMAND.match(value)]

    # WHY: with both or neither field in the evidence, a suffix inside an unquoted name does not delimit arguments.
    commands = []
    for value in values:
        match = WMI_COMMAND.match(value)
        if not match:
            continue
        arguments = value[match.end():].lstrip()
        if (
            WMI_COMMAND.fullmatch(value)
            or value.startswith(('"', "'"))
            or arguments.startswith(("/", "-", '"'))
        ):
            commands.append(value)
    return commands
