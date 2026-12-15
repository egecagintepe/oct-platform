"""Safe defang and refang string transformations without network side effects."""

from __future__ import annotations

import re

from sentinel.core.types import ObservableType

_REFANG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bhxxps://"), "https://"),
    (re.compile(r"(?i)\bhxxp://"), "http://"),
    (re.compile(r"(?i)\bfxp://"), "ftp://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"\[:\]|\(:\)|\{:\}"), ":"),
    (re.compile(r"(?i)\[@\]|\[at\]|\(at\)"), "@"),
    (re.compile(r"\[/\]|\(/\)"), "/"),
)


def refang(value: str) -> str:
    """Convert defanged IOC text back to standard representation for parsing."""
    result = value.strip()
    for pattern, replacement in _REFANG_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def defang(canonical_value: str, obs_type: ObservableType) -> str:
    """Render an IOC safely so UI/exports do not auto-link or trigger clicks."""
    if obs_type == ObservableType.URL:
        out = canonical_value
        if out.startswith("https://"):
            out = "hxxps://" + out[len("https://") :]
        elif out.startswith("http://"):
            out = "hxxp://" + out[len("http://") :]
        # Defang host dots while keeping path readable
        scheme_idx = out.find("://")
        if scheme_idx != -1:
            prefix = out[: scheme_idx + 3]
            rest = out[scheme_idx + 3 :]
            slash_idx = rest.find("/")
            if slash_idx == -1:
                return prefix + rest.replace(".", "[.]")
            host_part = rest[:slash_idx].replace(".", "[.]")
            path_part = rest[slash_idx:]
            return prefix + host_part + path_part
        return out.replace(".", "[.]")

    if obs_type in (ObservableType.DOMAIN, ObservableType.IPV4):
        return canonical_value.replace(".", "[.]")

    if obs_type == ObservableType.EMAIL and "@" in canonical_value:
        local, domain = canonical_value.split("@", 1)
        return f"{local}[@]{domain.replace('.', '[.]')}"

    return canonical_value
