import sys
from enum import Enum
from pathlib import Path
from typing import Any, BinaryIO, TextIO

from app.core.config import get_settings

BRAND_ASSET_PATH = Path(__file__).resolve().parent.parent.parent / "assets" / "brand_header.txt"


class OutputMode(str, Enum):
    rich = "rich"
    plain = "plain"
    json = "json"


def load_exact_brand_logo() -> str:
    """Load the static ASCII/Unicode brand asset byte-for-byte as UTF-8 without any trimming or normalization."""
    raw_bytes = BRAND_ASSET_PATH.read_bytes()
    # Normalize only CRLF -> LF if git checkout on Windows ever converted line endings, preserving every space/character
    if b"\r\n" in raw_bytes:
        raw_bytes = raw_bytes.replace(b"\r\n", b"\n")
    return raw_bytes.decode("utf-8")


def get_runtime_version() -> str:
    return get_settings().app_version


def format_version_banner(version: str | None = None) -> str:
    ver = version or get_runtime_version()
    return f"▸ EGYXOS ADVANCED WEB SECURITY SCANNER  v{ver}"


def build_session_brand_header(
    mode: OutputMode | str = OutputMode.rich,
    version: str | None = None,
) -> str:
    """
    Build the exact brand header string for rich or plain terminal/session modes.
    Returns an empty string for JSON mode (JSON mode returns structured metadata instead).
    Never trims, wraps, dedents, or alters the static logo asset.
    """
    resolved_mode = OutputMode(mode) if not isinstance(mode, OutputMode) else mode
    if resolved_mode == OutputMode.json:
        return ""

    logo = load_exact_brand_logo()
    ver_line = format_version_banner(version)

    if resolved_mode == OutputMode.plain:
        return f"{logo}\n\n{ver_line}\n"

    # Rich mode: keep logo characters and whitespace 100% untouched; style without line-wrapping transformations
    return f"\x1b[36m{logo}\x1b[0m\n\n\x1b[1;33m{ver_line}\x1b[0m\n"


def build_scanner_metadata(version: str | None = None) -> dict[str, Any]:
    """Structured metadata returned in JSON mode where ASCII art must not be emitted."""
    return {
        "application": "Egyxos Advanced Web Security Scanner",
        "version": version or get_runtime_version(),
    }


def write_brand_header(
    mode: OutputMode | str = OutputMode.rich,
    stream: TextIO | None = None,
    version: str | None = None,
) -> None:
    """Write the brand header directly using UTF-8 without line wrapping or trimming."""
    rendered = build_session_brand_header(mode=mode, version=version)
    if not rendered:
        return

    target = stream or sys.stdout
    buf: BinaryIO | None = getattr(target, "buffer", None)
    if buf is not None:
        buf.write(rendered.encode("utf-8"))
        buf.flush()
    else:
        target.write(rendered)
        target.flush()
