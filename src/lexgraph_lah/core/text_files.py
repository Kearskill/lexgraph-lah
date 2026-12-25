"""Turns the bytes of a text file into text, and refuses files that only look like one."""

from __future__ import annotations

import codecs

# Document types that no reader here understands
UNREADABLE_SUFFIXES = frozenset({".doc", ".rtf", ".odt"})
_NOT_TEXT = {
    b"\xd0\xcf\x11\xe0": "an old Office file (.doc, .xls), or one with a password",
    b"{\\rtf": "an RTF file",
}


def decode_text_file(data: bytes) -> str:
    """Text is UTF-8, or UTF-16 if the file says so, as Windows Notepad can save it.

    Raises ValueError for a document that would be checked as garbage otherwise.
    """
    for start, kind in _NOT_TEXT.items():
        if data.startswith(start):
            raise ValueError(
                f"This is {kind}. Save it as .docx or .xlsx, without a password."
            )
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")
