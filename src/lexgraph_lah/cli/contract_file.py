"""Reads the contract that a command was given: Word, PDF or plain text."""

from __future__ import annotations

from pathlib import Path

from lexgraph_lah.ingestion.contract_ast import extract_contract_paragraphs


def read_contract_text(path: Path) -> str:
    """The text of the file. Raises ValueError when there is none to check."""
    text = extract_contract_paragraphs(file_bytes=path.read_bytes(), filename=path.name)
    if not text[2].strip():
        raise ValueError(f"No text found in {path.name}.")
    return text[2]
