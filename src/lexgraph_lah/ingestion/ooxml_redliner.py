"""Exports a checked contract as a Word file with tracked changes and comments."""

from __future__ import annotations

import bisect
import io
import re
import zipfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import pairwise
from typing import Any, cast
from xml.etree import ElementTree as ET

from lxml import etree

from lexgraph_lah.compliance.clause_edits import instead, merge, sentence_at
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.ooxml_edit import (
    ParagraphEditor,
    RevisionIds,
    add_words,
    find_copy,
)
from lexgraph_lah.ingestion.text_canonicalizer import is_malay
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.citation import without_own_numbers

W_NS = _ox.W_URI
_W = f"{{{W_NS}}}"
_INITIALS = "LG"
_NO_CHANGE = "no redline required"
_LINE_RE = re.compile(r"\S[^\n]*")
# How a comment names the weight of a finding, in EN and BM.
_WEIGHT = {
    _d.RiskSeverity.CRITICAL: ("Critical risk", "Risiko kritikal"),
    _d.RiskSeverity.HIGH: ("High risk", "Risiko tinggi"),
    _d.RiskSeverity.MEDIUM: ("Medium risk", "Risiko sederhana"),
    _d.RiskSeverity.LOW: ("Low risk", "Risiko rendah"),
}
_GOOD_PRACTICE = (
    "Good practice, not required by law",
    "Amalan baik, tidak diwajibkan oleh undang-undang",
)
_NOT_YET = ("Not in force yet", "Belum berkuat kuasa")


@dataclass(slots=True)
class _Line:
    """A stretch of the contract's text that has a Word paragraph of its own."""

    start: int
    end: int
    paragraph: etree._Element


class _Page:
    """The contract in Word, with a paragraph for each line and each clause of its text.

    Positions are those of the characters in the text. Make changes from the last to the
    first, and comments before changes.
    """

    def __init__(
        self, text: str, clause_starts: list[int], *, author: str, date: str
    ) -> None:
        self.root = etree.Element(
            f"{_W}document", nsmap=cast(Any, {"w": W_NS, "r": _ox.R_URI})
        )
        body = _ox.w_lxml_sub(self.root, "body")
        self._ids, self._author, self._date = RevisionIds(self.root), author, date
        self._lines: list[_Line] = []
        for m in _LINE_RE.finditer(text):
            cuts = [b for b in sorted(clause_starts) if m.start() < b < m.end()]
            for start, end in pairwise([m.start(), *cuts, m.end()]):
                words = text[start:end].rstrip()
                paragraph = _ox.w_lxml_sub(body, "p")
                # One character at a time, so that the length stays the same.
                shown = "".join(map(_ox.xml_safe, words))
                add_words(_ox.w_lxml_sub(paragraph, "r"), shown)
                self._lines.append(_Line(start, start + len(words), paragraph))
        _ox.w_lxml_sub(body, "sectPr")
        self.comments: list[tuple[int, str, str, str, str]] = []

    def _editor(self, line: _Line) -> ParagraphEditor:
        return ParagraphEditor(
            line.paragraph,
            author=self._author,
            date=self._date,
            new_id=self._ids.next,
        )

    def comment(self, text: str, start: int = 0, end: int | None = None) -> None:
        """Attaches a comment to the words from `start` to `end` in one paragraph."""
        if not self._lines:
            return
        at = bisect.bisect_right([x.end for x in self._lines], start)
        line = self._lines[min(at, len(self._lines) - 1)]
        first = max(start, line.start)
        last = line.end if end is None else min(max(end, first), line.end)
        number = len(self.comments)
        self._editor(line).comment(number, first - line.start, last - line.start)
        self.comments.append((number, self._author, _INITIALS, self._date, text))

    def change(self, edit: _d.ClauseEdit) -> None:
        """Makes a tracked change, over several paragraphs when it has to be."""
        held = [x for x in self._lines if x.start < edit.end and x.end > edit.start]
        if not held:
            before = [x for x in self._lines if x.start <= edit.start] or self._lines
            if before:
                at = min(max(edit.start, before[-1].start), before[-1].end)
                at -= before[-1].start
                self._editor(before[-1]).change(at, at, edit.new_text)
            return
        for i, line in reversed(list(enumerate(held))):
            editor, words = self._editor(line), "" if i else edit.new_text
            start = max(edit.start, line.start) - line.start
            end = min(edit.end, line.end) - line.start
            if not words and (start, end) == (0, len(editor.text)):
                editor.remove()
            else:
                editor.rewrite(words, start, end)


def _edits(finding: _d.ClauseAudit) -> list[_d.ClauseEdit]:
    """What a finding changes in its quotation. Nothing when it only gives advice."""
    if finding.edits is not None:
        return finding.edits
    wording = finding.recommended_redline.strip()
    if (
        not wording
        or wording.lower().startswith(_NO_CHANGE)
        or wording == finding.exact_quote.strip()
    ):
        return []
    return instead(finding.exact_quote, wording, finding.category)


def _comment_text(
    finding: _d.ClauseAudit, statutes: dict[str, _d.StatutoryNode], *, quoted: bool
) -> str:
    """What is wrong, under which law, and what we suggest if no change shows it."""
    malay = is_malay(finding.rationale)
    weight = (
        _GOOD_PRACTICE
        if finding.is_voluntary_guideline
        else _NOT_YET
        if finding.is_pre_commencement_advisory
        else _WEIGHT[finding.severity]
    )[malay]
    lines = [
        f"{weight}: {finding.category} ({finding.clause_id})",
        without_own_numbers(finding.rationale),
    ]
    if not quoted:
        lines.insert(1, f"“{finding.exact_quote}”")
    wording = finding.recommended_redline.strip()
    if (
        wording
        and not wording.lower().startswith(_NO_CHANGE)
        and not (quoted and _edits(finding))
    ):
        lines.append(f"{'Cadangan' if malay else 'Suggestion'}: {wording}")
    if finding.violated_statute_ids:
        laws = [
            statutes[i].reference if i in statutes else i
            for i in finding.violated_statute_ids
        ]
        lines.append(f"{'Asas' if malay else 'Basis'}: {'; '.join(laws)}")
    return "\n".join(lines)


def _about_the_check(
    document_id: str,
    findings: list[_d.ClauseAudit],
    envelope: _d.CompositeDeonticEnvelope | None,
    manifest: _d.ComplianceAttestationManifest | None,
) -> str:
    """What was checked, for the comment at the start of the document."""
    source = manifest or envelope
    if source is None:
        return ""
    count = Counter(f.severity for f in findings)
    found = [
        f"{n} {weight.value.lower()}" for weight in _WEIGHT if (n := count[weight])
    ]
    summary = (
        f"Checked by LexGraph LAH: {document_id}, against the law as of"
        f" {source.as_of_date.isoformat()}."
        f" Findings: {', '.join(found) or 'none'}."
        " This is an automated check and not legal advice."
    )
    lines = [summary]
    if envelope and envelope.regimes_evaluated:
        laws = (r.replace("ACT_", "Act ") for r in envelope.regimes_evaluated)
        lines.append(f"Laws: {', '.join(laws).replace('_', ' ')}")
    if manifest:
        lines.append(
            f"Record {manifest.manifest_id}: SHA-256 {manifest.manifest_sha256};"
            f" text checked {manifest.input_doc_sha256}"
        )
    return "\n".join(lines)


def compile_track_changes_docx(
    document_id: str,
    raw_text: str,
    findings: list[_d.ClauseAudit],
    active_statutes: list[_d.StatutoryNode] | None = None,
    deontic_envelope: _d.CompositeDeonticEnvelope | None = None,
    contract_ast: _d.ContractASTGraph | None = None,
    manifest: _d.ComplianceAttestationManifest | None = None,
    rehydrate_pii: bool = True,
    pii_vault: ReversiblePIIVault | None = None,
    pii_placeholders: dict[str, str] | None = None,
    author: str = "lexgraph-lah",
    timestamp_iso: str | None = None,
) -> bytes:
    """Writes the contract as a Word file in which the suggestions are tracked changes.

    Only the words that a finding changes are marked. What is wrong, and under which law,
    stands in a comment on those words.
    """
    text = contract_ast.scrubbed_text if contract_ast else raw_text
    clauses = {c.clause_id: c for c in contract_ast.clauses} if contract_ast else {}
    page = _Page(
        text,
        [c.start_char for c in clauses.values() if c.section_type != "SCHEDULE"],
        author=author,
        date=timestamp_iso or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    statutes = {s.node_id: s for s in active_statutes or ()}
    if about := _about_the_check(document_id, findings, deontic_envelope, manifest):
        page.comment(about)
    placed: list[tuple[int, int, list[_d.ClauseEdit]]] = []
    for finding in findings:
        clause = clauses.get(finding.clause_id)
        near = clause.start_char if clause else 0
        spot = find_copy(finding.exact_quote, text, {}, near)
        note = _comment_text(finding, statutes, quoted=spot is not None)
        if spot is None:
            page.comment(note)
            continue
        start, end, where = spot
        edits = [
            e.model_copy(update={"start": start + a, "end": start + b})
            for e in _edits(finding)
            for a, b in (where.span(e.start, e.end),)
        ]
        if edits:  # the comment belongs to the sentence that changes
            first = sentence_at(
                text[start:end], edits[0].start - start, edits[0].end - start
            )
            page.comment(note, start + first[0], start + first[1])
        else:
            page.comment(note, start, end)
        placed.append((start, end, edits))
    for edit in reversed(_joined(text, placed)):
        page.change(edit)

    fill = _filler(pii_vault, pii_placeholders) if rehydrate_pii else str
    for node in page.root.iter(f"{_W}t", f"{_W}delText"):
        node.text = _ox.xml_safe(fill(node.text or ""))
    comments = [(*c[:4], fill(c[4])) for c in page.comments]
    return _ox.write_deterministic_zip(
        _ox.minimal_docx_parts(
            _ox.lxml_bytes(page.root), _ox.merge_comments_xml(None, comments)
        ),
        sort_keys=False,
        fixed_dt=None,
    )


def _joined(
    text: str, placed: list[tuple[int, int, list[_d.ClauseEdit]]]
) -> list[_d.ClauseEdit]:
    """The changes of all findings in order. Those to the same words become one."""
    out: list[_d.ClauseEdit] = []
    groups: list[tuple[int, int, list[_d.ClauseEdit]]] = []
    for start, end, edits in sorted(placed, key=lambda p: p[:2]):
        if groups and start < groups[-1][1]:
            first, last, some = groups[-1]
            groups[-1] = first, max(last, end), some + edits
        else:
            groups.append((start, end, list(edits)))
    for start, end, edits in groups:
        moved = [
            e.model_copy(update={"start": e.start - start, "end": e.end - start})
            for e in edits
        ]
        out += [
            e.model_copy(update={"start": e.start + start, "end": e.end + start})
            for e in merge(text[start:end], moved)
        ]
    return out


def _filler(
    vault: ReversiblePIIVault | None, placeholders: dict[str, str] | None
) -> Callable[[str], str]:
    """Puts masked personal data back into a text."""

    def _fill(text: str) -> str:
        known = vault.rehydrate(text) if vault is not None else text
        return _ox.rehydrate_with_count(known, placeholders)[0]

    return _fill


def inspect_ooxml_docx(docx_bytes: bytes) -> dict[str, Any]:
    """Parse a Track-Changes `.docx` archive and summarize `<w:del>`, `<w:ins>`, and `<w:comment>`."""
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
        names = set(zf.namelist())
        doc_root = ET.fromstring(zf.read("word/document.xml"))
        com_root = (
            ET.fromstring(zf.read("word/comments.xml"))
            if "word/comments.xml" in names
            else None
        )
        settings_xml = (
            zf.read("word/settings.xml").decode("utf-8", errors="ignore")
            if "word/settings.xml" in names
            else ""
        )
    ns = f"{{{W_NS}}}"

    def _collect(
        root: ET.Element | None, tag: str, txt_tag: str, with_id: bool = False
    ) -> list[dict[str, str]]:
        if root is None:
            return []
        return [
            {
                "author": el.attrib.get(f"{ns}author", ""),
                "text": "".join(t.text or "" for t in el.iter(f"{ns}{txt_tag}")),
                **({"id": el.attrib.get(f"{ns}id", "")} if with_id else {}),
            }
            for el in root.iter(f"{ns}{tag}")
        ]

    return {
        "track_revisions_enabled": "trackRevisions" in settings_xml,
        "deletions": _collect(doc_root, "del", "delText"),
        "insertions": _collect(doc_root, "ins", "t"),
        "comments": _collect(com_root, "comment", "t", with_id=True),
    }
