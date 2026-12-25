"""Shared OOXML XML/ZIP builders, safe parsers, comment/rels patchers, and PII rehydration."""

from __future__ import annotations

import io
import json
import re
import zipfile
from typing import Any, cast

from lxml import etree

W_URI = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_URI = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
XML_URI = "http://www.w3.org/XML/1998/namespace"
_W = f"{{{W_URI}}}"
_R = f"{{{R_URI}}}"
_XML = f"{{{XML_URI}}}"
XML_SPACE = f"{_XML}space"
FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)
_ILLEGAL_XML_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    huge_tree=False,
    remove_comments=False,
)
_PART_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    huge_tree=False,
    remove_comments=True,
    remove_pis=True,
)
# The settings that Word wants before `w:trackRevisions`.
_SETTINGS_RAW = (
    "writeProtection view zoom removePersonalInformation removeDateAndTime "
    "doNotDisplayPageBoundaries displayBackgroundShape printPostScriptOverText "
    "printFractionalCharacterWidth printFormsData embedTrueTypeFonts "
    "embedSystemFonts saveSubsetFonts saveFormsData mirrorMargins "
    "alignBordersAndEdges bordersDoNotSurroundHeader bordersDoNotSurroundFooter "
    "gutterAtTop hideSpellingErrors hideGrammaticalErrors activeWritingStyle "
    "proofState formsDesign attachedTemplate linkStyles stylePaneFormatFilter "
    "stylePaneSortMethod documentType mailMerge revisionView"
)
_SETTINGS_BEFORE = frozenset(f"{_W}{name}" for name in _SETTINGS_RAW.split())

MINIMAL_CONTENT_TYPES_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>'
    '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>'
    "</Types>"
)
MINIMAL_ROOT_RELS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    "</Relationships>"
)
MINIMAL_DOC_RELS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>'
    "</Relationships>"
)
MINIMAL_SETTINGS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    f'<w:settings xmlns:w="{W_URI}"><w:trackRevisions/></w:settings>'
)


def xml_safe(text: str) -> str:
    """Strip illegal XML 1.0 control characters while normalizing newlines."""
    return (
        _ILLEGAL_XML_RE.sub(" ", text or "").replace("\r\n", "\n").replace("\r", "\n")
    )


def parse_xml(raw: bytes) -> etree._Element:
    """Parses a part of an Office file. Raises ValueError when it is not proper XML.

    Office files have no document type definition; one with entities could blow up.
    """
    try:
        root = etree.fromstring(raw, parser=_PART_PARSER)
    except etree.XMLSyntaxError as exc:
        raise ValueError(f"Malformed XML: {exc}") from exc
    if cast(Any, root.getroottree().docinfo).doctype:
        raise ValueError("Malformed XML: a document type definition is not allowed.")
    return root


def _set_lxml_attrs(elem: etree._Element, attrib: dict[str, str]) -> None:
    for k, v in attrib.items():
        if k.startswith("r_"):
            elem.set(f"{_R}{k[2:]}", v)
        elif k.startswith("xml_"):
            elem.set(f"{_XML}{k[4:]}", v)
        else:
            elem.set(f"{_W}{k}", v)


def w_lxml_el(tag: str, **attrib: str) -> etree._Element:
    el = etree.Element(f"{_W}{tag}")
    _set_lxml_attrs(el, attrib)
    return el


def w_lxml_sub(parent: etree._Element, tag: str, **attrib: str) -> etree._Element:
    el = etree.SubElement(parent, f"{_W}{tag}")
    _set_lxml_attrs(el, attrib)
    return el


def rehydrate_with_count(
    text: str, placeholders: dict[str, str] | None
) -> tuple[str, int]:
    """Deterministically rehydrate PII tokens in `text` and return `(text, hits)`."""
    if not text or not placeholders:
        return text, 0
    out, count = text, 0
    for token, raw_val in placeholders.items():
        if token and token in out:
            count += out.count(token)
            out = out.replace(token, raw_val)
    return out, count


def load_scoped_vault_mapping(
    pii_store: Any, tenant_id: str, *session_ids: str | None
) -> dict[str, str]:
    merged: dict[str, str] = {}
    for sid in session_ids:
        if sid:
            loaded = pii_store.load_session(tenant_id=tenant_id, audit_session_id=sid)
            if loaded:
                merged.update(loaded)
    return merged


def extract_paragraph_surface(p_el: Any) -> str:
    parts: list[str] = []
    for node in p_el.iter():
        if node.tag in {f"{_W}t", f"{_W}delText"} and node.text:
            parts.append(node.text)
        elif node.tag in {f"{_W}tab", f"{_W}br", f"{_W}cr"}:
            parts.append(" ")
        elif node.tag == f"{_W}noBreakHyphen":
            parts.append("-")
    return re.sub(r"[ \t]{2,}", " ", "".join(parts))


def ensure_content_types(raw_xml: bytes | None) -> bytes:
    if raw_xml is None:
        return MINIMAL_CONTENT_TYPES_XML.encode("utf-8")
    text = raw_xml.decode("utf-8", errors="replace")
    additions = "".join(
        f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.{c}+xml"/>'
        for p, c in (
            ("/word/comments.xml", "comments"),
            ("/word/settings.xml", "settings"),
        )
        if p not in text
    )
    if not additions:
        return raw_xml
    idx = text.rfind("</Types>")
    return (
        MINIMAL_CONTENT_TYPES_XML.encode("utf-8")
        if idx == -1
        else (text[:idx] + additions + text[idx:]).encode("utf-8")
    )


def ensure_doc_rels(raw_xml: bytes | None) -> bytes:
    if raw_xml is None:
        return MINIMAL_DOC_RELS_XML.encode("utf-8")
    text = raw_xml.decode("utf-8", errors="replace")
    try:
        root = parse_xml(raw_xml)
    except ValueError:
        return MINIMAL_DOC_RELS_XML.encode("utf-8")
    rels = [el for el in root.iter() if el.tag.endswith("Relationship")]
    targets = {(el.get("Target") or "").lower().removeprefix("/word/") for el in rels}
    ids = {el.get("Id") or "" for el in rels}
    rid, inserts = 1, []
    for target in ("comments.xml", "settings.xml"):
        if target not in targets:
            while f"rId{rid}" in ids:
                rid += 1
            ids.add(f"rId{rid}")
            kind = "comments" if target == "comments.xml" else "settings"
            inserts.append(
                f'<Relationship Id="rId{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}" Target="{target}"/>'
            )
    if not inserts:
        return raw_xml
    idx = text.rfind("</Relationships>")
    return (
        MINIMAL_DOC_RELS_XML.encode("utf-8")
        if idx == -1
        else (text[:idx] + "".join(inserts) + text[idx:]).encode("utf-8")
    )


def ensure_settings(raw_xml: bytes | None) -> bytes:
    if raw_xml is None:
        return MINIMAL_SETTINGS_XML.encode("utf-8")
    try:
        root = parse_xml(raw_xml)
    except ValueError:
        return MINIMAL_SETTINGS_XML.encode("utf-8")
    for old in root.findall(f"{_W}trackRevisions"):
        root.remove(old)  # it may say that tracking is off
    before = [i for i, el in enumerate(root) if el.tag in _SETTINGS_BEFORE]
    root.insert(before[-1] + 1 if before else 0, w_lxml_el("trackRevisions"))
    return lxml_bytes(root)


def merge_comments_xml(
    existing_raw: bytes | None,
    new_comments: list[tuple[int, str, str, str, str]],
) -> bytes:
    try:
        root = parse_xml(existing_raw or b"")
    except ValueError:
        root = etree.Element(f"{_W}comments", nsmap=cast(Any, {"w": W_URI}))
    for cid, author, initials, rev_date, body_text in new_comments:
        com = w_lxml_sub(
            root,
            "comment",
            id=str(cid),
            author=author,
            date=rev_date,
            initials=initials,
        )
        for line in xml_safe(body_text).split("\n"):
            run = w_lxml_sub(w_lxml_sub(com, "p"), "r")
            w_lxml_sub(run, "t", xml_space="preserve").text = line
    return lxml_bytes(root)


def last_comment_id(doc_root: etree._Element, comments_raw: bytes | None) -> int:
    """The highest number of a comment in a document, or 0."""
    names = ("commentRangeStart", "commentRangeEnd", "commentReference", "comment")
    tags = [f"{_W}{name}" for name in names]
    marks = list(doc_root.iter(*tags))
    if comments_raw is not None:
        try:
            marks += parse_xml(comments_raw).iter(*tags)
        except ValueError:
            pass
    ids = (el.get(f"{_W}id") or "" for el in marks)
    return max((int(i) for i in ids if i.isascii() and i.isdigit()), default=0)


def validate_ooxml_xml_and_rels(zf: zipfile.ZipFile, names: set[str]) -> bool:
    for member in sorted(names):
        if member.endswith((".xml", ".rels")):
            etree.fromstring(zf.read(member), parser=SAFE_XML_PARSER)
    if "word/_rels/document.xml.rels" in names:
        for rel in etree.fromstring(
            zf.read("word/_rels/document.xml.rels"), parser=SAFE_XML_PARSER
        ):
            target = rel.get("Target") or ""
            if (rel.get("TargetMode") or "").lower() == "external" or target.startswith(
                ("http://", "https://")
            ):
                return False
            resolved = target if target.startswith("word/") else f"word/{target}"
            if target and resolved not in names:
                return False
    return True


def w_attr(elem: etree._Element, local_name: str, ns: str = _W) -> str:
    return (elem.get(f"{ns}{local_name}") or elem.get(local_name) or "").strip()


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize JSON canonically with sorted keys, UTF-8, and trailing newline."""
    return (
        json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")


def write_deterministic_zip(
    entries: dict[str, bytes | str],
    *,
    sort_keys: bool = True,
    external_attr: int | None = None,
    fixed_dt: tuple[int, int, int, int, int, int] | None = FIXED_ZIP_DT,
) -> bytes:
    """Write a deflated ZIP archive deterministically."""
    buf = io.BytesIO()
    keys = sorted(entries) if sort_keys else list(entries)
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in keys:
            raw = entries[name]
            data = raw.encode("utf-8") if isinstance(raw, str) else raw
            if fixed_dt is not None:
                zi = zipfile.ZipInfo(filename=name, date_time=fixed_dt)
                zi.compress_type = zipfile.ZIP_DEFLATED
                if external_attr is not None:
                    zi.external_attr = external_attr
                zf.writestr(zi, data)
            else:
                zf.writestr(name, data)
    return buf.getvalue()


def minimal_docx_parts(
    document_xml: bytes | str, comments_xml: bytes | str
) -> dict[str, bytes | str]:
    return {
        "[Content_Types].xml": MINIMAL_CONTENT_TYPES_XML,
        "_rels/.rels": MINIMAL_ROOT_RELS_XML,
        "word/_rels/document.xml.rels": MINIMAL_DOC_RELS_XML,
        "word/settings.xml": MINIMAL_SETTINGS_XML,
        "word/comments.xml": comments_xml,
        "word/document.xml": document_xml,
    }


def build_rels_xml(rels: tuple[tuple[str, str, str], ...]) -> bytes:
    root = etree.Element(
        "Relationships",
        nsmap=cast(
            Any,
            {None: "http://schemas.openxmlformats.org/package/2006/relationships"},
        ),
    )
    for rid, rtype, target in rels:
        el = etree.SubElement(root, "Relationship")
        el.set("Id", rid)
        el.set("Type", rtype)
        el.set("Target", target)
    return etree.tostring(root, encoding="utf-8", xml_declaration=True)


def lxml_bytes(root: etree._Element) -> bytes:
    return etree.tostring(root, encoding="utf-8", xml_declaration=True)
