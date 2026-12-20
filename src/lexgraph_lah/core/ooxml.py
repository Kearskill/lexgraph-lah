"""Shared OOXML XML/ZIP builders, safe parsers, comment/rels patchers, and PII rehydration."""

from __future__ import annotations

import io
import json
import re
import zipfile
from typing import Any, cast
from xml.etree import ElementTree as ET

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

ET.register_namespace("w", W_URI)
ET.register_namespace("r", R_URI)
ET.register_namespace("xml", XML_URI)

SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    huge_tree=False,
    remove_comments=False,
)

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


def w_el_et(
    local_name: str, attrib: dict[str, str] | None = None, text: str | None = None
) -> ET.Element:
    el = ET.Element(f"{_W}{local_name}", attrib or {})
    if text is not None:
        el.text = text
    return el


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


def collect_all_body_paragraphs(container: Any) -> list[Any]:
    out: list[Any] = []
    for child in container:
        if child.tag == f"{_W}p":
            out.append(child)
        elif child.tag == f"{_W}tbl":
            for tr in child.findall(f"{_W}tr"):
                for tc in tr.findall(f"{_W}tc"):
                    out.extend(collect_all_body_paragraphs(tc))
        elif child.tag == f"{_W}sdt":
            sc = child.find(f"{_W}sdtContent")
            out.extend(collect_all_body_paragraphs(sc if sc is not None else child))
        elif child.tag == f"{_W}sdtContent":
            out.extend(collect_all_body_paragraphs(child))
    return out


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
        root = ET.fromstring(text)
    except ET.ParseError:
        return MINIMAL_DOC_RELS_XML.encode("utf-8")
    rels = [el for el in root.iter() if el.tag.endswith("Relationship")]
    targets = {str(el.attrib.get("Target") or "").lower() for el in rels}
    ids = {str(el.attrib.get("Id") or "") for el in rels}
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
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return MINIMAL_SETTINGS_XML.encode("utf-8")
    if root.find(f"{_W}trackRevisions") is None:
        root.append(w_el_et("trackRevisions"))
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def merge_comments_xml(
    existing_raw: bytes | None,
    new_comments: list[tuple[int, str, str, str, str]],
) -> bytes:
    root: ET.Element | None = None
    if existing_raw is not None:
        try:
            root = ET.fromstring(existing_raw)
        except ET.ParseError:
            root = None
    if root is None:
        root = ET.Element(f"{_W}comments")
    for cid, author, initials, rev_date, body_text in new_comments:
        com = w_el_et(
            "comment",
            {
                f"{_W}id": str(cid),
                f"{_W}author": author,
                f"{_W}date": rev_date,
                f"{_W}initials": initials,
            },
        )
        p_el, run = w_el_et("p"), w_el_et("r")
        run.append(w_el_et("t", {XML_SPACE: "preserve"}, body_text))
        p_el.append(run)
        com.append(p_el)
        root.append(com)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def max_existing_ids(
    doc_root: ET.Element, comments_raw: bytes | None
) -> tuple[int, int]:
    rev_tags = {f"{_W}ins", f"{_W}del", f"{_W}moveFrom", f"{_W}moveTo"}
    com_tags = {
        f"{_W}commentRangeStart",
        f"{_W}commentRangeEnd",
        f"{_W}commentReference",
    }
    max_rev = max_com = 0
    for el in doc_root.iter():
        raw_id = el.attrib.get(f"{_W}id") or el.attrib.get("id") or ""
        if not raw_id.isdigit():
            continue
        val = int(raw_id)
        if el.tag in rev_tags:
            max_rev = max(max_rev, val)
        elif el.tag in com_tags:
            max_com = max(max_com, val)
    if comments_raw is not None:
        try:
            for com in ET.fromstring(comments_raw).iter(f"{_W}comment"):
                raw_id = com.attrib.get(f"{_W}id") or com.attrib.get("id") or ""
                if raw_id.isdigit():
                    max_com = max(max_com, int(raw_id))
        except ET.ParseError:
            pass
    return max_rev, max_com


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


def w_attr(elem: ET.Element, local_name: str, ns: str = _W) -> str:
    return (
        elem.attrib.get(f"{ns}{local_name}") or elem.attrib.get(local_name) or ""
    ).strip()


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
