"""Small pieces of Word XML for tests, and a readable view of the result."""

from __future__ import annotations

import io
import zipfile

from lxml import etree

from lexgraph_lah.core import ooxml as ox

W = ox.W_URI
_W = f"{{{W}}}"
_NS = (
    f'xmlns:w="{W}" xmlns:r="{ox.R_URI}"'
    ' xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"'
    ' xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml"'
    ' xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"'
    ' mc:Ignorable="w14"'
)


def run(text: str, look: str = "") -> str:
    props = f"<w:rPr>{look}</w:rPr>" if look else ""
    return f'<w:r>{props}<w:t xml:space="preserve">{text}</w:t></w:r>'


def added(inner: str, author: str = "Vendor") -> str:
    return f'<w:ins w:id="901" w:author="{author}">{inner}</w:ins>'


def deleted(text: str, author: str = "Vendor") -> str:
    return (
        f'<w:del w:id="902" w:author="{author}"><w:r><w:delText xml:space="preserve">'
        f"{text}</w:delText></w:r></w:del>"
    )


def field(code: str, result: str) -> str:
    kinds = {
        k: f'<w:r><w:fldChar w:fldCharType="{k}"/></w:r>'
        for k in ("begin", "separate", "end")
    }
    return (
        f'{kinds["begin"]}<w:r><w:instrText xml:space="preserve"> {code} </w:instrText>'
        f"</w:r>{kinds['separate']}{run(result)}{kinds['end']}"
    )


def paragraph(inner: str, props: str = "") -> str:
    return f"<w:p>{f'<w:pPr>{props}</w:pPr>' if props else ''}{inner}</w:p>"


def document(*blocks: str, before_body: str = "") -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f"<w:document {_NS}>{before_body}<w:body>{''.join(blocks)}<w:sectPr/></w:body>"
        "</w:document>"
    )


def docx(
    *blocks: str,
    comments: dict[int, str] | None = None,
    styles: str = "",
    settings: str = "",
    numbering: str = "",
    before_body: str = "",
) -> bytes:
    notes = "".join(
        f'<w:comment w:id="{i}" w:author="Vendor" w:initials="V">'
        f"{paragraph(run(text))}</w:comment>"
        for i, text in (comments or {}).items()
    )
    parts = ox.minimal_docx_parts(
        document(*blocks, before_body=before_body),
        f"<w:comments {_NS}>{notes}</w:comments>",
    )
    if styles:
        parts["word/styles.xml"] = f"<w:styles {_NS}>{styles}</w:styles>"
    if settings:
        parts["word/settings.xml"] = f"<w:settings {_NS}>{settings}</w:settings>"
    if numbering:
        parts["word/numbering.xml"] = f"<w:numbering {_NS}>{numbering}</w:numbering>"
    return ox.write_deterministic_zip(parts)


def part(docx_bytes: bytes, name: str = "word/document.xml") -> etree._Element:
    with zipfile.ZipFile(io.BytesIO(docx_bytes)) as package:
        return etree.fromstring(package.read(name))


def shown(element: etree._Element) -> str:
    """The text, with "[-x-]" for deletions, "[+x+]" for insertions and "{5}…{/5}" for comments."""
    out = ""
    for child in element:
        name = child.tag.removeprefix(_W)
        number = child.get(f"{_W}id")
        if name in {"ins", "moveTo"}:
            out += f"[+{shown(child)}+]"
        elif name in {"del", "moveFrom"}:
            out += f"[-{shown(child)}-]"
        elif name in {"t", "delText"}:
            out += child.text or ""
        elif name == "tab":
            out += "\t"
        elif name == "br":
            out += "\n"
        elif name == "commentRangeStart":
            out += f"{{{number}}}"
        elif name == "commentRangeEnd":
            out += f"{{/{number}}}"
        elif name not in {"pPr", "rPr", "instrText", "delInstrText"}:
            out += shown(child)
    return out


def paragraphs(root: etree._Element) -> list[str]:
    return [shown(p) for p in root.iter(f"{_W}p")]


def notes(docx_bytes: bytes) -> dict[int, str]:
    """The comments of a document, one line for each of their paragraphs."""
    return {
        int(c.get(f"{_W}id") or -1): "\n".join(shown(p) for p in c)
        for c in part(docx_bytes, "word/comments.xml")
    }
