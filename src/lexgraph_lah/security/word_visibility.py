"""Which words of a Word document a reader cannot see.

Looks at the formatting that Word applies in the end: the run itself, its character and
paragraph styles, its table's style, and the colour behind it.
"""

from __future__ import annotations

import re
import zipfile
from typing import Literal, NamedTuple

from lxml import etree

from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.schemas.domain import RiskSeverity

_W = f"{{{_ox.W_URI}}}"
_W14 = "{http://schemas.microsoft.com/office/word/2010/wordml}"
_A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
_WHITE = "ffffff"
_YES = frozenset({"1", "true", "on"})
_FILLS = frozenset(
    f"{_A}{name}"
    for name in ("noFill", "solidFill", "gradFill", "blipFill", "pattFill", "grpFill")
)
_RGB_RE = re.compile(r"[0-9a-f]{6}")
_HEX_RE = re.compile(r"#([0-9a-fA-F]{6})\b")
# In half-points: nobody can read letters of 3 points or less.
_UNREADABLE_SIZE = 6.0
# In per cent of the normal width of the letters.
_UNREADABLE_WIDTH = 10.0
_MOST_PARENT_STYLES = 20
_HIGHLIGHTS = {
    "black": "000000",
    "blue": "0000ff",
    "cyan": "00ffff",
    "green": "00ff00",
    "magenta": "ff00ff",
    "red": "ff0000",
    "yellow": "ffff00",
    "white": _WHITE,
    "darkBlue": "000080",
    "darkCyan": "008080",
    "darkGreen": "008000",
    "darkMagenta": "800080",
    "darkRed": "800000",
    "darkYellow": "808000",
    "darkGray": "808080",
    "lightGray": "c0c0c0",
}
# The parts of a table that its style can format: attribute of `tblLook`, bit of its value.
_LOOK_BITS = {
    "firstRow": 0x20,
    "lastRow": 0x40,
    "firstColumn": 0x80,
    "lastColumn": 0x100,
    "noHBand": 0x200,
    "noVBand": 0x400,
}


class Hidden(NamedTuple):
    """Why a reader cannot see some words."""

    category: Literal["HIDDEN_OOXML_TEXT", "HIDDEN_FONT_SIZE", "NEAR_WHITE_TEXT"]
    severity: RiskSeverity
    reason: str


def blends_in(text_color: str | None, background: str | None) -> bool:
    """True when RRGGBB text can hardly be told from the colour behind it."""
    pair = [(c or "").strip().lstrip("#").lower() for c in (text_color, background)]
    if not all(_RGB_RE.fullmatch(c) for c in pair):
        return False
    text, behind = (bytes.fromhex(c) for c in pair)
    return max(abs(a - b) for a, b in zip(text, behind, strict=True)) <= 15


def _val(node: etree._Element | None, name: str = "val") -> str:
    return (node.get(f"{_W}{name}") or "").strip() if node is not None else ""


def _on(node: etree._Element | None) -> bool:
    return node is not None and _val(node).lower() not in {"0", "false", "off"}


def _number(node: etree._Element | None) -> float | None:
    try:
        return float(_val(node))
    except ValueError:
        return None


def _color(node: etree._Element | None) -> str | None:
    value = _val(node).lower()
    if value == "white":
        return _WHITE
    return value if _RGB_RE.fullmatch(value) else None


def _fill(shading: etree._Element | None) -> str | None:
    """The colour that `w:shd` puts behind the text, if it says one."""
    solid = _val(shading) == "solid"
    value = _val(shading, "color" if solid else "fill").lower()
    return value if _RGB_RE.fullmatch(value) else None


class WordVisibility:
    """Tells which runs of one Word document a reader cannot see."""

    def __init__(
        self,
        styles: etree._Element | None = None,
        settings: etree._Element | None = None,
    ) -> None:
        self._styles: dict[str, etree._Element] = {}
        self._usual = ""  # the style of paragraphs that name none
        self._defaults: etree._Element | None = None
        self._known: dict[tuple[str, str, str], etree._Element | None] = {}
        # For each table that was looked at, the parts that its cells belong to.
        self._tables: dict[etree._Element, dict[etree._Element, list[str]]] = {}
        self._shows_page_color = settings is not None and _on(
            settings.find(f"{_W}displayBackgroundShape")
        )
        if styles is None:
            return
        for style in styles.iter(f"{_W}style"):
            style_id = _val(style, "styleId")
            self._styles[style_id] = style
            if _val(style, "type") == "paragraph" and _val(style, "default") in _YES:
                self._usual = style_id
        self._defaults = styles.find(f"{_W}docDefaults/{_W}rPrDefault/{_W}rPr")

    @classmethod
    def of(cls, package: zipfile.ZipFile) -> WordVisibility:
        """Reads the styles of a document. Without readable styles only the runs count."""
        parts: list[etree._Element | None] = []
        for name in ("word/styles.xml", "word/settings.xml"):
            try:
                parts.append(_ox.parse_xml(package.read(name)))
            except (KeyError, ValueError):
                parts.append(None)
        return cls(*parts)

    def hidden(self, run: etree._Element) -> Hidden | None:
        """Says why nobody can see the words of a run; None when they can be seen."""
        own = run.find(f"{_W}rPr/{_W}vanish")
        letters, paragraph = (
            _on(self._styled(style, "rPr/vanish")) for style in self._names(run)
        )
        # Two styles that both switch it on cancel each other out.
        if _on(own) if own is not None else letters != paragraph:
            how = "The run" if own is not None else "A style"
            return Hidden(
                "HIDDEN_OOXML_TEXT",
                RiskSeverity.CRITICAL,
                f"{how} hides this text (<w:vanish/>): people do not see it, but software reads it.",
            )
        if run.find(f"{_W}rPr/{_W14}textFill/{_W14}noFill") is not None:
            return Hidden(
                "HIDDEN_OOXML_TEXT",
                RiskSeverity.CRITICAL,
                "The letters have no fill (<w14:noFill/>), so nobody can see this text.",
            )
        size, width = (
            _number(self._of_run(run, "sz")),
            _number(self._of_run(run, "w")),
        )
        if size is not None and size <= _UNREADABLE_SIZE:
            return Hidden(
                "HIDDEN_FONT_SIZE",
                RiskSeverity.HIGH,
                f"The letters are {size / 2:g} points high (sz={size:g}), too small to read.",
            )
        if width is not None and width <= _UNREADABLE_WIDTH:
            return Hidden(
                "HIDDEN_FONT_SIZE",
                RiskSeverity.HIGH,
                f"The letters are squeezed to {width:g}% of their width, too narrow to read.",
            )
        color = _color(self._of_run(run, "color"))
        if color and blends_in(color, behind := self._behind(run)):
            return Hidden(
                "NEAR_WHITE_TEXT",
                RiskSeverity.HIGH,
                f"The text colour #{color} cannot be told from the #{behind} behind it.",
            )
        return None

    # What the styles say.

    def _names(self, run: etree._Element) -> tuple[str, str]:
        """The character style and the paragraph style of a run."""
        paragraph = next(run.iterancestors(f"{_W}p"), None)
        style = paragraph.find(f"{_W}pPr/{_W}pStyle") if paragraph is not None else None
        return _val(run.find(f"{_W}rPr/{_W}rStyle")), _val(style) or self._usual

    def _styled(
        self, style_id: str, path: str, part: str = ""
    ) -> etree._Element | None:
        """What a style says about a property, itself or through the style it is based on.

        `part` asks for what a table style says about its first row, for example.
        """
        key = (style_id, path, part)
        if key not in self._known:
            found, steps = None, 0
            where = "/".join(f"{_W}{name}" for name in path.split("/"))
            style = self._styles.get(style_id)
            while style is not None and found is None and steps < _MOST_PARENT_STYLES:
                parts = style.findall(f"{_W}tblStylePr")
                places = (
                    [p for p in parts if _val(p, "type") == part] if part else [style]
                )
                found = next(
                    (f for p in places if (f := p.find(where)) is not None), None
                )
                style = self._styles.get(_val(style.find(f"{_W}basedOn")))
                steps += 1
            self._known[key] = found
        return self._known[key]

    def _of_run(self, run: etree._Element, name: str) -> etree._Element | None:
        if (own := run.find(f"{_W}rPr/{_W}{name}")) is not None:
            return own
        for style in self._names(run):
            if (styled := self._styled(style, f"rPr/{name}")) is not None:
                return styled
        for cell in run.iterancestors(f"{_W}tc"):
            if (by_table := self._by_table(cell, f"rPr/{name}")) is not None:
                return by_table
        return None if self._defaults is None else self._defaults.find(f"{_W}{name}")

    # What is behind the text.

    def _behind(self, run: etree._Element) -> str | None:
        """The colour behind a run; None when it cannot be told."""
        if fill := _fill(self._of_run(run, "shd")):
            return fill
        if marked := _HIGHLIGHTS.get(_val(self._of_run(run, "highlight"))):
            return marked
        for above in run.iterancestors():
            if above.tag == f"{_W}p":
                shading = above.find(f"{_W}pPr/{_W}shd")
                if shading is None:
                    shading = self._styled(self._names(run)[1], "pPr/shd")
            elif above.tag == f"{_W}tc":
                shading = above.find(f"{_W}tcPr/{_W}shd")
                if _fill(shading) is None:
                    shading = self._by_table(above, "tcPr/shd")
            elif above.tag == f"{_W}txbxContent":
                return _fill_of_box(above)
            elif above.tag == f"{_W}document" and self._shows_page_color:
                page = above.find(f"{_W}background")
                return _val(page, "color").lower() or _WHITE
            else:
                continue
            if fill := _fill(shading):
                return fill
        return _WHITE

    def _by_table(self, cell: etree._Element, path: str) -> etree._Element | None:
        """What the style of a table says about one of its cells."""
        table = next(cell.iterancestors(f"{_W}tbl"), None)
        if table is None:
            return None
        style_id = _val(table.find(f"{_W}tblPr/{_W}tblStyle"))
        if style_id not in self._styles:
            return None
        if table not in self._tables:
            self._tables[table] = _parts_of_cells(table)
        for part in (*self._tables[table].get(cell, ()), ""):
            if (found := self._styled(style_id, path, part)) is not None:
                return found
        return None


def _fill_of_box(content: etree._Element) -> str | None:
    """The colour of a text box; None when it is a theme colour or a pattern."""
    for above in content.iterancestors():
        name = etree.QName(above).localname
        if name == "wsp":
            looks = next((c for c in above if etree.QName(c).localname == "spPr"), None)
            fills = [] if looks is None else [c for c in looks if c.tag in _FILLS]
            if not fills or fills[0].tag == f"{_A}noFill":
                return _WHITE
            exact = fills[0].find(f"{_A}srgbClr")
            return exact.get("val", "").lower() if exact is not None else None
        if above.get("fillcolor") is not None:  # the older way to draw shapes
            said = _HEX_RE.match(above.get("fillcolor") or "")
            return said[1].lower() if said else None
        if name in ("shape", "rect", "roundrect"):
            return _WHITE
    return _WHITE


def _parts_of_cells(table: etree._Element) -> dict[etree._Element, list[str]]:
    """The parts of a table that each of its cells belongs to, the deciding one first."""
    look = table.find(f"{_W}tblPr/{_W}tblLook")
    try:
        bits = int(_val(look) or "04A0", 16)
    except ValueError:
        bits = 0x04A0

    def _chosen(name: str) -> bool:
        said = _val(look, name)
        return said in _YES if said else bool(bits & _LOOK_BITS[name])

    top, left = _chosen("firstRow"), _chosen("firstColumn")
    bottom, right = _chosen("lastRow"), _chosen("lastColumn")
    by_row, by_column = not _chosen("noHBand"), not _chosen("noVBand")
    rows: dict[etree._Element, list[etree._Element]] = {}
    for cell in table.iter(f"{_W}tc"):
        if next(cell.iterancestors(f"{_W}tbl")) is table:
            row = next(cell.iterancestors(f"{_W}tr"))
            rows.setdefault(row, []).append(cell)
    out: dict[etree._Element, list[str]] = {}
    for r, cells in enumerate(rows.values()):
        for c, cell in enumerate(cells):
            parts = [
                ("firstCol", left and c == 0),
                ("lastCol", right and c == len(cells) - 1),
                ("firstRow", top and r == 0),
                ("lastRow", bottom and r == len(rows) - 1),
                ("band1Horz" if (r - top) % 2 == 0 else "band2Horz", by_row),
                ("band1Vert" if (c - left) % 2 == 0 else "band2Vert", by_column),
            ]
            out[cell] = [name for name, applies in parts if applies]
    return out


__all__ = ["Hidden", "WordVisibility", "blends_in"]
