"""Works out the paragraph numbers that Word shows but does not keep in the text of a document.

A contract written in Word usually has automatic numbers: "5.1" stands in no paragraph, only the
list and the level of the paragraph (`w:numPr`, or its style) and the pattern of that level
(`word/numbering.xml`) do.
"""

from __future__ import annotations

import zipfile
from typing import NamedTuple
from xml.etree import ElementTree as ET

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_LEVELS = 9
_MAX_PATTERN = 60
_ROMAN = (
    (1000, "m"), (900, "cm"), (500, "d"), (400, "cd"), (100, "c"), (90, "xc"),
    (50, "l"), (40, "xl"), (10, "x"), (9, "ix"), (5, "v"), (4, "iv"), (1, "i"),
)  # fmt: skip


class _Level(NamedTuple):
    start: int = 1
    form: str = "decimal"
    pattern: str = ""
    style: str = ""
    restarts: bool = True


class _Place(NamedTuple):
    """Where a paragraph stands: its list and level, if it or its style names them."""

    number_id: str | None = None
    level: int | None = None


def _value(parent: ET.Element, tag: str, default: str = "") -> str:
    child = parent.find(f"{_W}{tag}")
    return default if child is None else str(child.get(f"{_W}val", default))


def _whole(value: str, default: int) -> int:
    return int(value) if value.isdecimal() and len(value) < 6 else default


def _part(archive: zipfile.ZipFile, name: str) -> ET.Element | None:
    """A part of the Word file. Without it, or if it is damaged, the text can still be read."""
    try:
        return ET.fromstring(archive.read(f"word/{name}"))
    except (KeyError, ET.ParseError):
        return None


def _written(number: int, form: str) -> str:
    """A number as Word shows it: 4, 04, d, D, iv or IV."""
    if form in {"lowerLetter", "upperLetter"} and number > 0:
        letters = chr(ord("a") + (number - 1) % 26) * min(9, (number - 1) // 26 + 1)
        return letters if form == "lowerLetter" else letters.upper()
    if form in {"lowerRoman", "upperRoman"} and 0 < number < 4000:
        numeral = ""
        for value, letters in _ROMAN:
            numeral += letters * (number // value)
            number %= value
        return numeral if form == "lowerRoman" else numeral.upper()
    return f"{number:02d}" if form == "decimalZero" else str(number)


class WordNumbers:
    """The numbers of the paragraphs of one document. Ask for them in the order of the text."""

    def __init__(self, archive: zipfile.ZipFile) -> None:
        self._lists: dict[str, tuple[str, dict[int, _Level]]] = {}
        self._new_starts: dict[str, dict[int, int]] = {}
        self._styles: dict[str, tuple[_Place, str]] = {}
        self._default_style = ""
        self._counts: dict[str, dict[int, int]] = {}
        lists, styles = (
            _part(archive, name) for name in ("numbering.xml", "styles.xml")
        )
        if lists is not None:
            self._read_lists(lists)
        if self._lists and styles is not None:
            self._read_styles(styles)

    def _read_lists(self, root: ET.Element) -> None:
        patterns: dict[str, dict[int, _Level]] = {}
        linked: dict[str, str] = {}  # a list pattern that only names a style
        by_style: dict[str, str] = {}
        for abstract in root.iter(f"{_W}abstractNum"):
            key = str(abstract.get(f"{_W}abstractNumId", ""))
            patterns[key] = self._read_levels(abstract)
            if name := _value(abstract, "numStyleLink"):
                linked[key] = name
            if name := _value(abstract, "styleLink"):
                by_style[name] = key
        for number in root.iter(f"{_W}num"):
            number_id = str(number.get(f"{_W}numId", ""))
            key = _value(number, "abstractNumId")
            key = by_style.get(linked.get(key, ""), key)
            levels = dict(patterns.get(key, {}))
            for change in number.findall(f"{_W}lvlOverride"):
                level = _whole(str(change.get(f"{_W}ilvl", "")), 0)
                levels |= self._read_levels(change)
                if (start := _value(change, "startOverride")).isdecimal():
                    self._new_starts.setdefault(number_id, {})[level] = _whole(start, 1)
            self._lists[number_id] = (key, levels)

    @staticmethod
    def _read_levels(parent: ET.Element) -> dict[int, _Level]:
        levels: dict[int, _Level] = {}
        for level in parent.findall(f"{_W}lvl"):
            at = _whole(str(level.get(f"{_W}ilvl", "")), 0)
            legal = level.find(f"{_W}isLgl") is not None
            levels[at] = _Level(
                _whole(_value(level, "start", "1"), 1),
                _value(level, "numFmt", "decimal") + ("+legal" if legal else ""),
                _value(level, "lvlText")[:_MAX_PATTERN],
                _value(level, "pStyle"),
                _value(level, "lvlRestart") != "0",
            )
        return levels

    def _read_styles(self, root: ET.Element) -> None:
        for style in root.iter(f"{_W}style"):
            if style.get(f"{_W}type") not in {None, "paragraph"}:
                continue
            name = str(style.get(f"{_W}styleId", ""))
            place = self._place_in(style.find(f"{_W}pPr"))
            self._styles[name] = (place, _value(style, "basedOn"))
            if style.get(f"{_W}default") in {"1", "true"}:
                self._default_style = name

    @staticmethod
    def _place_in(props: ET.Element | None) -> _Place:
        number = None if props is None else props.find(f"{_W}numPr")
        if number is None:
            return _Place()
        level = _value(number, "ilvl")
        return _Place(
            _value(number, "numId") or None, _whole(level, 0) if level else None
        )

    def _place_of(self, paragraph: ET.Element) -> tuple[str, int] | None:
        props = paragraph.find(f"{_W}pPr")
        number_id, level = self._place_in(props)
        style = (
            _value(props, "pStyle") if props is not None else ""
        ) or self._default_style
        named, seen = style, set[str]()
        while (
            (number_id is None or level is None)
            and named in self._styles
            and named not in seen
        ):
            seen.add(named)
            place, based_on = self._styles[named]
            if number_id is None and place.number_id is not None:
                number_id = place.number_id
                if level is None and place.level is None:
                    # The list says which of its levels belongs to this style.
                    levels = self._lists.get(number_id, ("", {}))[1]
                    level = next(
                        (n for n, lv in levels.items() if lv.style == named), None
                    )
            level = place.level if level is None else level
            named = based_on
        if number_id is None or number_id not in self._lists:
            return None  # "0" takes the number away
        return number_id, min(level or 0, _LEVELS - 1)

    def next(self, paragraph: ET.Element) -> str:
        """The number shown before this paragraph, such as "5.1" or "(a)"; "" if there is none."""
        if not self._lists or (place := self._place_of(paragraph)) is None:
            return ""
        number_id, at = place
        key, levels = self._lists[number_id]
        level = levels.get(at)
        if level is None:
            return ""
        counts = self._counts.setdefault(key, {})
        for changed, start in self._new_starts.pop(number_id, {}).items():
            counts[changed] = start - 1
        counts[at] = counts[at] + 1 if at in counts else level.start
        for upper in range(at):
            counts.setdefault(upper, levels.get(upper, _Level()).start)
        for lower in [n for n in counts if n > at and levels.get(n, _Level()).restarts]:
            del counts[lower]
        form = level.form.removesuffix("+legal")
        if form in {"bullet", "none"}:
            return ""
        shown = level.pattern
        for n in range(at + 1):
            its = (
                "decimal"
                if level.form.endswith("+legal")
                else levels.get(n, _Level()).form
            )
            shown = shown.replace(
                f"%{n + 1}", _written(counts[n], its.removesuffix("+legal"))
            )
        return " ".join(shown.split())


__all__ = ["WordNumbers"]
