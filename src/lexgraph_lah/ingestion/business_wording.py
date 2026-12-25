"""Straightens the wording of a sentence, so that `business_patterns` needs fewer forms.

"Neither party is obliged to issue an e-invoice", "no e-invoice shall be issued" and "the
Supplier shall have no duty to issue an e-invoice" all come out with "shall not" or "need
not" in front of the verb. "Shall not refuse to give" becomes "shall give", and "shall not
assign without consent" becomes "may assign only with consent". The result is only for
matching. It is never shown to anyone.
"""

from __future__ import annotations

import re

from lexgraph_lah.ingestion.text_canonicalizer import (
    SLA_WORD_NUM_REGEX_ALT,
    parse_word_or_numeric_token,
)

_MODAL = r"(?:shall|will|must|may|can|could|should|would|need)"
_AUX = rf"(?:{_MODAL}|is|are|was|were|does|do|did|has|have|had)"
_SIZES = r"(?:later|less|more|fewer|longer|sooner|lower|higher|greater|doubt)"
# The words of a subject: "invoice raised by the consultant", "party to this agreement".
_NAME = r"(?:[\w'/&-]+(?:[,.]\d+)* )"
_SUBJECT = rf"(?:(?!(?:and|but|that|which|who|if|when|unless|because|so|to (?!this|the|these|any|a)|{_AUX})\b){_NAME})"
_DUTY = r"(?:dut(?:y|ies)|obligations?|responsibilit(?:y|ies)|commitments?|requirements?|undertakings?|promises?|assurances?|need)"
_HAS_NO = rf"(?:{_AUX} )?(?:has|have|had|having|with|under|accepts?|assumes?|bears?|owes?|takes?|undertakes?|gives?|makes?|be under|is under|are under|there (?:is|are|shall be|will be))"

_REWRITES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rf"\b(?:{pattern})"), new)
    for pattern, new in (
        # --- Phrases that say "not" and take nothing away -----------------------------
        (
            r"without (?:any )?(?:undue )?(?:affecting|limitation|limiting|delay|exception|fail)\b",
            "keeping",
        ),
        (r"only if and when\b", "only if"),
        (r"(?:if any|if and when|as and when|where applicable|if necessary)\b,?", ""),
        # --- "neither party shall", "no invoice will be sent" ---------------------------------
        (
            rf"({_MODAL}|do|does) neither ((?:[\w',/-]+ ){{1,12}}?)nor\b",
            r"\1 not \2or",
        ),
        (
            rf"neither (?:of )?({_SUBJECT}{{1,6}}?)nor ({_SUBJECT}{{1,6}}?)({_AUX})\b",
            r"\1or \2\3 not",
        ),
        (
            rf"(?:neither|none) (?:of )?({_SUBJECT}{{0,6}}?)({_AUX})\b(?! not)",
            r"\1\2 not",
        ),
        (
            rf"(?:in|under|at) no (?:event|circumstances?|case|time),? ({_AUX}) ({_SUBJECT}{{1,6}}?)(be|have)\b",
            r"\2\1 not \3",
        ),
        (r"(?:in|under|at) no (?:event|circumstances?|case|time)\b", "not"),
        (rf"no (?!{_SIZES}\b)({_SUBJECT}{{1,10}}?)({_AUX})\b(?! not)", r"\1\2 not"),
        # --- "shall not refuse to give" is "shall give" --------------------------------
        (
            rf"({_MODAL}) (?:not|never)(?: \w+ly)? (?:refuse|decline|fail|omit|neglect|hesitate|cease) to\b",
            r"\1",
        ),
        (
            rf"({_MODAL}) (?:not|never)(?: \w+ly)? (?:withhold|refuse|deny)\b",
            r"\1 give",
        ),
        (
            r"(?:not|never) (?:be )?(?:leave|left|keep|kept|remain)((?: [\w']+){0,6}?) unstamped\b",
            r"\1 be stamped",
        ),
        (
            r"tidak (?:boleh|akan|dibenarkan|patut) (?:enggan|gagal|engkar|cuai|menolak untuk)(?: untuk)?\b",
            "hendaklah",
        ),
        (
            r"tidak (?:boleh|akan|dibenarkan)((?: [\w-]+){1,6}?) (?:tanpa|tidak) (disetem\w*|didaftar\w*)",
            r"hendaklah\1 \2",
        ),
        # --- "nothing obliges X to" is "X need not" ------------------------------------
        (
            rf"nothing (?:\w+ ){{0,8}}?(?:oblig|requir|compel|bind)\w* ({_NAME}{{1,6}}?)to\b",
            r"\1need not",
        ),
        (
            rf"nothing (?:\w+ ){{0,8}}?(?:prevent|restrict|prohibit|stop|bar|limit|preclud|hinder)\w* ({_NAME}{{1,6}}?)from\b",
            r"\1may freely",
        ),
        # --- "has no duty to" is "need not" ----------------------------------------------
        (
            rf"{_HAS_NO} (?:no|not any)(?: \w+){{0,3}}? {_DUTY}(?: whatsoever)? (?:to\b|(?:for|of) (?=\w+ing\b))",
            "need not ",
        ),
        (
            rf"{_HAS_NO} (?:no|not any)(?: \w+){{0,3}}? {_DUTY}(?: whatsoever)?(?: (?:for|of|on|towards|in relation to|as to))?\b",
            "is not responsible for",
        ),
        (
            rf"(?:{_AUX} )?(?:not|no longer) (?:be )?(?:in any way )?(?:to be )?(?:obliged|required|bound|obligated|compelled|expected|asked|liable|under (?:any|an) {_DUTY}) to\b",
            "need not",
        ),
        (
            rf"(?:{_AUX} )?not (?:be )?(?:responsible|liable|answerable|accountable) for (?=(?!willing|existing|outstanding)\w+ing\b)",
            "need not ",
        ),
        (r"cannot be (?:obliged|required|compelled|asked|expected) to\b", "need not"),
        (
            (
                rf"(?:(?:is|are|be|being|hereby|shall|will) )*(?:relieved|released|excused|discharged|freed|absolved|exempt(?:ed)?) (?:from|of)"
                rf" (?:\w+ ){{0,3}}?{_DUTY} (?:to|for|of)\b"
            ),
            "need not",
        ),
        (
            (
                r"(?:tidak (?:perlu|wajib|dikehendaki|diwajibkan|payah|terikat|diminta|diperlukan|berkewajipan|bertanggungan)"
                r"|tiada (?:\w+ ){0,2}?(?:kewajipan|tanggungjawab|obligasi|keperluan)"
                r"|tidak (?:mempunyai|memikul|ada) (?:\w+ ){0,2}?(?:kewajipan|tanggungjawab|obligasi))(?: (?:untuk|bagi))?\b"
            ),
            "tidak perlu",
        ),
        (r"tidak bertanggungjawab (?:untuk |bagi )?(?=me\w+)", "tidak perlu "),
        (
            r"(?:dilepaskan|dikecualikan|dibebaskan) daripada (?:\w+ ){0,3}?(?:kewajipan|tanggungjawab|keperluan)(?: (?:untuk|bagi))?\b",
            "tidak perlu",
        ),
        # --- "declines to", "will be withheld" -----------------------------------------------
        (
            rf"(?:(?:{_AUX}|is free to|are free to|reserves the right to|hereby) )?(?:declin|refus)(?:es?|ed|ing)? to\b",
            "will not",
        ),
        (
            r"(shall|will|may|is|are|would)(?: be)?(?: being)? (?:withheld|refused|declined|denied)\b",
            r"\1 not be given",
        ),
        (
            r"(?:may|can|shall be free to|is free to) (?:decline|refuse)\b",
            "will not give it",
        ),
        (
            r"(?:decid|cho[so]|elect|opt|prefer|intend)\w* (?:not|never) to\b",
            "will not",
        ),
        (
            r"(?:do|does|shall|will) not (?:undertake|agree|promise|intend) to\b",
            "will not",
        ),
        (
            rf"(?:{_MODAL} )?(?:refrain|abstain|desist)s? from (?=\w+ing\b)",
            "shall not ",
        ),
        (
            r"(?:agree|undertake|covenant|promise|consent)(?:s|d|ed|ing)?(?: \w+ly)? (?:not|never) to\b",
            "will not",
        ),
        (
            r"(not|never) (?:be )?(?:entitled|permitted|allowed|eligible|authori[sz]ed) to\b",
            r"\1",
        ),
        (
            r"(?:enggan|berhak (?:untuk )?(?:enggan|menolak untuk)|bersetuju (?:untuk )?tidak(?: akan)?)(?: untuk)?\b",
            "tidak akan",
        ),
        # --- "issue no e-invoice" is "not issue an e-invoice" -------------------------------------
        (rf"({_MODAL}) (\w+) no (?!{_SIZES}\b)", r"\1 not \2 "),
        (
            rf"(hold|ha|have|offer|make|give|pay|keep|accept|provide|issue|claim|take|impose|set|bear|owe)(s?) no (?!{_SIZES}\b)",
            r"does not \1\2 ",
        ),
        (
            rf"tiada (?!apa-apa)({_NAME}{{1,7}}?)(?:akan |boleh |perlu )?(?=di\w+)",
            r"\1tidak akan ",
        ),
        (rf"tiada (?!apa-apa)({_NAME}{{1,6}}?)(boleh|akan|perlu)\b", r"\1tidak \2"),
        # --- "shall not assign without consent" is "may assign only with consent" -------------
        (
            rf"{_MODAL} not ((?:(?!\b(?:{_MODAL}|which|but|and (?:the|it|its|we|they|each|either|that))\b)[^.;]){{1,90}}? )without (?!prejudice|further)",
            r"may \1only with ",
        ),
        (
            r"tidak (?:boleh|akan|dibenarkan) ((?:(?!\b(?:boleh|akan|hendaklah)\b)[^.;]){1,90}? )tanpa (?!menjejaskan|had|sebarang had)",
            r"boleh \1hanya dengan ",
        ),
    )
)
_RINGGIT_IN_WORDS_RE = re.compile(
    rf"\b(?P<number>{SLA_WORD_NUM_REGEX_ALT})(?: (?P<scale>thousand|million|billion|ribu|juta|bilion))? (?:malaysian )?ringgit\b"
)


# What a sentence says about a wrong: "if the Platform cuts a fare without notice, the
# driver is entitled to the old rate", "it is a breach of this Agreement to ...".
_REMEDY = r"""(?:void|(?:of )?no effect|invalid|ineffective|unenforceable|breach|default|compensat\w*|reinstat\w*|refund\w*|indemnif\w*|reimburs\w*|damages|penalt(?:y|ies)
    |rectif\w*|remed(?:y|ied)|correct(?:ed|ion)|recalculat\w*|recover|(?:may|entitled to) (?:suspend|terminate|withhold|treat)|entitled to be paid|credit note|remains? (?:payable|due)|(?:be|is) liable
    |tidak sah|terbatal|batal|pelanggaran|pampasan|ganti rugi|dibayar|pembetulan|nota kredit)"""
_WRONGS: tuple[re.Pattern[str], ...] = tuple(
    re.compile("".join(line.strip() for line in pattern.splitlines()))
    for pattern in (
        # The condition goes. What follows it stays.
        rf"""(?:^|(?<=; )|(?<=\. ))(?:[\d.]+ )?(?:if|where|should|in the event(?: that)?|sekiranya|jika|jikalau|apabila)\b[^;]{{5,260}}?,(?= [^;]*\b{_REMEDY}\b)""",
        r"""\b(?:it (?:is|shall be|will be)|shall be|is|constitutes?|shall constitute) (?:a |an )?(?:\w+ )?(?:breach|event of default|default|offence|misconduct)\b
            (?: (?:of|under) (?:this|the) [\w ]{1,40}?)?(?: for [\w' -]{1,60}?)? to\b.*""",
        r"""\b(?:events? of default|(?:material |fundamental )?breach(?:es)?|prohibited (?:acts?|conduct|practices?)|(?:is|are) (?:strictly )?(?:prohibited|forbidden|not permitted))\b[^:;]{0,60}:.*""",
        r"""\b(?:any|each|every|sebarang|mana-mana) (?:purported |attempted )?(?:provision|term|clause|waiver|attempt|assignment|transfer|cancellation|arrangement|peruntukan|terma|penepian|percubaan)\b
            [^;]{0,200}? (?:is|are|shall be|will be|adalah) (?:null and )?(?:void|invalid|of no effect|ineffective|unenforceable|tidak sah|terbatal|batal)\b""",
        r"\b(?:no|neither|not)\b(?: [\w-]+){0,6}? (?:contend|argue|claim|allege|assert|plead|represent) that\b.*",
    )
)


def without_wrongs(low: str) -> str:
    """Leaves out what a lower-case sentence only mentions as a wrong or as void."""
    for pattern in _WRONGS:
        low = pattern.sub(" ", low)
    return " ".join(low.split())


def straighten(low: str) -> str:
    """Writes a lower-case sentence in the forms that the patterns know."""
    for pattern, new in _REWRITES:
        low = pattern.sub(new, low)
    return " ".join(low.split())


def amounts_in_figures(low: str) -> str:
    """Writes "ten thousand ringgit" as "rm10 thousand"."""

    def figures(m: re.Match[str]) -> str:
        number = parse_word_or_numeric_token(m["number"])
        return m[0] if number is None else f"rm{number:g} {m['scale'] or ''}".strip()

    return _RINGGIT_IN_WORDS_RE.sub(figures, low)


# --- Building blocks for the patterns ---------------------------------------------------

NOT = rf"(?:{_AUX} not|cannot|never|tidak(?: (?:akan|perlu|boleh|dibenarkan|berhak|pernah))?)"
# What may stand between "not" and the verb it takes: "need not ever file or register".
GAP = r"(?:(?:be|to|have|has|ever|also|itself|themselves|yet|then|either|or|and|\w+ly|\w+,|\w+ (?:or|nor|atau|dan)) ){0,5}?"
GIVES_UP = r"""(?:(?:waiv|giv(?:es?|en|ing) up|relinquish|renounc|surrender|contracts? out of|releas|exclud|disclaim|disappl|dispens|forfeit
    |mengetepi|mengecuali|dikecuali|melepas|dilepas|menafi|menggugur)\w*|forgo(?:es|ing|ne)?|forego(?:es|ne)?)"""
# Nobody is asked or told first.
NO_LEAVE = rf"""without (?:[\w',/-]+ ){{0,6}}?(?:approval|consent|permission|leave|authori[sz]ation|blessing|knowledge|knowing|asking|telling|informing|notifying|reference to)
    |(?:approval|consent|permission|authori[sz]ation|blessing)[^.;]{{0,60}}? {NOT} (?:be )?(?:\w+ )?(?:needed|required|necessary|sought|obtained|a condition)
    |(?:no|need no) (?:\w+ ){{0,3}}?(?:approval|consent|permission|authori[sz]ation|leave)
    |{NOT} {GAP}(?:need|seek|obtain|ask|request|approve|require)\b[^.;]{{0,40}}?(?:approval|consent|permission|authori[sz]ation|leave|it|this)
    |{NOT} (?:have|has) (?:any |a )?say|(?:its|their|our|his) (?:own |sole |absolute |free |unfettered |and ){{0,4}}discretion
    |freely|(?:is|are|be) (?:entirely )?(?:free|at liberty) to|(?:as|time|when|if|wherever|however) (?:it|we|they) (?:sees?|thinks?|likes?|deems?) fit|by (?:simple |mere )?notice (?:only|alone|to ourselves)
    |tanpa (?:[\w-]+ ){{0,6}}?(?:kelulusan|kebenaran|persetujuan|keizinan|pengetahuan|memaklumkan|memberitahu)|budi bicara(?:nya)?
    |bebas(?! (?:daripada|cukai))|(?:kelulusan|kebenaran|persetujuan)[^.;]{{0,50}}? tidak (?:akan |perlu )?(?:diperlukan|perlu|dikehendaki|diminta)?"""
# No notice, no reason, no hearing.
NO_PROCESS = rf"""without (?:[\w',/-]+ ){{0,6}}?(?:notice|warning|reasons?|cause|explanation|explaining|hearing|review|appeal|inquiry|telling|informing|notifying)
    |(?:notice|reasons?|warning|explanation|hearing|representations?|appeals?|grounds?)[^.;]{{0,40}}? {NOT} (?:be )?(?:given|required|needed|heard|necessary|provided|available|entertained|allowed|considered|granted|stated)
    |{NOT} {GAP}(?:give|given|tell|told|inform|informed|notify|notified|hear|heard|explain|provide|justify|state|have|has)\b[^.;]{{0,50}}?(?:why|reasons?|notice|grounds?|warning|hearing|heard|opportunity|explanation|say)
    |{NOT} {GAP}(?:heard|appeal|be appealed)|(?:needs? )?no (?:\w+ ){{0,3}}?(?:notice|appeals?|hearing|warning|say|recourse|explanation|reasons?)
    |any (?:time|moment)|for any reason|with immediate effect|immediately|forthwith|instantly|summarily|unilateral\w*|automatic\w*|algorithmic\w*
    |(?:sole|absolute|own|unfettered) discretion|{GIVES_UP} (?:\w+ ){{0,4}}?(?:hearing|notice|appeal)
    |tanpa (?:[\w-]+ ){{0,6}}?(?:notis|amaran|sebab|alasan|penjelasan|pendengaran|semakan|rayuan)|serta-merta|bila-bila masa|secara (?:automatik|sepihak)
    |tidak (?:akan |perlu )?(?:didengar|dimaklumkan|diberi\w*)|budi bicara (?:mutlak|tunggal)"""


__all__ = [
    "GAP",
    "GIVES_UP",
    "NOT",
    "NO_LEAVE",
    "NO_PROCESS",
    "amounts_in_figures",
    "straighten",
    "without_wrongs",
]
