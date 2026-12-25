"""Wording that `business_facts` looks for in contract clauses, in English and Malay.

Each `Sign` is one thing a sentence can say, such as "the worker gives up the tribunal".
Contracts often mention the same thing in order to forbid it, so a sign can also say
which other words in the sentence make it harmless.

The patterns are matched against lower-case text with single spaces. Line breaks and
indentation in a pattern mean nothing.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from lexgraph_lah.ingestion.business_wording import (
    GAP,
    GIVES_UP,
    NO_LEAVE,
    NO_PROCESS,
    NOT,
)


def _rx(pattern: str, *, whole_words: bool = True) -> re.Pattern[str]:
    joined = "".join(line.strip() for line in pattern.splitlines())
    return re.compile(rf"\b(?:{joined})\b" if whole_words else joined)


class Sign(NamedTuple):
    """One thing a sentence can say. The sentence is straightened first (`business_wording`)."""

    metric: str
    says: re.Pattern[str]
    unless: re.Pattern[str] | None = None
    # Whether "shall not", "no party may" and the like before the words make them harmless.
    may_be_forbidden: bool = True
    # Words that must stand in the same sentence too.
    along_with: re.Pattern[str] | None = None
    # What the clause or the contract must be about, one of `TOPICS`.
    topic: str = ""
    # Words that must stand in this sentence, the one before or the one after.
    near: re.Pattern[str] | None = None
    # Words anywhere in the clause that settle the matter.
    answered_by: re.Pattern[str] | None = None
    # Whether "if ..." or "where ..." before the words makes them harmless.
    not_if: bool = False
    # Whether a penalty is the harm: "if you drive for a rival, your account is closed".
    # Otherwise "if X does this, X pays damages" is harmless.
    penalty_is_harm: bool = False


def _sign(
    metric: str,
    *,
    says: str,
    topic: str = "",
    unless: str = "",
    along_with: str = "",
    near: str = "",
    answered_by: str = "",
    may_be_forbidden: bool = True,
    not_if: bool = False,
    penalty_is_harm: bool = False,
) -> Sign:
    return Sign(
        metric,
        _rx(says),
        _rx(unless) if unless else None,
        may_be_forbidden,
        _rx(along_with) if along_with else None,
        topic,
        _rx(near) if near else None,
        _rx(answered_by) if answered_by else None,
        not_if,
        penalty_is_harm,
    )


# What may stand between a verb and its object. "But", "tetapi" start another matter.
_ON = r"(?:(?!\b(?:but|however|tetapi|namun|sebaliknya|and (?:shall|must|will)|dan hendaklah)\b)[^.;])"


def _not_done(does: str, what: str) -> str:
    """ "need not <do> the <thing>", "the <thing> will not be <done>", "waives the <thing>" """
    return rf"""{NOT} {GAP}(?:{does})\w* (?:{_ON}{{0,80}}?\b)?(?:{what})
        |(?:{what})\b{_ON}{{0,80}}? {NOT} {GAP}(?:{does})\w*
        |{NOT} (?:be |been )?(?:entitled|eligible) to (?:[\w'-]+ ){{0,5}}?(?:{what})
        |{GIVES_UP} [^.;]{{0,60}}?\b(?:{what})
        |(?:{what})\b(?:(?! not )[^.;]){{0,40}}? (?:is |are |be |being |hereby )*(?:waived|excluded|dispensed with|disapplied|dikecualikan|diketepikan)
        |(?:{what})\b[^.;]{{0,40}}? {NOT} (?:be )?(?:apply|required|needed|necessary|terpakai|diperlukan)"""


# "Vendor shall not ...", "no party may ...", "each party undertakes to refrain from ..."
FORBIDS_RE = _rx(
    r"""(?:shall|must|may|will|can|could|should|do|does|did|would|has|have|had|is|are) not|cannot|never|neither|nor
    |nobody|no (?:party|person|one|member|employee|agent|supplier|vendor|contractor|sub-?contractor|provider
        |platform|assignment|transfer|worker|account|competitor|bidder)
    |not (?:to|be permitted to|be entitled to|be allowed to|permitted to|entitled to|allowed to)
    |refrain\w*|abstain\w*|prohibit\w*|forbid\w*|forbidden|free (?:of|from)|prevent\w*|avoid\w*
    |tidak (?:boleh|akan|dibenarkan|dibolehkan|berhak)|dilarang|jangan|tiada (?:pihak|sesiapa)|melarang
    |hendaklah mengelak\w*"""
)
# "... does not have a schedule and permits ...": what follows is a statement of its own.
NEW_STATEMENT_RE = _rx(
    r"""(?:and|but|dan|tetapi) (?:also |further |hereby )?(?:permits|allows|lets|gives|grants|authori[sz]es|entitles|reserves|retains|keeps
        |empowers|may(?! not)|can(?! ?not)|is (?:free|entitled|allowed|permitted) to|are (?:free|entitled|allowed|permitted) to
        |membenarkan|memberi kuasa|boleh|berhak)"""
)
# "Nothing in this Agreement excludes ...", "this clause does not limit ..."
KEEPS_RE = _rx(
    r"""nothing (?:in|herein|contained|shall)(?![^.;]{0,60}? (?:requir|oblig)(?:es?|ed|ing)\b)|without prejudice|does not (?:limit|exclude|waive|restrict|affect|prevent)
    |(?:shall|will|do|may) not (?:be (?:deemed|construed|taken) (?:to|as) )?
        (?:limit|exclude|waiv|restrict|affect|prevent|exempt|releas|prohibit|disclaim)\w*
    |(?:is|are|remains?|be) (?:fully )?(?:preserved|unaffected)|(?:rights?|remed(?:y|ies))\b[^.;]{0,40}? (?:is|are|be) (?:\w+ )?reserved|no waiver|not (?:to )?(?:be |amount to |constitute |operate as )?(?:a |any )?waiver
    |tiada apa-apa|tanpa menjejaskan|tidak (?:(?:boleh|akan|dibenarkan|berhak) )?(?:(?:dipaksa|diminta|dikehendaki) )?(?:menafikan|mengecualikan|mengehadkan|menjejaskan|mengetepikan|melepaskan|menghalang)"""
)

# "... without notice", "no consent is required": the "not" in them forbids nothing.
NOBODY_ASKED_RE = _rx(rf"{NO_LEAVE}|{NO_PROCESS}")
NOT_RE = _rx(NOT)
# "No rebate is given except under the Rule of 78" forbids nothing after "except".
EXCEPT_RE = _rx(
    r"except|(?:other|otherwise) than|save (?:as|for|in|under)|unless|but only|kecuali|selain|melainkan"
)
# "The Borrower shall see to stamping. It has ninety days in which to do so."
TO_DO_SO_RE = _rx(
    r"to do so|doing so|to do this|for (?:that|this) purpose|berbuat demikian"
)
# "If the Customer does not give its TIN, ..."
CONDITION_RE = re.compile(
    r"\b(?:if|where|when|whenever|should|unless|until|in the event|in case|jika|sekiranya|apabila|jikalau|kecuali)\b[^,;:]{0,90}$"
)

_WITHOUT_LEAVE = r"""without (?:\w+ ){0,5}?(?:approval|consent|permission|leave|authori[sz]ation)
    |at (?:its|their|his|the \w+'s) (?:sole |absolute |own )(?:and (?:sole |absolute |unfettered )?)?discretion|freely
    |(?:need|does|do|shall|is|are) not (?:\w+ ){0,3}?(?:seek|obtain|need|require) (?:\w+ ){0,3}?(?:approval|consent|permission)
    |tanpa (?:\w+ ){0,3}?(?:kelulusan|kebenaran|persetujuan|keizinan)|mengikut budi bicara"""
_WITHOUT_PROCESS = r"""without (?:\w+ ){0,4}?(?:notice|warning|reasons?|cause|explanation|hearing|review|appeal|inquiry)
    |at any time|for any reason|with immediate effect|unilateral\w*|(?:sole|absolute) discretion|no (?:right of )?appeal
    |automatically by (?:the |an |its )?(?:algorithm|system)|algorithmic(?:ally)?
    |tanpa (?:\w+ ){0,3}?(?:notis|amaran|sebab|alasan|penjelasan|pendengaran|semakan|rayuan)
    |secara sepihak|bila-bila masa|serta-merta|budi bicara (?:mutlak|tunggal)"""

# --- Computers and online services ----------------------------------------------------

_LETS = r"""(?:may|can|shall|will|must|is|are|entitled to|right to|free to|permit(?:s|ted)?|allow(?:s|ed)?|lets?|authori[sz]e[sd]?
    |(?<!tidak )(?:boleh|berhak|dibenarkan|membenarkan|hendaklah|akan))"""
# What may stand between "may" and the wrong: nothing that forbids, stops or reports it.
_NOT_NOT = r"""(?:(?!\b(?:not|never|nor|neither|prohibited|forbidden|barred|prevent\w*|refrain\w*|abstain\w*|avoid\w*|stop\w*|detect\w*|report\w*
    |tidak|jangan|dilarang|ditegah|mencegah|menghalang|mengelak\w*|mengesan|melaporkan)\b)[^.;])"""
_GUARDS = r"""(?:access (?:controls?|restrictions?)|authentication|multi-?factor|mfa|two-factor|log-?ins?|firewalls?|security (?:controls?|measures?|settings?|features?|mechanisms?)
    |kawalan (?:akses|capaian|keselamatan)|pengesahan (?:identiti|pengguna|berbilang faktor)|kata laluan|tembok api|langkah keselamatan)"""
_COMPUTERS = r"""(?:(?:computer|it|ict|information|internal|production|\w+'s|\w+s') (?:computer |it |ict |information )?(?:systems?|networks?)|servers?|computers?|laptops?|databases?|mailbox(?:es)?|e-?mails?
    |(?:user|online|cloud|e-?mail|admin\w*|customer) accounts?|sistem|pelayan|rangkaian|komputer|peranti|pangkalan data|peti mel|e-?mel)"""
_UNASKED = r"""(?:without (?!further|additional|prejudice|the need|need|charge|payment)(?:[\w',/-]+ ){0,6}?(?:approval|consent|permission|leave|authori[sz]ation|authority|knowledge|knowing)
    |covertly|secretly|tanpa (?!had|sekatan)(?:[\w-]+ ){0,6}?(?:kelulusan|kebenaran|persetujuan|keizinan|kuasa|pengetahuan)|secara (?:rahsia|senyap|sulit|tersembunyi))"""
_LOGIN = r"""(?:passwords?|passcodes?|log-?ins?(?: details| credentials)?|credentials?|access codes?|one-time (?:codes?|passwords?)|otps?|security tokens?|(?:signing|private) keys?|digital (?:certificates?|identit(?:y|ies))|mydigital ids?
    |kata laluan|kod (?:akses|laluan)|butiran log masuk|kelayakan (?:log masuk|akses)|kredensial|token keselamatan|sijil digital|identiti digital|kunci (?:peribadi|tandatangan))"""
_PERSONAL_LOGIN = r"""(?:mydigital ids?|digital (?:certificates?|identit(?:y|ies))|national digital identity|(?:signing|private) keys?|sijil digital|identiti digital|kunci (?:peribadi|tandatangan))"""
_PASS_ON = r"""(?:(?:shar|pool|lend|lent|delegat|swap|transfer|sell|sold|circulat|kongsi|berkongsi|mengongsi|dikongsi|mewakil|diwakil|memindah|dipindah|menyerah|diserah|meminjam|dipinjam|menjual|dijual)\w*
    |(?:pass|giv)(?:e|es|en|ed|ing)?(?: (?:on|over|out|around|along))?\b|hand(?:s|ed|ing)? (?:on|over|out|around|the|his|her|their|its)\b)"""
_ANYONE = r"""(?:anyone|anybody|(?:any|other|unauthori[sz]ed) (?:persons?|people|part(?:y|ies)|compan(?:y|ies)|staff|users?|employees?)|third part(?:y|ies)|others|colleagues?|co-?workers|each other|one another|between shifts
    |sesiapa|orang lain|pihak ketiga|rakan(?: sekerja)?|sesama|pekerja lain)"""
# What users say about a post: "reports of harmful content", "complaints from users about posts".
_USER_REPORT = r"""(?:harmful (?:content|material|posts?)|flagged (?:content|posts?|material)|kandungan (?:yang )?(?:memudaratkan|berbahaya)
    |(?:users?'?s?|members?'?s?) (?:\w+ ){0,2}?(?:reports?|complaints?)|(?:laporan|aduan) (?:\w+ ){0,2}?(?:pengguna|kandungan)
    |(?:reports?|complaints?) (?:\w+ ){0,5}?(?:users?|content|posts|bullying|abuse|scams?))"""
_TICKED = r"(?:self-declar\w*|tick\w* (?:a |the )?box|tick-?box|checkbox|pengisytiharan (?:sendiri|kendiri)|menandakan kotak)"
_SOCIAL = r"""social (?:media|network\w*)|video-sharing|user-generated|live-?stream\w*|(?:online|content|video|messaging|community) platforms?|online safety act|(?:act|akta) 866|onsa|media sosial|rangkaian sosial|kandungan (?:yang )?(?:dijana )?pengguna|platform (?:dalam talian|kandungan|media)"""

# --- What a clause is about ----------------------------------------------------------

_FOREIGN_SUPPLIER = r"""(?:foreign|overseas|non-?resident|offshore|non-malaysian) (?:\w+ ){0,2}?(?:suppliers?|vendors?|providers?|sellers?|licensors?|consultants?|contractors?|compan(?:y|ies))
    |(?:suppliers?|vendors?|providers?|sellers?|licensors?|consultants?|contractors?)[^.;]{0,30}? (?:outside malaysia|abroad|overseas|in (?:china|shenzhen|singapore|japan|korea|india|indonesia|thailand|hong kong|taiwan|germany|the (?:us|usa|uk|united states|united kingdom)))
    |import\w*|(?:pembekal|penyedia|syarikat|penjual|vendor) (?:perkhidmatan )?(?:asing|luar negara|di (?:jepun|china|singapura|korea|india|indonesia|thailand))|luar negara"""
_GIG_WORKER = r"(?:riders?|drivers?|couriers?|delivery partners?|pemandu|penghantar)"
_GIG_PLACE = r"""(?:platform|apps?|aplikasi|akaun|trips?|perjalanan|fares?|tambang|wallet|log(?:ged)? (?:in|out|on)
    |onboarding|ratings?|pendapatan|kadar bayaran|perkeso|socso|social security|delivery fees?|per-trip|jobs|tempahan|pesanan)"""
_PUBLIC_BODY = r"(?:government|ministr(?:y|ies)|public[- ]sector|agenc(?:y|ies)|departments?|local council|kementerian|kerajaan|jabatan|agensi)"

TOPICS: dict[str, re.Pattern[str]] = {
    "e_invoice_present": _rx(
        r"""my\s?invois|e-?\s?invoic\w*|e-?\s?invois|electronic invoic\w*|82c|unique identifier number
        |lhdn (?:validat\w*|portal)|self-?\s?bill\w*|bil (?:ken|sen)diri|membil sendiri|(?:tax|taxpayer) identification numbers?|nombor pengenalan cukai|tin|invoi(?:c\w*|s)\b[^.;]{0,90}?(?:inland revenue|lhdn|irbm|validat\w*|disahkan|pengesahan)"""
    ),
    "foreign_supplier_present": _rx(_FOREIGN_SUPPLIER),
    "aige_ai_system_present": _rx(
        r"""ai|aige|artificial intelligence|machine learning|generative ai|automated decision\w*
        |kecerdasan buatan|sistem ai|large language models?"""
    ),
    "gig_context_present": _rx(
        rf"""gig work\w*|gig services?|pekerja gig|(?:act|akta) 872|platform (?:provider|operator|worker)s?
        |penyedia platform|(?:e|p|ride)-?hailing|(?:freelance|freelancer|delivery|independent|dispatch) (?:riders?|drivers?|couriers?|partners?)
        |(?:rider|driver)(?:'s)? (?:partner|account|app|wallet)s?|riders|(?:the|a|each|any|every|no|our|your) rider (?:shall|may|will|must|is|has|can|cannot|waives?|agrees?)|you, the rider
        |rakan (?:pemandu|penghantar)|penghantar (?:p-hailing|makanan)|(?:tak|accept)\w* (?:\w+ )?(?:orders|jobs|trips)\b[^|]{{0,120}}?\b(?:app|platform)
        |{_GIG_WORKER}\b[^|]{{0,220}}?\b{_GIG_PLACE}|{_GIG_PLACE}\b[^|]{{0,220}}?\b{_GIG_WORKER}"""
    ),
    "gov_procurement_context_present": _rx(
        r"""(?:government|public|federal|state|ministry) (?:\w+ ){0,3}?(?:procurement|tender|contract|concession)s?|(?:supplier|contractor|vendor|concessionaire|provider) (?:to|of|by) (?:the )?(?:\w+ )?(?:ministry|government)|procur(?:ing|ement) (?:authority|entity|contract)
        |(?:contract|agreement|tender)s? (?:\w+ ){0,3}?(?:with|from|by|of) (?:the )?(?:\w+ ){0,3}?(?:government|ministry)|(?:government|ministry)[^.;]{0,30}? awarded
        |(?:act|akta) 882|perolehan (?:kerajaan|awam)|kontrak (?:\w+ ){0,2}?(?:perolehan|kerajaan|kementerian|awam)|entiti perolehan
        |pihak berkuasa perolehan|tender kerajaan"""
    ),
    "public_sector_data_present": _rx(
        rf"""(?:act|akta) 864|data sharing act|akta perkongsian data|public[- ]sector (?:\w+ ){{0,3}}?data
        |public sector agenc(?:y|ies)|(?:data|agensi) sektor awam|government data|data kerajaan
        |{_PUBLIC_BODY}(?:'s?|-)? ?(?:[\w-]+ ){{0,3}}?(?:data|datasets?|records?|databases?)
        |(?:data|datasets?|records?|databases?|maklumat|rekod)\b[^.;]{{0,60}}?\b{_PUBLIC_BODY}"""
    ),
    "credit_bnpl": _rx(
        r"""bnpl|buy[- ]now,?[- ]pay[- ]later|beli (?:sekarang|dahulu),? bayar kemudian|skp|(?:act|akta) 873
        |consumer credit (?:act|commission)|akta kredit pengguna|suruhanjaya kredit pengguna"""
    ),
    "credit_hire_purchase": _rx(
        r"hire[- ]purchase|sewa[- ]beli|(?:act|akta) 212|the hirer|penyewa beli"
    ),
    "credit_bank_financing": _rx(
        r"personal (?:loan|financing)s?|(?:pembiayaan|pinjaman) peribadi"
    ),
    "insolvency_context_present": _rx(
        r"""cross-border insolvenc\w+|insolvensi rentas sempadan|(?:act|akta) 877|comi|cent(?:re|er) of main interests?
        |foreign (?:\w+ ){0,2}?(?:proceedings?|representatives?|stay|moratorium)|(?:prosiding|wakil|penggantungan) asing
        |penggantungan insolvensi asing"""
    ),
    "abac_context_present": _rx(
        r"""anti-?\s?(?:bribery|corruption)|brib(?:e|es|ed|ery|ing)|corrupt (?:practices?|gratification|acts?)
        |gratification|(?:act|akta) 694|macc|sprm|(?:section|seksyen|s\.) ?17a|t\.r\.u\.s\.t\.?|adequate procedures
        |(?<!data )corruption(?! of (?:the )?(?:data|files?|software|database|content))|(?:anti-?)?rasuah|suapan
        |tatacara mencukupi"""
    ),
    "consumer_contract": _rx(
        r"""consumers?(?! (?:price|credit)\b)|b2c|(?:act|akta) 599|part iiia|bahagian iiia
        |(?:personal, )?domestic or household (?:use|purposes?)|(?:para |hak |kepada )?pengguna(?! data| sistem| akhir)
        |your (?:\w+ )?(?:membership|booking|package|deposit|order|purchase|subscription|confirmation|ticket|tour)|travell?ers?|members? of the public|our (?:gym|salon|spa|shop|clinic|centre)"""
    ),
    "bo_context_present": _rx(
        r"""beneficial (?:owner(?:s|ship)?|interests?)|(?:pemunya|pemilik|pemilikan) benefisial|e-?bos|(?:division|bahagian) 8a|section 60[a-e]|s\. ?60[a-e]
        |persons? with significant control|which (?:individuals?|persons?|people) (?:\w+ ){0,2}?(?:hold|own|control)|(?:ultimately|really|actually) (?:owns?|controls?)|(?:ultimate|real|true) owners?|(?:held|shares?)[^.;]{0,30}? nominees?|pemilik (?:sebenar|muktamad)"""
    ),
    "bo_relevant_instrument": _rx(
        r"""corporate guarantee|jaminan korporat|shareholders?'? agreement|perjanjian pemegang saham|joint venture agreement
        |perjanjian usaha sama|share (?:subscription|sale|purchase) agreement"""
    ),
    "resale_present": _rx(
        r"""re-?sell\w*|resale|distributors?|dealers?|retailers?|stockists?|franchisees?|pengedar|penjual semula
        |peruncit|menjual semula|jualan semula|stokis|(?:retail|selling|re-?sale) prices?|harga (?:runcit|jualan)"""
    ),
    "competitors_present": _rx(
        r"""competitors?|competing|compete|rivals?|horizontal|pesaing|bersaing|competition act|akta persaingan|(?:two|both|our) (?:firms|companies|businesses|contractors)|price war|both (?:supply|sell|make|manufacture|provide|suppliers|sellers|makers|manufacturers|dealers|distributors)
        |tenders?|tenderers?|bid|bids|bidders?|petender|pembida|sebut harga|bida"""
    ),
    "personal_login_present": _rx(_PERSONAL_LOGIN),
    "access_against_owner": _rx(
        r"""without (?:any |proper |due |lawful )?(?:authority|authori[sz]ation)|unauthori[sz]ed|covert\w*|secret(?:ly)?|hidden|back-?doors?|spyware|key-?loggers?|third[- ]part(?:y|ies)(?:'s?)?|competitors?(?:'s?)?|rivals?(?:'s?)?
        |tanpa kuasa|secara (?:rahsia|senyap|sulit|tersembunyi)|pihak ketiga|pesaing"""
    ),
    "social_media_present": _rx(_SOCIAL),
    "licensed_online_service": _rx(
        r"""(?:licen[cs]ed|class licen[cs]e\w*|registered) (?:\w+ ){0,3}?(?:applications? service|platform|provider|social media)|(?:content )?applications? service providers?|online safety act|(?:act|akta) 866|onsa
        |pemberi perkhidmatan aplikasi|akta keselamatan dalam talian|(?:platform|penyedia|pemberi perkhidmatan) (?:\w+ ){0,2}?berlesen"""
    ),
}

# One mention of these anywhere tells what the whole contract is about.
CONTRACT_TOPICS: dict[str, re.Pattern[str]] = {
    "e_invoice_present": TOPICS["e_invoice_present"],
    "aige_ai_system_present": TOPICS["aige_ai_system_present"],
    "gig_context_present": _rx(
        r"""gig work\w*|pekerja gig|(?:act|akta) 872|(?:e|p|ride)-?hailing|penyedia platform|delivery (?:riders?|partners?)
        |(?:the|each) (?:rider|courier) (?:shall|may|must|will|agrees)"""
    ),
    "gov_procurement_context_present": _rx(
        r"""public procurement|procuring entity|(?:act|akta) 882|perolehan kerajaan|kontrak kerajaan
        |(?:between|antara) (?:the )?(?:government of|kerajaan|kementerian|ministry of)"""
    ),
    "public_sector_data_present": TOPICS["public_sector_data_present"],
    "credit_bnpl": TOPICS["credit_bnpl"],
    "credit_hire_purchase": TOPICS["credit_hire_purchase"],
    "credit_bank_financing": TOPICS["credit_bank_financing"],
    "consumer_contract": _rx(
        r"""consumers? (?:shall|may|must|will|can|cannot|agrees?|acknowledges?|is|has)|consumer (?:contract|agreement|terms)|b2c|(?:act|akta) 599
        |part iiia|bahagian iiia|kontrak pengguna|pengguna (?:boleh|hendaklah|bersetuju|berhak)|(?:personal, )?domestic or household (?:use|purposes?)"""
    ),
    "resale_present": TOPICS["resale_present"],
    "social_media_present": _rx(_SOCIAL),
    "licensed_online_service": TOPICS["licensed_online_service"],
}

# --- Tax -----------------------------------------------------------------------------

STAMPING_RE = _rx(
    r"""stamp dut(?:y|ies)|stamp act|stamping|(?:duly|properly|be|been|is|are|get|got) stamped|(?:have|has|having|gets?|getting) (?:[\w-]+ ){1,5}?stamped|to stamp|stamp (?:this|the|it)|unstamped|stsds|duty (?:chargeable|payable|due) (?:on|in respect of) (?:it|this|the (?:agreement|instrument|contract|lease|deed))
    |duti setem|akta setem|penyeteman|(?:di)?setemkan|disetem|menyetem\w*|(?:act|akta) 378"""
)
EMPLOYMENT_RE = _rx(
    r"employ\w*|salar(?:y|ies)|wages?|pekerja\w*|penggajian|gaji|upah|pekerjaan"
)
EXEMPT_RE = _rx(
    r"""exempt\w*|need not (?:issue|comply|adopt|implement|follow|use|join)|not (?:be )?(?:required|obliged) to issue|threshold
    |(?:falls?|is|are|being) (?:outside|out of|beyond)|not (?:be )?(?:subject|caught|covered)|e-?\s?invoic\w* (?:\w+ ){0,3}?(?:need|shall|will|does|do) not (?:be )?(?:apply|raised|issued|required|prepared)
    |(?:validat\w*|myinvois)\b[^.;]{0,40}? not (?:be )?(?:required|needed|necessary)
    |dikecualikan|pengecualian|tidak (?:perlu|dikehendaki) (?:mengeluarkan|mematuhi|menggunakan)|tidak tertakluk|ambang"""
)
NOT_EXEMPT_RE = _rx(
    r"(?:not|never|no longer|no|tidak|bukan|tiada) (?:\w+ ){0,4}?(?:exempt\w*|threshold|dikecualikan|pengecualian)|(?:exempt\w*|pengecualian)\b[^.;,]{0,40}? (?:not|tidak)"
)
FOREIGN_BUYER_RE = _rx(
    r"foreign(?:ers?)?|non-?\s?citizens?|bukan warganegara|(?:syarikat|warga|pembeli) asing"
)
RESIDENTIAL_RE = _rx(
    r"residential|house|houses|apartments?|condominiums?|dwelling|kediaman|rumah|pangsapuri|kondominium"
)
OTHER_PAYMENT_RE = _rx(
    r"reimburs\w*|refund\w*|indemnif\w*|demand|invoices?|e-?invoic\w*|(?:mem)?bayar(?:an)? balik|invois"
)
PERCENT_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s?(?:%|per ?cent\b|peratus\b)")

INVOICE_RE = _rx(
    r"e-?\s?invoic\w*|invoic\w*|e-?\s?invois|invois|bill(?:s|ed|ing)?|bil|myinvois"
)
CONSOLIDATED_RE = _rx(
    r"consolidat\w*|roll\w* (?:up )?(?:\w+ ){0,3}?into (?:one|a single)|disatukan|menyatukan|(?:di|meng)?gabung\w*|penyatuan"
)
SEPARATE_INVOICE_RE = _rx(
    r"""(?:separate|individual|own|standalone)\b[^.;]{0,40}?e-?\s?invoic\w*(?![^.;]{0,30}? not)|(?:separately|individually) (?:e-?)?(?:invoiced|issued|validated)|invoiced (?:separately|individually)
    |e-?\s?invois (?:\w+ ){0,3}?(?:berasingan|individu|tersendiri)(?![^.;]{0,30}? tidak)|e-?\s?invoic\w* of (?:its|their) own"""
)
# "exceeding RM10,000", "even one above RM10,000"
MORE_THAN_RE = re.compile(
    r"\b(?:(?<!not )(?<!nor )(?<!never )(?:exceed\w*|more than|above|over|greater than|in excess of|larger than)|(?<!tidak )(?:melebihi|lebih daripada|di atas))"
    r"(?: the)?(?: limit of| nilai)? *$"
)
# "... leaving out any sale of more than RM10,000"
LEFT_OUT_RE = re.compile(
    r"\b(?:exclud\w*|except\w*|other than|leav\w* out|not|no|tidak|tiada|kecuali|selain)\b[^.;]{0,60}$"
)
ANY_AMOUNT_RE = _rx(
    r"""(?:whatever|regardless of|irrespective of|no matter) (?:its |the |their |how )?(?:\w+ )?(?:value|amount|size|price|large|big)|of any (?:value|amount|size)
    |(?:value|amount)s? (?:is |are )?(?:immaterial|irrelevant)|however (?:large|big|high)|without (?:any )?(?:upper )?limit|(?:limit|threshold|ceiling|cap)\b[^.;]{0,60}? not (?:be )?(?:apply|observed|considered|counted|taken)|(?:disregard|ignor)\w* (?:the |any )?(?:rm ?10,?000 )?(?:limit|threshold)|had\b[^.;]{0,50}? tidak (?:akan |perlu )?(?:terpakai|diambil kira|dipatuhi)|tanpa mengira (?:\w+ )?(?:nilai|jumlah|amaun|harga)|tidak kira (?:\w+ )?(?:nilai|jumlah|amaun|harga)"""
)
CANCEL_RE = _rx(
    r"""(?<!of )cancel\w*\b(?! (?:the |an? |any |its |his |their |your )?(?:order|booking|purchase order|membership|subscription|contract|agreement)\b)|reject\w*|void(?:ed|ing)?
    |(?:mem|di)?batal\w*\b(?! (?:tempahan|pesanan|langganan|kontrak|perjanjian)\b)|pembatalan|menolak|ditolak|penolakan"""
)
# What is done after an invoice is cancelled, or with the papers about it.
AFTER_CANCEL_RE = _rx(
    r"""re-?issu\w*|issu(?:e|es|ed|ing)|pay(?:s|ment)?|paid|retain\w*|keep|kept|refund\w*|(?:credit|debit) notes?
    |mengeluarkan|dikeluarkan|membayar|dibayar|menyimpan|disimpan|nota (?:kredit|debit|bayaran balik)"""
)
IT_RE = _rx(r"it|them|the same|ia|ianya|nya")
TURNOVER_RE = _rx(
    r"""turnover|turns over|revenue|(?:annual|yearly|gross) (?:\w+ )?(?:sales|income|receipts|takings)|earn(?:s|ing|ings)?|(?:a|per) year|annually|yearly
    |perolehan\w*|hasil tahunan\w*|jualan tahunan\w*|pendapatan|setahun|tahunan"""
)
GROUP_COMPANY_RE = _rx(
    r"""subsidiar(?:y|ies)|related compan(?:y|ies)|holding company|corporate shareholders?|(?:member|part) of (?:a|the) (?:\w+ )?group
    |anak syarikat|syarikat (?:berkaitan|induk|pemegangan)"""
)
# The exemption with its condition: "only if its holding company is below the threshold too".
GROUP_COUNTED_RE = _rx(
    r"only (?:if|where|when|while)|(?:each|all|both) (?:below|under)|hanya (?:jika|sekiranya|apabila)|masing-masing di bawah"
)
TOTAL_RE = _rx(
    r"(?:total|aggregate|combined|overall|sum of|jumlah|keseluruhan)\b[^.;]{0,60}$",
    whole_words=False,
)
TOTAL_ROW_RE = _rx(r"(?:grand |sub-?\s?)?totals?|jumlah(?: besar| keseluruhan)?")

_WILL = r"(?<!tidak )(?:shall|will|must|undertakes? to|hendaklah|akan|mesti) (?!not)"
_TAX_EXCUSES = r"""exempt\w*|relief|remi(?:t\w*|ssion)|until|unless|dikecualikan|pengecualian|pelepasan|remisi
    |melainkan|sehingga|kecuali"""
_REFUSES_INVOICE = r"""(?:shall|will|need|is|are|may) not (?:be )?(?:obliged |required |bound |liable )?(?:to )?(?:pay|accept|process)
    |withhold\w*|reject\w*|return\w*|not (?:be )?(?:valid|payable|accepted|due|processed)|invalid|fail\w*
    |tidak (?:wajib|perlu|akan) (?:membayar|menerima)|menolak|ditolak|tidak sah"""
# "The Buyer may withhold payment until it has the TIN."
_REFUSES_PAYMENT = r"""(?:shall|will|need|is|are|may) not (?:be )?(?:obliged |required |bound |liable )?(?:to )?(?:pay|accept|process)
    |withhold\w* (?:the |any |all )?(?:payments?|invoices?|sums?|fees?)|(?:reject|return)\w* [^.;]{0,30}?invoic\w*|(?:not|in)(?: be)?(?: |)valid|fail\w*|tidak (?:wajib|perlu|akan) (?:membayar|menerima)|menolak|ditolak|tidak sah"""
_STAMPING = r"""(?:(?<!rubber )(?<!rubber-)(?<!time )(?<!time-)(?<!date )(?<!date-)stamp(?:ed|ing)?(?: dut(?:y|ies))?|unstamped
    |(?:duti )?setem|penyeteman|menyetem\w*|(?:di)?setem\w*|disetem\w*)"""
_E_INVOICE = r"""(?:(?:validated |individual |separate |single )?e-?\s?invoic\w*|(?:e-?\s?)invois|electronic invoic\w*|my\s?invois|validat\w*
    |lhdn|irbm|inland revenue(?: board)?|lembaga hasil|pengesahan|disahkan)"""
_TIN = r"""tin|(?:tax|taxpayer) (?:identification |id |reference |file )?(?:numbers?|no\.?|details|particulars)|sst (?:registration )?(?:number|details)|identification (?:details|particulars)
    |nombor (?:pengenalan )?cukai\w*|no\.? cukai|(?:maklumat|butiran) cukai"""
_SELF_BILL = r"self-?\s?bill\w*|(?:bil |invois )(?:ken)?diri|(?:mem)?bil (?:sendiri|diri)|layan diri"
_SUPPLIES = r"provid|giv|suppl|disclos|shar|furnish|exchang|releas|state|quot|reveal|submit|includ|memberi|diberi|membekal|mendedah|menyerah|berkongsi|menyatakan"
_ISSUES = r"""issu|submi|transmi|send|sent|upload|validat|generat|rais|prepar|us(?:e|ed|ing)\b|process|report|compl|requir|insist|demand|request|ask|form part|furnish|provid|deliver|suppl
    |mengeluarkan|dikeluarkan|menghantar|dihantar|disahkan|mengesahkan|menggunakan|menyediakan|disediakan|mematuhi"""
_PUT_OFF = r"""defer\w*|postpon\w*|put off|held over|hold over
    |(?:only (?:after|when|if|upon|once|on)|until|till|when|once)\b[^.;]{0,60}?(?:complet\w*|disput\w*|court|litigat\w*|proceedings?|draw-?down|audit\w*|end of|asked|demanded|has taken place|opens?|commenc\w*|begins?|starts?|settled|paid|received|financ\w*|funds|sold|registered|granted|approv\w*)
    |at the end of (?:the|each|every) (?:\w+ )?(?:year|term|project|lease|tenancy)|ditangguh\w*|ditunda\w*|menangguh\w*
    |(?:sehingga|hanya (?:[\w-]+ ){0,2}?(?:jika|apabila|selepas)|apabila)\b[^.;]{0,60}?(?:siap\w*|disiapkan|selesai|pertikaian|mahkamah|akhir|tamat|bermula|dibuka|kelulusan|pembiayaan|menerima|dijelaskan)"""

_PAY_TERMS = r"""(?:written |itemi[sz]ed )?(?:statements?|breakdowns?|cop(?:y|ies) of|explanation|documents?|service agreement|service schedule|fare schedule)
    |details of (?:how|the (?:rates?|fares?|earnings|pay|fees|terms|deductions?))|terms (?:of|on which|in writing)|(?:the )?rates? (?:of (?:pay|earnings)|payable|used)
    |(?:his |her |their |your )?(?:rates|earnings|fares)|method of payment|penyata|pecahan|salinan|terma|jadual (?:tambang|perjanjian|kadar)|perjanjian perkhidmatan|kadar"""
_ENDS_ACCESS = r"""(?:deactivat|suspend|suspension|block|disabl|revok|menyahaktif|dinyahaktif|penyahaktifan|menggantung|digantung|penggantungan|menyekat|disekat|membekukan|dibekukan)\w*
    |switch\w* off|fr[eo]e?ze?|frozen|(?:lock|log)\w* (?:\w+ ){0,3}?out|cut off|(?:is |are |be )?(?:removed|banned)|remov\w* (?:\w+ ){0,3}?(?:access|account|rider|driver|courier|worker|partner|profile)
    |access\b[^.;]{0,90}?(?:terminated|withdrawn|ended|cut|closed|removed)|(?:terminat|end|clos|delet)\w* (?:the |your |a |an |any |his |her |their )?(?:[\w']+ ){0,3}?(?:access|account|profile|engagement|partnership|agreement)
    |(?:memberhentikan|menamatkan) (?:\w+ ){0,2}?(?:akses|akaun|khidmat|perjanjian)"""
_PAY = r"fares?|fees?|rates?|commissions?|earnings|incentives?|remuneration|pay|payments?|bonus\w*|kadar|bayaran|komisen|tambang|upah|pendapatan|insentif"
_CHANGES = r"""(?:reduc|cut|chang|var(?:y|ies|ied|iation)|adjust|revis|modif|amend|lower|increas|substitut|alter|replac|fix(?:es|ed)|withdraw|mengurang|memotong|pemotongan|mengubah|diubah|meminda|dipinda|pindaan|menaikkan|menurunkan|pengurangan|dikurangkan)\w*|set|menetapkan"""
_NO_SAY = r"""without (?:[\w',/-]+ ){0,6}?(?:notice|consult\w*|inform\w*|agreement|consent|discuss\w*|telling|notif\w*|reasons?)|unilateral\w*|at any (?:time|moment)|as (?:it|we) (?:sees?|thinks?|likes?) fit|no (?:\w+ ){0,2}?(?:notice|say|voice)
    |(?:sole|absolute|own) discretion|alone (?:decides?|sets?|fixes|determines?|may)|with immediate effect|immediately
    |tanpa (?:[\w-]+ ){0,6}?(?:notis|persetujuan|perundingan|rundingan|memaklumkan|berunding|makluman)|secara sepihak|bila-bila masa|budi bicara\w*"""
_WORKER_RIGHTS = r"""tribunal|act 872|gig workers act|(?:statutory|legal) (?:\w+ ){0,3}?(?:rights?|entitlements?|protections?|process|claims?|remed(?:y|ies))|rights? under (?:the|this|that|any) (?:act|law|statute)
    |dispute resolution|grievance (?:mechanism|procedure|process)|(?:every |any |all )?protections?\b[^.;]{0,30}?(?:act|law)|conciliat\w*|labour (?:department|office|court)
    |akta 872|akta pekerja gig|hak (?:statutori|berkanun\w*|undang-undang)|mekanisme (?:\w+ )?(?:pertikaian|rungutan)|penyelesaian pertikaian|jabatan tenaga kerja|mahkamah"""
_PERKESO = r"perkeso|socso|social security|keselamatan sosial"
_OTHERS = r"""(?:any |an |a )?(?:other|another|competing|rival|third[- ]party|competitor'?s?'?) (?:[\w-]+ ){0,2}?(?:platform|app|application|service|compan(?:y|ies)|operator|provider|business|firm|client)\w*|competitors?|anyone else|others
    |(?:platform|aplikasi|syarikat|pihak|perkhidmatan|pengendali)(?: \w+){0,2}? (?:lain|pesaing|saingan)|pesaing"""
_HANDS_OVER = r"""(?:assign|transfer|novat|menyerah ?hak|memindah|pemindahan|(?:me|di)?novasi|menjual)\w*|vest(?:s|ed)? in|ced(?:e|es|ing)|sell(?:s|ing)?(?: on)?|hand(?:s|ing)? over|make over|part(?:ing)? with"""
_THE_CONTRACT = r"contracts?|agreement|rights?|interests?|obligations?|benefits?|it|whole|kontrak|perjanjian|hak|kepentingan"
_DATA_CARE = r"""it|loss|misuse|unauthori[sz]ed access|access controls?|encryption|audit logs?|secur\w*|confidential\w*|act 864|data sharing act|data sharing|(?:security |protective )?measures?|leak\w*|data|datasets?|records?|information|kerahsiaan|keselamatan|maklumat|perlindungan"""

_CORRUPTION = r"""act 694|macc|sprm|(?:section |s\.? ?|seksyen )17a|corporate liability|anti-?\s?(?:bribery|corruption)|brib\w*|corrupt\w*|adequate procedures|gratification
    |liabiliti korporat|akta 694|(?:anti-?\s?)?rasuah|suapan|tatacara (?:yang )?mencukupi"""
_RESELLER = r"re-?sellers?|distributors?|dealers?|retailers?|stockists?|franchisees?|sub-?distributors?|outlets?|you|pengedar|stokis|penjual semula|peruncit|francaisi"
_BELOW_PRICE = r"""(?:below|less than|lower than|under|beneath|cheaper than) (?:[\w'-]+ ){0,5}?(?:prices?|rm ?[\d,.]+|rrp|srp|msrp|list|\d+)
    |(?:di bawah|lebih rendah daripada|kurang daripada) (?:[\w-]+ ){0,4}?(?:harga|rm ?[\d,.]+)"""
_CARELESS = r"negligen\w*|careless\w*|howsoever (?:arising|caused)|any cause whatsoever|kecuaian\w*|cuai|kelalaian\w*"
_WHATEVER = r"""regardless|even if|even where|irrespective|whatever|in (?:any|all|every) (?:event|circumstances?|cases?)|under any circumstances?|for any reason|no matter
    |dalam apa (?:jua|-?apa|sahaja)? ?(?:jua )?keadaan|walau apa|termasuk (?:jika|sekiranya)|tanpa mengira|atas apa-apa sebab"""

SIGNS: tuple[Sign, ...] = (
    _sign(
        "stamp_duty_excluded",
        says=rf"""{NOT} {GAP}(?:pay|bear|submit|present|send|file|lodg|attend|arrang|hav|get|insist|requir|stamp|membayar|menghantar|dihantar|menanggung|menyetem|disetem|dibayar)\w* (?:[^.;]{{0,70}}?\b)?(?:{_STAMPING}|for adjudication|(?:assessment|adjudication) (?:of|for) (?:stamp )?duty)
            |{NOT} (?:be |\w+ly |fully ){{0,3}}?(?:stamped|disetem\w*)
            |(?:without|no|no need for|no requirement for|tanpa) (?:[\w-]+ ){{0,3}}?{_STAMPING}
            |(?:waiv|giv(?:es?|en|ing) up|relinquish|dispens|renounc|mengetepi|melepas)\w* [^.;]{{0,90}}?{_STAMPING}|(?:remain|remains|left|kept|is|are|be) (?:an? )?unstamped
            |{_STAMPING}[^.;]{{0,50}}? (?:nobody's|no one's|no-one's|not payable|waived|excluded|disregarded|ignored|{NOT} (?:be )?(?:paid|payable|borne|done|required|needed|dibayar|diperlukan|perlu))
            |(?:neither party|no party|parties (?:shall|will|need) not|tiada pihak|pihak-pihak tidak)[^.;]{{0,40}}?{_STAMPING}""",
        unless=rf"{_TAX_EXCUSES}|if|before|after|not (?:chargeable|dutiable)|jika|sebelum|selepas|only with|hanya dengan",
        answered_by=rf"""{_WILL}(?:[\w,]+ ){{0,4}}?(?:pay|bear|settle|arrange|procure|ensure|membayar|menanggung|menyetem\w*)\b[^.;]{{0,50}}?(?:dut(?:y|ies)|stamp\w*|setem|it)
            |(?:dut(?:y|ies)|stamping|setem|agreement|instrument|it|which|perjanjian)\b[^.;]{{0,100}}? {_WILL}(?:be )?(?:\w+ )?(?:stamped|paid|borne|disetem\w*|dibayar|ditanggung)""",
        may_be_forbidden=False,
        not_if=True,
    ),
    _sign(
        "stamping_put_off",
        says=rf"""(?:{_STAMPING}|dut(?:y|ies) (?:on|for) (?:this|the) (?:\w+ ){{0,3}}?(?:agreement|instrument|document|contract|lease|deed))\b[^.;]{{0,90}}?(?:{_PUT_OFF})
            |(?:defer|postpon|delay|put off|menangguh)\w* [^.;]{{0,30}}?{_STAMPING}""",
        unless=r"within (?:\d+|\w+) (?:\(\d+\) )?days|dalam tempoh|not (?:be )?(?:defer|postpone|delay)\w*|not later than|exempt\w*|relief|penalt\w*",
    ),
    _sign(
        "myinvois_unilateral_post72h_cancel",
        topic="e_invoice_present",
        says=rf"""(?:cancel|reject|void|membatal|dibatal|menolak|ditolak|pembatalan)\w*[^.;]{{0,90}}?
            (?:at any (?:time|stage|moment)|any time|after (?:the |such |that |this )?(?:72|seventy-two)|even after|{NOT} (?:be )?(?:restricted|limited|subject|time-barred)
            |(?:without|no) (?:any )?(?:time[- ]?)?(?:limit|deadline)|end of the (?:following |next |same |calendar )?(?:month|quarter|year)|(?:following|next) month
            |bila-bila masa|selepas (?:tempoh )?72|tanpa (?:sebarang )?had|akhir (?:bulan|tahun)|bulan (?:berikutnya|hadapan))""",
        along_with=r"e-?\s?invoic\w*|invoic\w*|e-?\s?invois|invois|myinvois",
        unless=r"(?:credit|debit|refund) notes?|nota (?:kredit|debit|bayaran balik)",
    ),
    _sign(
        "myinvois_validation_omitted",
        topic="e_invoice_present",
        says=rf"""{_not_done(_ISSUES, _E_INVOICE)}
            |(?:without|no|lacking|tanpa|tiada) (?:\w+ ){{0,3}}?(?:uin|unique identifier(?: number)?|{_E_INVOICE})
            |(?:bypass|circumvent|sidestep|outside|memintas)\w* (?:the |of )?(?:\w+ )?{_E_INVOICE}|{NOT} (?:be )?(?:\w+ ){{0,2}}?(?:validated|disahkan)""",
        unless=rf"""{_TAX_EXCUSES}|{_REFUSES_INVOICE}|self-?\s?bill\w*|bil (?:ken|sen)?diri|consolidat\w*|disatukan|before|quotations?|pro-?\s?forma|purchase orders?
            |sebut harga|sebelum|keeping|only with|hanya dengan|separate|berasingan|turnover|revenue|{_FOREIGN_SUPPLIER}|{_TIN}""",
        may_be_forbidden=False,
        not_if=True,
    ),
    _sign(
        "myinvois_tin_refused",
        topic="e_invoice_present",
        says=rf"""{_not_done(_SUPPLIES, _TIN)}|withh[eo]ld\w* (?:\w+ ){{0,3}}?(?:{_TIN})|(?:{_TIN})\b[^.;]{{0,40}}? be (?:ignored|refused|declined|withheld)|(?:no|without|omits?|tiada|tanpa) (?:a |an |any |its |valid )*(?:{_TIN})
            |particulars[^.;]{{0,60}}?e-?\s?invoic\w*[^.;]{{0,60}}? {NOT} {GAP}(?:{_SUPPLIES})\w*
            |{NOT} {GAP}(?:{_SUPPLIES})\w* {_ON}{{0,60}}?(?:details|particulars|information|butiran|maklumat)\b{_ON}{{0,60}}?(?:e-?\s?invoic\w*|e-?\s?invois)""",
        unless=rf"""{_TAX_EXCUSES}|{_REFUSES_PAYMENT}|third part(?:y|ies)|pihak ketiga|only with|hanya dengan|except|(?:other|apart) (?:than|from)|confidential\w*|sulit""",
        answered_by=rf"{_WILL}(?:\w+ ){{0,2}}?(?:{_SUPPLIES}|mengemukakan)\w* [^.;]{{0,60}}?(?:{_TIN})|general tin",
        may_be_forbidden=False,
        not_if=True,
    ),
    _sign(
        "myinvois_self_billed_omitted",
        topic="e_invoice_present",
        says=rf"""{_not_done(_ISSUES + "|do|perform|mak|assum|undertak|accept|carr|membuat|dibuat", _SELF_BILL)}|{NOT} {GAP}self-?\s?bill\w*
            |(?:no|without|disclaims?|exempt from|tiada|tanpa) (?:[\w-]+ ){{0,3}}?(?:{_SELF_BILL})
            |{NOT} {GAP}(?:{_ISSUES})\w* [^.;]{{0,40}}?e-?\s?invoic\w*[^.;]{{0,60}}?(?:foreign|overseas|non-?resident) (?:\w+ )?(?:licensor|supplier|vendor|provider|seller|consultant)""",
        unless=rf"""unless|until|melainkan|sehingga|turnover|revenue|perolehan|(?:foreign|overseas|offshore|non-?resident) (?:\w+ ){{1,3}}?{NOT}|(?:local|malaysian) (?:supplier|vendor|provider|seller)s?|(?:from|by|with|is|are|being) (?:an? |the |both )?(?:local|malaysian) compan(?:y|ies)|pembekal tempatan|instead of|by the supplier
            |reserved for|on (?:the )?(?:supplier|vendor|seller|provider)'s behalf|bagi pihak pembekal""",
        answered_by=rf"{_WILL}(?:instead )?(?:self-?\s?bill\w*|(?:issue|prepare|raise|mengeluarkan|menyediakan)\b[^.;]{{0,40}}?(?:{_SELF_BILL}))",
        may_be_forbidden=False,
        not_if=True,
    ),
    _sign(
        "aige_hitl_omitted",
        topic="aige_ai_system_present",
        says=r"""(?:no|without|omits?|exclud\w*|waiv\w*|disabl\w*|tanpa|tiada) (?:\w+ ){0,3}?
            (?:human(?:-| )in(?:-| )the(?:-| )loop|human (?:oversight|review|intervention|supervision|involvement)
            |(?:pengawasan|semakan|campur tangan) manusia)
        |(?:need|will|shall) not (?:\w+ ){0,2}?be (?:reviewed|checked|supervised|approved) by (?:a |any )?(?:human|person)""",
        unless=r"exempt\w*",
    ),
    _sign(
        "aige_audit_trail_omitted",
        topic="aige_ai_system_present",
        says=r"""(?:no|without|omits?|delet\w*|disabl\w*|tanpa|tiada) (?:\w+ ){0,3}?
            (?:audit trails?|decision logs?|ai logs?|logging of (?:the )?ai|logs? of (?:its|the) decisions?|jejak audit|log keputusan)
        |(?:need|will|shall) not (?:\w+ ){0,2}?(?:keep|retain|maintain|log) (?:\w+ ){0,3}?(?:audit trails?|logs?|records?)""",
    ),
    # --- Gig work ------------------------------------------------------------------
    _sign(
        "gig_service_schedule_omitted",
        topic="gig_context_present",
        says=rf"""{_not_done(_SUPPLIES + "|specif|set out|inform|tell|told|issu|receiv|show|explain|publish|meminta|memaklum|mengeluarkan|mendapat|menerima", _PAY_TERMS)}
            |(?:no|without|omits?|tiada|tanpa|{NOT} (?:have|has|contain|include)) (?:a |an |any |the )?(?:mandatory |formal )?(?:written )?(?:service agreement|service schedule|schedule|statement of (?:earnings|rates))
            |without (?:any |an? )?(?:itemi[sz]ed )?(?:\w+ )?(?:statement|breakdown|explanation) ?|without (?:being )?(?:told|informed|given|shown)\b[^.;]{{0,30}}?(?:{_PAY_TERMS})|on an? (?:purely )?(?:verbal|oral|informal) basis
            |(?:verbal|oral|informal)(?:ly)? (?:engagement|agreement|arrangement|basis)? ?only|(?:engagement|agreement) is (?:purely )?(?:verbal|oral)
            |(?:perkhidmatan )?lisan sahaja|(?:terms|agreement|rates)\b[^.;]{{0,40}}? in writing\b[^.;]{{0,30}}? not (?:be )?given
            |(?:mengecualikan|mengetepikan) (?:\w+ ){{0,2}}?(?:jadual )?perjanjian perkhidmatan""",
        may_be_forbidden=False,
        not_if=True,
        unless=rf"""third part(?:y|ies)|pihak ketiga|merchants?|restaurants?|competing|{_GIG_WORKER} {NOT} (?:disclos|shar|reveal|show|pass)\w*|(?:shall|may|must|hendaklah|boleh) (?:be )?(?:engage|contract|start|work|bekerja)\w*[^.;]{{0,60}}? (?:only with|hanya dengan)
            |to (?:other|another|any other) (?:rider|driver|worker)s?""",
        answered_by=rf"""{_WILL}(?:\w+ ){{0,2}}?(?:giv|provid|issu|send|show|explain|state|set out|memberi|diberi|menyediakan|mengeluarkan)\w*\b[^.;]{{0,80}}?(?:statements?|breakdowns?|cop(?:y|ies)|terms|rates|earnings|agreement|penyata|salinan|terma|kadar|perjanjian)
            |(?:is|are) (?:always )?(?:available|shown|displayed|set out|published)|(?:boleh|dapat) (?:dilihat|dimuat turun)""",
    ),
    _sign(
        "access_ended_without_process",
        topic="gig_context_present",
        says=_ENDS_ACCESS,
        near=NO_PROCESS,
        along_with=r"""(?:worker|rider|driver|courier|partner|user|provider|freelancer)s?|accounts?|access|platform|app|you|deactivat\w*
            |pekerja|penghantar|pemandu|akaun|akses|penyahaktifan""",
        unless=rf"either party|both parties|mana-mana pihak|agreement may be terminated by|merchant'?s?'?|storefronts?|(?:an? |the |any )?{_GIG_WORKER} (?:may|can|boleh) (?:\w+ )?(?:deactivat|suspend|clos|delet|terminat|end|menamatkan)\w*",
        answered_by=r"""(?:after|upon|on|following|subject to|with|by giving|only with) (?:[\w',-]+ ){0,6}?(?:written notice|notice in writing|\w+ (?:\(\d+\) )?(?:days|hours)'? (?:written )?notice|a hearing|an? (?:\w+ )?inquiry|an? (?:\w+ )?opportunity)
            |only after (?:telling|giving|hearing|informing|notifying)|(?:shall|will|must) (?!not)(?:first |also |then |promptly |always )?(?:be )?(?:giv\w*|notif\w*|inform\w*|hear|heard|tell|told|provid\w*|explain\w*|receive|have)\b[^.;]{0,90}?(?:notice|reasons?|in writing|hear\w*|appeal\w*|opportunity|chance|explanation|why)
            |(?:may|can|right to|entitled to) (?:appeal|be heard|respond|make representations)
            |hendaklah (?:\w+ ){0,3}?(?:memberi\w*|diberi\w*|memaklumkan|mendengar|dimaklumkan)\b[^.;]{0,90}?(?:notis|sebab|peluang|didengar|rayuan|bertulis)
            |selepas (?:\w+ ){0,3}?(?:notis|peluang|siasatan|didengar|mendengar)""",
        may_be_forbidden=True,
    ),
    _sign(
        "pay_changed_without_say",
        topic="gig_context_present",
        says=rf"(?:{_PAY})\b[^.]{{0,90}}?(?:{_CHANGES})|(?:{_CHANGES})\b[^.]{{0,90}}?(?:{_PAY})|(?:{_PAY}) (?:are|is) whatever (?:we|it|the \w+)",
        near=rf"""{_NO_SAY}|{NOT} {GAP}(?:consult|inform|notif|tell|told|ask|discuss|agree|dirunding|dimaklumkan|berunding)\w*
            |{NOT} {GAP}have (?:any |a )?(?:voice|say|advance)|silently|overnight|from time to time|whenever|the moment""",
        unless=r"""(?:\d+|thirty|fourteen|seven|ninety|sixty) (?:\(\d+\) )?(?:calendar |business |working )?days|by (?:mutual )?agreement|(?:charged to|paid by) (?:the )?(?:merchants?|restaurants?|customers?)|(?:after|upon|following|by|with|subject to) (?:\w+ ){0,4}?(?:consult\w*|agreement|consent)
            |hari|(?:rates?|pay|earnings|payments?|kadar|bayaran)\b[^.;]{0,30}? (?:not|tidak) (?:be )?(?:affected|changed|reduced|terjejas|berubah)|increas\w* in (?:the )?(?:rider|driver|worker)'?s'? favou?r""",
        answered_by=r"""(?:shall|will|must) (?!not)(?:first |also |always )?(?:be )?(?:consult\w*|inform\w*|notif\w*|discuss\w*)
            |(?<!tidak )(?:hendaklah|akan) (?!tidak)(?:\w+ ){0,3}?(?:dirunding|berunding|dimaklumkan|memaklumkan)|selepas (?:\w+ ){0,2}?(?:berunding|rundingan|persetujuan)""",
    ),
    _sign(
        "pay_changed_without_say",
        topic="gig_context_present",
        says=r"(?:reduc|cut|chang|vary|adjust|revis|lower|alter)\w* (?:it|them|these|this|that figure)",
        near=rf"(?:{_PAY})",
        along_with=rf"{_NO_SAY}|silently|overnight",
        unless=r"days|by (?:mutual )?agreement|(?:after|upon|following|with|subject to) (?:\w+ ){0,4}?(?:consult\w*|agreement|consent|notice)",
    ),
    _sign(
        "gig_rights_waiver",
        topic="gig_context_present",
        says=rf"""(?:{_WORKER_RIGHTS})\b[^.;]{{0,60}}? (?:is|are) (?:hereby )?(?:surrendered|waived|given up|excluded|relinquished|forgone)
            |(?:entitlements?|rights?|benefits?)\b[^.;]{{0,60}}?(?:law|act|statute)\b[^.;]{{0,60}}? {NOT} (?:be )?(?:claimed|exercised|enforced|relied)
            |(?:{GIVES_UP}|(?:bar|oust)\w*) [^.;]{{0,90}}?(?:{_WORKER_RIGHTS})
            |{NOT} {GAP}(?:refer|fil|lodg|bring|tak|submit|us|pursu|go|approach|commenc|seek|complain|mak|merujuk|memfailkan|membawa|mengemukakan|menggunakan|mengadu)\w* [^.;]{{0,90}}?(?:{_WORKER_RIGHTS}|complaints?|aduan)
            |(?:no recourse to|ouster of) (?:\w+ ){{0,3}}?tribunal|arbitration in \w+[^.;]{{0,60}}?(?:only|sole|exclusive)""",
        may_be_forbidden=False,
        unless=r"no(?:thing| party| waiver)[^.;]{0,60}?(?:waiv|exclud|oust|bar)\w*|(?:shall|does|do|will|may) not (?:be (?:deemed|construed) (?:to|as) )?(?:waiv|exclud|oust|limit|affect|releas|contract)\w*|false|frivolous|palsu|procurement (?:appeals? )?(?:tribunal|panel)|tribunal rayuan perolehan",
    ),
    _sign(
        "gig_perkeso_omitted",
        topic="gig_context_present",
        says=rf"""{_not_done("deduct|remit|pay|paid|contribut|operat|subtract|account|register|withh[eo]ld|handl|arrang|mak|made|liable|responsible|memotong|mencarum|membayar|menyerah|membuat|mendaftar|dipotong|dibuat|dibayar|terlibat", _PERKESO)}
            |(?:no|without|exclud\w*|omit\w*|exempt from|tiada|tanpa|mengecualikan) (?:[\w,]+ ){{0,12}}?(?:{_PERKESO})
            |(?:{_PERKESO})\b[^.;]{{0,80}}?(?:left|rests?|lies?|falls?) (?:\w+ ){{0,2}}?(?:to|with|on|upon) (?:the |each |every |any )?(?:\w+ )?(?:rider|driver|worker|partner|courier|contractor)
            |(?:{_PERKESO})\b[^.;]{{0,80}}?(?:own (?:affair|account|cost|responsibilit\w+|contributions)|sole(?:ly)? (?:the )?(?:\w+ )?responsib\w*|sole responsibilit\w*|borne (?:solely |entirely |wholly )?by (?:the |each |every )?(?:\w+ )?(?:rider|driver|worker|partner|courier|contractor)
                |themselves|himself|sendiri|sepenuhnya|tanggungjawab (?:\w+ ){{0,3}}?(?:pemandu|penghantar|pekerja))
            |(?:bears?|solely responsible for|sole responsibility for|arrange and pay(?: for)?|pay (?:for )?(?:his|her|their) own|membayar sendiri|menanggung sendiri|mencarum sendiri)\b[^.;]{{0,60}}?(?:{_PERKESO})
            |payments? (?:\w+ ){{0,3}}?gross[^.;]{{0,60}}?(?:{_PERKESO})""",
        may_be_forbidden=False,
        not_if=True,
        unless=r"not limited to|fail\w* to|penalt\w*|more than|in excess of|exceed\w*|lebih daripada|melebihi|only with|hanya dengan|if|unless|until",
        answered_by=rf"""(?:platform|company|operator|we|syarikat|penyedia)\b[^.;]{{0,30}}? {_WILL}(?:\w+ ){{0,2}}?(?:deduct|remit|register|contribut|pay|memotong|mencarum|mendaftar)\w*[^.;]{{0,80}}?(?:{_PERKESO})
            |(?:contributions?|deductions?)\b[^.;]{{0,30}}? (?:is|are|shall be) (?:deducted|made|remitted|handled)|which deducts|potongan (?:itu |tersebut )?(?:dibuat|dilakukan) oleh""",
    ),
    _sign(
        "gig_exclusivity",
        topic="gig_context_present",
        says=rf"""{NOT} {GAP}(?:work|driv|deliver|rid|provid|offer|carry|accept|tak|register|sign|log|join|bekerja|memandu|memberi|menerima|mendaftar|menyertai|mengambil)\w* (?:[^.;]{{0,70}}?\b)?(?:{_OTHERS})
            |(?:prohibited|barred|forbidden|banned|dilarang|ditegah)\b[^.;]{{0,70}}?(?:{_OTHERS})
            |(?:accept|work|driv|deliver|carry|tak|sign)\w* [^.;]{{0,60}}?(?:{_OTHERS})\b[^.;]{{0,60}}?(?:prohibited|forbidden|not (?:be )?(?:allowed|permitted|tolerated)|(?:ends?|end|terminat\w*|breach\w*|closed|suspended|deactivated|fined?) ?)
            |(?:terminat|clos|delet|cancel)\w* [^.;]{{0,40}}?accounts?\b[^.;]{{0,40}}?(?:{_OTHERS})
            |(?:exclusive(?:ly)?|solely|only|secara eksklusif) (?:for|to|on|with|through|untuk|kepada|dengan|bagi) (?:the |this |our |us|pihak )?(?:platform|company|operator|app|syarikat|aplikasi|us)
            |(?:reserved|dedicated) (?:solely |exclusively )?to the (?:platform|company|operator)
            |(?:consent|approval|permission|kebenaran)[^.;]{{0,80}}?(?:before|for|to|untuk|sebelum)[^.;]{{0,60}}?(?:work|bekerja)\w*[^.;]{{0,40}}?(?:{_OTHERS})""",
        may_be_forbidden=False,
        unless=r"""(?:not|never|tidak(?: boleh| akan)?) (?:be )?(?:prevent|restrict|stop|bar|prohibit|hinder|penali[sz]|menghalang|menyekat|melarang|dihalang|dilarang|disekat|require|discriminat)\w*
            |free(?:ly)?|at liberty|bebas|merchants?|while (?:performing|completing|on|carrying)|during (?:an?|the) (?:active |same )?(?:trip|delivery|order|job)|semasa|sambil|same time|simultaneous\w*""",
        penalty_is_harm=True,
    ),
    _sign(
        "gig_penalty_deduction",
        topic="gig_context_present",
        says=r"""(?:deduct|withh[eo]ld|set-?\s?off|memotong|menahan|menolak|potongan)\w*[^.;]{0,90}?
            (?:penalt\w*|fines?|complaints?|low ratings?|late deliver\w*|misconduct|rejected (?:jobs|orders)|denda|penalti|aduan|salah laku|lewat)""",
        unless=r"(?:perkeso|socso|authori[sz]ed by law|overpayment|required by law|approved by the director general)",
        penalty_is_harm=True,
    ),
    # --- Government contracts and data -----------------------------------------------
    _sign(
        "contract_transfer_without_approval",
        topic="gov_procurement_context_present",
        says=rf"""(?:{_HANDS_OVER})\b[^.;]{{0,90}}?(?:{_THE_CONTRACT})|(?:{_THE_CONTRACT})\b[^.;]{{0,90}}?(?:{_HANDS_OVER}|(?:be |is |are )(?:assigned|transferred|novated|ceded|sold)|dipindah\w*|diserah ?hak\w*)""",
        near=rf"""{NO_LEAVE}|(?:ministry|government|authority|kerajaan|kementerian)\b[^.;]{{0,30}}? (?:{NOT} (?:be )?(?:asked|told|informed|consulted|aware|have|dimaklumkan|diberitahu)|knowing)|with or without|unilateral\w*|deemed (?:to be |to have been )?(?:given|granted|approved)""",
        unless=r"""only with|hanya dengan|(?:government|ministry|authority|kerajaan|kementerian) (?:may|shall|can|boleh|berhak) (?:\w+ ){0,3}?(?:assign|transfer|novat|memindah)\w*
            |void|not bind|not be binding|no effect|null|breach|batal|tidak sah|(?:after|by|on|upon) (?:obtaining|securing|receiving)|subject to (?:\w+ ){0,5}?(?:approval|consent)|(?:with|dengan) (?:the )?(?:\w+ ){0,4}?(?:approval|consent|kelulusan|kebenaran)
            |selepas mendapat|(?:goods|data|equipment|title|ownership|risk|knowledge|funds?|payments?|staff|personnel|employees?) (?:\w+ ){0,3}?(?:transfer|pass)\w*|transfer\w* (?:of )?(?:the )?(?:goods|data|equipment|title|ownership|risk|knowledge|funds?|payments?|staff|personnel|technology)""",
    ),
    _sign(
        "public_sector_data_duty_disclaimed",
        topic="public_sector_data_present",
        says=rf"""(?:solely|only|entirely) the (?:\w+ )?(?:agency|ministry|government|department)'s (?:own )?(?:concern|responsibility|duty|problem|risk)
            |{_not_done("protect|safeguard|secur|guard|keep|kept|maintain|tak|mengambil|melaksanakan|appl|prevent|report|ensur|handl|compl|follow|observ|menjaga|melindungi|memastikan|mematuhi|menyimpan|merahsiakan", _DATA_CARE)}
            |{GIVES_UP} [^.;]{{0,60}}?(?:dut(?:y|ies)|obligations?|protections?|responsibilit\w*|liabilit\w*|act 864|data sharing act|kewajipan|tanggungjawab|liabiliti|akta 864)
            |(?:obligations?|dut(?:y|ies)|kewajipan)\b[^.;]{{0,90}}? (?:is|are|adalah)? ?(?:hereby )?(?:excluded|waived|disclaimed|dikecualikan|diketepikan)
            |{NOT} (?:be )?(?:bound|subject|responsible|liable|answerable|accountable|bertanggungjawab|terikat)\b[^.;]{{0,60}}?(?:{_DATA_CARE}|act 864|data sharing act|loss|leak\w*|breach\w*|custody|data|kebocoran|akta 864|akta perkongsian data)
            |at (?:the )?(?:[\w']+ ){{0,3}}?(?:own |sole )?risk|(?:sole )?responsibility of the (?:\w+ )?(?:agency|ministry|government|department)|tanggungjawab (?:\w+ )?(?:agensi|kementerian|kerajaan|jabatan)""",
        may_be_forbidden=False,
        not_if=True,
        unless=r"""other than|except|open data|(?:lawfully |already )published|own (?:\w+ ){0,2}data|not (?:disclaim|exclud|waiv)\w*|selain|kecuali|caused by the (?:agency|ministry|government|department)|only with|hanya dengan
            |errors?|gaps|accura\w*|inaccura\w*|completeness|as supplied|kesilapan|ketepatan""",
    ),
    # --- Credit ----------------------------------------------------------------------
    _sign(
        "credit_rule_of_78",
        says=r"""rule[- ](?:of[- ])?(?:78|seventy-eight)|78(?:s|'s)? method|method of 78|seventy-eighths?|sum[- ]of[- ](?:[\w']+[- ]){0,4}?digits|(?:peraturan|kaedah)[- ]78|jumlah digit|\d{1,2} ?/ ?78|n ?\( ?n ?\+ ?1""",
        unless=r"""neither|formerly|previously|check digit|identity card|deleted|replaced (?:by|with)|tidak (?:boleh|akan) (?:\w+ ){0,4}?(?:menggunakan|mengikut|berdasarkan)|(?:not|never|no|instead of|rather than|prohibit\w*|abolish\w*|bukan|tanpa|tidak(?: \w+){0,2}|dilarang(?: \w+){0,2}|without(?: (?:using|applying))?)
                (?: (?:use|used|apply|be|the|any|a|by|on|under|calculated|computed|menggunakan|mengikut|berdasarkan|using|applying|based|kaedah)){0,4}
                (?: flat[- ]rate(?: interest)?(?: or| and)?)? (?:the )?(?:rule[- ]|sum[- ]of|peraturan|kaedah|jumlah)
            |(?:rule[- ](?:of[- ])?78|digits?|(?:peraturan|kaedah) 78)(?: \w+){0,3}? (?:shall not|will not|may not|must not|is not|is prohibited|not (?:be )?(?:used|applied|permitted)|dilarang|tidak)""",
        may_be_forbidden=False,
    ),
    _sign(
        "credit_flat_rate",
        says=r"flat[- ](?:interest |profit )?rates?(?: of)?(?: (?:interest|profit))?|kadar (?:faedah |keuntungan )?(?:rata|tetap rata)",
        unless=r"""(?:not|never|no|instead of|rather than|prohibit\w*|without|bukan|tanpa|tidak|dilarang)(?: \w+){0,4}? (?:flat|kadar)
            |equivalent (?:effective|flat)|effective interest rate|kadar faedah efektif|subscription|flat rate (?:fee|charge)s?|fee""",
        along_with=r"interest|profit|financ\w*|credit|loan|instal?ments?|faedah|keuntungan|pembiayaan|kredit|pinjaman|ansuran",
        may_be_forbidden=False,
    ),
    _sign(
        "credit_unlicensed",
        says=rf"""{NOT} (?:be |yet |currently |itself |a |an ){{0,3}}(?:(?:credit |skp )?licen[cs]ed|registered|dilesen\w*|berlesen|didaftar\w*)
            |{NOT} {GAP}(?:hold|have|has|possess|obtain|need|seek|apply|intend|mempunyai|memiliki|memohon|mendapat|memegang)\w*[^.;]{{0,60}}?(?:licen[cs]\w*|registration|lesen|pendaftaran)
            |outside (?:the |of |any )*(?:\w+ ){{0,3}}?(?:licensing|licen[cs]e|registration|regulatory)|application\b[^.;]{{0,60}}? {NOT} (?:yet )?(?:been )?made|(?:licen[cs]e|registration)\b[^.;]{{0,50}}? (?:do|go) without
            |(?:licen[cs]\w*|registration|lesen)\b[^.;]{{0,60}}? {NOT} (?:be )?(?:needed|required|necessary|held|obtained|applied|sought|diperlukan|dipegang|perlu)
            |(?:without|no|lacks?|whether or not|pending|regardless of|before|tanpa|tiada|belum)\b[^.;]{{0,50}}?(?:licen[cs]\w*|registration|lesen|dilesen\w*|pendaftaran|(?:application|apply\w*) to the consumer credit commission)
            |unlicen[cs]ed|unregistered|tidak berlesen""",
        near=r"skp|consumer credit|credit|bnpl|buy now|instal?ments?|financing|leasing|factoring|money-?\s?lend\w*|lends?|kredit|pembiayaan|pajakan|pemfaktoran|ansuran",
        unless=rf"""exempt\w*|dikecualikan|schedule 5|jadual 5|{NOT} {GAP}(?:offer|provid|extend|grant|giv|carry|memberi|menawar)\w* (?:any |consumer )?(?:credit|kredit)
            |(?:by|from|through|with|oleh|daripada) (?:a |an |the )?(?:\w+ ){{0,4}}?(?:licen[cs]ed|berlesen)|if|unless|until|only with|hanya dengan|software|driving|import|street|trade ?marks?|patents?|intellectual|copyright
            |sub-?licen\w*|royalt\w*|licen[cs]e(?:d)? (?:fees?|products?|materials?|property|marks?|technology)|lessee|end[- ]user""",
    ),
    # --- Cross-border insolvency -------------------------------------------------------
    _sign(
        "insolvency_excluded_person",
        topic="insolvency_context_present",
        says=r"""(?:stay|moratorium|recognition|foreign representatives?|foreign proceedings?|insolvency relief|penggantungan|moratorium|pengiktirafan)
            [^.;]{0,140}?(?:banks?|financial institutions?|insurers?|takaful|payment (?:system )?operators?|individuals?|natural[- ]persons?|guarantors?|bank|institusi kewangan|individu|penjamin)
        |(?:banks?|financial institutions?|insurers?|takaful operators?|individuals?|natural[- ]persons?|guarantors?|institusi kewangan(?: berlesen)?|individu|penjamin)
            [^.;]{0,80}?(?:subject to|bound by|stayed|tertakluk kepada|terikat dengan)[^.;]{0,60}?(?:stay|moratorium|foreign|penggantungan|asing)""",
        along_with=r"foreign|cross-border|comi|act 877|akta 877|asing|rentas sempadan",
        unless=r"""(?:shall|does|do|will|may) not (?:apply|extend|impose|bind|affect)|not (?:be )?(?:subject|bound|extend|apply)|except|excluding|excluded|other than|save for|nothing in
            |notwithstanding any foreign|carved out|(?:tidak|tiada) (?:\w+ ){0,3}?(?:terpakai|tertakluk|apa-apa|boleh)|kecuali|dikecualikan|selain""",
        may_be_forbidden=False,
    ),
    _sign(
        "insolvency_creditor_protection_waived",
        topic="insolvency_context_present",
        says=r"""(?:without|waiv\w*|regardless of|exclud\w*|disappl\w*|disregard\w*|irrespective of|mengetepi\w*|tanpa|mengecualikan) [^.;,]{0,70}?
            (?:creditors?'?s? (?:protections?|interests?|safeguards?)|protections? (?:of|for) (?:\w+ ){0,2}?creditors?|local (?:malaysian )?(?:creditors?|debts?)
            |rm ?200,?000 (?:\w+ ){0,2}?(?:threshold|floor)|299/2026|section 21|(?:perlindungan|kepentingan) pemiutang|pemiutang (?:tempatan|di malaysia))
        |(?:local (?:malaysian )?creditors?|pemiutang tempatan) (?:\w+ ){0,2}?(?:waiv|mengetepi|melepas)\w*""",
        may_be_forbidden=False,
        unless=r"preserv\w*|without prejudice to|(?:shall|does|do|may|will) not (?:waiv|exclud|disappl|affect)\w*|nothing in|tanpa menjejaskan|tidak (?:mengetepi|mengecuali)\w*",
    ),
    # --- Corruption ----------------------------------------------------------------------
    _sign(
        "macc_s17a_exclusion_or_waiver",
        topic="abac_context_present",
        says=rf"""{GIVES_UP} [^.;]{{0,140}}?(?:{_CORRUPTION})|(?:reliev|excus|absolv|freed|discharg|exempt)\w* (?:of|from) [^.;]{{0,60}}?(?:{_CORRUPTION})|(?:{_CORRUPTION})\b[^.;]{{0,120}}? {NOT} (?:be )?(?:\w+ )?(?:apply|applicable|extend|cover|bind|binding|bearing|have|relevant|concern|terpakai|mengikat|dikenakan)
            |(?:{_CORRUPTION})\b[^.;]{{0,120}}?(?:waived|excluded|disapplied|disclaimed|dikecualikan|diketepikan|dilepaskan)
            |{NOT} {GAP}(?:compl|maintain|adopt|have|implement|keep|observ|follow|report|disclos|mematuhi|mengekalkan|melapor|mengamalkan)\w* [^.;]{{0,80}}?(?:{_CORRUPTION})
            |{NOT} {GAP}(?:hold|held|liable|responsible|answerable|accountable|bertanggungjawab|bertanggungan|sue|claim|pursue)\b[^.;]{{0,110}}?(?:{_CORRUPTION})
            |(?:no liability|liabilit(?:y|ies)[^.;]{{0,30}}?excluded)[^.;]{{0,140}}?(?:{_CORRUPTION})""",
        unless=r"""(?:keeping|without) (?:any )?(?:exclusion|waiver|limitation|exception)|not (?:exclude|waive|release|exempt)\w*|other than|except|unless|if (?!any)|tanpa (?:sebarang )?pengecualian
            |zero tolerance|not (?:give|offer|accept|pay|receive|engage|commit|solicit)\w*|tidak (?:boleh |akan )?(?:memberi|menerima|menawarkan|terlibat)""",
        may_be_forbidden=False,
        not_if=True,
    ),
    _sign(
        "macc_associated_persons_warranty",
        topic="abac_context_present",
        says=r"""associated persons?|persons? associated with|orang(?:-orang)? (?:yang )?bersekutu
        |(?:directors?|officers?|employees?)(?:,| and| or)[^.;]{0,60}?(?:agents?|sub-?contractors?|representatives?|intermediar\w+)
        |(?:pengarah|pegawai|pekerja)(?:,| dan| atau)[^.;]{0,60}?(?:ejen|wakil|subkontraktor)""",
        may_be_forbidden=False,
    ),
    _sign(
        "macc_trust_audit_covenant",
        topic="abac_context_present",
        says=r"""t\.r\.u\.s\.t\.?|adequate procedures|(?:compliance|anti-?\s?(?:bribery|corruption)) (?:certification|audits?|program(?:me)?|policy|policies|procedures|training)
        |policies and procedures|audit (?:rights?|certification)|tatacara (?:yang )?mencukupi|pensijilan pematuhan|audit (?:pematuhan|anti-?rasuah)""",
        may_be_forbidden=False,
    ),
    _sign(
        "macc_subcontractor_flowdown",
        topic="abac_context_present",
        says=r"""(?:sub-?\s?contractors?|agents?|subkontraktor|ejen)[^.;]{0,90}?(?:compl(?:y|ies)|flow\w*|bind|bound|procure|equivalent|same (?:terms|obligations)|mematuhi|mengikat|terikat)
        |(?:flow\w* down|pass\w* down|bind\w*|procure\w*|ensure\w*|compl(?:y|ies)|memastikan|mengikat|mematuhi|hendaklah)[^.;]{0,90}?(?:sub-?\s?contractors?|agents?|subkontraktor|ejen)""",
        may_be_forbidden=False,
    ),
    _sign(
        "macc_corruption_termination_trigger",
        topic="abac_context_present",
        says=r"""(?:immediate(?:ly)?|forthwith|at once|summar(?:y|ily)|without notice)[^.;]{0,40}?terminat\w*|terminat\w*[^.;]{0,60}?(?:immediate(?:ly)?|forthwith|at once|with immediate effect|without (?:notice|liability))
        |(?:may|right to|entitled to) terminat\w*|(?:penamatan|menamatkan)[^.;]{0,60}?serta-merta|berhak menamatkan""",
        may_be_forbidden=False,
    ),
    # --- Competition -----------------------------------------------------------------------
    _sign(
        "competition_rpm_clause",
        topic="resale_present",
        says=rf"""(?:minimum|fixed|floor|mandatory) (?:minimum )?(?:re-?sale|re-?selling|retail|advertised|street) price|resale price maintenance
            |{NOT} (?:\w+ ){{0,6}}?(?:re-?sell|sell|advertis|offer|discount|market|menjual|mengiklan)\w*[^.;]{{0,70}}? (?:{_BELOW_PRICE}|(?:at|any|a) discount)
            |(?:{_RESELLER})\b[^.;]{{0,40}}? (?:shall|must|will|agrees? to|hendaklah|mesti|wajib) (?!not)(?:\w+ ){{0,3}}?(?:re-?sell|sell|retail|price|menjual)\w*[^.;]{{0,60}}? (?:at|pada|only at) (?:a |the |an |our )?(?:rm ?[\d,.]+|(?:fixed|set|uniform|stated|listed?|same) prices?|prices? (?:fixed|set|stated|determined|dictated|specified|listed|prescribed|notified|published)|harga (?:tetap|yang (?:ditetapkan|ditentukan)|senarai))
            |(?:re-?sell|sell|selling|sold|offer\w*)[^.;]{{0,60}}? (?:at (?:a |any )?(?:prices? )?(?:no|not) (?:less|lower|below) than|at or above|only at (?:the |a |our |its )?(?:[\w']+ ){{0,6}}?prices?|(?:prices?|harga)[^.;]{{0,30}}? (?:no|not) (?:less|lower) than)
            |(?:discount\w*|undercut\w*)[^.;]{{0,60}}? {_BELOW_PRICE}
            |(?:retail|re-?sale|selling|shelf|street|end-user|consumer|menu) prices?\b[^.;]{{0,90}}? (?:(?:is|are|be) (?:fixed|set|determined|dictated|decided) by|{NOT} (?:be )?(?:below|less|lower|under|changed|reduced|depart|vary)|at or above|no lower|no less)
            |{NOT} {GAP}(?:have (?:any )?freedom|depart|deviat|reduc|lower|cut|chang|mengubah|menurunkan)\w* [^.;]{{0,60}}?(?:retail|re-?sale|selling|list|shelf|menu|mandated|prescribed) prices?
            |{NOT} (?:\w+ ){{0,3}}?(?:bring|take|push|drop|reduce)\w* [^.;]{{0,50}}?prices? (?:lower|below|under)|(?:margins?|mark-?ups?)\b[^.;]{{0,40}}? (?:is |are |be )?(?:fixed|set) at
            |(?:{_RESELLER}|partners?)\b[^.;]{{0,30}}? discount\w*\b[^.;]{{0,60}}?(?:forfeit|lose|suspend|terminat|penalt|stop)\w*|recommended (?:\w+ )?prices?\b[^.;]{{0,60}}?(?<!non-)(?<!not )(?:binding|mandatory|compulsory)
            |tidak (?:boleh|dibenarkan|akan) (?:memberi\w*|menawar\w*) (?:potongan harga|diskaun)
            |(?:margins?|mark-?ups?|add|untung)\b[^.;]{{0,60}}? (?:not less than|at least|minimum|no less than|sekurang-kurangnya)[^.;]{{0,20}}?\d+(?= ?(?:%|per ?cent|peratus))
            |harga (?:jualan |runcit )?(?:semula )?(?:minimum|terendah|tetap)|(?:potongan harga|diskaun)[^.;]{{0,70}}? (?:dilarang|tidak (?:boleh|dibenarkan))""",
        unless=r"""non-?\s?binding|recommend\w*(?![^.;]{0,60}?(?:(?<!not )(?<!non-)binding|mandatory|compulsory))|suggest\w*|(?:is|are|be|remains?) (?:entirely )?free|own (?:\w+ )?(?:selling |retail |resale )?prices?|inventory|re-?purchase\w*|buy-?\s?back|not (?:minimum|fixed) (?:resale |retail )?prices?|not (?:be )?(?:required|obliged|bound)
            |need not|shares?|below cost|tidak mengikat|disyorkan|dicadangkan|bebas|not (?:\w+ ){0,3}?(?:impos\w+|fix(?:es|ing)?|dictat\w+|requir\w+|control\w*|specif\w+|influenc\w+|interfer\w+)|(?:manufacturing|purchase|wholesale) cost
            |tidak (?:boleh|akan|dibenarkan) (?:\w+ ){0,2}?(?:memaksa|menetapkan|menghendaki|mengarahkan|mengawal)|(?:pays?|paid|membayar|dibayar) (?:\w+ ){0,3}?(?:to|kepada)""",
        may_be_forbidden=False,
        penalty_is_harm=True,
    ),
    _sign(
        "competition_market_sharing_clause",
        says=r"""market[- ]sharing(?! data)|(?:sharing (?:of )?|(?:to|shall|will) share )(?:the )?markets?(?! (?:data|information|research|report|share|and|intelligence))
            |(?:allocat|divid|split|carv|apportion)\w*(?: up| out)? (?:the |all |its |their |our )?(?:\w+ ){0,3}?(?:customers?|markets?|territor(?:y|ies)|regions?|states?|accounts?|clients?) (?:between|among)\w*
            |(?:allocat|divid)\w* (?:the |geographic(?:al)? )?(?:customers|markets|territories)(?!')
            |(?:pembahagian|perkongsian|agihan|membahagikan|mengagihkan|berkongsi) (?:\w+ ){0,2}?(?:pasaran|pelanggan|wilayah)""",
    ),
    _sign(
        "competition_market_sharing_clause",
        topic="competitors_present",
        near=r"competitors?|competing|rivals?|(?:two|both|our) (?:firms|companies|businesses|contractors)|price war|both (?:supply|sell|make|manufacture|provide|suppliers|sellers|makers|manufacturers|dealers|distributors)|pesaing",
        says=rf"""{NOT} {GAP}(?:quot|sell|bid|compet|canvass|approach|solicit|serv|suppl|enter|market|menjual|bersaing|mendekati|mencari)\w*[^.;]{{0,60}}? (?:the other(?:'?s| party's?| one's)?|each other'?s?|one another'?s?|satu sama lain|pihak (?:yang )?(?:satu )?lagi) (?:\w+ ){{0,3}}?(?:area|territor\w*|region|customers?|clients?|market|state|zone|existing|wilayah|pelanggan|kawasan)
            |(?:customers?|clients?|pelanggan) (?:\w+ ){{0,3}}?(?:of the other|(?:served|held|supplied) by (?:the other|each other)|milik (?:pihak )?(?:\w+ )?lagi)""",
        may_be_forbidden=False,
        unless=r"employees?|staff|personnel|pekerja|confidential\w*",
    ),
    _sign(
        "competition_no_poach_clause",
        topic="competitors_present",
        says=r"""no-?\s?poach\w*|(?:agree\w*|undertake\w*|shall|will|may|must) not (?:to )?(?:hire|poach|recruit|solicit|employ)[^.;]{0,70}?(?:each other|one another|the other (?:party|parties))
        |(?:refrain from|not) (?:hiring|poaching|recruiting|soliciting)[^.;]{0,70}?(?:each other|one another)
        |larangan memancing pekerja|tidak (?:akan |boleh )?(?:mengambil|memancing) pekerja (?:\w+ ){0,3}?(?:satu sama lain|pihak lain)""",
        may_be_forbidden=False,
    ),
    _sign(
        "competition_bid_rigging_clause",
        says=r"""bid[- ]?rigging|cover (?:bid|bids|bidding|quotation|price)s?|(?:courtesy|dummy|token|sham) (?:quotations?|quotes?|bids?|tenders?)|tidak akan (?:menyertai|membida|mengemukakan)\b[^.;]{0,60}?supaya|bid (?:rotation|suppression)|complementary bids?|rotation of (?:winning )?(?:bids?|tenders?)
            |(?:coordinat|agree(?:ing)? (?:on )?|fix|align|pre-?agree|discuss|exchang)\w*[^.;]{0,30}? (?:tender|bid) (?:prices?|bids?|submissions?|amounts?)
            |coordinat\w* (?:\w+ ){0,2}?(?:tenders?|bids?)|tipuan bida|pakatan (?:harga )?(?:tender|bida)
            |(?:menyelaraskan|bersetuju atas|menetapkan|bertukar) (?:\w+ ){0,2}?(?:harga )?(?:tender|bida)""",
        unless=r"joint (?:bid|tender)s?|(?:tender|bida) bersama|independent\w*|with (?:the )?(?:prime contractor|consortium leader)",
    ),
    _sign(
        "competition_bid_rigging_clause",
        topic="competitors_present",
        near=r"tenders?|tenderers?|bid|bids|bidders?|quotations?|petender|pembida|sebut harga|bida",
        says=r"""(?:agree|decid|arrang|determin|settl)\w*[^.;]{0,60}? (?:which|who|whose)\b[^.;]{0,50}?(?:win|winner|succeed|awarded|lowest)
            |(?:submit|quot|put in|lodg|mengemukakan|menghantar)\w*[^.;]{0,60}?(?:higher|inflated|losing|dummy|courtesy|token|deliberately|olok-olok|lebih tinggi|sengaja)
            |tak(?:e|es|ing) turns?[^.;]{0,40}?|turn to win|bergilir-gilir[^.;]{0,40}?|(?:menyelaraskan|bersetuju|menetapkan|berpakat)\b[^.;]{0,40}? (?:harga|pemenang|siapa)
            |(?:refrain|withdraw|abstain)\w*[^.;]{0,40}? (?:bidding|tender\w*|submitting)[^.;]{0,40}?(?:so that|in favou?r|to let|to allow)
            |(?:tell|inform|share|exchang|disclos|compare)\w* (?:\w+ ){0,3}?(?:one another|each other|the other)?[^.;]{0,30}?(?:prices?|bids?|quotes?) before""",
        unless=r"joint (?:bid|tender|venture)s?|(?:tender|bida) bersama|independent\w*|with (?:the )?(?:prime contractor|consortium leader)|evaluat\w*|procuring entity|menilai",
    ),
    _sign(
        "competition_unlawful_tying_exclusivity",
        says=r"""(?:oblig(?:ated|ed)|required|must|shall) (?:to )?(?:also )?(?:purchase|buy|acquire|take|subscribe)[^.;]{0,70}?unrelated
        |condition(?:ed|al) (?:up)?on[^.;]{0,30}?(?:purchas|acquir|buy|tak|subscrib)\w*[^.;]{0,60}?(?:unrelated|other (?:products?|services?|software))
        |mandatory (?:product )?bundling|tied (?:supplementary )?(?:products?|services?)|tie-in (?:purchase|sale|requirement|obligation|arrangement)s?|exclusive dealing foreclosure|exclusive purchase lock-?in
        |pembelian terikat|pengikatan produk""",
        unless=r"optional|may (?:also )?(?:purchase|buy)|free to|bebas",
    ),
    _sign(
        "competition_mycc_gag_or_whistleblower_ban",
        says=r"""(?:prohibits?|restricts?|bars?|forbids?|melarang|menghalang) [^.;]{0,40}?(?:mycc|competition commission|suruhanjaya persaingan)
        |(?:prohibit|restrict|bar|barred|forbid|forbidden|waiv|(?:shall|may|must|will|agrees?) not(?: to)?|cannot|penali[sz]|melarang|menghalang|tidak boleh|tidak akan|dilarang)\w*[^.;]{0,95}?
            (?:report|disclos|complain|complaint|co-?operat|suppl|provid|inform|submit|approach|whistleblow|melapor|mendedah|memberi|mengadu|aduan|bekerjasama)\w*[^.;]{0,95}?
            (?:mycc|competition commission|suruhanjaya persaingan)
        |(?:prohibit|restrict|bar|barred|forbid|waiv|(?:shall|may|must) not|melarang|menghalang|tidak boleh|dilarang)\w*[^.;]{0,95}?
            (?:mycc|competition commission|suruhanjaya persaingan)[^.;]{0,60}?(?:report|disclos|complain|co-?operat|market review|investigat|kajian pasaran|siasatan)\w*""",
        unless=r"""nothing (?:in|herein|hereunder|contained|shall)|(?:shall|will|does|do|may) not (?:be construed to )?(?:prohibit|restrict|bar|forbid|prevent|limit)\w*|tiada apa-apa
            |tidak (?:melarang|menghalang|menyekat)|except|unless|required by law|kecuali|melainkan
            |(?:shall|will|may|must) not (?:\w+ ){0,3}?(?:penali[sz]e|retaliate|dismiss|disadvantage|punish|terminate)""",
        may_be_forbidden=False,
        penalty_is_harm=True,
    ),
    # --- Consumer terms ---------------------------------------------------------------------
    _sign(
        "terms_varied_without_exit",
        says=r"""(?:var(?:y|ies|iation)|chang|amend|increas|modif|revis|alter|adjust|rais|updat|replac|meminda|dipinda|pindaan|mengubah|diubah|menaikkan|dinaikkan)\w*""",
        near=r"""at any (?:time|moment)|without (?:[\w',/-]+ ){0,5}?(?:notice|consent|agreement|reason|notif\w*|telling|inform\w*)|no (?:prior |advance |further )*notice|(?:sole|absolute|own) discretion|(?:binding|effective|apply|applies) (?:immediately|at once|from the (?:day|moment))|whenever (?:we|it|the)
            |unilateral\w*|as (?:we|it) (?:sees?|thinks?|likes?) fit|not (?:have (?:any )?)?right to (?:terminate|cancel|leave|object)|notice (?:shall|will|need) not be given|(?:you|customers?|consumers?|members?) (?:cannot|may not|shall not|will not) (?:cancel|terminate|object|leave|complain)|only choice is
            |secara sepihak|tanpa (?:[\w-]+ ){0,5}?(?:notis|persetujuan|hak penamatan|makluman|memaklumkan)|bila-bila masa|budi bicara\w*|tidak (?:boleh|berhak) (?:membatalkan|menamatkan|membantah)""",
        along_with=r"terms?|conditions?|prices?|fees?|charges?|rates?|subscriptions?|agreement|contract|harga|yuran|caj|terma|syarat|kadar|perjanjian",
        unless=r"""to comply with (?:any )?law|by the parties|(?:written|signed) (?:instrument|agreement|amendment)|(?:\d+|thirty|fourteen|sixty|ninety) (?:\(\d+\) )?(?:calendar |business )?days|mutual\w*|(?:both|the) parties (?:agree|sign)|in writing signed|signed by both|(?:customers?|consumers?|members?|you) (?:may|can)|for (?:your |its |their )?acceptance|before (?:they|it) appl(?:y|ies)|by the authorit(?:y|ies)|gig workers?|riders?|drivers?|couriers?|merchants?""",
        answered_by=r"""(?:right to|may|can|entitled to|free to) (?:terminate|cancel|leave|end)\b[^.;]{0,80}?(?:without (?:\w+ )?(?:penalty|charge|liability|cost|fee)|penalty-free|free of charge)|penalty-free|penamatan tanpa penalti|(?:menamatkan|membatalkan)[^.;]{0,60}? tanpa (?:penalti|caj|bayaran)
            |(?:with|after|upon|by giving|dengan|selepas) (?:[\w-]+ ){0,4}?(?:\d+|thirty|fourteen|sixty|ninety|tiga puluh) (?:\(\d+\) )?(?:calendar |business )?(?:days|hari)""",
    ),
    _sign(
        "cpa_blanket_negligence_exclusion",
        says=rf"""{GIVES_UP} [^.;]{{0,110}}?(?:{_CARELESS}|(?:statutory|implied) (?:\w+ ){{0,2}}?(?:guarantees?|warrant(?:y|ies)|rights?|conditions?)|jaminan (?:statutori|tersirat))
            |{NOT} (?:be )?(?:\w+ ){{0,3}}?(?:liable|responsible|accountable|answerable|bertanggungjawab|bertanggungan)[^.;]{{0,140}}?(?:{_CARELESS})
            |(?:no|not|tiada) (?:\w+ ){{0,2}}?(?:liability|responsibility|claim|liabiliti|tanggungjawab)[^.;]{{0,140}}?(?:{_CARELESS})""",
        unless=r"""except|save (?:for|to)|other than|unless|not (?:exclude|limit|disclaim)|gross negligence|melainkan|kecuali|selain|(?:customer|consumer|user|member)'s (?:own )?(?:negligence|carelessness)|your (?:own )?(?:negligence|carelessness)|(?:each|either|other|both) part(?:y|ies)|party (?:will|shall) not be liable|the parties|(?:kecuaian|kecuaiannya) (?:pelanggan|pengguna|anda)( sendiri)?""",
        may_be_forbidden=False,
    ),
    _sign(
        "cpa_disproportionate_forfeiture",
        says=rf"""forfeit\w*[^.;]{{0,40}}? (?:all|100 ?%|entire|whole|full)[^.;]{{0,40}}? (?:deposits?|prepa(?:id|yments?)|fees?|payments?|sums?)
            |(?:all|100 ?%|entire|whole|full)[^.;]{{0,30}}? (?:deposits?|prepaid (?:fees?|sums?|amounts?)|prepayments?)[^.;]{{0,50}}?(?:forfeit\w*|non-?\s?refundable)
            |(?:deposits?|prepaid|prepayments?|booking fee|fees?|payments?)\b[^.;]{{0,80}}?(?:forfeit\w*|non-?\s?refundable|{NOT} (?:be )?(?:refund|return|repa)\w*)[^.;]{{0,80}}?(?:{_WHATEVER})
            |(?:deposits?|prepayments?|booking fee)\b[^.;]{{0,60}}? (?:retained|kept)\b[^.;]{{0,60}}?(?:{_WHATEVER})
            |(?:{_WHATEVER})[^.;]{{0,60}}? (?:deposits?|prepaid|prepayments?|booking fee)[^.;]{{0,60}}?(?:forfeit\w*|non-?\s?refundable|{NOT} (?:be )?(?:refund|return)\w*)
            |(?:me|di)?(?:lucut|rampas)\w*[^.;]{{0,40}}? (?:semua|kesemua|seluruh|keseluruhan)[^.;]{{0,30}}?(?:deposit|bayaran|yuran)
            |(?:semua|kesemua|seluruh) (?:deposit|bayaran|yuran)[^.;]{{0,40}}? (?:dilucut\w*|dirampas|tidak (?:akan )?(?:dikembalikan|dipulangkan))
            |(?:deposit|bayaran|yuran|wang pendahuluan)\b[^.;]{{0,80}}?(?:dilucut\w*|dirampas|tidak (?:akan |boleh )?(?:dikembalikan|dipulangkan))[^.;]{{0,60}}?(?:sepenuhnya|{_WHATEVER})""",
        unless=r"unless|except|if (?:you|the customer) (?:cancel|terminate)s? (?:within|less)|pro-?rata|reasonable costs?|melainkan|kecuali",
        penalty_is_harm=True,
    ),
    # --- Computers and online services -----------------------------------------------------
    _sign(
        "access_without_authority",
        says=rf"""{_LETS}\b {_NOT_NOT}{{0,90}}?(?:
                (?:bypass|circumvent|defeat|evad|disabl|overrid|get around|work around|memintas|melangkau|mengelak|menyahdaya|mematikan)\w* {_NOT_NOT}{{0,50}}?\b{_GUARDS}
                |(?:access|log (?:in|on)(?:to)?|connect (?:in)?to|get into|mencapai|mengakses|log masuk)\b{_NOT_NOT}{{0,90}}?\b{_COMPUTERS}\b{_NOT_NOT}{{0,60}}? {_UNASKED}
                |{_UNASKED}\b{_NOT_NOT}{{0,40}}?\b(?:access|log (?:in|on)(?:to)?|connect (?:in)?to|get into|mencapai|mengakses|log masuk)\b{_NOT_NOT}{{0,60}}?\b{_COMPUTERS}
                |(?:intercept|eavesdrop|wiretap|memintas)\w* {_NOT_NOT}{{0,80}}? {_UNASKED}|{_UNASKED}\b{_NOT_NOT}{{0,30}}?\b(?:intercept|eavesdrop|wiretap|memintas)\w*
                |(?:install|leave|keep|embed|plant|insert|build|includ|memasang|menyimpan)\w* {_NOT_NOT}{{0,60}}?(?:back[- ]?doors?|spyware|key-?loggers?|perisian (?:intip|pengintip)|pintu belakang)
            )""",
        unless=r"""(?:with|under|upon|after|subject to|dengan|selepas) (?:[\w',/-]+ ){0,6}?(?:consent|approval|permission|authori[sz]ation|instructions?|kebenaran|kelulusan|persetujuan)|its own (?:systems?|servers?|networks?)
            |penetration test\w*|security (?:tests?|testing|assessments?|audits?)|agreed scope|court order|required by law|ujian penembusan|perintah mahkamah""",
        not_if=True,
    ),
    _sign(
        "password_passed_on",
        says=rf"""{_LETS}\b {_NOT_NOT}{{0,60}}?\b(?:
                {_PASS_ON}\b{_NOT_NOT}{{0,60}}?\b(?:{_PERSONAL_LOGIN}|{_LOGIN}\b{_NOT_NOT}{{0,60}}?\b{_ANYONE})
                |(?:use|using|menggunakan) (?:a |the |one )?(?:shared|common|pooled|another \w+'s|each other's|someone else's) (?:\w+ ){{0,2}}?{_LOGIN}
                |(?:shar|berkongsi|kongsi)\w* (?:one|a single|the same|a common|satu) (?:\w+ ){{0,2}}?{_LOGIN}
            )
            |{_LOGIN}\b{_NOT_NOT}{{0,60}}?\b(?:may|can|will|shall|boleh|akan)\b {_NOT_NOT}{{0,20}}?(?:be )?{_PASS_ON}\b{_NOT_NOT}{{0,60}}?\b{_ANYONE}
            |{_PERSONAL_LOGIN}\b{_NOT_NOT}{{0,60}}?\b(?:may|can|will|shall|boleh|akan)\b {_NOT_NOT}{{0,20}}?(?:be )?(?:{_PASS_ON}|used by {_ANYONE}|digunakan oleh {_ANYONE})""",
        unless=r"""authori[sz]ed (?:users?|persons?|personnel|representatives?|recipients?)|(?:only )?(?:with|to) (?:those|persons?|people|staff|employees|personnel) (?:who|that) (?:\w+ ){0,3}?(?:need|authori[sz]ed)|need-to-know|public keys?
            |pengguna (?:yang )?(?:dibenarkan|sah|diberi kuasa)|kunci awam|escrow""",
        not_if=True,
    ),
    _sign(
        "evidence_destroyed",
        says=rf"""{_LETS}\b {_NOT_NOT}{{0,60}}?\b(?:purg|delet|destroy|eras|wip|shred|overwrit|memadam|memusnah|melupus)\w* {_NOT_NOT}{{0,60}}?\b(?:
                (?:forensic|digital) (?:logs?|evidence|images?|records?|data)|evidence|bukti|log forensik
                |(?:logs?|records?|rekod)\b{_NOT_NOT}{{0,60}}?\b(?:after|following|upon|once|selepas|apabila)\b{_NOT_NOT}{{0,40}}?\b(?:incident|breach|attack|intrusion|insiden|pelanggaran|serangan|pencerobohan)
            )
            |(?:after|following|upon|once|when(?:ever)?|if|selepas|apabila|jika) [^.;]{{0,40}}?\b(?:incident|breach|attack|intrusion|insiden|pelanggaran|serangan|pencerobohan)\b[^.;]{{0,60}}?\b{_LETS}\b {_NOT_NOT}{{0,30}}?\b(?:purg|delet|destroy|eras|wip|shred|overwrit|memadam|memusnah|melupus)\w* {_NOT_NOT}{{0,60}}?\b(?:logs?|records?|rekod)\b
            |{NOT} {GAP}(?:preserv|retain|keep|hand over|provid|disclos|memelihara|menyimpan|menyerah)\w* [^.;]{{0,60}}?\b(?:logs?|evidence|records?|data|log|bukti|rekod)\b[^.;]{{0,80}}?\b(?:police|authorit(?:y|ies)|investigat\w*|enforcement|authori[sz]ed officers?|polis|pihak berkuasa|siasatan|penyiasat)""",
        unless=r"""unless|except|until|retention period|after (?:the |any )?(?:investigation|case|matter)|only with|(?:without|before) (?:first )?(?:informing|notifying|telling|a (?:court order|warrant))|kecuali|melainkan|sehingga|selepas siasatan|tempoh penyimpanan""",
        may_be_forbidden=True,
    ),
    _sign(
        "harmful_content_ignored",
        topic="social_media_present",
        says=rf"""{NOT} {GAP}(?:act|respond|review|assess|investigat|look into|handl|process|tak(?:e|ing) down|remov|block|bertindak|menyemak|menilai|memproses|mengalih|menyekat)\w*\b[^.;]{{0,60}}?\b{_USER_REPORT}
            |(?:no|{NOT} {GAP}(?:have|hav|provid|offer|menyedia\w*)\w*(?: any| a| an)?|tiada|without (?:any |a )?|offers? no) (?:duty|obligation|way|means|tool|mechanism|channel|button|form|cara|saluran|mekanisme|kewajipan)\b[^.;]{{0,40}}?\b(?:{_USER_REPORT}|(?:report\w*|complain\w*|flag|melapor\w*|mengadu)\b[^.;]{{0,30}}?\b(?:content|posts?|abuse|bullying|kandungan))
            |(?:remov|tak(?:e|ing) down|block|mengalih keluar|menyekat|memadam)\w*\b[^.;]{{0,60}}?\b(?:content|posts?|material|kandungan)\b[^.;]{{0,40}}?\b(?:only|solely|hanya)\b[^.;]{{0,40}}?\b(?:court order|order of (?:a|the) court|ordered by (?:a|the) court|perintah mahkamah)
            |\bonly\b[^.;]{{0,40}}?(?:remov|tak(?:e|ing) down|block)\w*\b[^.;]{{0,60}}?\b(?:content|posts?|material)\b[^.;]{{0,40}}?\b(?:court order|order of (?:a|the) court|ordered by (?:a|the) court)""",
        unless=r"""manifestly unfounded|abusive reports?|unless|without (?:first )?(?:informing|telling|notifying)|personal data|kecuali|data peribadi""",
        may_be_forbidden=False,
    ),
    _sign(
        "age_not_checked",
        topic="social_media_present",
        says=rf"""{NOT} {GAP}(?:verif|check|confirm|ask|requir|mengesah|menyemak|memeriksa|meminta)\w*[^.;]{{0,60}}?\b(?:ages?|dates? of birth|umur|tarikh lahir)
            |\b(?:ages?|dates? of birth|umur|tarikh lahir)\b[^.;]{{0,60}}? {NOT} {GAP}(?:verif|check|confirm|ask|requir|disah|disemak|diperiksa|diminta)\w*|(?:no|without(?: any)?|tiada|tanpa) (?:age (?:checks?|verification|assurance)|pengesahan umur|semakan umur)
            |\b(?:ages?|umur)\b[^.;]{{0,60}}?\b{_TICKED}|\b{_TICKED}\b[^.;]{{0,60}}?\b(?:ages?|umur)""",
        along_with=r"users?|members?|accounts?|sign(?:s|ing)?[- ]?up|regist\w+|join\w*|platform|provider|pengguna|ahli|akaun|mendaftar|penyedia",
        may_be_forbidden=False,
        unless=r"unless|except|kecuali|melainkan",
    ),
)

# --- Banking secrecy (Financial Services Act 2013) -----------------------------------------

BANK_CUSTOMER_RE = _rx(
    r"""customer (?:accounts?|documents?|financial records?)|banking secrecy|financial institution customers?|account holder data
    |act 758|fsa s\. 133|rekod akaun pelanggan|dokumen pelanggan bank|kerahsiaan perbankan
    |(?:bank\w*|(?:financial )?institution)(?:'s?)? (?:[\w-]+ ){0,3}?(?:customers?|account ?holders?|borrowers?|depositors?|clients?|cardholders?)
    |(?:customers?|borrowers?|depositors?|clients?|cardholders?) (?:\w+ ){0,2}?(?:of|from) (?:the |any )?(?:bank\w*|financial institution)
    |account ?holders?|(?:pelanggan|peminjam|pendeposit|akaun) (?:\w+ ){0,2}?bank|(?:maklumat|data|butiran) (?:akaun )?(?:pelanggan|peminjam) (?:\w+ )?bank"""
)
BANK_CLIENTS_RE = _rx(
    r"customers?|borrowers?|depositors?|account ?holders?|cardholders?|clients?|pelanggan|peminjam|pendeposit|pemegang (?:akaun|kad)"
)
BANK_MENTION_RE = _rx(
    r"banks?|bank's|banking|financial institutions?|act 758|financial services act(?: 2013)?|fsa|institusi kewangan|perbankan|akta perkhidmatan kewangan"
)
CUSTOMER_DETAILS_RE = _rx(
    r"information|data|details|records?|balances?|documents?|lists?|names?|histor(?:y|ies)|accounts?|secrecy|maklumat|butiran|rekod|senarai|baki|dokumen"
)
SECRECY_PERMITTED_RE = _rx(
    r"""schedule 11|jadual 11|written bnm|written approval of bank negara|written secrecy undertaking
    |aku janji kerahsiaan bertulis|(?:only |hanya )?(?:with|after obtaining|on|dengan|selepas mendapat) (?:the )?(?:[\w'-]+ ){0,5}?(?:consent|approval|permission|instructions?|kebenaran|kelulusan|persetujuan) (?:bertulis )?(?:\w+ )?(?:of|from|by|daripada|oleh)? ?(?:the |each |that )?(?:customer|bank|account ?holder|pelanggan)
    |only (?:with|if|when|after|where|as|to the extent)|hanya (?:dengan|boleh|jika|apabila)|nothing about|not (?:contain|includ|identif)\w*|anonymi[sz]ed
    |(?:required|permitted|allowed|dibenarkan|dikehendaki) by (?:any )?(?:law|court|section 133)|perintah mahkamah|court order|own (?:\w+ )?(?:products?|services?)|(?:is|are) excluded"""
)
SECRECY_WAIVED_RE = _rx(
    r"""overrides? act ?758|waives? banking secrecy|without schedule ?11|mengetepikan kerahsiaan perbankan|tanpa jadual ?11"""
)
_RECIPIENT = r"""(?:affiliates?|parent company|group compan(?:y|ies)|(?:any )?buyers?|marketers?|(?:marketing|analytics) (?:firm|compan)\w*|sub-?\s?(?:processors?|contractors?)|third[- ]part(?:y|ies)|vendors?|(?:\w+ )?partners?|brokers?|other clients|anyone|collectors?|collection agents?|insurers?|advertisers?
    |pihak ketiga|rakan \w+|subkontraktor\w*|(?:mana-mana )?syarikat (?:lain|luar|pemasaran|insurans)|sesiapa)"""
_PASSES_ON = r"""(?:disclos|shar|transfer|moneti[sz]|sell|sold|pass|hand|forward|releas|suppl|provid|giv|mendedah|didedah|berkongsi|dikongsi|menyerah|diserah|menjual|dijual|memberi|diberi)\w*"""
PASSES_ON_RE = _rx(
    rf"""(?:(?:may|can|will)(?! not)|(?:is|are|be) (?:free|entitled|at liberty) to|may freely|reserves? the right to|has the right to|before (?:we|it)|(?<!tidak )(?:boleh|berhak|bebas))\b[^.;]{{0,60}}?{_PASSES_ON}\b[^.;]{{0,130}}?\b{_RECIPIENT}
    |(?:moneti[sz]e|use for (?:marketing|ai training))\b[^.;]{{0,90}}?(?:commercial\w*|{_RECIPIENT})
    |(?:sub-?\s?contractors?|affiliates?|partners?) (?:will|shall|may) (?:receive|have access|see|obtain)"""
)

# --- Sub-contractors of a bank's vendor (BNM Outsourcing) ------------------------------------

SUBCONTRACT_FREELY_RE = _rx(
    r"""(?:(?:men)?sub-?\s?(?:contract|kontrak)\w*|sub-?\s?processors?|subpemproses)\b.{0,120}\b(?:without\b.{0,40}?\b
        (?:notice|notif\w+|inform\w+|approval|consent|permission)|(?:at|in) its (?:sole|absolute) discretion
        |tanpa\b.{0,40}?\b(?:notis|makluman|pemberitahuan|memaklumkan|kelulusan|kebenaran|persetujuan))
    |(?:without\b.{0,40}?\b(?:notice|notif\w+|inform\w+|approval|consent|permission)|(?:at|in) its (?:sole|absolute) discretion)
        \b.{0,120}\bsub-?\s?(?:contract|processor)\w*"""
)
SUBCONTRACT_BARRED_RE = _rx(
    r"(?:shall|may|must|will|can) not|cannot|not (?:permitted|entitled|allowed)|tidak boleh|dilarang"
)
SUBCONTRACT_SECRET_RE = _rx(
    r"""(?:need not|not (?:be )?(?:required|obliged) to|no (?:obligation|duty) to|tidak perlu)\b.{0,40}\b
    (?:notify|inform|tell|disclose|notice|memaklumkan|notis)\b.{0,90}\bsub-?\s?(?:contract|processor|kontrak|pemproses)\w*"""
)
SUBCONTRACT_TOLD_RE = _rx(
    r"""(?:shall|must|will|hendaklah|mesti)\b(?:(?!\b(?:not|without|tidak|tanpa)\b).){0,60}?\b
        (?:notify|inform|notice|memaklumkan|notis)\b.{0,140}\bsub-?\s?(?:contract|processor|kontrak|pemproses)\w*
    |sub-?\s?(?:contract|processor|kontrak|pemproses)\w*\b.{0,140}\b(?:upon|after|by|with|on|selepas|dengan) (?:\w+ ){0,6}(?:notice|notis)"""
)
_KEYS = r"(?:(?:encryption|cryptographic|crypto|decryption|master) keys?|kunci (?:penyulitan|kriptografi|enkripsi))"
_VENDOR = r"(?:vendor|provider|supplier|contractor|processor|pembekal|penyedia|kontraktor|pemproses)"
_NOT_DENIED = r"(?:(?!\b(?:not|never|no|nor|neither|tidak|jangan|bukan)\b)[^.;])"
VENDOR_KEEPS_KEYS_RE = _rx(
    rf"""{_VENDOR}\b{_NOT_DENIED}{{0,60}}?\b(?:owns?|holds?|retains?|keeps?|controls?|own|possess(?:es)?|memiliki|memegang|mengawal|menyimpan|mengekalkan)\b{_NOT_DENIED}{{0,60}}?\b{_KEYS}
    |{_KEYS}\b{_NOT_DENIED}{{0,60}}?\b(?:owned|held|controlled|retained|kept|belong(?:s|ing)?|vest(?:s|ed)?|property|dimiliki|dipegang|dikawal|disimpan|milik|hak milik)\b{_NOT_DENIED}{{0,40}}?\b(?:by|to|in|of|oleh)?\s*(?:the )?{_VENDOR}
    |no byok"""
)
# The vendor may hold keys for the institution, or as its instructions say.
KEYS_FOR_CLIENT_RE = _rx(
    r"""on behalf of|for and on behalf|as (?:an? )?(?:independent )?(?:key )?custodian|escrow|only as|as instructed|on the instructions?
    |under (?:the )?(?:bank|(?:financial )?institution|client|customer|user|fi)(?:'s)? (?:\w+ )?control|its own|bagi pihak|mengikut arahan|penjaga (?:kunci )?bebas"""
)

# --- Beneficial owners (Companies Act 2016, Division 8A) ---------------------------------------

_OWNERS = r"""beneficial (?:owner(?:s|ship)?|interests?)|(?:pemunya|pemilik|pemilikan) benefisial|(?:individuals?|persons?|people)(?: \w+){0,3} (?:who|that) (?:\w+ ){0,2}?(?:owns?|controls?)|(?:individuals?|persons?|people) (?:behind|owning|controlling)|certain (?:individuals?|persons?) whose names?
    |which (?:individuals?|persons?|people) (?:\w+ ){0,2}?(?:hold|own|control)|persons? with significant control|(?:ultimate|real|true) owners?|pemilik (?:sebenar|muktamad)"""
OWNERSHIP_RE = TOPICS["bo_context_present"]
REGISTER_UPDATE_RE = _rx(
    r"lodg\w*|record(?:ed|ing| (?:it|the|any|such|each|changes?))|updat\w*|fil(?:e|es|ed|ing)|notif\w*|submi\w*|enter\w*|menyerah simpan|(?:menyerah|diserah)\w*|(?:me|di)rekod\w*|(?:mengemas|dikemas) ?kini|(?:mem|di)failkan|(?:me|di)maklumkan|(?:meng|di)?kemukakan"
)
RETAIN_RE = _rx(
    r"keep(?:s|ing)?|kept|maintain\w*|retain\w*|retention|preserv\w*|stor(?:e|ed)|purg\w*|destroy\w*|delet\w*|dilupus\w*|dimusnah\w*|menyimpan|disimpan|penyimpanan|dikekalkan|mengekalkan"
)
NOMINEE_SHIELD_RE = _rx(
    rf"""{NOT} {GAP}(?:disclos|reveal|identif|nam|tell|provid|give|mendedah|memberitahu|menamakan|menyatakan)\w*[^.;]{{0,60}}?(?:{_OWNERS}|natural[- ]persons?)
    |(?:{_OWNERS}|natural[- ]persons?)\b[^.;]{{0,60}}? {NOT} {GAP}(?:disclos|reveal|identif|nam|given|made known|known|didedah|dinamakan|dimaklum|diberitahu)\w*
    |(?:conceal|hid|withh[eo]ld|obscur|keep\w* (?:\w+ ){{0,2}}?(?:secret|confidential|anonymous))\w*[^.;]{{0,60}}?(?:{_OWNERS}|natural[- ]persons?)
    |corporate nominee (?:shield|only|arrangement)|nominee shareholders? only|bearer shares?|layered offshore (?:entit(?:y|ies)|trusts?)
    |penama korporat sahaja|menyembunyikan[^.;]{{0,40}}?(?:pemunya|pemilik)|tanpa (?:mendedahkan|menamakan)[^.;]{{0,40}}?(?:pemunya|pemilik)"""
)
# "... shall not disclose the owners' identity card numbers to the public"
OWNERS_KEPT_PRIVATE_RE = _rx(
    r"""to the (?:public|media|press)|third part(?:y|ies)|identity card|home address\w*|(?:kepada )?(?:orang awam|pihak ketiga)|kad pengenalan
    |except|other than|save|unless|without (?:the )?(?:\w+ )?consent|only with|kecuali|melainkan|hanya dengan"""
)
OWNERSHIP_REFUSED_RE = _rx(
    rf"""(?:waiv|exclud|disclaim|mengetepi|mengecuali|menafi)\w*[^.;]{{0,80}}?(?:60[bcd]|(?:{_OWNERS}) (?:notice|disclosure|warranty|information|reporting)|(?:{_OWNERS}))
    |(?:no obligation|not (?:be )?(?:required|obliged)|need not) (?:to )?(?:issue|deliver|notify|give|answer|respond|provide)[^.;]{{0,80}}?(?:60[bcd]|{_OWNERS})"""
)
OWNERSHIP_UPDATE_PUT_OFF_RE = _rx(
    r"""(?:updat|lodg|chang|report|fil|record|notif|mengemas|perubahan|dikemas)\w*\b[^.;]{0,100}?(?:(?:can|may|shall|will) (?:only )?wait|(?:until|at(?: the time of)?|with|in|by|together with) (?:the |its )?(?:next |following )?annual return
        |once a year|only (?:once|when asked|on request)|when(?:ever)? (?:convenient|it (?:suits|wishes))|no (?:deadline|time limit)|sehingga penyata tahunan|bersama penyata tahunan|setahun sekali|tanpa had masa)"""
)
OWNERSHIP_EXEMPT_RE = _rx(
    r"""(?<!not )exempt(?:ed|ion)? from (?:[\w']+ ){0,6}?(?:division 8a|act 777|section 60[a-e]|beneficial owner(?:s|ship)?|bo rules)
    |(?<!tidak )dikecualikan daripada (?:\w+ ){0,6}?(?:bahagian 8a|akta 777|(?:pemunya|pemilik|pemilikan) benefisial)"""
)
MINISTER_RE = _rx(r"minister(?:ial)?|gazette\w*|menteri|warta")
OWNERSHIP_PROMISED_RE = _rx(
    rf"""(?:shall|will|must|undertakes? to|agrees? to|warrants?|hendaklah|akan|mesti|bersetuju)[^.;]{{0,80}}?(?:disclos|notif|inform|provid|give|suppl|lodg|record|mendedah|memaklum|memberi)\w*[^.;]{{0,80}}?(?:{_OWNERS}|natural[- ]persons?)
    |(?:{_OWNERS})[^.;]{{0,60}}?(?:shall|will|hendaklah) (?:be )?(?:disclos|notif|provid|lodg|record|dimaklum|didedah)\w*
    |(?:compl(?:y|ies|iance)|mematuhi) (?:\w+ ){{0,3}}?(?:division 8a|sections? 60[a-e]|ss?\. ?60[a-e]|bahagian 8a)"""
)
OPAQUE_HOLDER_RE = _rx(
    r"undisclosed|withheld|not disclosed|nominee only|n/a|none|tiada|tidak didedahkan"
)
NOMINEE_HOLDER_RE = _rx(r"nominee|penama|trustee|offshore holding|bearer")

# --- Record of data breaches (PDPA, Circular No. 2/2025) ----------------------------------------

BREACH_REGISTER_RE = _rx(
    r"""(?:data )?(?:breach|incident) (?:notification )?(?:register|log|records?)|(?:register|log|records?) of (?:\w+ ){0,3}?breach(?:es)?
    |(?:daftar|rekod) (?:\w+ ){0,2}?(?:pelanggaran|insiden|kebocoran)"""
)
BREACH_REGISTER_NONE_RE = _rx(
    r"""(?:no|without (?:a|any)|(?:need|shall|will|does|is) not (?:\w+ ){0,3}?(?:keep|maintain)\w* (?:a|any)) (?:data )?(?:breach|incident) (?:register|log|records?)
    |tiada (?:daftar|rekod) (?:pelanggaran|insiden)|tidak (?:perlu )?menyimpan (?:daftar|rekod) (?:pelanggaran|insiden)"""
)

# --- Security services (Cyber Security Act 2024, section 27) ----------------------------------

SECURITY_SERVICE_RE = _rx(
    r"soc|security operations cent(?:re|er)|penetration test\w*|pen-?test\w*|mssp|managed security|ujian penembusan|pemantauan keselamatan siber"
)
NO_NACSA_LICENCE_RE = _rx(
    r"""unlicen[cs]ed|(?:without|no|lacks?|does not (?:hold|have)|need not (?:hold|obtain)|tanpa|tiada) (?:\w+ ){0,3}?(?:nacsa )?(?:licen[cs]e|lesen)(?: nacsa)?|tidak berlesen"""
)
# "... keep the records of each engagement", not the event logs of a customer.
SERVICE_RECORDS_RE = _rx(
    r"""(?:service|engagement|assignment|job) records?|records? of (?:(?:the|its|their|each|every|all|any) ){0,2}?(?:\w+ ){0,3}?(?:services?|engagements?|assignments?|tests?|work)
    |rekod (?:\w+ ){0,2}?(?:perkhidmatan|khidmat|kerja|ujian)"""
)

# --- Who may join a social media service (Child Protection Code, paragraph 3.1) ---------------

JOINS_RE = _rx(
    r"""regist\w*|sign(?:s|ing)? up|(?:creat|open)\w* (?:an |a )?(?:\w+ )?accounts?|join\w*|become (?:a )?(?:users?|members?)|(?:use|access) the (?:\w+ )?(?:service|app|platform)|users? (?:must|shall|may|can|need)
    |mendaftar|didaftar\w*|pendaftaran|membuka akaun|menggunakan (?:platform|aplikasi|perkhidmatan)|pengguna (?:mesti|hendaklah|boleh|perlu)"""
)
_AGE = r"(?P<{name}>\d{{1,2}}|{words})"
_AGES_IN_WORDS = "nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|sembilan|sepuluh|sebelas|dua belas|tiga belas|empat belas|lima belas|enam belas"
MIN_AGE_RE = _rx(
    rf"""(?:at least|minimum age (?:of|is|:)|aged|age of|over|from(?: the age of)?|sekurang-kurangnya|berumur|umur minimum(?: ialah)?) (?:\w+ of )?{_AGE.format(name="a", words=_AGES_IN_WORDS)}(?: \(\d+\))?(?:(?: years?| tahun)|(?= (?:and|or|and above|or (?:over|older|above)|ke atas|dan ke atas)\b)|\+)
    |{_AGE.format(name="b", words=_AGES_IN_WORDS)}(?: \(\d+\))? (?:years? (?:old|of age) )?(?:(?:years? )?(?:and|or) (?:above|over|older|up)|tahun (?:dan )?ke atas)"""
)
