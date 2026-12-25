"""Wording that `clause_statements` and `clause_facts` look for in contract clauses, in English and Malay.

Most harmful clauses take a protection away: encryption, deletion, consent, an audit.
They do it with the same few turns of phrase ("nothing requires", "waives", "is
abolished", "without any"), so `Protection` describes those once and each protection
only lists its own words.
"""

from __future__ import annotations

import re

from lexgraph_lah.ingestion.text_canonicalizer import (
    NUMBER_AGAIN,
    SLA_WORD_NUM_REGEX_ALT,
)


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.VERBOSE)


# --- Reading order -----------------------------------------------------------

ABBREVIATION_RE = _rx(
    r"(?:^|[^a-z])(?:s|ss|sec|cl|art|no|nos|reg|para|p\.u|v|sdn|bhd|e\.g|i\.e|en|pn)\.$"
)
LIST_ITEM_RE = _rx(
    r"^\s*(?:(?:and|or|dan|atau)\s+)?\(?(?:[a-z]|[ivx]{1,4}|\d{1,2})[).]\s"
)
FIRST_ITEM_RE = _rx(r"(?<=\s)\((?:a|i|1)\)\s")
SHORT_FORMS = (
    (re.compile(r"\bwon't\b"), "will not"),
    (re.compile(r"\bcan't\b"), "cannot"),
    (re.compile(r"n't\b"), " not"),
    (re.compile(r"'ll\b"), " will"),
    (re.compile(r"'ve\b"), " have"),
    (re.compile(r"'re\b"), " are"),
    (re.compile(r"\btakkan\b"), "tidak akan"),
    (re.compile(r"\btak(?=\s)"), "tidak"),
)

# --- Personal data -----------------------------------------------------------

_PEOPLE = r"""(?:customers?|clients?|patients?|members?|employees?|staff|personnel|workers?|teachers?
    |(?:end\s+)?users?|subscribers?|(?:card|account|policy)\s*-?holders?|borrowers?|tenants?|parents?
    |students?|pupils?|guests?|visitors?|passengers?|candidates?|applicants?|individuals?
    |(?:insured\s+)?persons?|people|donors?|consumers?|residents?|shoppers?|buyers?|callers?|riders?
    |drivers?|children|participants?|farmers?|shareholders?|taxpayers?|investors?|job\s*seekers?
    |followers?|data\s+subjects?)"""
_BM_PEOPLE = r"""(?:pelanggan|pesakit|ahli|anggota|pekerja|kakitangan|pengguna|pelajar|murid|pelatih
    |penyewa|pelawat|penumpang|calon|pemohon|penerima|individu|peminjam|pemegang\s+(?:kad|akaun|polisi)
    |penduduk|kanak-kanak|ibu\s+bapa|peserta|pencarum|pembeli|penjual|pemilik|pemandu|tetamu|penderma
    |pelabur|warga|orang\s+awam|subjek\s+data|anda|mereka)"""
_RECORDS = r"""(?:data(?:bases?|sets?)?|information|info|particulars|details|records?|lists?|files?|sheets?
    |profiles?|names?|addresses|numbers?|contacts?|photographs?|photos?|scans?|recordings?|transcripts?
    |fingerprints?|resumes?|cvs?|histor(?:y|ies)|footage|salaries|biometrics?|measurements?|notes?|images?
    |videos?|messages?|e-?mails?|documents?|results?|identit(?:y|ies)|locations?)"""
_BM_RECORDS = r"""(?:pangkalan\s+data|data|maklumat|info|rekod|rakaman|salinan|senarai|butiran|nama|nombor
    |alamat|gambar|cap\s+jari|profil|fail|borang|dokumen|keputusan|laporan\s+perubatan|pendapatan|gaji|lokasi
    |sejarah|video|e-?mel|mesej|identiti)"""
_WORD = r"[^\s,.;:]+\s+"  # a word with nothing after it that ends a phrase
# In "customers' contact details" the words between belong together; in "provide
# customers with information" and "the client's confidential information" they do not.
_QUALIFIER = r"""(?!(?:with|to|for|from|in|on|at|by|of|or|who|that|which|will|shall|may|must|is|are|has|have|a|an|the
    |confidential|proprietary|trade|brand|domain|technical|product|written)\b)[^\s,.;:]+\s+"""
PERSONAL_DATA_RE = _rx(
    rf"""\b(?:(?:personal|personally\s+identifiable)\s+(?:data|information|particulars|details|records?)
    |(?:data|maklumat|rekod|butiran|fail)\s+peribadi(?:nya)?
    |nric|mykad|ic\s+numbers?|identity\s+cards?|identification\s+numbers?|passports?|pasport
    |(?:nombor\s+)?kad\s+(?:pengenalan|kredit)|biometrics?|biometrik|resumes?|bank\s+account\s+(?:details|numbers?)
    |(?:medical|health|payroll|salary|hr|human\s+resources?|tax|insurance|claims?|loan|registration|membership|census)\s+
        (?:records?|data(?:base)?|files?|information|notes|history|details)
    |(?:rekod|data|fail|maklumat|butiran)\s+(?:perubatan|kesihatan|gaji|vaksinasi|cukai|tuntutan|insurans|pinjaman
        |pendaftaran|keahlian|kewangan\s+peribadi)
    |mailing\s+lists?|(?:tele)?phone\s+numbers?|call\s+recordings?|chat\s+transcripts?|home\s+address(?:es)?
    |fingerprints?|facial\s+(?:images?|scans?|recognition)|cap\s+jari|imbasan\s+(?:muka|wajah)
    |(?:kenalan|nombor)\s+telefon|alamat\s+(?:rumah|e-?mel)|(?:butiran|data|maklumat|rekod)nya
    |recipients?['’]?\s+(?:details|address(?:es)?|names?|phone)|r[eé]sum[eé]s?
    |tujuan\s+(?:asal\s+)?pengumpulan|purposes?\s+of\s+(?:the\s+)?collection|diagnosis\s+(?:pesakit|perubatan)
    |pemindahan\s+(?:data\s+)?rentas\s+sempadan(?!\s+(?:wang|dana))
    |cross-?border\s+(?:data\s+)?transfers?(?!\s+of\s+(?:funds|money|goods|shares|payments?))
    |purposes?\s+for\s+which\s+(?:it|they|the\s+data)\s+(?:was|were)\s+collected
    |{_PEOPLE}['’]?s?['’]?\s+(?:{_QUALIFIER}){{0,2}}?{_RECORDS}
    |(?:your|their|his|her)\s+(?:{_QUALIFIER}){{0,2}}?{_RECORDS}|data\s+about\s+you
    |(?!(?:numbers?|results?|documents?|messages?|locations?|notes)\b){_RECORDS}\s+(?:{_QUALIFIER}){{0,2}}?
        (?:of|about|on|relating\s+to|concerning|belonging\s+to)\s+(?:the\s+|our\s+|its\s+|their\s+|your\s+)?
        (?:{_QUALIFIER}){{0,2}}?{_PEOPLE}
    |{_BM_RECORDS}\s+(?:{_WORD}){{0,3}}?{_BM_PEOPLE}(?:nya)?)\b"""
)
# "Technical and commercial information of the Customer" is about its business.
BUSINESS_INFO_RE = _rx(
    r"""\b(?:technical|commercial|financial|business|proprietary|confidential|pricing|product)\s+
    (?:(?:and|or|dan|atau)\s+\w+\s+)?(?:information|data|records?)\b"""
)
# '"User Data" means ...' describes something and permits nothing.
DEFINITION_RE = _rx(
    r"""^\W*(?:\(?\w{1,3}[).]\s*|\d+(?:\.\d+)*\s+)?(?:the\s+term\s+)?["“]?[\w\s/()-]{2,60}["”]?\s*,?\s+
    (?:means?|shall\s+mean|refers?\s+to|bermaksud|ertinya|hendaklah\s+bermaksud)\b"""
)
# People giving their own details: "applicants are asked to provide ...".
OWN_DETAILS_RE = _rx(
    r"""\b(?:ask|request|requir|invit|need|minta|kehendaki)\w*\b[^.;]{0,60}?\b(?:to|untuk)\s+(?:\w+\s+){0,2}$"""
)
BY_PERSON_RE = _rx(rf"\b(?:{_PEOPLE}|{_BM_PEOPLE}|you)\b")
NOT_PERSONAL_RE = _rx(
    r"""\b(?:anonymi[sz]ed|de-?identified|aggregated?|synthetic|fictitious|dummy|agregat|sintetik)\s+
        (?:\w+\s+){0,2}?(?:data|information|statistics|records?|form|results|trends|insights|maklumat)\b
    |\bno\s+(?:individual|person)\s+can\s+be\s+identified\b|\b(?:an(?:onymous|onymi[sz]ed)|aggregated?)\s+basis\b
    |\b(?:data|maklumat|statistik)\s+(?:\w+\s+){0,1}?(?:tanpa\s+nama|agregat|sintetik)\b
    |\b(?:contain|includ|involv|hold)\w*\s+no\s+personal\s+data\b
    |\bnot\s+(?:contain|include|involve|hold)\s+(?:any\s+)?personal\s+data\b
    |\btidak\s+(?:mengandungi|melibatkan)\s+(?:sebarang\s+|apa-apa\s+)?data\s+peribadi\b"""
)
REFERS_TO_DATA_RE = _rx(
    r"""\b(?:it|them|they|these|those|yours|ia|ianya)\b
    |\b(?:such|the|this|that)\s+(?:data|information|records?|details|database|files?|lists?)\b
    |\b(?:data|maklumat|rekod|butiran|senarai|fail)\s+(?:tersebut|itu|ini|berkenaan)\b
    |\b(?:me|mem|men|meng|meny)\w{3,}nya\b"""
)
# In a clause about a data processor, "the data" is personal data.
PROCESSOR_RE = _rx(
    r"\b(?:(?<!payment\s)(?<!word\s)(?:sub-?)?processors?|pemproses|data\s+(?:controller|user))\b"
)
# In a notice from a company to a person, "data" and "you" are about that person.
_WE = r"\b(?:we|us|our|ours|kami)\b"
_YOUR_DATA = r"""\b(?:your\s+(?:\w+\s+){0,2}?(?:data|details|number|address|photos?|account)|(?:data|information)\s+about\s+you
    |(?:data|maklumat|butiran|rekod|nombor)\s+(?:\w+\s+){0,2}?anda|expect\s+yours)\b"""
ADDRESSES_PERSON_RE = _rx(
    rf"{_WE}.*?{_YOUR_DATA}|{_YOUR_DATA}.*?{_WE}|{_YOUR_DATA}.*?\b(?:hacked|stolen|leaked|dicuri|bocor)\b"
)
BARE_DATA_RE = _rx(r"\bdata\b")
PROTECTIVE_RE = _rx(
    r"""\b(?:security|breach\s+noti\w+|(?:data|security)\s+breach\w*|personal\s+data|incidents?|audits?
    |encrypt\w*|data\s+(?:protection|processor|user|controller)|pdpa|keselamatan|kebocoran
    |data\s+peribadi|insiden|perlindungan\s+data|penyulitan)\b"""
)
PDPA_TOPIC_RE = _rx(
    r"""\b(?:personal\s+(?:data|information)|data\s+peribadi|maklumat\s+peribadi
    |nric|mykad|pdpa|a[ck]ta?\s*709|a1727|privacy|privasi
    |data\s+(?:users?|processors?|subjects?|controllers?|protection|breach(?:es)?)
    |(?:pengguna|pemproses|subjek|pengawal|perlindungan|kebocoran|pelanggaran)\s+data
    )\b"""
)

# --- Allowed or forbidden ----------------------------------------------------

_NOT = (
    r"(?:not?|never|nothing|nobody|none|neither|nor|cannot|tidak|tiada|bukan(?:lah)?)"
)
_NO_ONE = r"(?:no|no\s+one|nothing|nobody|none|neither|nor|tiada)"
_MODAL = (
    r"(?:may|shall|will|can|must|boleh(?:lah)?|akan|hendaklah|berhak|mesti(?:lah)?)"
)
# Negatives that take nothing away and forbid nothing: time limits, "without
# limitation", "without delay", "nothing prevents".
NEUTRAL_NEGATIVE_RE = _rx(
    r"""\b(?:not?|tidak)\s+(?:later|earlier|sooner|less|more|fewer|longer|lewat|kurang|lebih)\s+(?:than|daripada)\b
    |\bnot\s+(?:exceed(?:ing)?|limited\s+to|only)\b|\bwithout\s+(?:limitation|prejudice)\b
    |\b(?:without|tanpa)\s+(?:\w+\s+){0,2}?(?:delay|charge|cost|kelewatan|lengah)\b
    |\btidak\s+(?:melebihi|terhad\s+kepada)\b|\bor\s+not\b|\batau\s+tidak\b
    |\b(?:consent|persetujuan|kebenaran)\b[^.;]{0,40}?\b(?:withdrawn|revoked|ditarik\s+balik)\b
    |\b(?:nothing|not|no\s+(?:provision|term|clause))\b[^.;]{0,60}?
        \b(?:prevent|prohibit|restrict|stop|preclud|forbid|bar)(?:s|ed|e)?\b
    |\b(?:tiada\s+apa-apa|tidak)\b[^.;]{0,60}?\b(?:menghalang|melarang|menyekat)\b"""
)
FORBIDS_RE = _rx(
    r"""\bnot\b(?!\s+(?:be\s+)?(?:required|obliged|obligated|bound|liable|responsible|necessary|needed|need)\b)
    |\b(?:never|nor|neither|cannot|prohibit\w*|forbid\w*|refrain\w*|avoid(?:s|ed|ing)?|prevent(?:s|ed|ing)?
    |no\s+(?:such\s+)?(?:personal|customer|client|patient|employee|data|party|person|copy|copies|sale|disclosure
        |transfer|use|right|\w+\s+(?:shall|may|will))
    |ensure\s+that\s+no|suspend\w*|ceas\w*|stop(?:s|ped)?|halt\w*|dilarang|jangan|melarang|menghalang|menghentikan|menggantung)\b
    |\btidak\b(?!\s+(?:perlu|wajib|diwajibkan|dikehendaki|semestinya|bertanggung\w*)\b)
    |\btiada\s+(?:data|maklumat|rekod|pihak|sesiapa)\b
    |\b(?:nothing|tiada\s+apa-apa)\b[^.;]{0,60}?\b(?:permit|allow|authori[sz]|entitl|membenarkan)\w*\b"""
)
# A new statement in the same sentence, which an earlier "shall not" no longer governs.
NEW_STATEMENT_RE = _rx(
    rf"""\b(?:but|however|yet|although|because|kerana|tetapi|namun|manakala)\b
    |\b(?:and|dan)\s+(?:[^\s,.;]+\s+){{0,3}}?{_MODAL}\b"""
)
MODAL_RE = _rx(rf"\b(?:{_MODAL}|entitled|free\s+to|agrees?|bebas|bersetuju)\b")
# Describes something that might happen, or go wrong, instead of allowing it.
HYPOTHETICAL_RE = _rx(
    r"""\b(?:if|where|when|whenever|unless|who|in\s+the\s+event|liable\s+for|indemnif\w+|arising\s+(?:from|out)
    |due\s+to|caused\s+by|result\w*\s+(?:from|in)|failure|offence|jika|sekiranya|apabila|akibat|berpunca|sesiapa)\b"""
)
_EVEN_IF = r"""(?:whether\s+or\s+not|regardless|irrespective|even\s+(?:if|where|though)|despite|in\s+spite\s+of
    |whatever|walaupun|sama\s+ada|tanpa\s+mengira|meskipun|sekalipun)"""
EXCEPTION_RE = _rx(
    r"""\b(?:except|save\s+(?:for|that|where|as|in)|other\s+than|provided\s+that|unless|until
    |but\s+(?:not|nothing)|excluding|kecuali|melainkan|sehingga|dengan\s+syarat)\b"""
)
LAWFUL_RE = _rx(
    r"""\b(?:required|permitted|authori[sz]ed|allowed|obliged)\s+(?:by|under)\s+(?:\w+\s+){0,3}?
        (?:laws?|act|court|section|regulations?)\b
    |\blaws?\s+(?:\w+\s+)?(?:obliges?|requires?|permits?|allows?|compels?)\b|\bcourt\s+order\b
    |\bs(?:ection|\.)?\s*39\b|\blaw\s+enforcement\b|\b(?:prevent|detect)\w*\s+(?:\w+\s+){0,2}?crime\b
    |\b(?:dikehendaki|diperlukan|dibenarkan|diwajibkan)\s+(?:oleh|di\s+bawah)\s+(?:\w+\s+)?(?:undang|akta|mahkamah)
    |\bperintah\s+mahkamah\b|\bundang-undang\s+(?:\w+\s+)?(?:menghendaki|mewajibkan|membenarkan)\b"""
)

_DUTY = r"""(?:oblig\w*|requir\w*|dut(?:y|ies)|need(?:s|ed)?|bound|compel\w*|necess\w*|mandatory|expect\w*
    |responsib\w*|perlu|wajib|kewajipan|berkewajipan|diwajibkan|keperluan|memerlukan|diperlukan|dikehendaki
    |kehendak|mesti)"""
_RIGHT = r"""(?:rights?|entitle\w*|allow\w*|permit\w*|power|may|can|hak|berhak|dibenarkan|membenarkan|kuasa|boleh)"""
_TAKE = r"""(?:waiv(?:e|es|ed|ing)|disabl(?:e|es|ing)|(?:turn|switch)\w*\s+off|exclud(?:e|es|ing)
    |dispens\w+\s+with|abolish(?:es|ing)?|refus(?:e|es|ing)|declin(?:e|es|ing)|reject(?:s|ing)?|exempt\w*|excus\w+
    |ignor(?:e|es|ing)|scrap(?:s|ping)?|eliminat(?:e|es|ing)|suspend(?:s|ing)?|skip(?:s|ping)?|drop(?:s|ping)?
    |free(?:d)?\s+(?:from|of)|bebas\s+daripada|terkecuali\s+daripada|mematikan|menyahaktif\w*|melumpuhkan
    |reliev\w+|giv(?:e|es|ing)\s+up|surrender\w*|(?:decid|resolv)\w*\s+(?:against|not\s+to)|do(?:es)?\s+without
    |(?:elect|choos|opt)\w*\s+not\s+to|block(?:s|ing)?|withhold\w*|deny|denies|forgo\w*
    |mengetepikan|mengecualikan|memansuhkan|membatalkan|menolak|menggugurkan|enggan|mengabaikan
    |menangguhkan|dikecualikan\s+daripada)"""
# Only for something others are entitled to do: "regulators are barred from inspecting".
_BAR = r"""(?:prohibit\w*|barr?(?:s|ed|ing)?|forbid\w*|prevent(?:s|ed|ing)?|stop(?:s|ping)?|restrict(?:s|ing)?
    |turn\w*\s+away|excluded\s+from|denied|disallow\w*|dilarang|melarang|menghalang|menyekat|dihalang|disekat)"""
_TAKEN = r"""(?:waived|disabled|(?:turned|switched)\s+off|excluded|dispensed\s+with|abolished|cancelled|refused
    |declined|rejected|removed|deleted|withdrawn|terminated|prohibited|denied|blocked|vacant|optional|unnecessary
    |of\s+no\s+effect|discretionary|ignored|turned\s+away|eliminated|scrapped|discontinued|suspended|postponed|deferred
    |unfilled|skipped|dropped|diketepikan|dikecualikan|dimansuhkan|dibatalkan|ditolak|digugurkan|dipotong
    |dikeluarkan|ditarik\s+balik|dihalang|dilarang|pilihan|diabaikan|ditangguhkan|digantung|dikosongkan)"""
_DONE = r"""(?:required|needed|necessary|mandatory|provided|applied|performed|carried\s+out|conducted|permitted
    |allowed|facilitated|welcome|recogni[sz]ed|accepted|available|honou?red|entertained|used|implemented|offered
    |appointed|designated|filled|refilled|replaced|(?:pre)?conditions?|relevant|sought|obtained|requested
    |created|established|named|processed|acted\s+(?:up)?on|enabled|turned\s+on|supported|granted|given|tolerated
    |applicable|apply|applies|entertained|dikenakan|memerlukan|diaktifkan
    |diperlukan|diwajibkan|dibenarkan|diiktiraf|disediakan|dilaksanakan|dilantik|dinamakan|diwujudkan|dilayan
    |diterima|dipatuhi|terpakai|digunakan|dijalankan|diberikan|diisi|dikehendaki|perlu|wajib|syarat)"""
# Words that stay within one statement: "is not a bank and must encrypt" is two.
_SAME = (
    r"(?:(?!\b(?:and|but|which|who|shall|must|will|dan|tetapi|yang|hendaklah)\b)[^.;])"
)
_SAME_SUBJECT = r"(?:(?!\b(?:but|which|who|dan|tetapi|yang)\b)[^.;])"
_ON = rf"(?:(?!\b(?:but|however|tetapi|namun|whereas|(?:and|dan)\s+(?:\w+\s+){{0,2}}?{_MODAL})\b)[^.;])"


# "The officer is not required to live in Malaysia" says nothing against having one.
_NOT_ANOTHER_DUTY = r"""(?!\s+(?:to|untuk)\s+(?!be\s+(?:applied|used|appointed|implemented|encrypted|deleted|carried|done|in\s+place)
    |personal|the|any|such|this|data)\w)"""


class Protection:
    """Something that protects people's data, and the ways a sentence can take it away.

    Every pattern marks where the taking away starts as `cue`, so that the reader can
    tell "may refuse an audit" from "shall not refuse an audit".
    """

    def __init__(
        self, words: str, *, rights: bool = False, near: int = 90, take: str = ""
    ) -> None:
        self.words = _rx(rf"\b(?:{words})\b")
        duty = rf"(?:{_DUTY}|{_RIGHT})" if rights else _DUTY
        take = "|".join(p for p in (_TAKE, _BAR if rights else "", take) if p)
        self.removals = tuple(
            _rx(p)
            for p in (
                # "nothing requires the vendor to encrypt", "need not encrypt"
                rf"""\b(?P<cue>{_NOT}\b{_SAME}{{0,60}}?\b{duty}|{_NO_ONE}\b{_SAME_SUBJECT}{{0,90}}?\b{duty}
                    |need\s+(?:not|never))\b{_ON}{{0,{near}}}?\b(?:{words})\b""",
                # "waives any requirement for encryption"
                rf"\b(?P<cue>{take})\b{_ON}{{0,{near}}}?\b(?:{words})\b",
                # "requires neither consent nor any safeguard"
                rf"\b(?P<cue>{_DUTY}\s+(?:neither|no|nor))\b{_ON}{{0,{near}}}?\b(?:{words})\b",
                # "encryption is optional", "the post of officer is abolished"
                rf"\b(?:{words})\b{_ON}{{0,{near}}}?\b(?P<cue>{_TAKEN})\b",
                # "encryption is not required"
                rf"""\b(?:{words})\b{_ON}{{0,{near}}}?\b(?P<cue>{_NOT}(?:lah)?\s+(?:\w+\s+){{0,2}}?{_DONE})\b
                    {_NOT_ANOTHER_DUTY}""",
                # "without any encryption"
                rf"\b(?P<cue>without|no|tanpa|tiada)\s+(?:[\w'’-]+\s+){{0,4}}?(?:{words})\b",
                # "is my scan encrypted? No"
                rf"\b(?:{words})\b[^.;?]{{0,90}}?\?\s*(?:a(?:nswer)?\s*[:.]\s*)?(?P<cue>no|not|nobody|none|never|tidak|tiada)\b",
            )
        )


# --- Consent, approval and objections ----------------------------------------

_LEAVE = r"""consent\w*|permission|authori[sz]ation|approval|izin|persetujuan|kebenaran|kelulusan|keizinan
    |agreement(?=\s+(?:is|shall|not)\b)"""
LEAVE = Protection(_LEAVE)
_ASK = (
    r"(?:seek\w*|obtain\w*|ask\w*|request\w*|get|inform\w*|notif\w+|tell\w*|consult\w*)"
)
_BM_ASK = r"(?:mendapat\w*|meminta|memperoleh|memohon|memaklumkan|memberitahu|merujuk|bertanya)"
_SAME_PHRASE = r"(?:(?!(?:and|but|shall|may|will|must|delay|prejudice|dan|hendaklah)\b)[^\s.;]+\s+)"
# "The Buyer shall not refuse to furnish its tax number" is about what the Buyer gives.
_NOT_TO_GIVE = r"(?!\s+to\s+(?:give|furnish|provide|supply|state|submit|pay|accept|deliver|sign|issue|perform)\b)"
# Consent, approval or an objection is said not to matter.
NO_LEAVE_RE = _rx(
    rf"""\b(?:without|tanpa)\s+{_SAME_PHRASE}{{0,7}}?(?:{_LEAVE}|knowledge|reference|notice|{_ASK}|pengetahuan|{_BM_ASK})\b
    |\b(?:need\s+not|(?:not|never)\s+(?:be\s+)?(?:required|obliged|obligated|bound|necessary|need)\s+to
        |no\s+(?:need|obligation|duty|requirement)\s+to)\s+{_ASK}\b
    |\b(?:not|never)\s+(?:be\s+)?(?:asked|consulted|told|informed|notified)\b{_NOT_TO_GIVE}(?:\s+(?:if|when|where|should|that)\b)?
    |\bnot\s+ask\s+(?:you|them)\b
    |\btidak\s+akan\s+(?:diberitahu|dimaklumkan|ditanya)\b(?:\s+(?:sekiranya|jika|apabila)\b)?
    |\b(?:not|no)\s+(?:get\s+|have\s+)?(?:a\s+|any\s+)?say\b|\bgiv\w+\s+up\s+any\s+say\b
    |\bdeemed\s+(?:to\s+(?:have\s+)?)?(?:consent|agree|approv|authori[sz]|known?)\w*\b|\bdianggap\s+(?:telah\s+)?(?:bersetuju|mengetahui)\b
    |\bwhether\s+(?:they|you|he|she|the\s+\w+)\s+(?:likes?|agrees?|wants?)\b[^.;]{{0,20}}?\bor\s+not\b
    |\bno\s+(?:prior\s+|advance\s+|further\s+)?(?:notice|notification)\b[^.;]{{0,30}}?\b(?:required|needed|necessary|given|to)\b
    |\b{_EVEN_IF}\b[^.;]{{0,90}}?\b(?:agree\w*|consent\w*|object\w*|opt\w*\s+out|refus\w*|wish\w*|permission|told\s+us\s+not
        |setuju|bersetuju|persetujuan|kebenaran|keizinan|membantah|bantahan|ditegah)\b
    |\b(?:no\s+right|not\s+(?:be\s+)?(?:entitled|permitted|allowed|able)|may\s+not|cannot|(?:shall|will)\s+not
        |waives?\s+(?:any|the|all|its|their|your)?\s*rights?)\s+(?:to\s+)?
        (?:object|opt\s*-?\s*out|refuse|withhold|challenge|complain)\b{_NOT_TO_GIVE}
    |\bobjections?\b[^.;]{{0,80}}?\b(?:not|never|cannot)\s+(?:be\s+)?(?:prevent|stop|affect|entertain|accept|consider)\w*\b
    |\bbantahan\b[^.;]{{0,60}}?\btidak\s+(?:akan\s+)?(?:dilayan|diterima|dipertimbangkan)\b
    |\btidak\s+(?:perlu|wajib|diwajibkan|dikehendaki|akan)\s+(?:\w+\s+){{0,2}}?(?:{_BM_ASK}|consent|diminta|dimaklumkan|ditanya)\b
    |\b(?:tidak\s+(?:boleh|berhak|layak)|tiada\s+hak\s+untuk)\s+(?:membantah|menolak|menarik\s+balik)\b
    |\b(?:kebenaran|persetujuan)\s+tidak\s+terpakai\b"""
)
CONSENT_RE = _rx(
    r"""\b(?:with|obtain\w*|subject\s+to|only\s+(?:if|where|after|with|to\s+those\s+who)|unless|upon|if|once|after
    |setelah|dengan|selepas\s+mendapat|hanya\s+(?:jika|selepas)|jika|melainkan|kecuali)\b[^.;]{0,60}?
    \b(?:consent\w*|permission|approval|kelulusan|authori[sz]\w+|agrees?|agreed|opt\w*\s+(?:in|out)|object\w*|tick\w*
    |persetujuan|kebenaran|setuju|bersetuju|membantah)\b
    |\b(?:consented|(?:has|have|had)\s+(?:\w+\s+)?(?:authori[sz]ed|agreed|opted))\b"""
)

# --- What may be done with personal data -------------------------------------

ENCRYPTION = Protection(
    r"""encrypt\w*|cryptograph\w*|tls|password\s*-?\s*protect\w*|(?:di)?enkrip\w*|penyulitan|disulitkan
    |menyulitkan\w*|kriptografi|passwords?\s+(?:on|for)\s+(?:the|such|this|these|those)\s+files?|kata\s+laluan\s+pada"""
)
UNENCRYPTED_RE = _rx(
    r"""\b(?:(?:plain|clear)\s*-?\s*text|unencrypted|teks\s+(?:biasa|jelas)|in\s+the\s+clear
    |(?:in|as)\s+(?:plain\s*,?\s+(?:and\s+)?|human-?\s?|openly\s+|clearly\s+)readable\s+(?:form|text|format)|unsecured|insecure\s+(?:channels?|networks?|e-?mails?)
    |unprotected\s+(?:\w+\s+){0,2}?(?:attachments?|files?|e-?mails?|folders?|spreadsheets?|drives?)
    |(?:without|no)\s+(?:an?\s+|any\s+)?passwords?(?!\s+(?:shall|may|will|is|are|sharing))
    |(?:plain|standard|ordinary|over)\s+(?:http|ftp)|readable\s+in\s+transit|unscrambled|open\s+attachments?|lampiran\s+terbuka
    |tanpa\s+(?:sebarang\s+)?kata\s+laluan|tidak\s+dilindungi\s+(?:dengan\s+)?kata\s+laluan
    |tidak\s+(?:\w+\s+)?(?:disulitkan|dienkripsi))\b"""
)
SELL_RE = _rx(
    r"""\b(?:sell(?:s|ing)?|sold|rent(?:s|ed|ing)?|leas(?:e|es|ed|ing)
    |trad(?:e|es|ed|ing)(?!\s*-?\s*(?:secrets?|names?|marks?|dress|organi|unions?|associations?|shows?|areas?))
    |(?:to|may|can|will|shall|or|and|freely)\s+licen[cs]e(?!\s+(?:to|of|fees?|types?|levels?|agreements?|photos?)\b)|licens(?:ed|ing)|moneti[sz]\w*|commerciali[sz]\w*|barter\w*
    |(?:earn|make)\w*\s+money\s+(?:from|out\s+of|off)|profit\s+from|exploit(?:s|ed)?|auction\w*|pa(?:y|ys|id)\s+us\s+for
    |dispos\w+\s+of\s+(?:\w+\s+){0,2}?for\s+(?:value|profit|consideration|gain)
    |(?:men|di)?jual(?:nya)?|(?:mem|di)?perdagang\w*|(?:di)?dagang\w*|menyewa\w*|(?:di)?sewa(?:kan)?(?:nya)?
    |(?:meng|di)?komersial\w*)\b(?!\s+of\b)"""
)
SHARE_RE = _rx(
    r"""\b(?:disclos(?:e|es|ed|ing)|shar(?:e|es|ed|ing)|provid(?:e|es|ed|ing)|transfer(?:s|red|ring)?
    |pass(?:es|ed|ing)?|suppl(?:y|ies|ied|ying)|give[sn]?|giving|releas(?:e|es|ed|ing)|exchang(?:e|es|ed|ing)
    |publish\w*|made?\s+available|making\s+available|hand(?:s|ed)?\s+(?:over|out|on)|furnish\w*|circulat\w*|goes\s+to
    |forward(?:s|ed|ing)?|distribut(?:e|es|ed|ing)|swap(?:s|ped|ping)?|reveal\w*|post(?:s|ed|ing)?|send(?:s|ing)?|sent
    |display(?:s|ed|ing)?|show(?:s|n)?|upload(?:s|ed|ing)?
    |(?:men|di)?dedah\w*|(?:men|di)?zahir\w*|(?:ber|di)?kongsi\w*|(?:men|di)?serah\w*|(?:mem|di)?beri(?:kan)?
    |(?:meng|di)?edar\w*|(?:mem|di)?bekal\w*|(?:men|di)?tukar\w*|(?:meny|di)?siar\w*|(?:men|di)?salur\w*|(?:meng|di)?hantar\w*)\b(?!\s+of\b)"""
)
# "Disclosure of customer details to anyone".
SHARING_RE = _rx(
    r"""\b(?:disclosures?|sales?|sharing|transfers?|supply|penyerahan|pendedahan|penjualan|perkongsian|pemindahan)\s+
        (?:[^\s.;]+\s+){0,8}?(?:to|kepada)\b"""
)
# "... may be sold", "..., which it may sell"; in Malay also "... boleh kami jual".
BE_RE = _rx(
    r"""\b(?:be|been|being|is|are|was|were)\s+(?:\w+\s+){0,2}$
    |\b(?:which|that)\s+(?:it|they|we|the\s+\w+)\s+(?:may|can|will|shall|(?:is|are)\s+free\s+to)\s+(?:\w+\s+)?$
    |\b(?:boleh|akan|mungkin|telah|bebas)\s+(?:kami|kita|syarikat|pihak\s+\w+)\s+(?:\w+\s+)?$"""
)
# Purposes that serve whoever gets the data, not the person it is about.
COMMERCIAL_RE = _rx(
    r"""\b(?:(?:tele)?marketing|telemarketers?|advertis\w+|(?:data\s+)?brokers?|cross-?\s?sell\w*|promotional|sponsors?
    |leads|(?:for|in\s+(?:return|exchange)\s+for)\s+(?:an?\s+)?(?:\w+\s+)?(?:fees?|payments?|commissions?|money|cash|profit|gain)
    |at\s+(?:its|our|their|the\s+\w+'s)\s+(?:sole\s+|absolute\s+|own\s+)?discretion|mengikut\s+budi\s+bicara\w*
    |as\s+(?:it|we)\s+(?:sees?|thinks?|deems?)\s+fit|highest\s+bidder|whoever|whomever|any\s+organi[sz]ation|revenue|recruiters?|own\s+(?:commercial|business)\s+(?:purposes?|use)
    |any(?:one|body|\s+\w+)\s+(?:it|we|that\s+it|that\s+we|the\s+\w+)\s+(?:\w+\s+)?(?:deems?|thinks?|chooses?|sees?|likes?|wish\w*|wants?|considers?|selects?)
    |sesiapa\s+sahaja|mana-mana\s+pihak\s+(?:yang\s+)?(?:\w+\s+)?(?:fikirkan|suka|pilih|mahu|berminat)
    |(?:tele)?pemasaran|(?:peng)?iklan(?:an)?|tajaan|penaja|komisen|keuntungan|sebagai\s+balasan|bayaran)\b"""
)
KEEP_RE = _rx(
    r"""\b(?:retain(?:s|ed|ing)?|retention|keep(?:s|ing)?|kept|stor(?:e|es|ed|age|ing)|hold(?:s|ing)?|held
    |maintain(?:s|ed|ing)?|archiv\w*|remain(?:s|ing)?(?!\s+(?:strictly\s+)?confidential)|preserv\w*|resid(?:e|es|ing)|hang(?:s|ing)?\s+on\s+to|(?:pen)?yimpanan|penahanan
    |(?:men)?yimpan\w*|simpan\w*|disimpan|dikekalkan|kekal|dipelihara|arkib)\b"""
)
_DELETE = r"(?:delet|destroy|destruct|eras|purg|wip|dispos|expung)\w*"
_BM_DELETE = r"(?:memadam|memusnah|menghapus|melupus)\w*"
_BM_DELETED = r"di(?:padam|musnah|hapus|lupus)\w*"
DELETION = Protection(
    rf"{_DELETE}|anonymi[sz]e|removal|{_BM_DELETE}|{_BM_DELETED}|pelupusan|pemadaman|penghapusan|pemusnahan",
    near=60,
)
FOREVER_RE = _rx(
    rf"""\b(?:indefinite(?:ly)?|forever|perpetual(?:ly)?|in\s+perpetuity|for\s+all\s+time|open-?\s?ended
    |permanent(?:ly)?(?!\s+(?:\w+\s+)?{_DELETE})
    |without\s+(?:any\s+)?(?:time\s+)?limit(?!ation)|without\s+limitation\s+(?:in|of|as\s+to)\s+time|without\s+end
    |(?:there\s+is|has|have)\s+no\s+(?:time\s+)?limit|no\s+(?:fixed\s+|set\s+|maximum\s+)?(?:time|retention)\s+(?:limit|period)
    |no\s+maximum\s+(?:period|duration)|(?:no|without\s+an?y?)\s+(?:end|expiry|cut-?off)\s+date
    |for\s+an?\s+(?:unlimited|unspecified|undefined)\s+(?:period|time)|for\s+(?:life|ever)|for\s+whatever\s+(?:period|time)
    |(?:no|without\s+an?y?)\s+(?:expiry|expiration)|(?:never|not)\s+expires?
    |(?:as|so)\s+long\s+as\s+(?:we|it|the\s+\w+(?:\s+\w+)?)\s+(?:like|wish|want|see|choose|deem|please|consider|exist|remain\s+in\s+business)\w*
    |(?:whether\s+or\s+not|regardless\s+of\s+whether|even\s+(?:if|when|after)|walaupun)\s+(?:[^\s.;]+\s+){{0,6}}?
        (?:no\s+longer\s+|not\s+|still\s+|tidak\s+(?:lagi\s+)?)?(?:needed|necessary|required|diperlukan)(?!\s+by)
    |sepanjang\s+hayat|seumur\s+hidup
    |selama-?\s?lamanya|sampai\s+bila-?\s?bila|tanpa\s+(?:had|tempoh)(?:\s+(?:masa|tempoh))?|secara\s+kekal
    |tiada\s+(?:had|tempoh)\s+(?:\w+\s+)?(?:akhir|masa|penyimpanan|tamat|ditetapkan)
    |tempoh\s+(?:[^\s.;]+\s+){{0,7}}?(?:tidak\s+terhad|tanpa\s+had)|tanpa\s+tarikh\s+(?:akhir|luput|tamat)
    |sela(?:ma\s+mana|gi)\s+(?:yang\s+)?\w+\s+(?:mahu|suka|ingin|kehendaki|fikirkan))\b"""
)
# "Deleted permanently" is the opposite of kept forever.
JUST_DELETED_RE = _rx(rf"\b(?:{_DELETE}|{_BM_DELETE}|{_BM_DELETED})\s+(?:\w+\s+)?$")
NEVER_DELETED_RE = _rx(
    rf"""\b(?:never|nothing\s+is\s+ever)\s+(?:be\s+)?(?:\w+\s+)?{_DELETE}
    |\bno\s+(?:\w+\s+){{0,4}}?(?:shall|will)\s+ever\s+be\s+{_DELETE}|\bwill\s+not\s+(?:ever\s+)?be\s+{_DELETE}
    |\btidak\s+(?:akan\s+)?{_BM_DELETED}|\btidak\s+akan\s+{_BM_DELETE}
    |\b{_DELETE}\b[^.;]{{0,60}}?\bonly\s+(?:if|when)\b[^.;]{{0,60}}?\bdiscretion\b"""
)
UNTIL_RE = _rx(
    r"""\b(?:until|unless|before|without|except|while|during|earlier|sooner|other\s+than|within|legal\s+hold
    |sehingga|sebelum|kecuali|tanpa|melainkan|selagi|semasa)\b"""
)

# --- Data protection officers ------------------------------------------------

_DPO = r"""(?:dpos?|data\s+protection\s+officers?|pegawai\s+perlindungan\s+data
    |responsible\s+officer\s+for\s+\w+\s+data
    |(?:officer|person|people|staff|anyone|someone|one|nobody|pegawai|kakitangan|sesiapa)\s+(?:is\s+|yang\s+|to\s+be\s+)?
        (?:responsible\s+for|in\s+charge\s+of|to\s+(?:handle|oversee|manage)|for|bertanggungjawab\s+(?:ke\s+atas|terhadap)
        |menjaga|menguruskan)\s+(?:\w+\s+)?(?:data\s+protection|privacy|personal\s+data|perlindungan\s+data|privasi|data\s+peribadi)
    |(?:chief\s+)?privacy\s+officers?|pegawai\s+(?:privasi|pdpa))"""
DPO = Protection(
    _DPO,
    take=r"""revok(?:e|es|ing)|terminat(?:e|es|ing)|remov(?:e|es|ing)|cancel\w*|dilarang\s+(?:mewujudkan|melantik|mengambil)
    |(?:prohibited|barred)\s+from\s+(?:appointing|hiring|creating|naming)""",
)
# "Please don't ask for our DPO. We don't have one."
HAS_NONE_RE = _rx(
    r"""\b(?:not|never)\s+(?:\w+\s+){0,3}?(?:have|appoint|get|need|engage|name|hire|make)\s+(?:one|any)\b|\bha(?:s|ve)\s+none\b
    |\bno\s+such\s+(?:officer|person|appointment|role)\b|\bdeclin\w+\s+to\s+(?:\w+\s+){0,2}?such\b
    |\bthere\s+(?:is|will\s+be)\s+(?:none|no\s+one|nobody)\b"""
)
DPO_REFUSED_RE = _rx(
    rf"""\b(?:not?|never|no\s+longer|nobody)\s+(?:be\s+)?(?:\w+\s+){{0,3}}?
        (?:appoint|designat|nominat|nam(?:e|ing)|hav(?:e|ing)|engag|maintain|employ|hir)\w*\s+
        (?:[^\s.;]+\s+){{0,3}}?{_DPO}\b(?!\s+(?:who|that|whose|yang))
    |\bremoves?\s+(?:[^\s.;]+\s+){{0,2}}?{_DPO}\b
    |\btidak\s+(?:\w+\s+){{0,2}}?(?:melantik|menamakan|mempunyai|mewujudkan|mengambil|mengadakan)\s+
        (?:[^\s.;]+\s+){{0,3}}?{_DPO}\b
    |\b{_DPO}\b[^.;]{{0,60}}?\btidak\s+(?:\w+\s+)?(?:diwujudkan|dilantik|diperlukan|diisi|dinamakan|diadakan)\b"""
)
BELOW_THRESHOLD_RE = _rx(
    r"\b(?:(?:fewer|less|lower)\s+than|below|under|kurang\s+daripada|di\s+bawah)\s+(?:the\s+)?(?:\d|threshold|ambang)"
)

# --- Leaving Malaysia --------------------------------------------------------

_COUNTRIES = r"""(?:singapore|indonesia|thailand|india|china|hong\s+kong|japan|(?:south\s+)?korea|vietnam|taiwan
    |(?:the\s+)?philippines|australia|ireland|germany|france|(?:the\s+)?netherlands|the\s+(?:united\s+)?(?:states|kingdom|emirates)
    |the\s+(?:u\.?[sk]\.?a?|eu|uae|european\s+union)|europe|america|dubai|cambodia|brunei|myanmar|laos|bangladesh|pakistan
    |sri\s+lanka|new\s+zealand|canada|russia|singapura|filipina|jepun|kemboja|jerman|perancis|eropah|rusia
    |amerika(?:\s+syarikat)?)"""
MOVE_RE = _rx(
    r"""\b(?:transfer(?:s|red|ring)?|send(?:s|ing)?|sent|mov(?:e|es|ed|ing)|mirror(?:s|ed)?|relocat\w*|flows?
    |replicat(?:e|es|ed)|stor(?:e|es|ed|ing)|host(?:s|ed)?|process(?:es|ed)?|export(?:s|ed)?|back(?:ed)?\s+up|upload\w*
    |shar(?:e|es|ed)|disclos(?:e|es|ed)|download(?:s|ed)?|copy|copied|access(?:ed)?|kept|located|receiv(?:e|es|ed)
    |offshoring|outsourc(?:e|es|ed|ing)|(?:meng|di)?akses|(?:me|di)?muat\s+(?:turun|naik)
    |(?:me|pe|di)?(?:mindah|pindah)\w*|(?:meng|peng|di)?hantar\w*|(?:men)?yimpan|disimpan|diproses|dihoskan
    |menempatkan|ditempatkan|di-?outsource)\b"""
)
ABROAD_RE = _rx(
    rf"""\b(?:cross-?border|offshore|overseas|abroad|(?:outside(?:\s+of)?|out\s+of|from)\s+malaysia
    |foreign\s+(?:countr(?:y|ies)|servers?|jurisdictions?|soil|regions?|affiliates?|compan(?:y|ies)|offices?|parent)
    |(?:any|another|other|whichever|whatever)\s+(?:\w+\s+)?(?:countr(?:y|ies)|jurisdictions?|regions?)
    |anywhere\s+in\s+the\s+world|(?:servers|offices|cent(?:re|er)s|locations|cloud|nodes)\s+world-?wide|seberang\s+laut|across\s+(?:national\s+)?borders|(?:regional|global)\s+(?:nodes|zones|servers|offices|cloud
        |network|data\s+cent(?:re|er)s?)|seluruh\s+dunia|merentas\w*\s+sempadan
    |rentas\s+sempadan|luar\s+(?:negara|malaysia)|mana-mana\s+negara|negara\s+(?:lain|asing|yang)
    |(?:bidang\s+kuasa|rakan\s+kongsi|syarikat|pelayan)\s+asing
    |(?:in|to|di|ke)\s+{_COUNTRIES})\b"""
)
NOT_ABROAD_RE = _rx(r"\b(?:not?|never|nor|tidak|bukan)\s+(?:\w+\s+){0,2}$")
STAYS_HOME_RE = _rx(
    r"\b(?:only|solely|exclusively|remains?|hanya)\b[^.;]{0,50}?\b(?:in|within|dalam|di)\s+malaysia\b"
)
_SAFE = r"""adequa\w+|safeguard\w*|equivalent|comparable|protect(?:s|ed|ion|ions)?|substantially\s+similar
    |setara|memadai|mencukupi|perlindungan|dilindungi"""
SAFEGUARDS = Protection(_SAFE, near=120)
SAYS_NOT_RE = _rx(
    r"\b(?:not|no|never|without|nothing|neither|tidak|tanpa|tiada|bukan)\b"
)
# "The Vendor shall encrypt ...", "kami mengambil langkah praktikal untuk melindungi ..."
COMMITS_TO_SECURITY_RE = _rx(
    r"""(?m:^)(?=.*\b(?:shall|must|will|undertakes?|agrees?|ensures?|takes?|are|is|hendaklah|mesti|akan|wajib|bersetuju|memastikan|mengambil)\b)
    .*\b(?:encrypt(?:s|ed|ing|ion)?|protect(?:s|ed|ing)?|safeguards?
    |(?:security|technical|organi[sz]ational|practical|reasonable|appropriate)\s+(?:and\s+\w+\s+)?(?:measures|steps|controls|arrangements)
    |disulitkan|menyulitkan|penyulitan|dilindungi|melindungi|langkah(?:-langkah)?\s+(?:keselamatan|praktikal|munasabah))\b"""
)
RESIDENCE = Protection(
    r"""(?:remain|stay|(?:be\s+)?(?:kept|stored|hosted)|kekal|disimpan)\w*\s+(?:\w+\s+){0,2}?(?:in|within|inside|dalam|di)\s+malaysia
    |data\s+(?:residency|locali[sz]ation)"""
)
_LIMITS = r"(?:restrictions?|conditions?|requirements?|limits?|sekatan|larangan|syarat|keperluan)"
NO_SAFEGUARD_RE = _rx(
    rf"""\bnotwithstanding\s+(?:[^\s.;]+\s+){{0,3}}?s(?:ection|\.)?\s*129\b
    |\bwithout\s+(?:satisfying|meeting|fulfilling|regard|complying|compliance)\b
    |\b{_LIMITS}\b[^.;]{{0,120}}?\b(?:not\s+(?:apply|bind)|disapplied|waived|tidak\s+terpakai|diketepikan)\b
    |\b(?:standards?|protections?|levels?)\s+(?:may|might|will|need|do(?:es)?)\s+not\s+(?:be\s+)?(?:match\w*|met|equivalent|the\s+same)\b
    |\b{_EVEN_IF}\b[^.;]{{0,120}}?\b(?:{_SAFE}|privacy\s+laws?)\b
    |\bwith\s+or\s+without\s+(?:\w+\s+){{0,2}}?(?:{_SAFE})\b
    |\b(?:without|tanpa)\s+(?:sebarang\s+|any\s+)?(?:assessment|conditions?|penilaian|syarat)\b"""
)
SAFEGUARD_RE = _rx(
    rf"""\b(?:consent|{_SAFE}|binding\s+corporate|contractual\s+clauses|s(?:ection|\.)?\s*129|seksyen\s*129
    |unless|only\s+(?:if|where|after|to)|necessary\s+(?:to|for)|persetujuan|kelulusan|perlu\s+(?:untuk|bagi))\b"""
)

# --- Regulators' audits ------------------------------------------------------

REGULATOR_RE = _rx(
    r"""\b(?:regulators?|regulatory|bank\s+negara(?:\s+malaysia)?|central\s+bank|bnm|nacsa|commissioner|jpdp
    |(?:supervisory|relevant|public|competent|any|other)\s+(?:authorit(?:y|ies)|bod(?:y|ies))(?!\s+to\b)
    |(?<!postal\s)authorities
    |data\s+protection\s+(?:department|authorit(?:y|ies)|agency|commission\w*)|agensi\s+(?:\w+\s+){0,3}?(?:negara|kerajaan)
    |government\s+(?:agenc(?:y|ies)|bod(?:y|ies)|officers?|officials?|inspectors?|departments?)|enforcement\s+(?:officers?|agenc(?:y|ies))
    |pdpd|mcmc|ministry|kementerian|jabatan|kerajaan|pegawai\s+penguat\s*kuasa
    |pesuruhjaya|pengawal\s+selia|pihak\s+berkuasa|securities\s+commission|suruhanjaya)\b"""
)
AUDIT = Protection(
    r"""(?:audits?|inspect(?:s|ion|ions)?)(?!\s+(?:fees?|costs?|charges?|reports?|firm|committee))|auditing
    |examin(?:e|es|ing|ation|ations)|assessments?|review\s+(?:[^\s.;]+\s+){0,4}?(?:books|records|systems)
    |access\s+(?:[^\s.;]+\s+){0,7}?(?:records?|systems?|premises|books|logs|data\s+cent(?:re|er)s?)
    |(?:site\s+|on-?site\s+)?visits?|enter(?:s|ing)?(?!\s+into\b)|entry|admit(?:s|ted|ting)?|scrutin\w+|look(?:s|ing)?\s+(?:at|into)
    |(?:mem|pem|di)(?:p)?eriksa\w*|mengaudit|diaudit|peng?auditan|meneliti|akses\s+(?:[^\s.;]+\s+){0,3}?(?:rekod|sistem|premis)
    |masuk\s+ke|melawat|lawatan|menyemak|semakan""",
    rights=True,
    near=140,
)
GRANTS_RE = _rx(
    r"\b(?:shall|must|will|may|can|rights?|entitled|grants?|allows?|permits?|hendaklah|mesti|akan|boleh|berhak|hak|membenarkan|memberi(?:kan)?)\b"
)
AUDIT_TOPIC_RE = _rx(
    r"""\b(?:audit\w*|inspect\w*|examin\w*|access\w*|assess\w*|review\w*|visit\w*|entry|enter|admit\w*|check\w*|look|premises
    |records?|logs?|data\s+cent(?:re|er)s?|questions?|cooperat\w*|co-operat\w*|(?:mem|pem|di)p?eriksa\w*|\w*audit\w*|\w*akses\w*
    |rekod|premis|pusat\s+data|lawatan|melawat|meneliti|menyemak|semakan|masuk|kerjasama)\b"""
)
AUDIT_REFUSED_RE = _rx(
    r"""\b(?:do|does|shall|will)\s+not\s+extend\s+to\b
    |\b(?:may|boleh|berhak|akan)\s+(?:\w+\s+){0,2}?(?:refuse|deny|decline|reject|withhold|lock|block|bar|ignore|menolak|menghalang|menyekat)\b
    |\bnot\s+be\s+(?:admitted|allowed|permitted|let|given\s+access)\b|\b(?:is|are|be)\s+(?:\w+\s+)?(?:denied|refused|barred|disallowed)\b
    |\b(?:closed|off-?\s?limits)\s+(?:to|for)\b|\btertutup\s+kepada\b
    |\bneither\b[^.;]{0,160}?\b(?:audit|inspect|examine|enter)\b
    |\b(?:shall|will|need)\s+not\s+(?:co-?operate|grant|entertain|assist|answer|respond|submit\s+to|undergo|consent\s+to|agree\s+to
        |accept|allow|permit|tolerate)\b
    |\btidak\s+akan\s+(?:memberi\w*\s+)?(?:kerjasama|membantu|melayan|menjawab)\b
    |\bterhad\s+kepada\s+juruaudit\s+dalaman\b"""
)
AUDIT_ALLOWED_RE = _rx(
    r"""\b(?:not|never|neither|nor|nothing|no|dilarang|tidak|jangan)\b[^.;:]{0,110}?
        \b(?<!may\s)(?:refus|den(?:y|ie)|reject|declin|resist|obstruct|prohibit|exclud|waiv|restrict|limit|prevent
        |hinder|imped|delay|withh|block|ignor|object|prejudice|affect|interfer|menolak|menghalang|menyekat|mengehadkan|menjejaskan
        |membantah)\w*
    |\bwithout\s+(?:\w+\s+){0,3}?(?:notice|charge|delay|restriction|prejudice|limitation|limiting|cost)\b
    |\b(?:no|not)\s+(?:\w+\s+){0,2}?(?:costs?|charges?|fees?|payable|chargeable)\b"""
)

# "All audit rights are excluded": regulators' rights go with them.
AUDIT_ALL_REFUSED_RE = _rx(
    r"""\b(?:waiv|exclud|relinquish|mengetepikan|melepaskan|menggugurkan)\w*\b[^.;]{0,30}?\b(?:all|any|every|semua|segala|sebarang)\b
        [^.;]{0,40}?\b(?:audits?|inspect(?:ions?)?|mengaudit|memeriksa)\b(?!\s+(?:fees?|costs?|charges?))
    |\ball\s+(?:audit|inspection)\s+rights?\b[^.;]{0,120}?\b(?:excluded|waived|removed|void)\b
    |\b(?:no|tiada)\s+(?:audits?|inspections?|pemeriksaan)\b[^.;]{0,60}?
        \b(?:by\s+any(?:one|\s+(?:party|person))|whatsoever|in\s+any\s+form|oleh\s+(?:mana-mana\s+pihak|sesiapa))\b"""
)

# --- Incidents and who must be told ------------------------------------------

_DATA_WORD = r"""(?:data(?:base)?|information|info|details|particulars|records?|files?|systems?|servers?|network|laptops?
    |maklumat|rekod|rakaman|salinan|butiran|sistem|pelayan|rangkaian|komputer)"""
_HARMED = r"""(?:hacked|stolen|leaked|breached|compromised|exposed|intercepted|misused|tampered\s+with|lost
    |diceroboh\w*|digodam|dicuri|bocor|terbocor|dibocorkan|terdedah|tersebar|disalahguna\w*
    |diakses\s+(?:secara\s+)?tanpa\s+kebenaran|diperolehi?\s+(?:oleh\s+)?pihak\s+ketiga)"""
INCIDENT_RE = _rx(
    rf"""\b(?:data|privacy|security|cyber(?:\s*-?\s*security)?|pii)\s+(?:(?:or|and)\s+\w+\s+|security\s+)?
        (?:breach(?:es)?|leak(?:s|age|ages)?|incidents?|compromises?|intrusions?
        |attacks?|events?)\b
    |\b(?:breach(?:es)?|leak(?:s|age)?|loss|compromises?|theft|exposure|misuse
        |unauthori[sz]ed\s+(?:access|disclosure|use|processing|acquisition))
        \s+(?:of|to|involving|affecting)\s*,?\s+(?:[^\s.;]+\s+){{0,6}}?(?:security|names|{_DATA_WORD})\b
    |\b{_DATA_WORD}\s+(?:[^\s.;]+\s+){{0,8}}?{_HARMED}\b
    |\b(?:hack(?:ers?|ed|ing)|ransomware|malware|phishing|cyber\s*-?\s*attacks?)\b
    |\b(?:something|anything)\s+(?:goes|went|has\s+gone)\s+wrong\s+with\s+(?:[^\s.;]+\s+){{0,4}}?{_DATA_WORD}\b
    |\bpdpa\s+(?:notifications?|notices?|reporting)\b|\b(?:nacsa|rmit)\s+(?:notices?|notifications?|reporting)\b
    |\b(?:s(?:ec(?:tion)?|eksyen)?[\s.-]*)12b\b
    |\b(?:kebocoran|pelanggaran|pencerobohan|kehilangan|kecurian|penyalahgunaan)\s+(?:[^\s.;]+\s+){{0,2}}?
        (?:data|maklumat|keselamatan|siber|sistem|rekod|butiran)\b
    |\bakses\s+(?:yang\s+)?(?:tanpa\s+kebenaran|tidak\s+(?:sah|dibenarkan))\b
    |\bpencerobohan\s+(?:dikesan|berlaku)\b|\b(?:insiden|(?:peng)?godam\w*|serangan\s+siber|perisian\s+(?:tebusan|hasad))\b"""
)
BREACH_NOTICE_RE = _rx(
    r"""\bbreach(?:es)?\s+(?:notices?|notifications?|reporting|escalations?|response)\b
    |\bdata\s+subjects?\b[^.;]{0,60}?\bbreach\b
    |\b(?:notify|report|escalate)\s+(?:(?:any|all|each|every|an?|the)\s+)?breach(?:es)?\s+(?:within|in|by|no|not|promptly|immediately)\b"""
)
# People "affected", told after the Commissioner is: this can only be a data breach.
_AFFECTED = rf"""(?:(?:affected|impacted)\s+(?:\w+\s+)?{_PEOPLE}|{_BM_PEOPLE}\s+(?:yang\s+)?terjejas)"""
AFFECTED_RE = _rx(
    rf"""\b{_AFFECTED}\b.{{0,300}}?\b(?:commissioner|pesuruhjaya)\b
    |\b(?:commissioner|pesuruhjaya)\b.{{0,300}}?\b{_AFFECTED}\b"""
)
TELLS_WHOM_RE = _rx(rf"\b(?:commissioner|pesuruhjaya|{_AFFECTED})\b")
# "Breach" of a contract term, which has nothing to do with data.
CONTRACT_BREACH_RE = _rx(
    r"""\b(?:remed(?:y|ied|ies)|cured?|rectif\w+|default(?:ing|s)?|(?:material|fundamental)\s+breach
    |breach\s+of\s+(?:this|the|any|its|an?)\s+(?:\w+\s+){0,2}?(?:agreement|contract|covenant|terms?|provision
        |obligations?|condition|warrant(?:y|ies)))\b"""
)
PLAIN_INCIDENT_RE = _rx(r"\bincidents?\b(?!\s+(?:to|of|thereto)\b)")
# An "incident" that has nothing to do with data, unless the sentence mentions data too.
OTHER_INCIDENT_RE = _rx(
    r"""\b(?:injur\w*|illness|deaths?|fda|vigilance|medical|patients?|accidents?|goods|cargo|shipments?|deliver\w*|vehicles?|manufactur\w*
    |products?|complaints?|spill\w*|environment\w*|(?<!without\s)(?<!undue\s)delay|fires?|image|occupational|kemalangan|kecederaan)\b"""
)
ABOUT_DATA_RE = _rx(
    r"\b(?:data|security|cyber\w*|privacy|information|systems?|network|breach\w*|pdpa|keselamatan|maklumat|sistem|siber)\b"
)
# Hackers and viruses in a list of events that nobody controls.
FORCE_MAJEURE_RE = _rx(
    r"""\b(?:force\s+majeure|earthquakes?|floods?|natural\s+disasters?|acts?\s+of\s+god|riots?|embargo\w*
    |kuasa\s+luar\s+kawalan|banjir|gempa\s+bumi|bencana\s+alam)\b"""
)
# The usual exclusion of indirect loss "including loss of profits, revenue or data".
GENERIC_LOSS_RE = _rx(
    r"""\b(?:loss(?:es)?|lost|corruption|damages?|destruction|interruption)\b\s*(?:\w+\s+)?(?:of|to|for)?\s*,?\s*
    (?:(?!personal|customer|patient|employee|user)[\w'’-]+\s*,?\s+){0,10}?(?:business\s+information|data)\b"""
)
SUPPORT_TICKET_RE = _rx(
    r"\b(?:service|support|priority|severity|sev|p|safety|workplace)\s*(?:\w+\s*)?$"
)
NOTIFY_RE = _rx(
    r"""\b(?:notif(?:y|ies|ied|ying|ications?)|inform(?:s|ed|ing)?
    |report(?:s|ed|ing)?|alert(?:s|ed|ing)?|tell(?:s|ing)?|told
    |advis(?:e|es|ed|ing)|let\b[^.;]{0,60}\bknow|communicat(?:e|es|ed)|written\s+to|write\s+to|e-?mail(?:ed)?
    |disclos(?:e|es|ed)\s+(?:[^\s.;]+\s+){0,4}?(?:breach|incident|leak|attack)\w*|escalat(?:e|es|ed|ion)|notices?|made\s+aware|flag(?:s|ged)?|lodge[sd]?|shared\s+with\s+you
    |contact(?:s|ed)?|update(?:s|d)?|present(?:s|ed)?\s+to|communications?|hear\s+from\s+us
    |(?:furnish|provid|giv|suppl|send|submit)\w*\s+(?:[^\s.;]+\s+){0,6}?(?:particulars|details|account|summary)\s+(?:of|on|about)
    |notis|notifikasi|pemberitahuan|(?:me|di|pe)?maklum(?:kan|an)?\w*|(?:me|di|pe)?lapor(?:kan|an)?\w*
    |(?:mem|di)?beritahu\w*|cerita|mengemukakan|menyampaikan)\b"""
)
# "Sub-processor notifies the client within 24 hours", without saying of what.
BARE_NOTICE_RE = _rx(
    r"""\bnotif(?:y|ies)\s+(?:(?!(?:of|about|that|termination)\b)[^\s.;]+\s+){0,3}?(?:within|in|by|(?:no|not)\s+later)\b
    |\b(?:memaklumkan|memberitahu)\s+(?:(?!(?:tentang|mengenai|bahawa)\b)[^\s.;]+\s+){0,3}?(?:dalam|selewat-lewatnya)\b"""
)
# "... within five days of any event of default": a notice of something else.
OTHER_OCCASION_RE = _rx(
    r"""\b(?:of|after|from|following|upon|selepas|daripada)\s+(?:[^\s.;]+\s+){0,4}?
    (?:defaults?|deliver\w*|disputes?|invoic\w*|terminat\w*|changes?|defects?|completion|expiry|payments?|litigation
    |keingkaran|penghantaran|pertikaian|penamatan|kecacatan|pembayaran)\b"""
)
# A duty to tell the regulator, which is not what a vendor owes its client.
TELLS_REGULATOR_ONLY_RE = _rx(
    r"""\b(?:notif|inform|report|tell|memaklumkan|melaporkan)\w*\s+(?:(?!(?:customer|client|controller|data\s+user|company|bank|principal
        |vendor|pelanggan|pengguna|syarikat)\b)[^\s.;]+\s+){0,12}?(?:commissioner|pesuruhjaya|regulators?|nacsa|jpdp|bnm|bank\s+negara)\b
        (?![^.;]{0,60}?\b(?:customer|client|controller|data\s+user|company|principal|pelanggan|pengguna|syarikat)\b)"""
)
REFERS_BACK_RE = _rx(
    r"""\b(?:such|this|that|the|said)\s+(?:initial\s+|written\s+)?
    (?:notices?|notifications?|reports?|incidents?|breach(?:es)?|leaks?|attacks?)\b|\bthose\s+(?:involving|affecting|concerning)\b
    |\b(?:notis|pemberitahuan|laporan|insiden|pelanggaran|kebocoran|perkara|kejadian)\s+(?:tersebut|itu|ini)\b"""
)
# "Within two weeks of learning of it": what follows an incident is about that incident.
AFTER_EVENT_RE = _rx(
    r"""\b(?:after|from|of|upon|once|selepas|dari|sejak)\s+(?:[^\s.;]+\s+){0,4}?
    (?:discover\w*|aware|learn\w*|detect\w*|occur\w*|incident|breach|leak|kejadian|diketahui|dikesan|berlaku)\b"""
)
_TOLD = r"(?:notified|informed|told|reported|alerted|advised|disclosed)"
_BM_TOLD = r"(?:dimaklumkan|dilaporkan|diberitahu)"
_TELL = r"(?:notify|inform|report|alert|tell|advise|disclose|escalate)"
_BM_TELL = r"(?:memaklumkan|melaporkan|memberitahu)(?:nya)?"
NO_DUTY_TO_TELL_RE = _rx(
    rf"""\b(?:no|not|never|nor|nothing)\s+(?:[^\s.;]+\s+){{0,7}}?{_DUTY}\b[^.;]{{0,60}}?\bto\s+(?:[^\s.;]+\s+){{0,3}}?{_TELL}\b
    |\bneed\s+(?:not|never)\s+(?:[^\s.;]+\s+){{0,3}}?(?:{_TELL}|{_TOLD})\b
    |\b(?:shall|will|do|does|may\s+(?:choose|decide|elect)\s+to)\s+not\s+(?:(?:notify|inform|report|alert|tell)|be\s+{_TOLD})\b
    |\b(?:choose|decide|elect)s?\s+(?:\w+\s+){{0,2}}?(?:not\s+to|whether\s+(?:or\s+not\s+)?to)\s+{_TELL}\b
    |\bwhether\s+(?:or\s+not\s+)?to\s+{_TELL}\b[^.;]{{0,90}}?\b(?:decide|decision|discretion|choice)\b
    |\b(?:give|provide|send|issue)s?\s+no\s+(?:\w+\s+)?(?:notice|notification|report|warning)s?\b
    |\bno\s+(?:\w+\s+){{0,3}}?(?:notices?|notifications?|communications?|announcements?|reports?)\s+(?:\w+\s+){{0,4}}?
        (?:required|necessary|needed|given|made|sent|provided|issued)\b
    |\b(?:waiv\w*|giv\w+\s+up|relinquish\w*|forgo\w*|surrender\w*)\s+(?:[^\s.;]+\s+){{0,4}}?rights?\s+(?:to|of)\s+
        (?:[^\s.;]+\s+){{0,3}}?(?:notice|notification|know|be\s+{_TOLD})\b
    |\b(?:mengetepikan|melepaskan|menggugurkan)\b[^.;]{{0,40}}?\bhak\w*\b[^.;]{{0,40}}?\b(?:{_BM_TOLD}|notis|pemberitahuan|mengetahui)\b
    |\btiada\s+(?:\w+\s+){{0,2}}?(?:notis|pemberitahuan|laporan|makluman)\s+(?:\w+\s+){{0,3}}?
        (?:diperlukan|diberikan|dihantar|dikeluarkan|dibuat)\b
    |\bdiscretion\b[^.;]{{0,30}}?\bwhether\s+(?:or\s+not\s+)?to\s+{_TELL}\b
    |\bneither\b[^.;]{{0,60}}?\b(?:shall|will)\s+(?:be\s+)?(?:{_TELL}|{_TOLD})\b
    |\bexempt(?:ed)?\s+from\s+(?:\w+\s+){{0,3}}?(?:notif|report|inform)\w*\b
    |\btidak\s+(?:perlu|wajib|diwajibkan|dikehendaki|akan|berkewajipan|bertanggungjawab)\b[^.;]{{0,50}}?
        \b(?:{_BM_TELL}|{_BM_TOLD})\b
    |\btiada\s+(?:\w+\s+){{0,2}}?kewajipan\b[^.;]{{0,40}}?\b{_BM_TELL}\b"""
)
# Telling people only once something else has happened, which may take any time.
DEFERRED_RE = _rx(
    r"""\bonly\s+(?:after|once|when|if)\b|\bnot\s+(?:before|until)\b|\b(?:no|not)\s+(?:earlier|sooner)\s+than\b
    |\bonce\s+(?:[^\s.;]+\s+){1,6}?(?:complet|conclud|wraps?|finish|determin|settl|clos)\w*
    |\bhowever\s+long\b|\bnot\s+at\s+all\b|\b(?:annual|general)\s+(?:general\s+)?meeting\b
    |\bin\s+due\s+course\b|\bat\s+(?:its|our|the\s+\w+(?:'s)?)\s+(?:own\s+|earliest\s+)?convenience\b|\bwhen\s+convenient\b
    |\bwhen(?:ever)?\s+(?:it|we|the\s+\w+)\s+(?:sees?|deems?|thinks?|considers?|finds?|feels?|is\s+ready|has\s+time)\b
    |\bno\s+(?:fixed|set|particular|specific|definite)\s+(?:time|deadline|period|timeline)\b|\bin\s+(?:its|our)\s+own\s+time\b
    |\btime\s+of\s+(?:its|our)\s+(?:own\s+)?choosing\b|\bat\s+(?:its|our|the\s+\w+(?:'s)?)\s+(?:sole\s+|absolute\s+|own\s+)?discretion\b
    |\b(?:pada\s+masa|apabila|bila)\s+(?:yang\s+)?(?:\w+\s+)?(?:sesuai|difikirkan|fikirkan|selesa)\b|\bmengikut\s+budi\s+bicara\b
    |\bhanya\s+(?:[^\s.;]+\s+){0,6}?(?:selepas|apabila|setelah|jika|sekiranya)\b|\bmesyuarat\s+agung\b
    |\bsebaik\s+sahaja\s+(?:[^\s.;]+\s+){1,6}?(?:selesai|tamat|siap|diputuskan)\b|\bwalau\s+berapa\s+lama\b
    |\bbila-bila\s+masa\b|\btidak\s+langsung\b"""
)
ON_INSTRUCTION_RE = _rx(
    r"""\b(?:instruct\w*|request(?:s|ed)?|approv\w+|consent|significant\s+harm|arahan|permintaan|kelulusan
    |kemudaratan\s+ketara)\b"""
)
# Keeping an incident confidential from outsiders is not a refusal to report it.
OUTSIDERS_RE = _rx(
    r"\b(?:third\s+part(?:y|ies)|media|press|public|any\s+other\s+person|pihak\s+ketiga|orang\s+awam)\b"
)
HARMLESS_INCIDENT_RE = _rx(
    r"""\bunsuccessful\b|\b(?:that|which|where|if|unless)\s+(?:[^\s.;]+\s+){0,4}?
    (?:not|no|unlikely|significant\s+harm)\b|\bsignificant\s+harm\b"""
)
PERIOD_RE = _rx(
    rf"""\b(?P<num>\d+(?:\.\d+)?|{SLA_WORD_NUM_REGEX_ALT}|an?|se|several|beberapa)
    {NUMBER_AGAIN}(?:\s*-\s*|\s*)
    (?:business\s+|calendar\s+|working\s+)?
    (?P<unit>minutes?|minit|hours?|hrs?|jam|days?|hari|weeks?|minggu|fortnights?|months?|bulan|years?|tahun)\b"""
)
HOURS_IN = {
    **dict.fromkeys(("minute", "minit"), 1 / 60),
    **dict.fromkeys(("hour", "hr", "jam"), 1),
    **dict.fromkeys(("day", "hari"), 24),
    **dict.fromkeys(("week", "minggu"), 7 * 24),
    "fortnight": 14 * 24,
    **dict.fromkeys(("month", "bulan"), 30 * 24),
    **dict.fromkeys(("year", "tahun"), 365 * 24),
}
VAGUE_NUMBERS = {"a": 1.0, "an": 1.0, "se": 1.0, "several": 3.0, "beberapa": 3.0}
DEADLINE_WORD_RE = _rx(
    r"""(?:within|later\s+than|after|in|under|exceed(?:ing)?|up\s+to|around|about|takes?|be|sooner\s+than
    |dalam(?:\s+tempoh|\s+masa)?|(?<!bagi\s)(?<!selama\s)(?<!untuk\s)tempoh|masa|selepas|melebihi|lewat\s+daripada|selewat-lewatnya|sehingga)\s*$"""
)
RUNS_FROM_RE = _rx(r"^\s*(?:after|from|of|following|thereafter|selepas|dari)\b")
# "On thirty days' notice" is warning given beforehand, not a deadline.
ADVANCE_NOTICE_RE = _rx(
    r"^['’]?s?['’]?\s+(?:(?:prior|advance|written|reasonable)\s+){0,3}notice\b"
)
# "... and keeps a register of breaches for six months" is no deadline either.
KEPT_FOR_RE = _rx(
    r"""\b(?:keep|kept|maintain|retain|stor(?:e|ing)|preserv|archiv|menyimpan|disimpan|mengekalkan|dikekalkan)\w*
    (?:(?!notif|inform|tell|report|maklum|lapor)[^.;]){0,60}$"""
)
# Running from the report to the Commissioner: the time to tell the people affected.
AFTER_REPORT_RE = _rx(
    r"""^\s*(?:after|of|from|following|selepas|dari)\s+(?:(?!breach|incident|leak)[^\s.;]+\s+){0,6}?
    (?:reported|notified|informed|told|notif(?:ying|ication)|reporting|melaporkan|memaklumkan|dimaklumkan|dilaporkan)\b"""
)
# "In the quarterly report" is a deadline of up to a quarter.
PERIODIC_RE = _rx(
    r"""\b(?P<en>monthly|quarterly|annual|yearly)\s+(?:\w+\s+){0,2}?(?:reports?|reviews?|meetings?|summar(?:y|ies)|packs?)\b
    |\b(?:laporan|mesyuarat|semakan)\s+(?:\w+\s+)?(?P<bm>bulanan|suku\s+tahun\w*|tahunan)\b
    |\b(?:hujung\s+setiap|end\s+of\s+(?:each|every|the))\s+(?P<end>bulan|suku\s+tahun|tahun|month|quarter|year)\b"""
)
PERIODIC_DAYS = {"month": 30, "bulan": 30, "quart": 91, "suku ": 91}  # else a year
PROMPT_RE = _rx(
    r"\b(?:immediately|promptly|without\s+(?:undue\s+)?delay|forthwith|as\s+soon\s+as|segera|serta-merta|tanpa\s+berlengah)\b"
)
_SUBJECTS = r"""(?:(?:affected|impacted)\s+(?!part(?:y|ies)|systems?|services?|data\b|by\b|the\b|in\b)\w+|data\s+subjects?|subjek\s+data
    |(?!pihak|sistem|perkhidmatan|data)\b\w+\s+(?:yang\s+)?terjejas)"""
RECIPIENT_RE = _rx(
    rf"""\b(?:(?P<subject>{_SUBJECTS})|(?P<you>you|anda)|(?P<other>commissioner|regulators?|pesuruhjaya
    |customer|client|controller|data\s+user|company|bank|principal|employer|vendor
    |bnm|nacsa|jpdp|pelanggan|pengguna\s+data|pengawal\s+data|syarikat|counterparty))\b"""
)

# --- Liability ---------------------------------------------------------------

AT_FAULT_RE = _rx(
    r"""\b(?:negligen\w+|fault|default|misconduct|breach\s+of\s+(?:this|its)|failure\s+to
    |failed\s+to|fraud|kecuaian|kemungkiran|kegagalan)\b"""
)
_STATUTE = r"""(?:pdpa|a[ck]ta?\s*(?:709|854)|personal\s+data\s+protection\s+act|cyber\s+security\s+act
    |akta\s+(?:perlindungan\s+data\s+peribadi|keselamatan\s+siber))"""
STATUTORY_DUTY_RE = _rx(
    rf"""\b(?:{_STATUTE}|(?<!breach\sof\s)statutory\s+(?:liabilit(?:y|ies)|dut(?:y|ies)|obligations?|responsibilit(?:y|ies))
    |(?:liabiliti|kewajipan|obligasi|tanggungan|tanggungjawab)\s+(?:berkanun|statutori))\b"""
)
SUCH_DUTIES_RE = _rx(
    r"\b(?:those|these|such|the)\s+(?:\w+\s+)?(?:dut(?:y|ies)|obligations?|requirements?)\b"
    r"|\b(?:kewajipan|obligasi)\s+(?:tersebut|itu|ini)\b"
)
DATA_LOSS_RE = _rx(
    r"""\b(?:security\s+(?:failures?|lapses?|breach(?:es)?|incidents?|weakness\w*)|privacy\s+(?:incidents?|breach(?:es)?)
    |failures?\s+(?:of|in)\s+(?:\w+\s+){0,3}?security|lack\s+of\s+(?:\w+\s+){0,2}?(?:security|safeguards?)
    |risks?\s+(?:[^\s.;]+\s+){0,6}?personal\s+(?:data|information)|risiko\s+(?:[^\s.;]+\s+){0,4}?data
    |kelemahan\s+(?:sistem|keselamatan)
    |failure\s+to\s+(?:secure|protect|safeguard|encrypt)\s+(?:[^\s.;]+\s+){0,4}?(?:data|information|systems?|records?)|security\s+of\s+(?:[^\s.;]+\s+){0,4}?data
    |breach(?:es)?\s+of\s+(?:[^\s.;]+\s+){0,3}?(?:security|personal\s+data)
    |(?:loss|leak(?:age)?|misuse|theft)\s+of\s+(?:[^\s.;]+\s+){0,5}?personal\s+data
    |unauthori[sz]ed\s+(?:[^\s.;]+\s+){0,4}?disclosure
    |unauthori[sz]ed\s+(?:[^\s.;]+\s+){0,4}?(?:access|use|acquisition)\s+(?:of|to|or)\b\s*,?\s*(?:[^\s.;]+\s+){0,16}?
        (?:data|information|records?|systems?|accounts?|network|databases?)
    |(?:whatever|anything)\s+(?:that\s+)?happens\s+to\s+(?:[^\s.;]+\s+){0,3}?(?:data|information|records)
    |(?:apa\s+jua|apa-apa)\s+(?:yang\s+)?berlaku\s+(?:kepada|terhadap|pada)\s+(?:data|maklumat|rekod)
    |kegagalan\s+(?:\w+\s+){0,2}?(?:keselamatan|melindungi)|keselamatan\s+(?:data|maklumat)
    |(?:kebocoran|pelanggaran|kehilangan|penyalahgunaan)\s+(?:\w+\s+)?(?:data|maklumat|butiran))\b"""
)
_NOT_A_CAP = r"(?!\s+(?:caps?|limits?|limitations?)\b)"
_FREED_OF = r"""(?:liabilit(?:y|ies)|claims?|responsibilit(?:y|ies)|recourse|statutory|actions?|demands?
    |proceedings?|obligations?|dut(?:y|ies)|penalt(?:y|ies)|damages)"""
_BM_FREED_OF = r"(?:liabiliti|tanggung\w*|tuntutan|menuntut|ganti\s+rugi|kewajipan|tindakan|penalti|mematuhi)"
_US = r"""(?:processor|vendor|supplier|contractor|provider|company|platform|agency|office|our|us|we|this\s+agreement
    |the\s+services?|pembekal|pemproses|kontraktor|penyedia|syarikat|kami|perjanjian|kontrak|pihak\s+(?:kedua|pertama))"""
_NOT_US = r"(?!(?:the\s+)?(?:processor|vendor|supplier|contractor|provider|us\b|pembekal|pemproses|kontraktor|penyedia|kami\b))"
NO_LIABILITY_RE = _rx(
    rf"""\b(?:no|zero|nil|any)\s+(?:\w+\s+){{0,3}}?(?:liabilit(?:y|ies)|responsibilit(?:y|ies))\b{_NOT_A_CAP}
    |\b(?:not|never|neither|nor)\s+(?:\w+\s+){{0,5}}?(?:liable|responsible|accountable|answerable)\b
        (?!\s+(?:to\s+pay|for\s+(?:the\s+)?(?:payment|fees?|charges?|cost\s+of))\b)
    |\b(?:under\s+no\s+circumstances?|in\s+no\s+event)\b[^.;]{{0,90}}?
        \b(?:liable|responsible|accountable|answerable)\b
    |\b(?:not|never)\s+(?:to\s+)?(?:hold|make)\s+(?:[^\s.;]+\s+){{1,4}}?(?:liable|responsible|accountable|to\s+any\s+obligation)\b
    |\b(?:exclud|disclaim|waiv|releas|discharg|exempt|absolv|exonerat|reliev|relinquish|forgo|giv\w+\s+up)\w*\b
        [^.;]{{0,160}}?\b{_FREED_OF}\b{_NOT_A_CAP}
    |\b{_FREED_OF}\b[^.;]{{0,120}}?\b(?:is|are|be)\s+(?:hereby\s+)?(?:excluded|disclaimed|waived|released)\b
    |\b(?:liabilit(?:y|ies)|liabiliti)\b[^.;]{{0,140}}?(?:\b(?:nil|zero|sifar)\b|\brm\s*0(?:\.00)?\b)
    |\b(?:held|hold)\s+harmless\b|\bat\s+(?:your|(?:the\s+)?(?:customer|client|user)'s)\s+(?:own\s+|sole\s+)?risk\b
    |\b(?:not|never|cannot)\s+(?:\w+\s+){{0,2}}?(?:sue|blame|(?:bring|commence|pursue|institute|file|make)\s+(?:any\s+|a\s+)?
        (?:legal\s+)?(?:claims?|actions?|suits?|proceedings?))\b
    |\b(?:customer|client|data\s+(?:user|controller)|you)\s+(?:shall\s+|will\s+|must\s+)?(?:bears?|assumes?|accepts?|absorbs?)\s+
        (?:all|any|the|full|sole|entire)\s+(?:\w+\s+)?(?:risks?|responsibility|liability|loss(?:es)?|fines?|penalt(?:y|ies))\b
    |\b(?:urusan|risiko|tanggungan)\s+(?:pihak\s+)?(?:pelanggan|anda)\s+(?:semata-mata|sendiri|sepenuhnya)\b
    |\bno\s+(?:\w+\s+){{0,3}}?(?:recourse|claims?|(?:right\s+of\s+)?actions?|suits?|proceedings?|remed(?:y|ies))\s+
        (?:\w+\s+){{0,3}}?(?:against|from)\b
    |\b(?:is|are|remains?)\s+(?:entirely\s+|solely\s+|wholly\s+)?(?:your|the\s+(?:customer|client)'s)\s+(?:own\s+|sole\s+)?
        (?:problem|concern|risk|matter|affair)\b
    |\bno\s+(?:compensation|damages)\b[^.;]{{0,60}}?\b(?:payable|paid|due)\b
    |\b(?:exceed|capped\s+at|limited\s+to|maximum\s+of|melebihi|terhad\s+kepada)\s+(?:[^\s.;]+\s+){{0,5}}?
        \(?(?:rm|myr)\s*\d{{1,2}}(?:\.\d\d?)?(?![\d,.]\d|\d|\s*(?:k|m|million|billion|juta|ribu|bilion)\b)
    |\btidak\s+(?:akan\s+|boleh\s+)?(?:menanggung|bertanggung\w*|memikul|dipertanggung\w*|mempersalahkan|didakwa|dituntut
        |menuntut|menyaman|mengambil\s+(?:sebarang\s+|apa-apa\s+)?tindakan)\b
    |\btiada\s+(?:sebarang\s+)?(?:liabiliti|tanggung\w*)\b|\bbebas\s+daripada\s+(?:sebarang\s+|semua\s+)?(?:liabiliti|tanggung\w*)\b
    |\btanggungjawab\b[^.;]{{0,60}}?\bbukan(?:lah)?\b
    |\b(?:mengecualikan|dikecualikan|mengetepikan|melepaskan|dilepaskan)\b[^.;]{{0,160}}?\b{_BM_FREED_OF}\b
    |\b{_BM_FREED_OF}\b[^.;]{{0,200}}?\b(?:diketepikan|dikecualikan|dilepaskan|digugurkan)\b"""
)
# The Act itself is said not to bind the vendor.
ACT_DISAPPLIED_RE = _rx(
    rf"""\bnot\s+(?:be\s+)?bound\s+by\s+(?:the\s+)?{_STATUTE}\b
    |\b(?:dut(?:y|ies)|obligations?|requirements?|provisions?|{_STATUTE})\b[^.;]{{0,120}}?\b(?:not|none)\b
        [^.;]{{0,40}}?\b(?:bind|apply\s+to|extend\s+to)\b[^.;]{{0,40}}?\b{_US}\b
    |\b(?:nothing|not|no)\b[^.;]{{0,60}}?\b(?:requir|oblig|bound|need)\w*\b[^.;]{{0,60}}?
        \b(?:comply|observe|adhere|meet|follow)\b[^.;]{{0,60}}?\b{_STATUTE}\b
    |\b{_STATUTE}\b[^.;]{{0,60}}?\btidak(?:lah)?\s+(?:terpakai|mengikat)\b[^.;]{{0,40}}?\b{_US}\b
    |\bnone\s+of\s+(?:[^\s.;]+\s+){{0,6}}?(?:dut|oblig|requirement|provision)\w*\b[^.;]{{0,60}}?\b(?:bind|apply|extend)\b"""
)
# The vendor's own failure, paid for by its customer.
SHIFTED_LOSS_RE = _rx(
    rf"""\b(?:borne|absorbed|assumed|paid)\s+(?:solely\s+|entirely\s+|wholly\s+)?by\s+(?:the\s+)?
        (?:customer|client|data\s+(?:user|controller|subject)|user|subscriber|bank|employer)\b
    |\b(?:customer|client|data\s+(?:user|controller)|subscriber|bank|employer|you|buyers?|sellers?)\s+
        (?:shall\s+|will\s+|agrees?\s+to\s+)?(?:indemnif|hold\s+harmless|bear\s+all)\w*
    |\bditanggung\s+(?:\w+\s+){{0,2}}?oleh\s+{_NOT_US}\w+
    |\b(?:pelanggan|pengguna|majikan|bank|anda)\s+(?:hendaklah\s+|akan\s+)?menanggung\s+rugi\b"""
)
VENDOR_CAUSED_RE = _rx(
    r"""\b(?:vendor|supplier|processor|contractor|provider|company|bank|platform|our|its)['’]?s?\s+(?:own\s+)?
        (?:failures?|breach(?:es)?|negligence|lack|default)\b
    |\bin\s+(?:the\s+)?(?:vendor|supplier|processor|contractor|provider|company)'s\s+(?:custody|possession|hands|care|systems?)\b
    |\b(?:kegagalan|kecuaian|(?:dalam\s+)?simpanan|sistem)\s+(?:pembekal|vendor|pemproses|kontraktor|penyedia|kami)\b"""
)
KEEPS_LIABILITY_RE = _rx(
    r"""\b(?:not|nothing|cannot|never|no\s+(?:[^\s.;]+\s+){0,3}?(?:party|provision|clause|term|caps?|limit(?:ation)?s?))\b
        [^.;]{0,70}?\b(?:exclud|disclaim|waiv|releas|discharg|exempt|absolv|limit|affect|reliev|reduc|give\s+up)\w*\b
    |\b(?:tidak|tiada\s+(?:apa-apa|peruntukan|had))\b[^.;]{0,50}?
        \b(?:mengecualikan|mengehadkan|mengetepikan|melepaskan|menjejaskan|mengurangkan)\b"""
)
OTHER_PARTY_CAUSED_RE = _rx(
    r"""\b(?:caused\s+by|due\s+to|attributable\s+to|resulting\s+from|arising\s+from)\s+
        (?:[^\s.;]+\s+){0,3}?(?:customer|client|data\s+user|controller|end\s+users?)\b
    |\b(?:customer|client|data\s+user|controller|data\s+subjects?|individuals?)\b
        [^.;]{0,60}?\b(?:not|no)\b[^.;]{0,90}?\bby\s+(?:the\s+|its\s+)?
        (?:vendor|supplier|processor|data\s+processor|contractor|(?:service\s+)?provider)\b"""
)
# "... shall have no liability whatsoever", not "... for indirect or consequential loss".
OWES_NOTHING_RE = _rx(
    r"""\b(?:no|zero|nil)\s+(?:[^\s.;]+\s+){0,3}?(?:liabilit(?:y|ies)|obligations?|dut(?:y|ies))\b
        (?![^.;]*\b(?:indirect|consequential|special|incidental|punitive|exemplary)\b)
        [^.;]{0,60}?\b(?:whatsoever|of\s+any\s+kind|(?:under|in\s+connection\s+with|arising\s+(?:from|out\s+of))\s+th(?:is|e)\s+(?:agreement|contract))\b
    |\b(?:tiada|tidak\s+(?:menanggung|mempunyai))\s+(?:[^\s.;]+\s+){0,2}?(?:liabiliti|tanggungan|kewajipan)\b
        (?![^.;]*\b(?:tidak\s+langsung|berbangkit|khas|sampingan|punitif)\b)
        [^.;]{0,60}?\b(?:apa\s*-?\s*apa\s*pun|sama\s+sekali|(?:di\s+bawah|berkaitan\s+dengan|berbangkit\s+daripada)\s+(?:perjanjian|kontrak)\s+ini)\b"""
)
OVERRIDES_RE = _rx(
    r"\bnotwithstanding\b|\bwalau\s+apa\s*pun\b|\bwalau\s+bagaimana\s*pun\b"
)
WEAKENS_RE = _rx(
    rf"""\b(?:no|zero|nil)\s+(?:\w+\s+){{0,3}}?(?:liabilit(?:y|ies)|obligations?|duty|recourse)\b{_NOT_A_CAP}
    |\b(?:not|need\s+not)\s+(?:be\s+)?(?:liable|responsible|required|obliged|bound)\b|\bneed\s+not\b
    |\b(?:liabilit(?:y|ies)|damages)\b[^.;]{{0,90}}?\b(?:cap(?:ped)?|limit(?:ed|s)?|exceed)\b
    |\b(?:cap(?:s|ped)?|limit(?:s|ed)?)\b[^.;]{{0,50}}?\bliabilit(?:y|ies)\b
    |\bmaximum\s+aggregate\b|\bwaiv\w*\b|\bexclud\w*\b|\bdisclaim\w*\b|\bsole\s+discretion\b
    |\btiada\s+(?:sebarang\s+)?(?:liabiliti|tanggung\w*|kewajipan)\b|\bhad\s+liabiliti\b
    |\b(?:mengecualikan|dikecualikan|mengetepikan|mengatasi)\b|\bbudi\s+bicara\s+mutlak\b
    |\btidak\s+(?:perlu|menanggung|bertanggung\w*)\b"""
)
