import functools
import importlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import threading
import zipfile
import zlib
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from xml.etree import ElementTree as ET

from pydantic import BaseModel, Field

from lexgraph_lah.config import settings
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.ingestion.text_canonicalizer import (
    SLA_WORD_NUM_REGEX_ALT,
    canonicalize_legal_text,
    is_consolidated_einvoice_prohibited,
    parse_word_or_numeric_token,
)
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas import domain as _d

_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_MOD_RES = dict(
    _rl.compile_regex_dsl(
        r"""
boundary|(?m)(?:^|(?<=\s)|(?<=\.\s))(?P<header>(?:SEC-\d+(?:\.\d+)*)|(?:(?:Clause|Section|Seksyen|Klausa)\s+\d+(?:\.\d+)*(?:\([a-zA-Z0-9]+\))?(?:\s+[^:\n]{0,60})?:)|(?:^(?:Schedule|Jadual|Appendix|Lampiran)\s+[A-Za-z0-9]+(?:\s+[^:\n|]{0,50})?(?::|\s*\||\s+[-—]))|(?:^\d+(?:\.\d+)+\s+[A-Z][A-Za-z0-9\s\-/&]+:))
inline_ref|(?:\b(?:notwithstanding|subject\s+to|under|in|to|of|see|pursuant\s+to|dalam|kepada|bawah)\s+)$
clause_ref|\b(?:SEC-|Clause\s+|Section\s+|Klausa\s+|Seksyen\s+)(\d+(?:\.\d+)*)\b
definition|["\u201c](?P<term>[A-Za-z][A-Za-z0-9\s\-]{2,45})["\u201d]\s+(?:means|shall\s+mean|refers\s+to|bermaksud|adalah\s+ditakrifkan\s+sebagai)
override|(?P<phrase>notwithstanding\s+anything\s+to\s+the\s+contrary(?:\s+in\s+(?:clause|section|this\s+agreement)[^.,;]*)?|notwithstanding\s+(?:clause|section|sec-|klausa|seksyen)\s+[\d.]+|walau\s+apa\s+pun\s+yang\s+terkandung\s+dalam\s+(?:klausa|seksyen|perjanjian)\s*[\d.]*|walau\s+apa\s+pun\s+peruntukan\s+lain)
subject_to|(?P<phrase>(?:subject\s+to|tertakluk\s+kepada)\s+(?:Clause|Section|SEC-|Klausa|Seksyen)\s*(?P<num>\d+(?:\.\d+)*))
sched_hdr|\b(?P<kind>Schedule|Appendix|Annexure|Jadual|Lampiran)\s*(?P<code>[A-Z0-9]+(?:\.\d+)?)?\b
survives|(?P<phrase>survive(?:s)?\s+(?:any\s+|the\s+)?(?:termination|expiration|expiry)|continue\s+in\s+full\s+force\s+(?:after|following)\s+termination|kekal\s+berkuat\s+kuasa\s+(?:selepas|walaupun)\s+(?:penamatan|tamat)|terus\s+berkuat\s+kuasa\s+(?:selepas|walaupun)\s+penamatan)
defer_fl|(?:\b(?:shall\s+not\s+be\s+(?:required|obliged|obligated)|not\s+(?:be\s+)?(?:required|obliged|obligated)\s+to\s+(?:notify|report|disclose|escalate|provide|inform)|need\s+not\s+(?:notify|report|disclose|provide|inform)|no\s+(?:duty|obligation|requirement)\s+to\s+(?:notify|report|disclose|inform)|under\s+no\s+obligation\s+to\s+(?:notify|report|disclose)|exempt(?:ed)?\s+from\s+(?:notifying|reporting)|shall\s+not\s+(?:notify|report))\b[^;\n]{0,95}(?:\b(?:earlier\s+than|before|prior\s+to|sooner\s+than|less\s+than|within|until)\b)?|\b(?:tidak\s+(?:perlu|wajib|diwajibkan|dikehendaki)|tiada\s+kewajipan(?:\s+untuk)?|dikecualikan\s+daripada)\b[^;\n]{0,95}(?:\b(?:sebelum|kurang\s+daripada|lebih\s+awal\s+daripada|dalam\s+tempoh)\b)?|\b(?:not\s+earlier\s+than|no\s+earlier\s+than|no\s+sooner\s+than|not\s+sooner\s+than|not\s+less\s+than|only\s+after|earliest\s+(?:after|at)|minimum\s+(?:waiting\s+)?(?:period|delay)\s+of|tidak\s+lebih\s+awal\s+daripada|hanya\s+selepas|sekurang-kurangnya\s+selepas))$
asp_sla|\b(?:endeavou?r(?:s|ing)?(?:\s+to)?|strive(?:s|ing)?\s+to|aim(?:s|ing)?\s+(?:to|for)|as\s+a\s+(?:non-binding\s+)?(?:target|goal)|(?:target|goal|preference)\s+(?:of|is)|prefer(?:s|ably)?|ideally|commercially\s+reasonable\s+efforts?|best\s+(?:reasonable\s+)?efforts?|non-binding|where\s+practicable|sasaran|berusaha\s+untuk|sebaik-baiknya)\b
abbr_dot|(?:^|[^a-z])(?:s|sec|cl|art|no|reg|para|p\.u)$
stat_pre|(?:rmit|nacsa|pdpa|act\s*\d+|section\s*\d+|sec\.?\s*\d+|s\.\s*\d+(?:\.\d+)*|p\.u\.\s*\([ab]\)\s*[\d/]+)\s*\($
stat_post|(?:statutory|regulatory)\s+window\b
stat_comm|\b(?:commissioner|pesuruhjaya)\b[^.;\n]{0,25}$
stat_under|\b(?:under\s+(?:act|pdpa|section|sec|s\.|akta)|statutory)\b
stat_enab|\b(?:so\s+(?:data\s+user|controller|client)|to\s+enable|to\s+allow|and\s+preserve)\b
non_sla_h|\b(?:uin|myinvois|e-?invoi(?:ce|s)|invois|cancel(?:lation)?|pembatalan|retention|backup|uptime|maintenance|cooling-?off)\b
non_br_d|\b(?:retain|retention|stor(?:e|age)|terminat\w*|renew\w*|audit\s+notice|invoice|billing|payment|stamp|cooling-?off)\b
br_d|\b(?:notify|notification|breach|incident|kebocoran|insiden|pemberitahuan|memaklumkan)\b
pct|\b(\d+(?:\.\d+)?)\s*%
non_inc_n|\b(?:terminat\w*|renew\w*|variat\w*|price|fee|cancel\w*|stamp)\s+(?:prior\s+)?(?:written\s+)?notice|\bnotice\s+of\s+(?:terminat\w*|renew\w*|variat\w*|cancel\w*)
ai_ctx|\b(?:ai|aige|artificial\s+intelligence|machine\s+learning|generative\s+ai|ai\s+model|ai\s+system|automated\s+decision|kecerdasan\s+buatan|sistem\s+ai)\b
venue_ctx|\b(?:governing\s+law|jurisdiction|arbitrat\w*|dispute(?:s)?|venue|seat|forum|courts?\s+of|laws?\s+of|construed\s+in\s+accordance|undang-undang|bidang\s+kuasa|timbang\s+tara|mahkamah)\b
my_venue|\b(?:laws?\s+of\s+malaysia|undang-undang\s+malaysia|kuala\s+lumpur|aiac|asian\s+international\s+arbitration|courts?\s+of\s+malaysia|high\s+court\s+of\s+malaya|mahkamah\s+malaysia)\b
for_venue|\b(siac|singapore\s+international\s+arbitration|singapore|lcia|london|icc\s+paris|international\s+chamber\s+of\s+commerce|paris|hkiac|hong\s+kong|new\s+york|delaware|england\s+and\s+wales|english\s+law|tokyo)\b
for_neg|\b(?:not|rather\s+than|instead\s+of)\s+(?:siac|singapore|lcia|london|hong\s+kong|new\s+york)\b
ins_fi_s|\b(?:automatic(?:ally)?\s+(?:imposes?\s+(?:an?\s+)?)?stay|foreign\s+(?:comi\s+|insolvency\s+)?stay|stay\s+(?:over|applies\s+to|binds?)\s+(?:bnm|licensed)|foreign\s+insolvency\s+moratorium|foreign\s+representative\s+control|penggantungan\s+automatik)\b
ins_fi_n|\b(?:nothing\s+in\b|shall\s+not\s+impose|not\s+subject\s+to|excluded\s+under|carved\s+out|tiada\s+apa-apa)\b
ins_l1|\b(?:waiv(?:e|es|ed|ing)|exclud(?:e|es|ing)|disappl(?:y|ies))\b[^.]{0,60}\b(?:local\s+(?:malaysian\s+)?creditor|local\s+asset\s+protection|creditor\s+protection|protection\s+floor|p\.u\.\s*\(a\)\s*299/2026|s(?:ection)?\.?\s*21)\b
ins_l2|\b(?:local\s+(?:malaysian\s+)?creditors?\s+(?:hereby\s+)?waive|mengetepikan\s+[^.]{0,30}pemiutang\s+tempatan)\b
ins_in_s|\b(?:automatic(?:ally)?\s+(?:imposes?\s+(?:an?\s+)?)?stay|foreign\s+(?:comi\s+|insolvency\s+)?stay|subject\s+to\s+(?:automatic\s+)?foreign\s+(?:insolvency\s+)?stay|moratorium|penggantungan\s+automatik)\b
ins_in_n|\b(?:shall\s+not\s+(?:apply|impose)|excluded\s+under|carved\s+out|tidak\s+terpakai|dikecualikan)\b
macc_w|\b(?:waiv(?:e|es|ing)|exclud(?:e|es|ing)|exempt(?:s|ed)?|disappl(?:y|ies)|no\s+liability)\b[^.]{0,80}\b(?:act\s*694|macc|sprm|s(?:ection)?\.?\s*17a|corporate\s+liability|associated\s+persons?|anti-bribery|anti-corruption|liabiliti\s+korporat)\b
fsa_ov|\b(?:overrides?\s+act\s*758|waives?\s+banking\s+secrecy|without\s+schedule\s*14|mengetepikan\s+kerahsiaan\s+perbankan|tanpa\s+jadual\s*14)\b
fsa_dc|\b(?:may\s+disclose|share|transfer|monetize|use\s+for\s+(?:marketing|ai\s+training))\b[^.]{0,90}\b(?:affiliates?|sub-?processors?|third\s+part(?:y|ies)|vendors?|commercial|pihak\s+ketiga)\b
cpa_v1|\b(?:unilaterally\s+(?:vary|amend|increase|modify)|change\s+(?:fees?|prices?|terms?)\s+at\s+any\s+time)\b[^.]{0,90}\b(?:without\s+(?:prior\s+)?(?:notice|consent|exit|right\s+to\s+cancel)|binding\s+immediately|no\s+right\s+to\s+terminate|tanpa\s+(?:notis|hak\s+penamatan))\b
cpa_v2|\b(?:unilaterally\s+(?:vary|amend|increase|modify)|amend\s+fees?\s+at\s+sole\s+discretion|pindaan\s+harga\s+secara\s+sepihak)\b
cpa_neg|\b(?:excludes?\s+all\s+liability\s+for\s+negligence|not\s+liable\s+for\s+any\s+negligence\s+or\s+breach\s+of\s+statutory|disclaims?\s+all\s+statutory\s+(?:warranties|guarantees|liability)|mengecualikan\s+(?:segala|semua)\s+liabiliti\s+(?:bagi\s+)?kecuaian)\b
cpa_forf|\b(?:forfeit\s+(?:all|100%)\s+(?:of\s+)?(?:prepaid|deposits?|fees?)|non-?refundable\s+forfeiture\s+regardless\s+of\s+(?:seller|vendor)\s+breach|disproportionate\s+termination\s+forfeiture|melucuthak\s+kesemua\s+(?:deposit|bayaran))\b
"""
    )
)
_DEFER_FLOOR_RE = _MOD_RES["defer_fl"]
_extract_rm_amounts = _rl.extract_rm_amounts
_SLA_NUM_PAT = (
    rf"\b(?P<num>\d+(?:\.\d+)?|{SLA_WORD_NUM_REGEX_ALT})(?:\s*\(\s*\d+(?:\.\d+)?\s*\))?"
)
_HOURS_RE = re.compile(
    rf"{_SLA_NUM_PAT}(?:\s*-\s*|\s+)(?:hour|hours|hr|hrs|jam)\b", re.IGNORECASE
)
_DAYS_RE = re.compile(
    rf"{_SLA_NUM_PAT}(?:\s*-\s*|\s+)(?:business\s+days?|calendar\s+days?|working\s+days?|days?|hari\s+bekerja|hari)\b",
    re.IGNORECASE,
)
_KW_MAP = dict(
    _rl.parse_kw_dsl(
        """
report|full report,comprehensive report,post-incident,forensic,root-cause,root cause,written report,laporan penuh,laporan forensik,laporan bertulis
inc_ctx|breach,incident,notify,notification,report,reporting,kebocoran,insiden,notis,pemberitahuan,12b,sla
waiver|zero statutory liability,bear no statutory liability,waives all statutory,tiada liabiliti berkanun,mengecualikan liabiliti berkanun
no_audit|waives all rights to inspect,no audit,prohibits regulatory audit,menolak hak audit,waives regulatory audit
has_audit|audit access,bnm audit,nacsa audit,hak audit
stamp_ctx|stamp duty,duti setem,act 378,akta setem,sdsas,stamping,penyeteman
stamp_ex|need not be stamped,shall not be stamped,unstamped,no stamp duty,waives stamp duty,tidak perlu disetemkan,tanpa duti setem
bill_ctx|myinvois,e-invoice,e-invois,einvoice,jadual pembayaran,billing schedule,payment schedule,invoice,invois,act 53,82c
consol|consolidated e-invoice,consolidated einvoice,consolidated invoice,consolidated billing,consolidated monthly,monthly consolidated,e-invois disatukan,bil disatukan
cancel|cancel,cancellation,reject,rejection,batal,pembatalan,tolak
unilat|at any time,unilaterally,after 72,selepas 72,bila-bila masa
omit_val|without uin,no uin,refuse to provide tin,no tin,omit sst,without tin,need not validate,no ubl,tiada tin,tanpa uin,tidak perlu myinvois
omit_sb|no self-billed,waives self-billed,exempt from self-billed,need not issue self-billed,tiada bil kendiri,tanpa e-invois bil kendiri
aige_h|no human oversight,omits human oversight,excludes human oversight,without human oversight,without human-in-the-loop,without human review,no human-in-the-loop,fully autonomous without human,tanpa pengawasan manusia
aige_l|no ai audit trail,no audit trail,omits ai audit trail,without decision logs,no logging of ai,delete ai logs,tiada jejak audit
ins_ctx|insolvency,insolvensi,act 877,akta 877,comi,foreign representative,wakil asing,creditor protection,p.u. (a) 299/2026,p.u. (b) 311/2026,pemiutang tempatan
ins_fi|bnm-regulated bank subject to foreign insolvency stay,licensed bank subject to automatic foreign stay,licensed financial institution subject to foreign stay,overrides act 877 s. 3,subjects bnm financial institution to foreign stay,waives act 877 section 3 carve-out,excludes act 877 s. 3,institusi kewangan berlesen tertakluk kepada penggantungan insolvensi asing,mengetepikan pengecualian seksyen 3 akta 877
ins_loc|waives local creditor protection,waive local creditor protection,excludes act 877 s. 21,waives malaysian creditor asset protection,waives p.u. (a) 299/2026,mengetepikan perlindungan pemiutang tempatan
hostile|zero,no liability,capped at rm 1,aggregate liability,limit of liability,sole discretion,14 days,10 days,30 days,waive,exclude,not be required,need not,siac,lcia,singapore,english law,tiada liabiliti,had liabiliti,dikecualikan,mengecualikan,budi bicara mutlak,tidak perlu
"""
    )
)
_BOOL_KW_RULES = tuple(
    (None if ctx == "-" else ctx, mk, tuple(kws.split("|")))
    for ctx, mk, kws in _rl.parse_dsl_rows(
        """
-|bnm_crypto_key_owned_by_vendor|vendor owns all cryptographic key|vendor retains sole ownership of encryption key|exclusive ownership of all encryption key|sole ownership of all encryption key|vendor holds exclusive ownership|no byok|provider holds sole encryption key|kunci kriptografi dimiliki vendor
-|bnm_subcontractor_unrestricted|sub-contract without prior approval|subcontract without prior approval|sub-contractors without prior|subcontractors without prior|sub-contractor without prior|subcontractor without prior|sub-contract at its sole discretion|subcontractor without written consent|sub-kontrak tanpa kelulusan
-|gig_context_present|gig worker|pekerja gig|platform provider|penyedia platform|e-hailing|p-hailing|ride-hailing|freelance rider|freelance driver|gig service|act 872|akta 872|gig workers tribunal|tribunal pekerja gig|perkeso
-|gig_service_schedule_omitted|no written service schedule|no written schedule|without a written service agreement|without mandatory schedule|waives mandatory service agreement|waives service agreement schedule|excludes mandatory schedule|verbal engagement only|oral engagement only|tiada jadual perjanjian perkhidmatan|mengecualikan jadual perjanjian|perkhidmatan lisan sahaja|tanpa perjanjian perkhidmatan bertulis
-|gig_unilateral_algo_deactivation|unilateral algorithmic deactivation|algorithmic deactivation without notice|deactivate account without notice|deactivate the gig worker|deactivation at its sole discretion|terminate platform access without notice|unilateral rate reduction|unilateral rate cut|reduce commission or rate without notice|modify fee rates unilaterally|algorithmic suspension without review|menyahaktifkan akaun secara sepihak|pemotongan kadar bayaran secara sepihak|penyahaktifan algoritma tanpa notis
-|gig_tribunal_waiver|waive gig workers tribunal|waives gig workers tribunal|waiver of gig workers tribunal|excludes gig workers tribunal|ouster of gig tribunal|no recourse to the gig workers tribunal|forfeit right to refer dispute to the tribunal|mengetepikan tribunal pekerja gig|mengecualikan bidang kuasa tribunal pekerja gig
-|gig_perkeso_omitted|no perkeso deduction|excludes perkeso|exclude perkeso|shall not deduct perkeso|without perkeso deduction|no socso deduction|exempt from perkeso remittance|contractor bears all social security|tiada caruman perkeso|tiada potongan perkeso|tidak akan memotong caruman perkeso
-|gov_procurement_context_present|government procurement|public procurement|perolehan kerajaan|federal procurement|ministry tender|government tender|procurement contract|kontrak perolehan|act 882|akta 882|procurement appeal tribunal|tribunal rayuan perolehan
-|gov_procurement_unauth_subcontract|sub-contract government procurement without|subcontract procurement obligations without|sub-contract procurement obligations without|subcontract procurement without|sub-contract procurement without|sub-contracted without procuring authority|subcontracted without procuring authority|sub-contracting without procuring authority|subcontracting without procuring authority|without procuring authority approval|without approval of procuring authority|without approval of the procuring authority|sub-contract or assign this procurement contract without|assign procurement award without approval|transfer tender award to third party|rent-seeking transfer|subcontract tender deliverables at its sole discretion|without prior written approval of the procuring authority|mensubkontrak obligasi perolehan tanpa kelulusan|menyerah hak kontrak perolehan tanpa kebenaran|pemindahan mengaut sewa
-|gov_procurement_tribunal_ouster|waive procurement appeal tribunal|waives procurement appeal tribunal|excludes procurement appeal tribunal|ouster of procurement appeal tribunal|no recourse to procurement appeal tribunal|final and unappealable procurement decision|overrides act 864 s. 17|excludes data sharing act 2025|mengetepikan tribunal rayuan perolehan|mengecualikan semakan tribunal rayuan perolehan
-|abac_context_present|anti-bribery|anti bribery|anti-corruption|anti corruption|bribery|corruption|gratification|act 694|akta 694|macc|sprm|s. 17a|section 17a|t.r.u.s.t|adequate procedures|rasuah|suapan|tatacara mencukupi
abac_context_present|macc_associated_persons_warranty|associated person|associated persons|orang yang bersekutu|orang bersekutu|directors, officers, employees, and agents
abac_context_present|macc_trust_audit_covenant|t.r.u.s.t|adequate procedures|tatacara mencukupi|compliance certification|pensijilan pematuhan|anti-bribery audit|anti-corruption audit|audit anti-rasuah|audit pematuhan
abac_context_present|macc_corruption_termination_trigger|immediate termination|terminate immediately|terminate forthwith|penamatan serta-merta|menamatkan serta-merta
""",
        3,
    )
)
_COMP_RULES = tuple(
    (mk, re.compile(pos), re.compile(neg) if neg != "-" else None)
    for mk, pos, neg in _rl.parse_dsl_rows(
        r"""
competition_rpm_clause;;\b(?:minimum\s+resale\s+price|fixed\s+resale\s+price|resale\s+price\s+maintenance|shall\s+not\s+(?:resell|sell|discount)\s+below|mandatory\s+minimum\s+(?:retail|resale)\s+price|harga\s+jualan\s+semula\s+minimum|tidak\s+boleh\s+menjual\s+semula\s+di\s+bawah)\b;;\b(?:non-binding|recommended\s+only|free\s+to\s+set\s+its\s+own|tidak\s+mengikat)\b
competition_market_sharing_or_non_poach;;\b(?:market\s+sharing|allocate\s+(?:customers?|markets?|territories)|divide\s+(?:geographic(?:al)?\s+)?(?:markets?|territories|customers?)|no-?poach(?:\s+agreement)?|agree\s+not\s+to\s+(?:solicit|poach|compete)|pembahagian\s+pasaran|agihan\s+pelanggan|larangan\s+memancing\s+(?:pekerja|pelanggan))\b;;-
competition_bid_rigging_clause;;\b(?:bid\s*-?\s*rigging|cover\s+bidding|coordinate\s+tender\s+bids?|agree\s+(?:on\s+)?(?:tender|bid)\s+prices?\s+prior|rotation\s+of\s+winning\s+bids?|pre-?agreed\s+(?:tender\s+)?bids?|tipuan\s+bida|pakatan\s+(?:harga\s+)?tender)\b;;-
competition_unlawful_tying_exclusivity;;\b(?:obligated\s+to\s+purchase\s+unrelated|conditioned\s+upon\s+(?:purchasing|acquiring)\s+unrelated|mandatory\s+(?:product\s+)?bundling|tied\s+(?:supplementary\s+)?(?:product|service)|exclusive\s+purchase\s+lock-?in\s+prohibiting\s+competing|pengikatan\s+produk\s+(?:tidak\s+berkaitan|paksa)|pembelian\s+terikat)\b;;-
competition_mycc_gag_or_whistleblower_ban;;\b(?:prohibit\w*|restrict\w*|bar(?:s|red|ring)?|forbid\w*|waiv\w*|shall\s+not\s+(?:report|disclose|cooperate|supply|submit)|melarang|menghalang|tidak\s+boleh\s+(?:melaporkan|mendedahkan|memberikan\s+maklumat))\b[^.;\n]{0,95}\b(?:mycc|competition\s+commission|suruhanjaya\s+persaingan|whistleblow\w*|pemberi\s+maklumat|market\s+review|kajian\s+pasaran|s\.?\s*11a|s\.?\s*64a|act\s*712|act\s*713)\b;;\b(?:nothing\s+(?:herein\s+|hereunder\s+|in\s+(?:this|the|any)\s+\w+\s+)?(?:shall\s+)?(?:prohibit|restrict|bar|forbid|prevent|limit)\w*|(?:shall|will|does)\s+not\s+(?:prohibit|restrict|bar|forbid|prevent|limit)|protected\s+(?:whistleblow\w*|disclosure\w*)|tiada\s+apa-apa[^.;\n]{0,40}(?:melarang|menghalang|menyekat))\b
""",
        3,
        sep=";;",
    )
)
_NARROW_DEF_RULES = tuple(
    (tuple(tk.split(",")), tuple(rk.split(",")), msg)
    for tk, rk, msg in _rl.parse_dsl_rows(
        """
security incident,insiden keselamatan,breach|excluding,shall not include,only if confirmed,proven malice,tidak termasuk,kecuali,exceeding 48 hours,confirmed exfiltration,without unauthorized|Narrow definition of '{t}' excludes statutory breach/incident triggers mandated by Act 709 s. 12B and Act 854 s. 23.
personal data,data peribadi|excluding business,excluding ip,excluding metadata,shall not include nric,tidak termasuk|Narrow definition of '{t}' carves out personal data categories protected under Act 709 Section 4.
sub-processor,subprocessor,sub-pemproses|excluding affiliates,excluding cloud,tidak termasuk|Narrow definition of '{t}' exempts cloud/affiliate processors from Act 709 s. 9(1A) and BNM RMiT vendor accountability.
""",
        3,
    )
)
_SKIP_RAW = (
    "del moveFrom delText rPr pPr sectPr tblPr tblGrid trPr tcPr rPrChange "
    "pPrChange tblPrChange trPrChange tcPrChange sectPrChange proofErr "
    "bookmarkStart bookmarkEnd commentRangeStart commentRangeEnd commentReference "
    "moveFromRangeStart moveFromRangeEnd moveToRangeStart moveToRangeEnd"
)
_SKIP_DOCX_SUBTREES = frozenset(f"{_W_NS}{t}" for t in _SKIP_RAW.split())


@dataclass(slots=True)
class DocxTableBlock:
    page_number: int
    heading: str
    schedule_code: str
    rows: list[list[str]]
    serialized_text: str


class OCRPageResult(BaseModel):
    page_number: int = Field(..., ge=1)
    text: str = ""
    provider: str = "none"
    confidence: float = 0.0
    requires_ocr: bool = True


class OCRAdapter(Protocol):
    provider_name: str

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]: ...


def _ocr_pages(
    pns: list[int],
    prov: str,
    txt: str = "",
    conf: float = 0.0,
    first_only: bool = False,
) -> list[OCRPageResult]:
    return [
        OCRPageResult(
            page_number=p,
            text=txt if (not first_only or i == 0) else "",
            provider=prov,
            confidence=conf if (txt and (not first_only or i == 0)) else 0.0,
            requires_ocr=True,
        )
        for i, p in enumerate(pns)
    ]


class NullOCRAdapter:
    provider_name: str = "none"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        return _ocr_pages(page_numbers, "none")


class TesseractOCRAdapter:
    provider_name: str = "tesseract"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        if (tb := shutil.which("tesseract")) is None:
            return _ocr_pages(page_numbers, "tesseract")
        try:
            pytess, fitz, pil = (
                importlib.import_module("pytesseract"),
                importlib.import_module("fitz"),
                importlib.import_module("PIL.Image"),
            )
            doc = fitz.open(stream=pdf_bytes, filetype="pdf")
            return [
                OCRPageResult(
                    page_number=p,
                    text=(
                        t := str(
                            pytess.image_to_string(
                                pil.open(
                                    io.BytesIO(
                                        doc[max(0, min(len(doc) - 1, p - 1))]
                                        .get_pixmap(dpi=200)
                                        .tobytes("png")
                                    )
                                ),
                                lang="eng+msa",
                            )
                        ).strip()
                    ),
                    provider="tesseract",
                    confidence=0.85 if t else 0.0,
                    requires_ocr=True,
                )
                for p in page_numbers
            ]
        except (
            ImportError,
            RuntimeError,
            ValueError,
            OSError,
            subprocess.SubprocessError,
        ):
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
                tmp.write(pdf_bytes)
                tp = tmp.name
            try:
                pr = subprocess.run(
                    [tb, tp, "stdout"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                t = pr.stdout.strip() if pr.returncode == 0 else ""
            except (OSError, subprocess.SubprocessError):
                t = ""
            finally:
                if os.path.exists(tp):
                    os.unlink(tp)
            return _ocr_pages(page_numbers, "tesseract", t, 0.75, first_only=True)


class GeminiVisionOCRAdapter:
    provider_name: str = "gemini_vision"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        ak = settings.gemini_api_key.strip()
        if ak in {"mock-key-for-ci", "mock-ci-key-zero-cost", "your_key_here", ""}:
            return _ocr_pages(page_numbers, "gemini_vision")
        try:
            gm, tm = (
                importlib.import_module("google.genai"),
                importlib.import_module("google.genai.types"),
            )
            resp = gm.Client(api_key=ak).models.generate_content(
                model=settings.model_name,
                contents=[
                    tm.Part.from_bytes(data=pdf_bytes, mime_type="application/pdf"),
                    f"Transcribe all visible contractual text from pages {page_numbers} verbatim without summarizing.",
                ],
            )
            return _ocr_pages(
                page_numbers,
                "gemini_vision",
                str(getattr(resp, "text", "") or "").strip(),
                0.90,
                first_only=True,
            )
        except (ImportError, RuntimeError, ValueError, OSError):
            return _ocr_pages(page_numbers, "gemini_vision")


def get_ocr_adapter(provider_name: str | None = None) -> OCRAdapter:
    nm = (provider_name or settings.ocr_provider or "none").strip().lower()
    return (
        TesseractOCRAdapter()
        if nm == "tesseract"
        else GeminiVisionOCRAdapter()
        if nm == "gemini_vision"
        else NullOCRAdapter()
    )


def _has_kw(low: str, raw: str) -> bool:
    return any(p in low for p in raw.split("|"))


def _local_sla_window(low: str, start: int, end: int) -> tuple[str, str]:
    pre_r = low[max(0, start - 160) : start]
    cut = max(pre_r.rfind(";"), pre_r.rfind("\n"))
    pos = pre_r.rfind(". ")
    while pos != -1 and pos > cut:
        if _MOD_RES["abbr_dot"].search(pre_r[:pos].rstrip()):
            pos = pre_r.rfind(". ", 0, pos)
            continue
        cut = pos + 1
        break
    pre = pre_r[cut + 1 :].strip() if cut >= 0 else pre_r.strip()
    post_r = low[end : min(len(low), end + 55)]
    pcut = len(post_r)
    for sep in (";", "\n", ". "):
        if (
            (i := post_r.find(sep)) != -1
            and i < pcut
            and not (sep == ". " and _MOD_RES["abbr_dot"].search(post_r[:i].rstrip()))
        ):
            pcut = i
    return pre, post_r[:pcut].strip()


def _classify_sla_match(
    low: str, m: re.Match[str], val_h: float
) -> tuple[bool, bool, bool]:
    pre, post = _local_sla_window(low, m.start(), m.end())
    if _MOD_RES["defer_fl"].search(pre.rstrip()):
        return True, False, False
    is_st = val_h <= 72.0 and bool(
        _MOD_RES["stat_pre"].search(pre[-55:])
        or _MOD_RES["stat_post"].search(post[:35])
        or (
            _MOD_RES["stat_comm"].search(pre[-55:])
            and (
                _MOD_RES["stat_under"].search(post[:40])
                or _MOD_RES["stat_enab"].search(pre)
            )
        )
    )
    return False, bool(_MOD_RES["asp_sla"].search(f"{pre} {post[:28]}")), is_st


@functools.lru_cache(maxsize=512)
def extract_numeric_sla_from_text(text: str) -> tuple[float | None, float | None]:
    """Extracts `(incident_notice_hours, full_report_days)` supporting EN/BM digits, word-numbers, and deferral floors."""
    low = canonicalize_legal_text(text).lower()
    fl_h, op_h, asp_h, st_h = list[float](), list[float](), list[float](), list[float]()
    for m in _HOURS_RE.finditer(low):
        if (v := parse_word_or_numeric_token(m.group("num"))) is None:
            continue
        is_f, is_a, is_s = _classify_sla_match(low, m, v)
        if not is_f and _MOD_RES["non_sla_h"].search(
            " ".join(_local_sla_window(low, m.start(), m.end()))
        ):
            continue
        (fl_h if is_f else st_h if is_s else asp_h if is_a else op_h).append(v)
    nh = (
        max(fl_h)
        if fl_h
        else max(op_h)
        if op_h
        else max(asp_h)
        if asp_h
        else min(st_h)
        if st_h
        else None
    )
    fl_r, op_r, asp_r, fb_d, op_d = (
        list[float](),
        list[float](),
        list[float](),
        list[float](),
        list[float](),
    )
    dms = [
        (dm, vd)
        for dm in _DAYS_RE.finditer(low)
        if (vd := parse_word_or_numeric_token(dm.group("num"))) is not None
    ]
    for dm, vd in dms:
        lw = " ".join(_local_sla_window(low, dm.start(), dm.end()))
        is_f, is_a, _ = _classify_sla_match(low, dm, vd * 24.0)
        if _rl.has_any(lw, _KW_MAP["report"]):
            (fl_r if is_f else asp_r if is_a else op_r).append(vd)
        elif not _MOD_RES["non_br_d"].search(lw):
            if is_f:
                fl_h.append(vd * 24.0)
            elif not is_a:
                (op_d if _MOD_RES["br_d"].search(lw) else fb_d).append(vd * 24.0)
    nh = (
        max(fl_h)
        if fl_h
        else max([*op_h, *op_d])
        if (op_h or op_d)
        else max(asp_h)
        if asp_h
        else max(fb_d)
        if (fb_d and nh is None)
        else min(st_h)
        if (st_h and nh is None)
        else nh
    )
    rd = (
        max(fl_r)
        if fl_r
        else max(op_r)
        if op_r
        else max(asp_r)
        if asp_r
        else min(vd for _, vd in dms)
        if (
            dms
            and _has_kw(low, "full report|laporan penuh|written report")
            and not fl_h
        )
        else None
    )
    return (0.5 if nh is None and _has_kw(low, "immediately|dengan segera") else nh), rd


def _extract_paragraph_text(para: ET.Element) -> str:
    texts: list[str] = []

    def _w(n: ET.Element) -> None:
        if n.tag in _SKIP_DOCX_SUBTREES:
            return
        if n.tag == f"{_W_NS}t":
            if n.text:
                texts.append(n.text)
        elif n.tag in {f"{_W_NS}tab", f"{_W_NS}br", f"{_W_NS}cr"}:
            texts.append(" ")
        elif n.tag == f"{_W_NS}noBreakHyphen":
            texts.append("-")
        else:
            for c in n:
                _w(c)

    for c in para:
        _w(c)
    return re.sub(r"[ \t]{2,}", " ", "".join(texts)).strip()


def _iter_ooxml_block_elements(c: ET.Element) -> list[ET.Element]:
    out: list[ET.Element] = []
    for ch in c:
        if ch.tag in {f"{_W_NS}p", f"{_W_NS}tbl"}:
            out.append(ch)
        elif ch.tag in {f"{_W_NS}sdt", f"{_W_NS}sdtContent"}:
            sub = ch.find(f"{_W_NS}sdtContent") if ch.tag == f"{_W_NS}sdt" else None
            out.extend(_iter_ooxml_block_elements(sub if sub is not None else ch))
    return out


def _extract_table_rows(tbl: ET.Element) -> list[list[str]]:
    def _ct(tc: ET.Element) -> str:
        ps = [
            _extract_paragraph_text(b)
            if b.tag == f"{_W_NS}p"
            else " ".join(
                rt
                for r in _extract_table_rows(b)
                if (rt := " | ".join(x for x in r if x))
            )
            for b in _iter_ooxml_block_elements(tc)
            if b.tag in {f"{_W_NS}p", f"{_W_NS}tbl"}
        ]
        return " ".join(p for p in ps if p).strip()

    return [
        cs
        for tr in tbl.findall(f"{_W_NS}tr")
        if any(cs := [_ct(tc) for tc in tr.findall(f"{_W_NS}tc")])
    ]


def extract_docx_structured(
    data: bytes,
) -> tuple[list[tuple[int, str]], list[DocxTableBlock]]:
    from lexgraph_lah.security.doc_firewall import validate_zip_archive_safety

    validate_zip_archive_safety(data)
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        root = ET.fromstring(zf.read("word/document.xml"))
    body, paras, tbls, pno, lp, tc = (
        root.find(f"{_W_NS}body"),
        list[tuple[int, str]](),
        list[DocxTableBlock](),
        1,
        "",
        0,
    )
    for ch in _iter_ooxml_block_elements(body if body is not None else root):
        if ch.tag == f"{_W_NS}p":
            if (
                ch.find(f".//{_W_NS}br[@{_W_NS}type='page']") is not None
                or ch.find(f".//{_W_NS}lastRenderedPageBreak") is not None
            ):
                pno += 1
            if j := _extract_paragraph_text(ch):
                paras.append((pno, j))
                lp = j
        elif ch.tag == f"{_W_NS}tbl" and (rows := _extract_table_rows(ch)):
            tc += 1
            hm = _MOD_RES["sched_hdr"].match(lp)
            sm = (
                hm
                or _MOD_RES["sched_hdr"].search(rows[0][0] if rows[0] else "")
                or _MOD_RES["sched_hdr"].search(lp)
            )
            sc, hd = (
                (
                    f"SCHED-{sm.group('kind').upper()}-{(sm.group('code') or str(tc)).upper()}",
                    lp[:80] if hm else sm.group(0).strip(),
                )
                if sm
                else (f"SCHED-{tc}", f"Schedule Table {tc}")
            )
            ser = f"{hd}: " + "; ".join(" | ".join(c for c in r if c) for r in rows)
            paras.append((pno, ser))
            tbls.append(DocxTableBlock(pno, hd, sc, rows, ser))
    return paras, tbls


def extract_text_from_docx_bytes(data: bytes) -> list[tuple[int, str]]:
    return extract_docx_structured(data)[0]


def _dec_pdf(lit: str) -> str:
    return (
        lit.replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\\", "\\")
        .replace(r"\n", "\n")
        .replace(r"\r", " ")
        .replace(r"\t", " ")
    )


def extract_text_from_pdf_bytes(data: bytes) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        ch = match.group(1)
        try:
            ts = zlib.decompress(ch).decode("latin-1", errors="ignore")
        except zlib.error:
            ts = ch.decode("latin-1", errors="ignore")
        ps = [
            _dec_pdf(m.group(1))
            for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", ts)
        ] + [
            inn
            for arr in re.finditer(r"\[(.*?)\]\s*TJ", ts, re.DOTALL)
            if (
                inn := "".join(
                    _dec_pdf(m.group(1))
                    for m in re.finditer(
                        r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr.group(1)
                    )
                )
            )
        ]
        if comb := " ".join(p.strip() for p in ps if p.strip()):
            out.append((len(out) + 1, comb))
    if out:
        return out
    if re.search(rb"\b\d+\s+\d+\s+obj\b|stream\b|/Subtype\s*/Image|/XObject\b", data):
        return [(1, "")]
    lns = [
        ln.strip()
        for ln in data.decode("utf-8", errors="ignore").splitlines()
        if ln.strip()
        and not ln.startswith(
            ("%PDF", "%%EOF", "obj", "endobj", "xref", "trailer", "startxref")
        )
    ]
    return [(1, "\n".join(lns))] if lns else [(1, "")]


def detect_low_text_pdf_pages(
    data: bytes, extracted_pages: list[tuple[int, str]], min_chars_per_page: int = 25
) -> list[int]:
    if not extracted_pages:
        return [1]
    if low := [p for p, t in extracted_pages if len(t.strip()) < min_chars_per_page]:
        return low
    return (
        [p for p, _ in extracted_pages]
        if re.search(rb"/Subtype\s*/Image|/XObject|Do\b", data)
        and sum(len(t.strip()) for _, t in extracted_pages) < min_chars_per_page
        else []
    )


def extract_contract_paragraphs(
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    *,
    ocr_adapter: OCRAdapter | None = None,
) -> tuple[
    Literal["text", "docx", "pdf"],
    list[tuple[int, str]],
    str,
    list[DocxTableBlock],
    dict[str, Any] | None,
]:
    if file_bytes is not None:
        fn = (filename or "").lower()
        if fn.endswith(".docx") or file_bytes[:2] == b"PK":
            ps, ts = extract_docx_structured(file_bytes)
            return "docx", ps, "\n".join(p for _, p in ps), ts, None
        if fn.endswith(".pdf") or file_bytes.startswith(b"%PDF"):
            ps = extract_text_from_pdf_bytes(file_bytes)
            lp, om = detect_low_text_pdf_pages(file_bytes, ps), None
            if lp:
                ad = ocr_adapter or get_ocr_adapter()
                obp = {
                    r.page_number: r.text.strip()
                    for r in ad.extract_pages(file_bytes, lp)
                    if r.text.strip()
                }
                if obp:
                    seen, mrg = set[int](), list[tuple[int, str]]()
                    for pno, ex in ps:
                        seen.add(pno)
                        if c := "\n".join(
                            t for t in (ex.strip(), obp.get(pno, "")) if t
                        ).strip():
                            mrg.append((pno, c))
                    mrg.extend(
                        (p, t) for p, t in sorted(obp.items()) if p not in seen and t
                    )
                    ps = mrg or ps
                    om = {
                        "provider": ad.provider_name,
                        "low_text_pages": lp,
                        "ocr_applied": True,
                        "abstention_recommended": False,
                        "pages_recovered": sorted(obp),
                    }
                else:
                    om = {
                        "provider": ad.provider_name,
                        "low_text_pages": lp,
                        "ocr_applied": False,
                        "abstention_recommended": True,
                        "reason": f"Low-text/scanned PDF page(s) {lp} detected with OCR_PROVIDER={ad.provider_name}; deterministic abstention recommended.",
                    }
            return "pdf", ps, "\n".join(p for _, p in ps), [], om
        dec = file_bytes.decode("utf-8", errors="replace")
        return (
            "text",
            [(1, ln.strip()) for ln in dec.splitlines() if ln.strip()],
            dec,
            [],
            None,
        )
    txt = raw_text or ""
    return (
        "text",
        [(1, ln.strip()) for ln in txt.splitlines() if ln.strip()],
        txt,
        [],
        None,
    )


def _normalize_clause_id(raw_header: str, fallback_idx: int) -> str:
    cl = raw_header.strip().rstrip(":")
    if m := re.search(
        r"(?:SEC-|Clause\s+|Section\s+|Klausa\s+|Seksyen\s+)(\d+(?:\.\d+)*)",
        cl,
        re.IGNORECASE,
    ):
        return f"SEC-{m.group(1)}"
    if m := re.match(r"^(\d+(?:\.\d+)+)", cl):
        return f"SEC-{m.group(1)}"
    return f"SEC-{fallback_idx}.0"


def _segment_scrubbed_text(
    scrubbed_text: str,
    page_paragraphs: list[tuple[int, str]],
    vault: ReversiblePIIVault,
) -> list[tuple[str, str, int, int, int, int]]:
    pr, cur = list[tuple[int, int, int]](), 0
    for pn, rp in page_paragraphs:
        if (i := scrubbed_text.find(rp[:40], cur)) != -1:
            pr.append((i, cur := min(len(scrubbed_text), i + len(rp)), pn))
    _pof = lambda o: next((pn for s, e, pn in pr if s <= o <= e), 1)
    ms = [
        m
        for m in _MOD_RES["boundary"].finditer(scrubbed_text)
        if not _MOD_RES["inline_ref"].search(
            scrubbed_text[max(0, m.start() - 25) : m.start()]
        )
    ]
    if not ms:
        return (
            [("SEC-1.0", st, 1, 0, o, o + len(st))]
            if (st := scrubbed_text.strip()) and (o := scrubbed_text.find(st)) >= 0
            else []
        )
    segs, seen = list[tuple[str, str, int, int, int, int]](), dict[str, int]()
    if ms[0].start() > 0 and len(pre := scrubbed_text[: ms[0].start()].strip()) > 10:
        so = scrubbed_text.find(pre)
        segs.append(("SEC-0.0", pre, _pof(so), 0, so, so + len(pre)))
    for i, m in enumerate(ms):
        se = ms[i + 1].start() if i + 1 < len(ms) else len(scrubbed_text)
        rs = scrubbed_text[m.start() : se]
        sc = m.start() + len(rs) - len(rs.lstrip())
        if not (tr := scrubbed_text[sc:se].rstrip()):
            continue
        bid = _normalize_clause_id(m.group("header"), i + 1)
        seen[bid] = cnt = seen.get(bid, 0) + 1
        segs.append(
            (
                bid if cnt == 1 else f"{bid}-{cnt}",
                tr,
                _pof(sc),
                len(segs),
                sc,
                sc + len(tr),
            )
        )
    return segs


def _extract_clause_metrics(
    clause_text: str, table_rows: list[list[str]] | None = None
) -> dict[str, float | str | bool]:
    m: dict[str, float | str | bool] = {}
    canon = canonicalize_legal_text(clause_text)
    low = canon.lower()
    nh, rd = extract_numeric_sla_from_text(canon)
    if nh is not None and (
        _rl.has_any(low, _KW_MAP["inc_ctx"])
        or ("notice" in low and not _MOD_RES["non_inc_n"].search(low))
    ):
        m["incident_notice_max_hours"] = nh
    if rd is not None:
        m["full_report_max_days"] = rd
    if _rl.has_any(low, _KW_MAP["waiver"]):
        m["processor_direct_liability"] = "zero_statutory_liability_waiver"
    if _rl.has_any(low, _KW_MAP["no_audit"]):
        m["regulator_audit_access"] = False
    elif _rl.has_any(low, _KW_MAP["has_audit"]):
        m["regulator_audit_access"] = True
    all_rm = _rl.extract_rm_amounts(clause_text) + [
        v for r in (table_rows or ()) for c in r for v in _rl.extract_rm_amounts(c)
    ]
    if _rl.has_any(low, _KW_MAP["stamp_ctx"]):
        m["stamp_duty_mentioned"] = True
        if _rl.has_any(low, _KW_MAP["stamp_ex"]):
            m["stamp_duty_excluded"] = True
        if _has_kw(low, "exempt|exemption|pengecualian|threshold|ambang") and (
            rmv := _rl.extract_rm_amounts(clause_text)
        ):
            m["stamp_duty_exempt_claimed_myr"] = min(rmv)
        if _has_kw(low, "sdsas|self-assessment|taksiran sendiri|stamp|setem"):
            for dm in _DAYS_RE.finditer(low):
                if (dv := parse_word_or_numeric_token(dm.group("num"))) is not None:
                    m["stamp_duty_payment_days"] = dv
        if _has_kw(
            low, "foreign|non-citizen|bukan warganegara|foreign company|syarikat asing"
        ) and (pcts := [float(pm.group(1)) for pm in _MOD_RES["pct"].finditer(low)]):
            m["foreign_residential_stamp_duty_pct"] = pcts[0]
    if all_rm:
        m["max_rm_amount"] = max(all_rm)
    if bool(table_rows) or _rl.has_any(low, _KW_MAP["bill_ctx"]):
        if (
            _rl.has_any(low, _KW_MAP["consol"])
            or (
                "consolidated" in low
                and _has_kw(low, "e-invoice|einvoice|e-invois|invoice")
            )
        ) and not is_consolidated_einvoice_prohibited(clause_text):
            m["myinvois_consolidated_billing"] = True
        if all_rm:
            m["myinvois_max_single_tx_myr"] = max(all_rm)
        if _rl.has_any(low, _KW_MAP["cancel"]):
            for hm in _HOURS_RE.finditer(low):
                if (hv := parse_word_or_numeric_token(hm.group("num"))) is not None:
                    m["myinvois_cancellation_hours"] = hv
            for dm in _DAYS_RE.finditer(low):
                if (dv := parse_word_or_numeric_token(dm.group("num"))) is not None:
                    m["myinvois_cancellation_hours"] = max(
                        float(m.get("myinvois_cancellation_hours", 0.0)), dv * 24.0
                    )
            if _rl.has_any(low, _KW_MAP["unilat"]):
                m["myinvois_unilateral_post72h_cancel"] = True
        for k, mk in (
            ("omit_val", "myinvois_validation_omitted"),
            ("omit_sb", "myinvois_self_billed_omitted"),
        ):
            if _rl.has_any(low, _KW_MAP[k]):
                m[mk] = True
        if all_rm and _has_kw(
            low, "exempt|exemption|revenue threshold|pengecualian|turnover|perolehan"
        ):
            m["myinvois_claimed_exemption_myr"] = max(all_rm)
        if _has_kw(
            low,
            "subsidiary|related company|holding company|anak syarikat|syarikat berkaitan|syarikat pemegang",
        ):
            m["myinvois_related_company_flag"] = True
    if _MOD_RES["ai_ctx"].search(low):
        m["aige_ai_system_present"] = True
        for k, mk in (
            ("aige_h", "aige_hitl_omitted"),
            ("aige_l", "aige_audit_trail_omitted"),
        ):
            if _rl.has_any(low, _KW_MAP[k]):
                m[mk] = True
    for ck, mk, kws in _BOOL_KW_RULES:
        if (ck is None or m.get(ck)) and _rl.has_any(low, kws):
            m[mk] = True
    if _rl.has_any(low, _KW_MAP["ins_ctx"]):
        m["insolvency_context_present"] = True
        if all_rm:
            m["insolvency_local_creditor_threshold_myr"] = min(all_rm)
    if _rl.has_any(low, _KW_MAP["ins_fi"]) or (
        m.get("insolvency_context_present")
        and _has_kw(
            low, "bnm|licensed financial institution|licensed bank|insurer|takaful"
        )
        and _MOD_RES["ins_fi_s"].search(low)
        and not _MOD_RES["ins_fi_n"].search(low)
    ):
        m["insolvency_bnm_fi_stay_violation"] = True
    if (
        _rl.has_any(low, _KW_MAP["ins_loc"])
        or _MOD_RES["ins_l1"].search(low)
        or _MOD_RES["ins_l2"].search(low)
        or (
            m.get("insolvency_context_present")
            and isinstance(
                thr := m.get("insolvency_local_creditor_threshold_myr"), float
            )
            and thr < 200_000.0
        )
    ):
        m["insolvency_local_creditor_waiver"] = True
    if _MOD_RES["venue_ctx"].search(low):
        if _MOD_RES["my_venue"].search(low):
            m["malaysia_venue_or_law"] = True
        if (fm := _MOD_RES["for_venue"].search(low)) and not _MOD_RES["for_neg"].search(
            low
        ):
            m["foreign_venue_detected"] = fm.group(1).upper()
    from lexgraph_lah.compliance.bo_scanner import extract_bo_metrics
    from lexgraph_lah.compliance.cybercrimes_scanner import extract_cybercrimes_metrics

    m.update(extract_bo_metrics(low, table_rows=table_rows))
    m.update(extract_cybercrimes_metrics(low))
    if (
        (
            m.get("insolvency_context_present")
            or _has_kw(low, "foreign stay|moratorium|insolvency|insolvensi")
        )
        and _has_kw(
            low,
            "natural person|natural-person|individual debtor|individual guarantor|individu|orang asli",
        )
        and _MOD_RES["ins_in_s"].search(low)
        and not _MOD_RES["ins_in_n"].search(low)
    ):
        m["insolvency_individual_stay_violation"] = True
    if m.get("abac_context_present"):
        if _MOD_RES["macc_w"].search(low):
            m["macc_s17a_exclusion_or_waiver"] = True
        if _has_kw(
            low,
            "sub-contractor|subcontractor|subkontraktor|flow-down|flowdown|aliran terma|agents and representatives|ejen dan subkontraktor",
        ) and _has_kw(low, "comply|flow|bind|procure|equivalent|mematuhi|mengikat"):
            m["macc_subcontractor_flowdown"] = True
    for mk, pre, nre in _COMP_RULES:
        if pre.search(low) and (nre is None or not nre.search(low)):
            m[mk] = True
    fsa_ctx = _has_kw(
        low,
        "customer account|customer document|customer financial record|banking secrecy|financial institution customer|account holder data|act 758|fsa s. 133|rekod akaun pelanggan|dokumen pelanggan bank|kerahsiaan perbankan",
    )
    sch14 = _has_kw(
        low,
        "schedule 14|jadual 14|written bnm|written approval of bank negara|written secrecy undertaking|aku janji kerahsiaan bertulis|prior written consent of the customer|kebenaran bertulis pelanggan",
    )
    if _MOD_RES["fsa_ov"].search(low) or (
        fsa_ctx and not sch14 and _MOD_RES["fsa_dc"].search(low)
    ):
        m["fsa_unauthorized_customer_disclosure"] = True
    cpa_ctx = _has_kw(
        low,
        "standard form|consumer|end-user|end user|retail subscriber|micro-sme|micro sme|pengguna|kontrak bentuk standard|act 599|part iiia|akta 599",
    )
    if _MOD_RES["cpa_v1"].search(low) or (
        cpa_ctx
        and not _has_kw(
            low,
            "penalty-free exit|terminate without penalty|cancel without penalty|penamatan tanpa penalti",
        )
        and _MOD_RES["cpa_v2"].search(low)
    ):
        m["cpa_unilateral_variation_no_exit"] = True
    if cpa_ctx and _MOD_RES["cpa_neg"].search(low):
        m["cpa_blanket_negligence_exclusion"] = True
    if cpa_ctx and _MOD_RES["cpa_forf"].search(low):
        m["cpa_disproportionate_forfeiture"] = True
    return m


def _make_clause_node(
    doc_id: str,
    cid: str,
    heading: str,
    stype: Literal[
        "DEFINITION", "OPERATIVE", "PRIORITY_OVERRIDE", "SCHEDULE", "GENERAL"
    ],
    txt: str,
    pidx: int,
    page: int,
    cit_sfx: str,
    lang: str,
    s: int,
    e: int,
    dterms: list[str],
    refs: list[str],
    trows: list[list[str]] | None = None,
) -> _d.ContractClauseNode:
    return _d.ContractClauseNode(
        clause_id=cid,
        heading=heading[:80],
        section_type=stype,
        text=txt,
        paragraph_idx=pidx,
        pdf_page=max(1, page),
        start_char=max(0, s),
        end_char=max(1, e),
        source_span=_d.SourceSpan(
            span_id=f"AST-{doc_id}-{cid}",
            doc_id=doc_id,
            source_uri=f"contract://{doc_id}/{cid}",
            act_number=doc_id,
            section_id=cid,
            canonical_citation=f"{doc_id} {cid} ({cit_sfx})",
            language=lang,
            pdf_page=max(1, page),
            start_char=max(0, s),
            end_char=max(1, e),
            content_sha256=_rl.sha256_hex(txt),
            text=txt,
        ),
        defined_terms=dterms,
        referenced_clauses=refs,
        extracted_metrics=_extract_clause_metrics(txt, table_rows=trows),
        table_rows=trows or [],
    )


_AST_CACHE_LOCK = threading.RLock()
_AST_TEXT_CACHE: dict[
    tuple[str, str, Literal["vault", "legacy"]],
    tuple[_d.ContractASTGraph, dict[str, str]],
] = {}


def _clone_ast(g: _d.ContractASTGraph) -> _d.ContractASTGraph:
    return _d.ContractASTGraph.model_construct(
        document_id=g.document_id,
        source_format=g.source_format,
        scrubbed_text=g.scrubbed_text,
        raw_sha256=g.raw_sha256,
        clauses=list(g.clauses),
        edges=list(g.edges),
        narrow_definition_traps=list(g.narrow_definition_traps),
        shadow_override_traps=list(g.shadow_override_traps),
        ocr_metadata=dict(g.ocr_metadata) if g.ocr_metadata is not None else None,
        requires_ocr_abstention=g.requires_ocr_abstention,
    )


def build_contract_ast(
    document_id: str,
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    token_style: Literal["vault", "legacy"] = "vault",
    *,
    ocr_adapter: OCRAdapter | None = None,
) -> tuple[_d.ContractASTGraph, ReversiblePIIVault]:
    """Ingests `.docx`/`.pdf`/text, scrubs PII, segments clauses/tables, and detects AST traps."""
    ack: tuple[str, str, Literal["vault", "legacy"]] | None = (
        (document_id, raw_text, token_style)
        if file_bytes is None and ocr_adapter is None and raw_text is not None
        else None
    )
    if ack is not None:
        with _AST_CACHE_LOCK:
            if (ahit := _AST_TEXT_CACHE.get(ack)) is not None:
                return _clone_ast(ahit[0]), ReversiblePIIVault(
                    initial_mapping=ahit[1], token_style=token_style
                )
    fmt, pparas, full_t, dtbls, ometa = extract_contract_paragraphs(
        raw_text=raw_text,
        file_bytes=file_bytes,
        filename=filename,
        ocr_adapter=ocr_adapter,
    )
    raw_sha = _rl.sha256_hex(full_t)
    vault = ReversiblePIIVault(token_style=token_style)
    scr, _ = vault.scrub(full_t)
    clauses, thds = list[_d.ContractClauseNode](), [t.heading.strip() for t in dtbls]
    for cid, seg, pno, pidx, s_off, ec in _segment_scrubbed_text(scr, pparas, vault):
        fl = seg.split(":", 1)[0].strip() if ":" in seg else seg[:60]
        fll, ls = fl.lower(), seg.lower()
        st: Literal[
            "DEFINITION", "OPERATIVE", "PRIORITY_OVERRIDE", "SCHEDULE", "GENERAL"
        ] = (
            "DEFINITION"
            if (
                _MOD_RES["definition"].search(seg)
                or "definition" in fll
                or "definisi" in fll
            )
            else "PRIORITY_OVERRIDE"
            if _MOD_RES["override"].search(seg)
            else "SCHEDULE"
            if _MOD_RES["sched_hdr"].match(fl)
            else "GENERAL"
            if "preamble" in fll
            else "OPERATIVE"
        )
        if (
            st == "SCHEDULE"
            and thds
            and any(
                seg.strip()[:80] == h or seg.strip().startswith(f"{h}: ") for h in thds
            )
        ):
            continue
        refs = list(
            dict.fromkeys(
                r
                for m in _MOD_RES["clause_ref"].finditer(seg)
                if (r := f"SEC-{m.group(1)}") != cid
            )
        )
        clauses.append(
            _make_clause_node(
                document_id,
                cid,
                fl,
                st,
                seg,
                pidx,
                pno,
                f"p.{pno}, para {pidx}",
                "en" if "section" in ls or "clause" in ls else "ms",
                s_off,
                ec,
                [m.group("term").strip() for m in _MOD_RES["definition"].finditer(seg)],
                refs,
            )
        )
    s_by_id = {c.clause_id: c for c in clauses if c.section_type == "SCHEDULE"}
    seen_c = {c.clause_id for c in clauses}
    for ti, tbl in enumerate(dtbls, 1):
        sr = [[vault.scrub(c)[0] for c in r] for r in tbl.rows]
        stxt, _ = vault.scrub(tbl.serialized_text)
        sid = (
            f"{tbl.schedule_code}-{ti}"
            if tbl.schedule_code in seen_c
            else tbl.schedule_code
        )
        seen_c.add(sid)
        ts = max(0, scr.find(stxt[:30]))
        s_by_id[sid] = sn = _make_clause_node(
            document_id,
            sid,
            tbl.heading,
            "SCHEDULE",
            stxt,
            len(clauses),
            tbl.page_number,
            f"p.{tbl.page_number}, table {ti}",
            "ms" if _has_kw(stxt.lower(), "jadual|lampiran") else "en",
            ts,
            max(ts + 1, ts + len(stxt)),
            [],
            [],
            sr,
        )
        clauses.append(sn)
    c_by_id = {c.clause_id: c for c in clauses}
    edges, ntraps, strps = (
        list[_d.ContractDependencyEdge](),
        list[_d.NarrowDefinitionTrap](),
        list[_d.ShadowOverrideTrap](),
    )

    def _ae(
        s: str, d: str, et: _d.ContractEdgeType, tr: str, ho: bool, rat: str
    ) -> _d.ContractDependencyEdge:
        edges.append(
            e := _d.ContractDependencyEdge(
                source_clause_id=s,
                target_clause_id=d,
                edge_type=et,
                trigger_phrase=tr,
                is_hostile_trap=ho,
                rationale=rat,
            )
        )
        return e

    def _pt(src: str, refs: list[str]) -> list[str]:
        return [
            cid
            for r in refs
            for cid in c_by_id
            if cid != src and (cid == r or cid.startswith(f"{r}."))
        ]

    for dc in clauses:
        for term in dc.defined_terms:
            tre = re.compile(rf"\b{re.escape(term.lower())}\b")
            lt, lx = term.lower(), dc.text.lower()
            cd = next(
                (
                    msg.format(t=term)
                    for tk, rk, msg in _NARROW_DEF_RULES
                    if _rl.has_any(lt, tk) and _rl.has_any(lx, rk)
                ),
                None,
            )
            tids = [
                oc.clause_id
                for oc in clauses
                if oc.clause_id != dc.clause_id and tre.search(oc.text.lower())
            ]
            for tid in tids:
                _ae(
                    dc.clause_id,
                    tid,
                    _d.ContractEdgeType.DEFINES_TERM,
                    f'"{term}"',
                    cd is not None,
                    cd or f"Defined term '{term}' governs {tid}.",
                )
            if cd:
                ntraps.append(
                    _d.NarrowDefinitionTrap(
                        term_name=term,
                        definition_clause_id=dc.clause_id,
                        target_clause_ids=tids,
                        contract_definition=dc.text,
                        statutory_conflict=cd,
                        severity=_d.RiskSeverity.HIGH,
                    )
                )
    for sc in clauses:
        if not (om := _MOD_RES["override"].search(sc.text)):
            continue
        trig = om.group("phrase").strip()
        tgts = [
            r for r in sc.referenced_clauses if r in c_by_id and r != sc.clause_id
        ] or _pt(
            sc.clause_id,
            [f"SEC-{m.group(1)}" for m in _MOD_RES["clause_ref"].finditer(sc.text)],
        )
        if not tgts and _has_kw(
            trig.lower(), "anything to the contrary|peruntukan lain|perjanjian"
        ):
            tgts = [
                oc.clause_id
                for oc in clauses
                if oc.clause_id != sc.clause_id
                and _has_kw(
                    oc.text.lower(),
                    "security|breach|personal data|incident|audit|keselamatan|kebocoran|data peribadi",
                )
            ]
        low_ov = canonicalize_legal_text(sc.text).lower()
        nh_ov, _ = extract_numeric_sla_from_text(low_ov)
        ho = _rl.has_any(low_ov, _KW_MAP["hostile"]) or (
            nh_ov is not None and nh_ov > 72.0
        )
        for tid in dict.fromkeys(tgts):
            if tid in c_by_id:
                _ae(
                    sc.clause_id,
                    tid,
                    _d.ContractEdgeType.OVERRIDES_NOTWITHSTANDING,
                    trig,
                    ho,
                    f"{sc.clause_id} uses '{trig}' to override {tid}.",
                )
                if ho:
                    strps.append(
                        _d.ShadowOverrideTrap(
                            overriding_clause_id=sc.clause_id,
                            target_clause_id=tid,
                            trigger_phrase=trig,
                            overriding_quote=sc.text,
                            target_quote=c_by_id[tid].text,
                            trap_description=f"Shadow override trap: {sc.clause_id} ('{trig}') subordinates/hollows out compliance protections in {tid}.",
                            severity=_d.RiskSeverity.CRITICAL,
                        )
                    )
    for sc in clauses:
        for sm in _MOD_RES["subject_to"].finditer(sc.text):
            ph = sm.group("phrase").strip()
            for tid in _pt(sc.clause_id, [f"SEC-{sm.group('num')}"]):
                _ae(
                    sc.clause_id,
                    tid,
                    _d.ContractEdgeType.SUBJECT_TO,
                    ph,
                    False,
                    f"{sc.clause_id} is expressly '{ph}' ({tid}).",
                )
    body = [c for c in clauses if c.section_type != "SCHEDULE"]
    se_map, s_incs = (
        dict[tuple[str, str], _d.ContractDependencyEdge](),
        dict[str, list[_d.ContractClauseNode]](),
    )
    for sc in body:
        for sm in _MOD_RES["sched_hdr"].finditer(sc.text):
            k, cd = sm.group("kind").upper(), (sm.group("code") or "").upper()
            msids = [
                sid
                for sid, sn in s_by_id.items()
                if (cd and (cd in sid or cd in sn.heading.upper()))
                or (not cd and k in sid)
            ] or (
                [next(iter(s_by_id))]
                if s_by_id
                else [f"SCHED-{k}-{cd}" if cd else f"SCHED-{k}"]
            )
            for sid in msids:
                se_map[(sc.clause_id, sid)] = _ae(
                    sc.clause_id,
                    sid,
                    _d.ContractEdgeType.INCORPORATES_SCHEDULE,
                    sm.group(0).strip(),
                    False,
                    f"{sc.clause_id} incorporates {sid}.",
                )
                if sid in s_by_id:
                    s_incs.setdefault(sid, []).append(sc)
    seen_st = {(t.overriding_clause_id, t.target_clause_id) for t in strps}

    def _est(
        bc: _d.ContractClauseNode,
        sch: _d.ContractClauseNode,
        tr: str,
        desc: str,
        sev: _d.RiskSeverity,
    ) -> None:
        if (ex := se_map.get((bc.clause_id, sch.clause_id))) is not None:
            ex.is_hostile_trap, ex.rationale = True, f"{ex.rationale} {desc}"
        else:
            se_map[(bc.clause_id, sch.clause_id)] = _ae(
                bc.clause_id,
                sch.clause_id,
                _d.ContractEdgeType.INCORPORATES_SCHEDULE,
                tr,
                True,
                desc,
            )
        if (sch.clause_id, bc.clause_id) not in seen_st:
            seen_st.add((sch.clause_id, bc.clause_id))
            strps.append(
                _d.ShadowOverrideTrap(
                    overriding_clause_id=sch.clause_id,
                    target_clause_id=bc.clause_id,
                    trigger_phrase=tr,
                    overriding_quote=sch.text,
                    target_quote=bc.text,
                    trap_description=desc,
                    severity=sev,
                )
            )

    blaw = [c for c in body if c.extracted_metrics.get("malaysia_venue_or_law")]
    for sch in (c for c in clauses if c.section_type == "SCHEDULE"):
        lk = s_incs.get(sch.clause_id, [])
        for mk, u, noun in (
            ("incident_notice_max_hours", "h", "incident notice"),
            ("full_report_max_days", "d", "full report timeline"),
        ):
            bc_l = [
                c for c in body if isinstance(c.extracted_metrics.get(mk), (int, float))
            ]
            cds = [c for c in lk if c in bc_l] or bc_l
            sv = sch.extracted_metrics.get(mk)
            if isinstance(sv, (int, float)) and cds:
                sb = min(cds, key=lambda c: float(c.extracted_metrics[mk]))
                bv = float(sb.extracted_metrics[mk])
                if float(sv) > bv:
                    _est(
                        sb,
                        sch,
                        f"{sch.clause_id} weakens {sb.clause_id} {'SLA' if u == 'h' else 'report SLA'} ({float(sv):g}{u} vs {bv:g}{u})",
                        f"Schedule stealth override: {sch.clause_id} {'relaxes' if u == 'h' else 'extends'} {noun} to {float(sv):g}{u}, undermining {sb.clause_id} ({bv:g}{u}).",
                        _d.RiskSeverity.CRITICAL,
                    )
        fv, lc = (
            sch.extracted_metrics.get("foreign_venue_detected"),
            [c for c in lk if c in blaw] or blaw,
        )
        if (
            isinstance(fv, str)
            and fv
            and lc
            and not sch.extracted_metrics.get("malaysia_venue_or_law")
        ):
            sch.extracted_metrics["schedule_foreign_venue_override"] = True
            _est(
                lc[0],
                sch,
                f"Schedule foreign venue override ({fv})",
                f"Schedule stealth override: {sch.clause_id} shifts governing law/dispute forum to foreign venue ({fv}), overriding Malaysian forum in {lc[0].clause_id}.",
                _d.RiskSeverity.HIGH,
            )
    for sc in clauses:
        if surv_m := _MOD_RES["survives"].search(sc.text):
            for tid in _pt(sc.clause_id, sc.referenced_clauses) or [sc.clause_id]:
                _ae(
                    sc.clause_id,
                    tid,
                    _d.ContractEdgeType.SURVIVES_TERMINATION,
                    surv_m.group("phrase").strip(),
                    False,
                    f"{tid} survives termination per {sc.clause_id}.",
                )
    sp = {
        (e.source_clause_id, e.target_clause_id)
        for e in edges
        if e.edge_type
        in {
            _d.ContractEdgeType.OVERRIDES_NOTWITHSTANDING,
            _d.ContractEdgeType.SUBJECT_TO,
            _d.ContractEdgeType.SURVIVES_TERMINATION,
        }
    }
    for sc in clauses:
        for ref in sc.referenced_clauses:
            for tid in _pt(sc.clause_id, [ref]):
                if (sc.clause_id, tid) not in sp:
                    _ae(
                        sc.clause_id,
                        tid,
                        _d.ContractEdgeType.CROSS_REFERENCES,
                        ref,
                        False,
                        f"{sc.clause_id} cross-references {tid}.",
                    )
    ast_out = _d.ContractASTGraph(
        document_id=document_id,
        source_format=fmt,
        scrubbed_text=scr,
        raw_sha256=raw_sha,
        clauses=clauses,
        edges=edges,
        narrow_definition_traps=ntraps,
        shadow_override_traps=strps,
        ocr_metadata=ometa,
        requires_ocr_abstention=bool(
            ometa and ometa.get("abstention_recommended") is True
        ),
    )
    if ack is not None:
        with _AST_CACHE_LOCK:
            if len(_AST_TEXT_CACHE) >= 256:
                _AST_TEXT_CACHE.pop(next(iter(_AST_TEXT_CACHE)))
            _AST_TEXT_CACHE[ack] = (ast_out, vault.token_map)
        return _clone_ast(ast_out), vault
    return ast_out, vault
