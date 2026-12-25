import re
from functools import lru_cache

# Bidirectional Malaysian Legal Bilingual Lexicon (Bahasa Melayu <-> English).
# XWK rows are "key | names of the Act | topics it covers".

_BR_TABLE = """
B2E | akta perlindungan data peribadi | personal data protection act;act 709;pdpa
B2E | akta 709 | act 709;personal data protection act 2010;pdpa
B2E | kanun keseksaan | penal code;act 574
B2E | akta 574 | act 574;penal code;kanun keseksaan
B2E | akta kontrak 1950 | contracts act 1950;act 136
B2E | akta kontrak | contracts act 1950;act 136
B2E | akta 136 | act 136;contracts act 1950;akta kontrak 1950
B2E | mahkamah persekutuan | federal court
B2E | mahkamah rayuan | court of appeal
B2E | mahkamah tinggi | high court
B2E | tanggungan berkanun | statutory liability;liability
B2E | pecah kontrak | breach of contract;section 75;liquidated damages
B2E | ganti rugi | compensation;damages;reasonable compensation
B2E | penipuan | cheating;fraud;section 420
B2E | pindaan | amendment;amended
B2E | akta pindaan | amendment act;act a1727
B2E | pecah data | data breach;personal data breach;breach notification
B2E | kebocoran data | data breach;personal data breach;breach notification
B2E | pelanggaran data peribadi | personal data breach;breach notification;12b
B2E | notis pelanggaran | breach notification;notice of breach;72 hours
B2E | notifikasi | notification;notify
B2E | pemproses data | data processor;processor
B2E | pengguna data | data user;data controller
B2E | subjek data | data subject
B2E | pegawai perlindungan data | data protection officer;dpo;12a
B2E | ppd | data protection officer;dpo;12a
B2E | prinsip keselamatan | security principle;section 9;sec-9
B2E | prinsip am | general principle;section 6;consent
B2E | prinsip notis dan pilihan | notice and choice principle;section 7
B2E | prinsip penzahiran | disclosure principle;section 8
B2E | prinsip penyimpanan | retention principle;section 10
B2E | prinsip integriti data | data integrity principle;section 11
B2E | prinsip akses | access principle;section 12
B2E | persetujuan | consent;authorized
B2E | penzahiran tanpa kebenaran | unlawful disclosure;unauthorized disclosure;section 130
B2E | keselamatan | security;safeguards
B2E | pampasan | liability;indemnity;compensation;damages
B2E | liabiliti | liability;statutory liability
B2E | penalti | penalty;penalties;fine
B2E | denda | fine;rm
B2E | penjara | imprisonment
B2E | seksyen | section;sec
B2E | perlembagaan persekutuan | federal constitution;article
B2E | perkara | article;art
B2E | kesamarataan | equality;equal protection;article 8
B2E | kebebasan | liberty;personal liberty;article 5
B2E | akta kerja | employment act 1955;act 265
B2E | akta 265 | act 265;employment act 1955
B2E | ordinan buruh sabah | sabah labour ordinance;cap. 67;sabah
B2E | ordinan buruh sarawak | sarawak labour ordinance;cap. 76;sarawak
B2E | waktu kerja | hours of work;working hours;overtime
B2E | kerja lebih masa | overtime;hours of work
B2E | pekerja | employee;worker
B2E | majikan | employer
B2E | warta | gazette;p.u. (a);p.u. (b)
B2E | pekeliling | circular;guideline;jpdp
B2E | pesuruhjaya | commissioner;jpdp
B2E | rentas sempadan | cross-border;transfer outside malaysia
B2E | jam | hours;hour
B2E | hari | days;day
B2E | akta keselamatan siber | cyber security act 2024;act 854;ncii;nacsa
B2E | akta 854 | act 854;cyber security act 2024;p.u. (a) 220/2024
B2E | keselamatan siber | cyber security;cyber incident;act 854
B2E | insiden keselamatan siber | cyber security incident;6 hours;14 days;ncii
B2E | infrastruktur maklumat kritikal negara | national critical information infrastructure;ncii
B2E | penilaian risiko siber | cyber security risk assessment;audit;section 22
B2E | pengurusan risiko teknologi | risk management in technology;rmit;bnm
B2E | perkhidmatan awan | cloud;cloud audit;exit plan
B2E | pelan keluar | exit plan;cloud;bnm rmit
B2E | walau apa pun | notwithstanding;override
B2E | akta tafsiran | interpretation acts;act 388;computation of time;section 54
B2E | akta 388 | act 388;interpretation acts;computation of time;section 54
B2E | pengiraan masa | computation of time;act 388;section 54
B2E | akta bahasa kebangsaan | national language acts;act 32;authoritative text
B2E | akta 32 | act 32;national language acts
B2E | teks sahih | authoritative text;act 32;national language acts;section 6
B2E | labuan | labuan;act 704;labuan financial services
B2E | akta 704 | act 704;labuan financial services;labuan
B2E | akta perdagangan elektronik | electronic commerce act 2006;act 658;electronic message
B2E | akta 658 | act 658;electronic commerce act 2006
B2E | mesej elektronik | electronic message;electronic consent;act 658
B2E | akta perkongsian data | data sharing act 2025;act 864;third party
B2E | akta 864 | act 864;data sharing act 2025;section 17(1)
B2E | seksyen 17(1) | section 17(1);act 864;third party
B2E | pihak ketiga | third party;vendor;contractor
B2E | akta keselamatan dalam talian | online safety act 2025;act 866;harmful content
B2E | akta 866 | act 866;online safety act 2025;mcmc
B2E | kandungan memudaratkan | harmful content;takedown;act 866
B2E | pengesahan umur | age verification;under-16;mykad
B2E | akta kredit pengguna | consumer credit act 2025;act 873;skp;bnpl
B2E | akta 873 | act 873;consumer credit act 2025;skp;bnpl
B2E | peraturan 78 | rule-of-78;rule of 78;flat-rate;act 873
B2E | kadar rata | flat-rate;rule-of-78;act 873
B2E | akta tandatangan digital | digital signature act 1997;act 562
B2E | akta 562 | act 562;digital signature act 1997
B2E | tandatangan digital | digital signature;act 562
B2E | akta jenayah komputer | computer crimes act 1997;act 563
B2E | akta 563 | act 563;computer crimes act 1997
B2E | capaian tanpa kuasa | unauthorized access;act 563
B2E | biometrik | biometric;sensitive personal data
B2E | kemudahalihan data | data portability;43a
B2E | portabiliti data | data portability;43a
B2E | ujian penembusan | penetration testing;mssp;p.u. (a) 221/2024
B2E | pusat operasi keselamatan | security operations centre;soc;mssp;p.u. (a) 221/2024
B2E | akta setem | stamp act 1949;act 378;duti setem;stamp duty
B2E | akta 378 | act 378;stamp act 1949;akta setem;stsds
B2E | duti setem | stamp duty;act 378;stsds;30 days
B2E | akta cukai pendapatan | income tax act 1967;act 53;myinvois
B2E | akta 53 | act 53;income tax act 1967;myinvois;82c
B2E | e-invois | e-invoice;myinvois;act 53;82c;uin
B2E | invois bil kendiri | self-billed e-invoice;myinvois;foreign supplier
B2E | jadual pembayaran | billing schedule;payment schedule;schedule
B2E | tadbir urus ai | ai governance;mosti;aige;human-in-the-loop
B2E | penyumberan luar | outsourcing;bnm;sub-contractor;cryptographic key
B2E | kunci kriptografi | cryptographic key;byok;bnm outsourcing
B2E | akta 777 | act 777;act a1701;companies act 2016;beneficial owner;e-bos
B2E | akta a1701 | act a1701;act 777;division 8a;beneficial owner
B2E | pemunya benefisial | beneficial owner;act 777;s. 60a;s. 60b;e-bos
B2E | penama korporat | corporate nominee;nominee shield;act 777;s. 60a
B2E | jenayah siber 2026 | cybercrimes act 2026;act 889;access without authority
B2E | mydigital id | mydigital id;national digital identity service;password;act 563;act 889
E2B | personal data protection act | akta perlindungan data peribadi;akta 709
E2B | pdpa | akta perlindungan data peribadi;akta 709
E2B | act 709 | akta 709;akta perlindungan data peribadi
E2B | cyber security act | akta keselamatan siber;akta 854
E2B | act 854 | akta 854;akta keselamatan siber
E2B | ncii | infrastruktur maklumat kritikal negara;akta 854;seksyen 23
E2B | cyber security incident | insiden keselamatan siber;6 jam;14 hari
E2B | risk assessment | penilaian risiko siber;audit
E2B | rmit | pengurusan risiko teknologi;bnm
E2B | bnm rmit | pengurusan risiko teknologi;bank negara malaysia;2 jam
E2B | cloud | perkhidmatan awan;audit awan;pelan keluar
E2B | exit plan | pelan keluar;perkhidmatan awan
E2B | notwithstanding | walau apa pun
E2B | penal code | kanun keseksaan;akta 574
E2B | act 574 | akta 574;kanun keseksaan
E2B | contracts act 1950 | akta kontrak 1950;akta 136
E2B | contracts act | akta kontrak 1950;akta 136
E2B | act 136 | akta 136;akta kontrak 1950
E2B | federal court | mahkamah persekutuan
E2B | court of appeal | mahkamah rayuan
E2B | high court | mahkamah tinggi
E2B | breach of contract | pecah kontrak;seksyen 75
E2B | reasonable compensation | pampasan munasabah;ganti rugi;seksyen 75
E2B | liquidated damages | ganti rugi jumlah tertentu;ganti rugi;seksyen 75
E2B | cheating | penipuan;seksyen 420;kanun keseksaan
E2B | amendment | pindaan
E2B | penalty | penalti;denda;penjara;fine;imprisonment
E2B | data breach | pecah data;kebocoran data;pelanggaran data peribadi
E2B | breach notification | notis pelanggaran data;pemberitahuan pelanggaran data;72 jam
E2B | data processor | pemproses data
E2B | data user | pengguna data
E2B | data subject | subjek data
E2B | data protection officer | pegawai perlindungan data;ppd
E2B | dpo | pegawai perlindungan data;ppd
E2B | security principle | prinsip keselamatan;seksyen 9
E2B | general principle | prinsip am;seksyen 6;persetujuan
E2B | notice and choice | notis dan pilihan;seksyen 7
E2B | disclosure principle | prinsip penzahiran;seksyen 8
E2B | retention principle | prinsip penyimpanan;seksyen 10
E2B | data integrity | integriti data;seksyen 11
E2B | access principle | prinsip akses;seksyen 12
E2B | consent | persetujuan;kebenaran
E2B | unlawful disclosure | penzahiran tanpa kebenaran;seksyen 130
E2B | statutory liability | liabiliti berkanun;tanggungan berkanun
E2B | liability | liabiliti;pampasan;tanggungan
E2B | section | seksyen
E2B | federal constitution | perlembagaan persekutuan
E2B | equality | kesamarataan;sama rata
E2B | article | perkara
E2B | employment act | akta kerja 1955;akta 265
E2B | sabah labour ordinance | ordinan buruh sabah;cap. 67
E2B | sarawak labour ordinance | ordinan buruh sarawak;cap. 76
E2B | overtime | kerja lebih masa;waktu kerja
E2B | working hours | waktu kerja;jam kerja
E2B | commissioner | pesuruhjaya
E2B | cross-border | rentas sempadan;pemindahan data
E2B | hours | jam
E2B | days | hari
E2B | interpretation acts | akta tafsiran;akta 388;pengiraan masa;seksyen 54
E2B | act 388 | akta 388;akta tafsiran;pengiraan masa;seksyen 54
E2B | computation of time | pengiraan masa;akta 388;seksyen 54
E2B | national language acts | akta bahasa kebangsaan;akta 32;teks sahih
E2B | act 32 | akta 32;akta bahasa kebangsaan
E2B | authoritative text | teks sahih;akta 32;akta bahasa kebangsaan;seksyen 6
E2B | labuan | labuan;akta 704;perkhidmatan kewangan labuan
E2B | act 704 | akta 704;perkhidmatan kewangan labuan;labuan
E2B | electronic commerce act | akta perdagangan elektronik 2006;akta 658;mesej elektronik
E2B | act 658 | akta 658;akta perdagangan elektronik 2006;mesej elektronik
E2B | electronic consent | persetujuan elektronik;mesej elektronik;akta 658
E2B | data sharing act | akta perkongsian data 2025;akta 864
E2B | act 864 | akta 864;akta perkongsian data 2025;seksyen 17(1)
E2B | online safety act | akta keselamatan dalam talian 2025;akta 866
E2B | act 866 | akta 866;akta keselamatan dalam talian 2025
E2B | harmful content | kandungan memudaratkan;akta 866
E2B | age verification | pengesahan umur;mykad;akta 866
E2B | consumer credit act | akta kredit pengguna 2025;akta 873;skp
E2B | act 873 | akta 873;akta kredit pengguna 2025;skp;bnpl
E2B | rule-of-78 | peraturan 78;kadar rata;akta 873
E2B | rule of 78 | peraturan 78;kadar rata;akta 873
E2B | bnpl | beli sekarang bayar kemudian;akta 873;skp
E2B | digital signature | tandatangan digital;akta 562
E2B | act 562 | akta 562;akta tandatangan digital 1997
E2B | computer crimes act | akta jenayah komputer 1997;akta 563
E2B | act 563 | akta 563;akta jenayah komputer 1997
E2B | biometric | biometrik;data peribadi sensitif
E2B | data portability | kemudahalihan data;portabiliti data;seksyen 43a
E2B | penetration testing | ujian penembusan;p.u. (a) 221/2024;nacsa
E2B | mssp | pusat operasi keselamatan;p.u. (a) 221/2024;nacsa
E2B | stamp duty | duti setem;akta setem;akta 378;stsds
E2B | stamp act | akta setem 1949;akta 378;duti setem
E2B | act 378 | akta 378;akta setem 1949;duti setem
E2B | myinvois | myinvois;e-invois;akta 53;seksyen 82c
E2B | e-invoice | e-invois;myinvois;akta 53;82c
E2B | income tax act | akta cukai pendapatan 1967;akta 53;myinvois
E2B | act 53 | akta 53;akta cukai pendapatan 1967;myinvois
E2B | ai governance | tadbir urus ai;mosti;aige;etika ai
E2B | aige | aige;mosti;tadbir urus ai;etika ai
E2B | outsourcing | penyumberan luar;bnm;sub-kontrak
E2B | cryptographic key | kunci kriptografi;bnm;penyumberan luar
E2B | act 777 | akta 777;akta a1701;akta syarikat 2016;pemunya benefisial;e-bos
E2B | act a1701 | akta a1701;akta 777;bahagian 8a;pemunya benefisial
E2B | beneficial owner | pemunya benefisial;akta 777;seksyen 60a;e-bos
E2B | corporate nominee | penama korporat;akta 777;seksyen 60a
E2B | cybercrimes act 2026 | akta jenayah siber 2026;akta 889;capaian tanpa kuasa
XWK | act 709 | act 709;akta 709;personal data protection act 2010;akta perlindungan data peribadi 2010;pdpa
XWK | act 854 | act 854;akta 854;cyber security act 2024;akta keselamatan siber 2024 | p.u. (a) 220/2024;ncii;nacsa
XWK | bnm rmit | bnm rmit;rmit;risk management in technology;pengurusan risiko teknologi;bnm/rh/pd 028-98
XWK | act 574 | act 574;akta 574;penal code;kanun keseksaan
XWK | act 136 | act 136;akta 136;contracts act 1950;akta kontrak 1950 | liquidated damages;ganti rugi jumlah tertentu
XWK | act 265 | act 265;akta 265;employment act 1955;akta kerja 1955
XWK | sabah cap67 | cap. 67;sabah labour ordinance;ordinan buruh sabah
XWK | sarawak cap76 | cap. 76;sarawak labour ordinance;ordinan buruh sarawak
XWK | federal constitution | federal constitution;perlembagaan persekutuan
XWK | act 32 | act 32;akta 32;national language acts 1963/67;national language acts;akta bahasa kebangsaan 1963/67;akta bahasa kebangsaan
XWK | act 388 | act 388;akta 388;interpretation acts 1948 and 1967;akta tafsiran 1948 dan 1967
XWK | act 704 | act 704;akta 704;labuan financial services and securities act 2010;akta perkhidmatan kewangan dan sekuriti labuan 2010
XWK | act 658 | act 658;akta 658;electronic commerce act 2006;akta perdagangan elektronik 2006
XWK | act 864 | act 864;akta 864;data sharing act 2025;akta perkongsian data 2025
XWK | act 866 | act 866;akta 866;online safety act 2025;akta keselamatan dalam talian 2025
XWK | act 872 | act 872;akta 872;gig workers act 2025;akta pekerja gig 2025 | gig worker;pekerja gig
XWK | act 873 | act 873;akta 873;consumer credit act 2025;akta kredit pengguna 2025 | bnpl;skp
XWK | act 877 | act 877;akta 877;cross-border insolvency act 2026;akta insolvensi rentas sempadan 2026 | cross-border insolvency;insolvensi rentas sempadan
XWK | act 882 | act 882;akta 882;government procurement act 2026;akta perolehan kerajaan 2026 | government procurement;perolehan kerajaan
XWK | act 562 | act 562;akta 562;digital signature act 1997;akta tandatangan digital 1997
XWK | act 563 | act 563;akta 563;computer crimes act 1997;akta jenayah komputer 1997
XWK | act 378 | act 378;akta 378;stamp act 1949;akta setem 1949 | stsds;sdsas;stamp duty;duti setem
XWK | act 53 | act 53;akta 53;income tax act 1967;akta cukai pendapatan 1967 | myinvois;e-invoice;e-invois
XWK | act 599 | act 599;akta 599;consumer protection act 1999;akta perlindungan pengguna 1999 | unfair contract term
XWK | act 694 | act 694;akta 694;malaysian anti-corruption commission act 2009;akta suruhanjaya pencegahan rasuah malaysia 2009;macc act 2009;akta sprm 2009 | corruption;bribery;rasuah
XWK | act 712 | act 712;akta 712;competition act 2010;akta persaingan 2010 | anti-competitive;cartel;kartel
XWK | act 713 | act 713;akta 713;competition commission act 2010;akta suruhanjaya persaingan 2010
XWK | act 758 | act 758;akta 758;financial services act 2013;akta perkhidmatan kewangan 2013 | banking secrecy;kerahsiaan perbankan
XWK | mosti aige | mosti aige;aige;national guidelines on ai governance and ethics;garis panduan tadbir urus dan etika ai
XWK | act 777 | act 777;akta 777;act a1701;companies act 2016;akta syarikat 2016 | beneficial owner;pemunya benefisial;e-bos
XWK | act 889 | act 889;akta 889;cybercrimes act 2026;akta jenayah siber 2026;cybercrimes bill 2026;jenayah siber 2026 | mydigital id
"""


def _build_br_tables() -> tuple[
    dict[str, list[str]],
    dict[str, list[str]],
    dict[str, tuple[str, ...]],
    dict[str, tuple[str, ...]],
]:
    b2e: dict[str, list[str]] = {}
    e2b: dict[str, list[str]] = {}
    names: dict[str, tuple[str, ...]] = {}
    topics: dict[str, tuple[str, ...]] = {}
    for raw in _BR_TABLE.strip().splitlines():
        kind, key, vals = raw.split(" | ", 2)
        if kind == "XWK":
            act_names, _, act_topics = vals.partition(" | ")
            names[key] = tuple(act_names.split(";"))
            topics[key] = tuple(act_topics.split(";")) if act_topics else ()
        else:
            (b2e if kind == "B2E" else e2b)[key] = vals.split(";")
    return b2e, e2b, names, topics


BM_TO_EN_PHRASES, EN_TO_BM_PHRASES, ACT_NAMES, ACT_TOPICS = _build_br_tables()
STATUTE_CROSSWALK_ALIASES: dict[str, tuple[str, ...]] = {
    key: names + ACT_TOPICS[key] for key, names in ACT_NAMES.items()
}
_TITLE_YEAR_RE = re.compile(r" (\d{4}(?: (?:and|dan) \d{4})?)$")
_BM_MARKERS_RAW = """akta apakah bagaimana bawah berkanun boleh buruh dalam denda dengan di ganti hari hukuman jam kalau kanun ke kebocoran kena keseksaan keselamatan kewangan kontrak liabiliti luar mahkamah majikan ordinan pampasan pecah pegawai pekeliling pekerja pelanggaran pemproses pengguna penipuan penjara penyimpanan penzahiran peraturan peribadi perkara perlembagaan perlindungan persetujuan pesisir pesuruhjaya pindaan prinsip rayuan rentas rugi sahih seksyen sempadan subjek syarat tafsiran tanggungan tiada tidak tinggi undang-undang untuk wajib warta"""
_EN_MARKERS_RAW = """access act article authoritative breach cheating circular code commissioner compensation consent constitution contracts court cross-border damages days disclosure employee employer equality fine gazette hours how imprisonment integrity interpretation labour labuan liability notification officer offshore ordinance overtime penal penalty personal principle processor protection retention section security subject under user waive what with"""
_BM_MARKERS = set(_BM_MARKERS_RAW.split())
_EN_MARKERS = set(_EN_MARKERS_RAW.split())


@lru_cache(maxsize=1024)
def phrase_re(phrase: str) -> re.Pattern[str]:
    """Matches a phrase as whole words, also in the plural or with a Malay "-nya" ending.

    A title ending in a year also matches without it, or with the year before or after, since
    an Act is often cited by the year of its bill. Any other year is a different law:
    Singapore's Personal Data Protection Act 2012 is not Act 709.
    """
    if m := _TITLE_YEAR_RE.search(phrase):
        years = [m.group(1)]
        if years[0].isdigit():
            years += [str(int(years[0]) - 1), str(int(years[0]) + 1)]
        title = re.escape(phrase[: m.start()])
        body = rf"{title}(?: (?:{'|'.join(years)})|(?! \d{{4}}))"
    elif phrase.endswith("ty"):
        body = rf"{re.escape(phrase[:-1])}(?:y|ies)"
    else:
        body = rf"{re.escape(phrase)}(?:s|es|nya)?"
    return re.compile(rf"(?<![a-z0-9]){body}(?![a-z0-9])")


def mentions(lowered: str, phrase: str) -> bool:
    """Whether lower-case text contains a phrase of the lexicon as whole words."""
    stem = _TITLE_YEAR_RE.sub("", phrase)
    if stem.endswith("ty"):
        stem = stem[:-1]
    return stem in lowered and phrase_re(phrase).search(lowered) is not None


def phrase_translations(lowered: str) -> list[tuple[str, list[str]]]:
    """Phrases of the lexicon that lower-case text contains, each with its translations."""
    return [
        (phrase, translations)
        for table in (BM_TO_EN_PHRASES, EN_TO_BM_PHRASES)
        for phrase, translations in table.items()
        if mentions(lowered, phrase)
    ]


def resolve_cross_lingual_statute_aliases(query: str) -> list[str]:
    """Resolves Malaysian statute titles across Bahasa Melayu and English aliases."""
    lowered = query.lower()
    matched: list[str] = []
    seen: set[str] = set()
    for aliases in STATUTE_CROSSWALK_ALIASES.values():
        if any(mentions(lowered, alias) for alias in aliases):
            for alias in aliases:
                if alias not in seen:
                    seen.add(alias)
                    matched.append(alias)
    return matched


def detect_query_language(query: str) -> str:
    """Detects whether a Malaysian legal query is 'bm', 'en', or 'code_switched'."""
    tokens = set(re.findall(r"[a-z0-9-]+", query.lower()))
    bm_hits = len(tokens & _BM_MARKERS)
    en_hits = len(tokens & _EN_MARKERS)
    if bm_hits > 0 and en_hits > 0:
        return "code_switched"
    if bm_hits > en_hits:
        return "bm"
    return "en"


def normalize_and_expand_query(query: str) -> tuple[str, str, list[str]]:
    """
    Normalizes Malaysian BM, English, or code-switched queries and produces
    cross-lingual expansion terms so both Bahasa Melayu (Seksyen) and English (Section)
    provisions are retrieved synchronously.
    """
    clean = re.sub(r"\s+", " ", query.strip())
    lowered = clean.lower()
    detected_lang = detect_query_language(lowered)

    expanded_terms: list[str] = []
    seen: set[str] = set()

    def _add_term(term: str) -> None:
        norm = term.strip().lower()
        if norm and norm not in seen:
            seen.add(norm)
            expanded_terms.append(norm)

    # Normalize Malaysian code-switched shorthand (e.g., "Sek. 9", "Sec 12B", "s.9")
    normalized = lowered
    normalized = re.sub(
        r"\b(?:sek\.?|seksyen)\s*(\d+[a-z]?)\b",
        r"seksyen \1 section \1 sec-\1",
        normalized,
    )
    normalized = re.sub(
        r"\b(?:sec\.?|section|s\.)\s*(\d+[a-z]?)\b",
        r"section \1 seksyen \1 sec-\1",
        normalized,
    )
    normalized = re.sub(
        r"\b(?:art\.?|perkara)\s*(\d+[a-z]?)\b",
        r"article \1 perkara \1 art-\1",
        normalized,
    )

    for alias in resolve_cross_lingual_statute_aliases(lowered):
        _add_term(alias)

    for _, translations in phrase_translations(lowered):
        for t in translations:
            _add_term(t)

    # Add sub-tokens from expanded phrases
    for phrase in expanded_terms:
        for tok in re.findall(r"[a-z0-9.-]+", phrase):
            if len(tok) >= 2:
                _add_term(tok)

    if expanded_terms:
        full_normalized = f"{normalized} {' '.join(expanded_terms)}".strip()
    else:
        full_normalized = normalized

    return full_normalized, detected_lang, expanded_terms
