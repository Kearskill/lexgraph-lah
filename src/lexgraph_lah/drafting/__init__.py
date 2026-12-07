"""Zero-token deterministic bilingual OOXML legal drafting package."""

from lexgraph_lah.drafting.omnibus_addendum import (
    compile_deal_room_lexpack,
    compile_omnibus_addendum,
)
from lexgraph_lah.drafting.ooxml_builder import (
    REQUIRED_OOXML_PARTS,
    OOXMLDocumentBuilder,
    validate_ooxml_package,
    xml_safe,
)
from lexgraph_lah.drafting.ooxml_verifier import (
    accept_ooxml_revisions,
    extract_docx_cross_ref_issues,
    verify_counter_docx_roundtrip,
    verify_omnibus_addendum_roundtrip,
    verify_rpr_preservation,
)
from lexgraph_lah.drafting.regulatory_dossier import build_regulatory_dossier_docx
from lexgraph_lah.drafting.signoff_memo import compile_signoff_memo

__all__ = [
    "REQUIRED_OOXML_PARTS",
    "OOXMLDocumentBuilder",
    "accept_ooxml_revisions",
    "build_regulatory_dossier_docx",
    "compile_deal_room_lexpack",
    "compile_omnibus_addendum",
    "compile_signoff_memo",
    "extract_docx_cross_ref_issues",
    "validate_ooxml_package",
    "verify_counter_docx_roundtrip",
    "verify_omnibus_addendum_roundtrip",
    "verify_rpr_preservation",
    "xml_safe",
]
