"""JUnit XML Reporter for CI/CD Contract-as-Code Compliance Gates (`--format junit`)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date

from lxml import etree

from lexgraph_lah.cli.sarif import CLIAuditFinding


def build_junit_xml(
    findings: Sequence[CLIAuditFinding],
    *,
    suite_name: str = "lexgraph-lah-contract-gate",
    file_count: int = 0,
    as_of_date: date | None = None,
) -> str:
    """Renders structured `CLIAuditFinding` objects into standard JUnit XML."""
    testsuites = etree.Element("testsuites")
    skipped_cnt = sum(1 for f in findings if f.is_voluntary_guideline)
    failure_cnt = len(findings) - skipped_cnt
    total_tests = max(1, len(findings))

    ts = etree.SubElement(testsuites, "testsuite")
    ts.set("name", suite_name)
    ts.set("tests", str(total_tests))
    ts.set("failures", str(failure_cnt))
    ts.set("errors", "0")
    ts.set("skipped", str(skipped_cnt))
    if as_of_date is not None:
        ts.set("timestamp", f"{as_of_date.isoformat()}T00:00:00Z")

    props = etree.SubElement(ts, "properties")
    for pname, pval in (
        ("files_scanned", str(file_count)),
        ("llm_tokens_used", "0"),
        ("cost_usd", "0.0"),
    ):
        prop = etree.SubElement(props, "property")
        prop.set("name", pname)
        prop.set("value", pval)

    if not findings:
        tc = etree.SubElement(ts, "testcase")
        tc.set("classname", "lexgraph-lah.contract-gate")
        tc.set("name", "all-scanned-instruments-compliant")
    else:
        for f in findings:
            tc = etree.SubElement(ts, "testcase")
            tc.set("classname", f.artifact_uri)
            tc.set("name", f"{f.rule_id} [{f.clause_id}]")
            if f.is_voluntary_guideline:
                sk = etree.SubElement(tc, "skipped")
                sk.set("message", f"{f.category}: {f.message}")
            else:
                fail = etree.SubElement(tc, "failure")
                fail.set("type", f.severity.value)
                fail.set("message", f"{f.category} ({f.clause_id}): {f.message}")
                fail.text = (
                    f"Rule: {f.rule_id}\n"
                    f"File: {f.artifact_uri}:{max(1, f.start_line)}\n"
                    f"Modality: {f.deontic_modality}\n"
                    f"Statutes: {', '.join(f.statutory_node_ids)}\n"
                    f"Safe-Harbor Redline: {f.recommended_redline}\n"
                )

    xml_bytes = etree.tostring(
        testsuites,
        encoding="utf-8",
        xml_declaration=True,
        pretty_print=True,
    )
    return xml_bytes.decode("utf-8")
