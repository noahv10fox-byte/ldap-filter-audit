"""Tests for ldap-filter-audit checks, parsers and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ldap_filter_audit import __version__
from ldap_filter_audit.cli import main
from ldap_filter_audit.core import (
    AuditError,
    FilterRecord,
    audit_file,
    audit_filter,
    audit_records,
    audit_text,
    build_record,
    detect_format,
    parse_filters_json,
    parse_filters_text,
)


def codes(findings: list) -> list[str]:
    return [finding.code for finding in findings]


def record(
    text: str,
    input: str | None = None,
    escaped: bool | None = None,
    label: str = "f",
) -> FilterRecord:
    return FilterRecord(label=label, text=text, input=input, escaped=escaped)


def test_concatenated_filter_is_critical() -> None:
    text = "(uid=admin)(|(userPassword=*))"
    findings = audit_filter(record(text, label="login.php:42"))
    assert [(f.code, f.severity) for f in findings] == [("concatenated_filter", "critical")]
    finding = findings[0]
    assert finding.label == "login.php:42"
    assert finding.filter_text == text
    assert "more than one top-level component" in finding.message
    assert finding.to_dict() == {
        "code": "concatenated_filter",
        "severity": "critical",
        "label": "login.php:42",
        "filter": text,
        "message": finding.message,
    }


@pytest.mark.parametrize(
    "text",
    [
        "(uid=bob",
        "(&(uid=a)(cn=b)",
        "(uid=*))",
        "(uid=a)))",
        "(uid=a) trailing",
        "(uid=a))(",
    ],
)
def test_malformed_filters(text: str) -> None:
    findings = audit_filter(record(text))
    assert [(f.code, f.severity) for f in findings] == [("malformed_filter", "medium")]


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("uid=alice", "filter must start with '('"),
        ("()", "no valid operator"),
        ("(=alice)", "no attribute"),
        ("(&)", "empty filter list"),
        ("(|)", "empty filter list"),
        ("(!)", "'!' must be followed by a filter"),
        ("(!(uid=a)(cn=b))", "expected ')'"),
        ("(uid alice=bob)", "invalid attribute description"),
    ],
)
def test_syntax_errors(text: str, match: str) -> None:
    findings = audit_filter(record(text))
    assert [(f.code, f.severity) for f in findings] == [("syntax_error", "medium")]
    assert match in findings[0].message


def test_unescaped_special_characters() -> None:
    bad_backslash = audit_filter(record("(cn=foo\\zbar)"))
    assert [(f.code, f.severity) for f in bad_backslash] == [("unescaped_special", "high")]
    assert bad_backslash[0].message == (
        "backslash not followed by two hex digits; special characters must be hex-escaped as \\XX"
    )
    control = audit_filter(record("(cn=foo\x00bar)"))
    assert [(f.code, f.severity) for f in control] == [("unescaped_special", "high")]
    assert control[0].message == (
        "raw control character; special characters must be hex-escaped as \\XX"
    )
    nested = audit_filter(record("(cn=foo(bar)"))
    assert [(f.code, f.severity) for f in nested] == [
        ("malformed_filter", "medium"),
        ("unescaped_special", "high"),
    ]
    assert nested[1].message == (
        "unescaped '(' in an assertion value; special characters must be hex-escaped as \\XX"
    )
    combined = audit_filter(record("(cn=foo(bar\\zbaz)"))
    assert codes(combined) == ["malformed_filter", "unescaped_special"]
    assert combined[1].message == (
        "unescaped '(' in an assertion value; backslash not followed by two hex digits; "
        "special characters must be hex-escaped as \\XX"
    )
    assert audit_filter(record("(uid=carol\\29)")) == []
    assert audit_filter(record("(cn=smith\\5cadmin)")) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("(uid=*)", [("wildcard_all", "medium")]),
        ("(userPassword=*)", [("wildcard_sensitive", "high")]),
        ("(cn=*admin)", [("leading_wildcard", "medium")]),
        ("(cn=*admin*)", [("leading_wildcard", "medium")]),
        ("(cn=adm*in)", [("embedded_wildcard", "low")]),
        ("(cn=adm*in*)", [("embedded_wildcard", "low")]),
        ("(cn=admin*)", []),
        ("(cn=admin)", []),
        ("(cn~=admin*)", []),
        ("(userPassword:1.2.840.113556.1.4.1941:=*)", []),
        ("(&(objectClass=person)(uid=alice))", []),
    ],
)
def test_wildcard_rules(text: str, expected: list[tuple[str, str]]) -> None:
    findings = audit_filter(record(text))
    assert [(f.code, f.severity) for f in findings] == expected


def test_wildcard_messages_and_compounds() -> None:
    findings = audit_filter(record("(|(cn=*admin)(mail=*@corp.example))"))
    assert [(f.code, f.severity) for f in findings] == [
        ("leading_wildcard", "medium"),
        ("leading_wildcard", "medium"),
    ]
    assert findings[0].message == (
        "value '*admin' for cn starts with '*'; the directory must scan and match broadly"
    )
    assert findings[1].message == (
        "value '*@corp.example' for mail starts with '*'; the directory must scan and match broadly"
    )
    sensitive = audit_filter(record("(&(objectClass=user)(userPassword=*))"))
    assert [(f.code, f.severity) for f in sensitive] == [("wildcard_sensitive", "high")]
    assert sensitive[0].message == (
        "userpassword='*' matches every entry that has a value; "
        "userpassword is a sensitive attribute"
    )
    all_entries = audit_filter(record("(objectClass=*)"))
    assert [(f.code, f.severity) for f in all_entries] == [("wildcard_all", "medium")]
    assert all_entries[0].message == (
        "objectclass='*' matches every entry that has any value for objectclass"
    )
    embedded = audit_filter(record("(cn=adm*in)"))
    assert embedded[0].message == (
        "value 'adm*in' for cn contains an embedded '*'; the directory must scan and match broadly"
    )


def test_unescaped_input_checks() -> None:
    injected = audit_filter(
        record("(uid=alice)(|(userPassword=*))", input="alice)(|(userPassword=*)")
    )
    assert [(f.code, f.severity) for f in injected] == [
        ("concatenated_filter", "critical"),
        ("unescaped_input", "critical"),
    ]
    assert injected[1].message == (
        "user input 'alice)(|(userPassword=*)' appears in the filter without escaping"
    )
    flagged = audit_filter(
        record("(&(objectClass=person)(cn=*)(uid=*))", input="alice", escaped=False)
    )
    assert [(f.code, f.severity) for f in flagged] == [
        ("wildcard_all", "medium"),
        ("wildcard_all", "medium"),
        ("unescaped_input", "high"),
    ]
    assert flagged[2].message == "the record marks the user input as not escaped"
    assert audit_filter(record("(cn=smith\\5cadmin)", input="smith\\admin", escaped=True)) == []
    assert audit_filter(record("(uid=alice)", input="alice")) == []
    mismatch = audit_filter(record("(uid=other)", input="alice", escaped=False))
    assert [(f.code, f.severity) for f in mismatch] == [("unescaped_input", "high")]


def test_parse_filters_text_and_detect_format() -> None:
    text = "# comment\n\n(&(uid=alice)(cn=bob))\n  (uid=*)  \n"
    records = parse_filters_text(text)
    assert [(r.label, r.text) for r in records] == [
        ("line 3", "(&(uid=alice)(cn=bob))"),
        ("line 4", "(uid=*)"),
    ]
    assert parse_filters_text("# only comment\n \n") == []
    assert detect_format("filters.json", "") == "json"
    assert detect_format("filters.txt", "(uid=a)") == "text"
    assert detect_format("export.dat", '[{"filter": "(uid=*)"}]') == "json"
    assert detect_format("export.dat", '{"filters": []}') == "json"
    assert detect_format("export.dat", "(&(uid=a)(cn=b))\n") == "text"
    with pytest.raises(AuditError, match="cannot detect format of empty file"):
        detect_format("export.dat", "  \n")


def test_build_record_shapes() -> None:
    plain = build_record(" (uid=alice) ", "x.json", 2)
    assert plain == FilterRecord(label="filter 2", text="(uid=alice)")
    named = build_record(
        {"name": "search", "filter": " (uid=*) ", "input": "alice", "escaped": "true", "extra": 1},
        "x.json",
        3,
    )
    assert named == FilterRecord(label="search", text="(uid=*)", input="alice", escaped=True)
    sourced = build_record(
        {"source": " app.py:10 ", "name": "ignored", "filter": "(cn=a)"}, "x.json", 4
    )
    assert sourced.label == "app.py:10"
    blank_named = build_record({"name": "  ", "filter": "(cn=a)", "input": ""}, "x.json", 5)
    assert blank_named == FilterRecord(label="filter 5", text="(cn=a)", input=None, escaped=None)


@pytest.mark.parametrize(
    ("item", "match"),
    [
        ("", "filter 1 is empty"),
        ("   ", "filter 1 is empty"),
        (5, "filter 1 must be a string or an object"),
        ({}, "missing or empty 'filter' string"),
        ({"filter": ""}, "missing or empty 'filter' string"),
        ({"filter": 5}, "missing or empty 'filter' string"),
        ({"filter": "(cn=a)", "source": 5}, "invalid source value"),
        ({"filter": "(cn=a)", "name": ["x"]}, "invalid name value"),
        ({"filter": "(cn=a)", "input": 5}, "invalid input value"),
        ({"filter": "(cn=a)", "escaped": "maybe"}, "invalid escaped value"),
    ],
)
def test_build_record_errors(item: object, match: str) -> None:
    with pytest.raises(AuditError, match=match):
        build_record(item, "x.json", 1)


def test_parse_filters_json_shapes() -> None:
    items: list[object] = ["(uid=alice)", {"source": "a:1", "filter": "(uid=*)"}]
    for payload in ({"filters": items}, items):
        records = parse_filters_json(json.dumps(payload), "x.json")
        assert [(r.label, r.text) for r in records] == [
            ("filter 1", "(uid=alice)"),
            ("a:1", "(uid=*)"),
        ]
    single = parse_filters_json('{"filter": "(cn=a)"}', "one.json")
    assert single == [FilterRecord(label="filter 1", text="(cn=a)")]
    assert parse_filters_json('{"filters": []}', "x.json") == []


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("{broken", "invalid JSON"),
        ('"text"', "cannot find LDAP filters"),
        ("42", "cannot find LDAP filters"),
        ('{"filters": {}}', "'filters' must be a list"),
        ('{"filters": [5]}', "filter 1 must be a string or an object"),
        ('[{"filter": "(cn=a)"}, {"name": "x"}]', "filter 2: missing or empty 'filter' string"),
    ],
)
def test_parse_filters_json_errors(text: str, match: str) -> None:
    with pytest.raises(AuditError, match=match):
        parse_filters_json(text, "x.json")


def test_audit_records_and_text(tmp_path: Path) -> None:
    findings = audit_records(
        [record("(uid=*)", label="a"), record("(uid=a", label="b"), record("(uid=*))(")]
    )
    assert [(f.label, f.code) for f in findings] == [
        ("a", "wildcard_all"),
        ("b", "malformed_filter"),
        ("f", "malformed_filter"),
    ]
    text = "(uid=alice)(|(userPassword=*))"
    text_findings = audit_text(text, "text", "x.txt")
    assert codes(text_findings) == ["concatenated_filter"]
    assert text_findings[0].label == "line 1"
    with pytest.raises(AuditError, match="unknown input format"):
        audit_text(text, "xml", "x.xml")


def test_audit_file_overrides_and_errors(tmp_path: Path) -> None:
    dummy = tmp_path / "dummy.json"
    dummy.write_text('["(uid=*)"]', encoding="utf-8")
    with pytest.raises(AuditError, match="unknown input format"):
        audit_file(str(dummy), "xml")
    notes = tmp_path / "filters.txt"
    notes.write_text("(uid=*)\n", encoding="utf-8")
    assert codes(audit_file(str(notes))) == ["wildcard_all"]
    assert codes(audit_file(str(notes), "text")) == ["wildcard_all"]
    filters = tmp_path / "export.json"
    filters.write_text('["(uid=*)"]', encoding="utf-8")
    assert codes(audit_file(str(filters))) == ["wildcard_all"]
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing.txt"))
    binary = tmp_path / "binary.txt"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    table = tmp_path / "filters.txt"
    table.write_text(
        "# exported filters\n"
        "(&(objectClass=person)(uid=alice))\n"
        "(uid=admin)(|(userPassword=*))\n"
        "(&(objectClass=user)(userPassword=*))\n",
        encoding="utf-8",
    )
    export = tmp_path / "export.json"
    export.write_text(
        json.dumps(
            {
                "filters": [
                    {"source": "login.php:42", "filter": "(cn=*admin)"},
                    {
                        "source": "search.jsp:17",
                        "filter": "(uid=bob",
                        "input": "bob'",
                        "escaped": False,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    assert main([str(table), str(export)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("Findings:\n")
    assert (
        "  [critical] concatenated_filter line 3 (filter '(uid=admin)(|(userPassword=*))'): "
        "filter has more than one top-level component; user input may have broken out of a value"
        in out
    )
    assert (
        "  [high] wildcard_sensitive line 4 (filter '(&(objectClass=user)(userPassword=*))'): "
        "userpassword='*' matches every entry that has a value; "
        "userpassword is a sensitive attribute" in out
    )
    assert (
        "  [high] unescaped_input search.jsp:17 (filter '(uid=bob'): "
        "the record marks the user input as not escaped" in out
    )
    assert (
        "  [medium] leading_wildcard login.php:42 (filter '(cn=*admin)'): "
        "value '*admin' for cn starts with '*'; the directory must scan and match broadly" in out
    )
    assert (
        "  [medium] malformed_filter search.jsp:17 (filter '(uid=bob'): "
        "filter has unbalanced parentheses" in out
    )
    assert "Summary: 1 critical, 2 high, 2 medium, 0 low - 5 finding(s)" in out
    assert "uid=alice" not in out

    assert main([str(export), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"] == [
        {
            "code": "unescaped_input",
            "severity": "high",
            "label": "search.jsp:17",
            "filter": "(uid=bob",
            "message": "the record marks the user input as not escaped",
        },
        {
            "code": "leading_wildcard",
            "severity": "medium",
            "label": "login.php:42",
            "filter": "(cn=*admin)",
            "message": "value '*admin' for cn starts with '*'; "
            "the directory must scan and match broadly",
        },
        {
            "code": "malformed_filter",
            "severity": "medium",
            "label": "search.jsp:17",
            "filter": "(uid=bob",
            "message": "filter has unbalanced parentheses",
        },
    ]
    assert payload["summary"] == {"critical": 0, "high": 1, "medium": 2, "low": 0, "total": 3}


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "clean.txt"
    clean.write_text("(&(objectClass=person)(uid=alice))\n(uid=carol\\29)\n", encoding="utf-8")
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing\n", encoding="utf-8")
    assert main([str(empty)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    assert main([str(bad)]) == 2
    err = capsys.readouterr().err
    assert "ldap-filter-audit: error:" in err
    assert "invalid JSON" in err
    assert main([str(tmp_path / "missing.txt")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_input_override_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    table = tmp_path / "export.dat"
    table.write_text("(uid=*)\n", encoding="utf-8")
    assert main([str(table), "--input", "text"]) == 0
    out = capsys.readouterr().out
    assert (
        "  [medium] wildcard_all line 1 (filter '(uid=*)'): "
        "uid='*' matches every entry that has any value for uid" in out
    )
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "ldap-filter-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "ldap_filter_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "ldap-filter-audit 0.1.0" in completed.stdout
