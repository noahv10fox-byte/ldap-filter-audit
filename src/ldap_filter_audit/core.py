"""Audit LDAP filters from text lists and JSON exports offline."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
ATTR_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.;:")
SENSITIVE_ATTRIBUTES = frozenset({"userpassword", "unicodepwd", "password", "secret"})
INPUT_SPECIALS = frozenset("*()\\\x00")
TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
FALSE_WORDS = frozenset({"0", "false", "no", "off"})


class AuditError(ValueError):
    """The input cannot be read or parsed as a supported file."""


@dataclass(frozen=True)
class FilterRecord:
    label: str
    text: str
    input: str | None = None
    escaped: bool | None = None


@dataclass(frozen=True)
class Assertion:
    attribute: str
    operator: str
    raw_value: str


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    label: str
    filter_text: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "label": self.label,
            "filter": self.filter_text,
            "message": self.message,
        }


@dataclass
class _ParseResult:
    assertions: list[Assertion] = field(default_factory=list)
    bad_backslashes: int = 0
    unescaped_opens: int = 0
    error: str | None = None


class _Parser:
    """Small recursive-descent parser for the RFC 4515 filter syntax subset."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.result = _ParseResult()

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def parse(self) -> _ParseResult:
        if not self.text.startswith("("):
            self.result.error = "filter must start with '('"
            return self.result
        if not self._parse_filter():
            return self.result
        if self.pos != len(self.text):
            rest = self.text[self.pos : self.pos + 20]
            self.result.error = f"unexpected data after filter: {rest!r}"
        return self.result

    def _parse_filter(self) -> bool:
        if self.peek() != "(":
            self.result.error = "expected '('"
            return False
        self.pos += 1
        char = self.peek()
        if char in ("&", "|"):
            self.pos += 1
            count = 0
            while self.peek() == "(":
                if not self._parse_filter():
                    return False
                count += 1
            if count == 0:
                self.result.error = f"empty filter list after {char!r}"
                return False
        elif char == "!":
            self.pos += 1
            if self.peek() != "(":
                self.result.error = "'!' must be followed by a filter"
                return False
            if not self._parse_filter():
                return False
        elif not self._parse_item():
            return False
        if self.peek() != ")":
            self.result.error = "expected ')'"
            return False
        self.pos += 1
        return True

    def _parse_item(self) -> bool:
        start = self.pos
        index = self.pos
        operator: str | None = None
        while index < len(self.text):
            if self.text.startswith((":=", ">=", "<=", "~="), index):
                operator = self.text[index : index + 2]
                break
            if self.text[index] == "=":
                operator = "="
                break
            if self.text[index] in "()":
                break
            index += 1
        if operator is None:
            self.result.error = "filter item has no valid operator"
            return False
        attribute = self.text[start:index]
        if not attribute and operator != ":=":
            self.result.error = "filter item has no attribute"
            return False
        if any(char not in ATTR_CHARS for char in attribute):
            self.result.error = f"invalid attribute description {attribute!r}"
            return False
        self.pos = index + len(operator)
        value_start = self.pos
        while self.pos < len(self.text) and self.text[self.pos] != ")":
            char = self.text[self.pos]
            if char == "\\":
                pair = self.text[self.pos + 1 : self.pos + 3]
                if len(pair) == 2 and all(digit in HEX_DIGITS for digit in pair):
                    self.pos += 3
                    continue
                self.result.bad_backslashes += 1
                self.pos += 1
                continue
            if char == "(":
                self.result.unescaped_opens += 1
            self.pos += 1
        self.result.assertions.append(
            Assertion(
                attribute=attribute, operator=operator, raw_value=self.text[value_start : self.pos]
            )
        )
        return True


def _finding(record: FilterRecord, code: str, severity: str, message: str) -> Finding:
    return Finding(code, severity, record.label, record.text, message)


def _structural_finding(record: FilterRecord) -> Finding | None:
    depth = 0
    for index, char in enumerate(record.text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return _finding(
                    record,
                    "malformed_filter",
                    "medium",
                    "filter has an unmatched ')'",
                )
            if depth == 0 and index != len(record.text) - 1:
                rest = record.text[index + 1 :].strip()
                if not rest:
                    return None
                if rest.startswith("("):
                    return _finding(
                        record,
                        "concatenated_filter",
                        "critical",
                        "filter has more than one top-level component; user input may have "
                        "broken out of a value",
                    )
                return _finding(
                    record,
                    "malformed_filter",
                    "medium",
                    "filter has unexpected data after the first component",
                )
    if depth != 0:
        return _finding(
            record,
            "malformed_filter",
            "medium",
            "filter has unbalanced parentheses",
        )
    return None


def _wildcard_findings(record: FilterRecord, assertions: Sequence[Assertion]) -> list[Finding]:
    findings: list[Finding] = []
    for assertion in assertions:
        if assertion.operator != "=":
            continue
        attribute = assertion.attribute.lower().split(";")[0]
        value = assertion.raw_value
        if value == "*":
            if attribute in SENSITIVE_ATTRIBUTES:
                findings.append(
                    _finding(
                        record,
                        "wildcard_sensitive",
                        "high",
                        f"{attribute}='*' matches every entry that has a value; "
                        f"{attribute} is a sensitive attribute",
                    )
                )
            else:
                findings.append(
                    _finding(
                        record,
                        "wildcard_all",
                        "medium",
                        f"{attribute}='*' matches every entry that has any value for {attribute}",
                    )
                )
        elif value.startswith("*"):
            findings.append(
                _finding(
                    record,
                    "leading_wildcard",
                    "medium",
                    f"value {value!r} for {attribute} starts with '*'; "
                    "the directory must scan and match broadly",
                )
            )
        elif "*" in value and not (value.endswith("*") and value.count("*") == 1):
            findings.append(
                _finding(
                    record,
                    "embedded_wildcard",
                    "low",
                    f"value {value!r} for {attribute} contains an embedded '*'; "
                    "the directory must scan and match broadly",
                )
            )
    return findings


def _escape_finding(record: FilterRecord, result: _ParseResult) -> Finding | None:
    reasons: list[str] = []
    if result.unescaped_opens:
        reasons.append("unescaped '(' in an assertion value")
    if result.bad_backslashes:
        reasons.append("backslash not followed by two hex digits")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in record.text):
        reasons.append("raw control character")
    if not reasons:
        return None
    return _finding(
        record,
        "unescaped_special",
        "high",
        "; ".join(reasons) + "; special characters must be hex-escaped as \\XX",
    )


def _input_findings(record: FilterRecord) -> list[Finding]:
    if record.input is None:
        return []
    has_specials = any(char in INPUT_SPECIALS for char in record.input)
    if has_specials and record.input in record.text:
        return [
            _finding(
                record,
                "unescaped_input",
                "critical",
                f"user input {record.input!r} appears in the filter without escaping",
            )
        ]
    if record.escaped is False:
        return [
            _finding(
                record,
                "unescaped_input",
                "high",
                "the record marks the user input as not escaped",
            )
        ]
    return []


def audit_filter(record: FilterRecord) -> list[Finding]:
    """Run every static check on one filter record."""
    findings: list[Finding] = []
    structural = _structural_finding(record)
    if structural is not None:
        findings.append(structural)
    result = _Parser(record.text).parse()
    if structural is None:
        if result.error is not None:
            findings.append(_finding(record, "syntax_error", "medium", result.error))
        else:
            findings.extend(_wildcard_findings(record, result.assertions))
    escape_issue = _escape_finding(record, result)
    if escape_issue is not None:
        findings.append(escape_issue)
    findings.extend(_input_findings(record))
    return findings


def audit_records(records: Sequence[FilterRecord]) -> list[Finding]:
    findings: list[Finding] = []
    for record in records:
        findings.extend(audit_filter(record))
    return findings


def _optional_bool(value: object, field: str, context: str) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        word = value.strip().lower()
        if not word:
            return None
        if word in TRUE_WORDS:
            return True
        if word in FALSE_WORDS:
            return False
    raise AuditError(f"{context}: invalid {field} value {value!r}")


def build_record(item: object, source: str, index: int) -> FilterRecord:
    """Build a record from a JSON string or object."""
    if isinstance(item, str):
        text = item.strip()
        if not text:
            raise AuditError(f"{source}: filter {index} is empty")
        return FilterRecord(label=f"filter {index}", text=text)
    if not isinstance(item, Mapping):
        raise AuditError(f"{source}: filter {index} must be a string or an object")
    context = f"{source}: filter {index}"
    raw_filter = item.get("filter")
    if not isinstance(raw_filter, str) or not raw_filter.strip():
        raise AuditError(f"{context}: missing or empty 'filter' string")
    label = f"filter {index}"
    for key in ("source", "name"):
        candidate = item.get(key)
        if candidate is None:
            continue
        if not isinstance(candidate, str):
            raise AuditError(f"{context}: invalid {key} value {candidate!r}")
        if candidate.strip():
            label = candidate.strip()
            break
    raw_input = item.get("input")
    if raw_input is not None and not isinstance(raw_input, str):
        raise AuditError(f"{context}: invalid input value {raw_input!r}")
    escaped = _optional_bool(item.get("escaped"), "escaped", context)
    return FilterRecord(
        label=label,
        text=raw_filter.strip(),
        input=raw_input if raw_input else None,
        escaped=escaped,
    )


def parse_filters_text(text: str) -> list[FilterRecord]:
    """Parse one filter per line. Blank lines and lines starting with '#' are skipped."""
    records: list[FilterRecord] = []
    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        records.append(FilterRecord(label=f"line {line_number}", text=line))
    return records


def parse_filters_json(text: str, source: str) -> list[FilterRecord]:
    """Parse a list of filters, an object with a filters list or a single filter object."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"{source}: invalid JSON: {exc.msg}") from exc
    if isinstance(data, list):
        items: list[object] = data
    elif isinstance(data, Mapping) and "filters" in data:
        raw_items = data["filters"]
        if not isinstance(raw_items, list):
            raise AuditError(f"{source}: 'filters' must be a list")
        items = raw_items
    elif isinstance(data, Mapping):
        items = [data]
    else:
        raise AuditError(f"{source}: cannot find LDAP filters")
    return [build_record(item, source, number) for number, item in enumerate(items, start=1)]


def detect_format(source: str, text: str) -> str:
    """Detect json or text from the file extension and then from the content."""
    suffix = Path(source).suffix.lower()
    if suffix == ".json":
        return "json"
    stripped = text.strip()
    if not stripped:
        raise AuditError(f"{source}: cannot detect format of empty file")
    if stripped.startswith(("[", "{")):
        return "json"
    return "text"


def audit_text(text: str, fmt: str, source: str = "<input>") -> list[Finding]:
    """Parse filters in the given format and audit them."""
    if fmt == "text":
        records = parse_filters_text(text)
    elif fmt == "json":
        records = parse_filters_json(text, source)
    else:
        raise AuditError(f"{source}: unknown input format {fmt!r}")
    return audit_records(records)


def audit_file(path: str, fmt: str = "auto") -> list[Finding]:
    """Read a file, detect its format when needed and audit its filters."""
    name = Path(path).name
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    selected = detect_format(name, text) if fmt == "auto" else fmt
    return audit_text(text, selected, name)
