# ldap-filter-audit

Review LDAP filters offline. Read filter lists (one filter per line) or JSON
exports and report injection structure such as concatenated top-level filters,
malformed syntax, unescaped special characters, dangerous wildcards and user
input that is placed in a filter without escaping.

## Install

```console
$ python -m pip install -e .
$ ldap-filter-audit --version
ldap-filter-audit 0.1.0
```

Python 3.10 or newer. Uses only the standard library.

## Usage

```console
$ ldap-filter-audit [--input auto|text|json] [--format text|json] FILE ...
```

Example with the included text and JSON files:

```console
$ ldap-filter-audit examples/filters.txt examples/export.json
Findings:
  [critical] concatenated_filter line 3 (filter '(uid=admin)(|(userPassword=*))'): filter has more than one top-level component; user input may have broken out of a value
  [high] wildcard_sensitive line 5 (filter '(&(objectClass=user)(userPassword=*))'): userpassword='*' matches every entry that has a value; userpassword is a sensitive attribute
  [high] unescaped_input search.jsp:17 (filter '(&(objectClass=person)(cn=*)(uid=*))'): the record marks the user input as not escaped
  [medium] leading_wildcard line 4 (filter '(|(cn=*admin)(mail=*@corp.example))'): value '*admin' for cn starts with '*'; the directory must scan and match broadly
  [medium] leading_wildcard line 4 (filter '(|(cn=*admin)(mail=*@corp.example))'): value '*@corp.example' for mail starts with '*'; the directory must scan and match broadly
  [medium] malformed_filter line 7 (filter '(uid=bob'): filter has unbalanced parentheses
  [medium] malformed_filter login.php:42 (filter '(uid=alice'): filter has unbalanced parentheses
  [medium] wildcard_all search.jsp:17 (filter '(&(objectClass=person)(cn=*)(uid=*))'): cn='*' matches every entry that has any value for cn
  [medium] wildcard_all search.jsp:17 (filter '(&(objectClass=person)(cn=*)(uid=*))'): uid='*' matches every entry that has any value for uid
  [medium] leading_wildcard api/users.py:120 (filter '(sAMAccountName=*admin*)'): value '*admin*' for samaccountname starts with '*'; the directory must scan and match broadly

Summary: 1 critical, 2 high, 7 medium, 0 low - 10 finding(s)
```

The command exits with 1 because it found critical or high findings. Input
with no findings prints `No findings.` and exits 0. Findings are sorted by
severity; within one severity the input order is kept.

`--format json` prints a document with `schema_version` 1, the `findings` list
and a `summary`. One finding object looks like this:

```json
{
  "code": "concatenated_filter",
  "severity": "critical",
  "label": "line 3",
  "filter": "(uid=admin)(|(userPassword=*))",
  "message": "filter has more than one top-level component; user input may have broken out of a value"
}
```

For the example files the summary is
`{"critical": 1, "high": 2, "medium": 7, "low": 0, "total": 10}`.

## Input formats

### Text (one filter per line)

Blank lines and lines that start with `#` are skipped. The label of each record
is `line N`, where N is the line number in the file. Filters must be on one
line.

```text
# exported filters
(&(objectClass=person)(uid=alice))
(uid=admin)(|(userPassword=*))
```

### JSON

One of these shapes:

- A list of strings or objects: `["(uid=alice)", {"filter": "(uid=*)"}]`.
- An object with a `filters` list: `{"filters": [...]}`.
- One filter object: `{"filter": "(uid=*)"}`.

An object has these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `filter` | string | The LDAP filter text. Required and not empty. |
| `source` or `name` | string | Label shown in findings, for example `login.php:42`. The default is `filter N`. |
| `input` | string | The raw user input that the application placed in the filter. |
| `escaped` | boolean | Set to false when the application marks the input as not escaped. |

File format detection uses the `.json` extension and then the content: text
that starts with `[` or `{` is JSON, other text is a filter list. Use
`--input` for other names.

## Checks

The filter is validated against a subset of the RFC 4515 filter syntax:
`(&...)`, `(|...)`, `(!...)`, equality, `~=`, `>=`, `<=` and extensible
matching `attr:dn:oid:=value`. Values must be hex-escaped as `\XX`.

| Code | Severity | Condition |
| --- | --- | --- |
| `concatenated_filter` | critical | A complete filter is followed by another top-level filter, for example `(uid=admin)(\|(userPassword=*))`. |
| `malformed_filter` | medium | Parentheses are unbalanced, or data follows the first component that is not a filter. |
| `syntax_error` | medium | The filter does not parse: missing `(`, missing attribute, missing operator, empty `&`/`\|` list or similar. |
| `unescaped_special` | high | An assertion value contains an unescaped `(`, a backslash that is not followed by two hex digits, or the filter contains a raw control character. |
| `wildcard_sensitive` | high | An equality value is exactly `*` for `userPassword`, `unicodePwd`, `password` or `secret`. |
| `wildcard_all` | medium | An equality value is exactly `*` for another attribute. |
| `leading_wildcard` | medium | An equality value starts with `*`, for example `*admin` or `*admin*`. |
| `embedded_wildcard` | low | An equality value has a `*` inside it, for example `adm*in` or `adm*in*`. |
| `unescaped_input` | critical | The raw `input` contains `*`, `(`, `)` or `\` and appears literally in the filter. |
| `unescaped_input` | high | The record sets `escaped` to false and the raw special input was not found in the filter. |

A value that ends with a single `*`, such as `admin*`, is treated as a normal
prefix search and is not reported. Wildcard checks apply to equality filters
only; `~=`, `>=`, `<=` and `:=` values are not checked for wildcards. When a
filter is concatenated or malformed, the parser still looks for unescaped
special characters, but syntax and wildcard checks are skipped.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, invalid JSON, invalid record, unknown format or bad arguments. |

## Limits

- The tool reads filter text from files or exports. It does not connect to an
  LDAP server, run filters, or read application source code. To audit filters
  used by an application, export them (with `source`, `input` and `escaped`
  where known) first.
- The parser covers a subset of RFC 4515. Rare forms, matching-rule options and
  malformed vendor extensions are reported as `syntax_error` rather than
  interpreted.
- Injection detection is static. A filter with concatenated components or an
  unescaped special character is reported as risky, but the tool does not
  prove that an attacker controls the value. The `input` and `escaped` fields
  are evidence supplied by the export, not verified against the application.
- Only `(` is detected as an unescaped opening parenthesis inside a value. A
  stray `)` is reported as `malformed_filter`, not as an injection.
- Wildcard rules are heuristics. A prefix search with a trailing `*` is never
  reported, and an exact `*` on `objectClass` is reported as `wildcard_all`.
- Filters must be on one line in text files; JSON strings can contain any
  valid JSON text.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=ldap_filter_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12 on branches and on `v*`
tags. The `Release` workflow checks the tag against `pyproject.toml`, builds
the wheel and sdist, and creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
