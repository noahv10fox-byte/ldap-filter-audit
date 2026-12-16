# Changelog

## [0.1.0] - 2026-12-16

### Added
- `ldap-filter-audit` command for filter lists (one per line) and JSON exports.
- RFC 4515 subset parser that validates filter structure and collects assertions.
- Checks for concatenated filters, malformed syntax, unescaped special characters,
  dangerous wildcards and user input marked or found as not escaped.
- Text and JSON output with `schema_version` 1.
