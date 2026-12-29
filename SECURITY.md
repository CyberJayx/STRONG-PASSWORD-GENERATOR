# Security Policy

Maintained by Cyberjay. This is a small defensive/educational tool.

## Reporting a vulnerability
Please open a GitHub issue describing the problem **without** including
real credentials, personal data, or live malicious URLs. For anything
sensitive, use GitHub's private vulnerability reporting on this repo if
enabled. Expect a best-effort response; there is no bug-bounty programme
for this repository.

## Scope notes
- Do not use this tool against systems or people without authorization.
- Reports about misuse of the tool by third parties are out of scope.
- `--check` reads the password from stdin by default. Passing it as a
  command-line value puts it in shell history and process listings; the
  CLI warns when you do. Checked passwords are never stored or sent.
- The built-in blocklist is a small common-password set, not a breach
  corpus. A clean check is guidance, not a guarantee.
