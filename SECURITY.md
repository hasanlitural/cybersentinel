# Security policy

Siftwarden is under development. Please include the exact commit or beta
version in reports. There is no published long-term support or backport
schedule. Use the latest reviewed revision in an isolated environment with
authorized data.

## Reporting a vulnerability

GitHub reported private vulnerability reporting enabled on December 21,
2026. Keep technical details out of public issues and pull requests.

1. Sign in to GitHub and [report a vulnerability privately](https://github.com/hasanlitural/cybersentinel/security/advisories/new).
   Check the repository name and owner before entering details.
2. If the form is unavailable, check the [security page](https://github.com/hasanlitural/cybersentinel/security).
   Ask the owner for a verified private channel if necessary. A public
   request should contain only that administrative question.
3. Include the affected version, OS, Python or installer version, affected
   workflow, expected and actual result, impact and a minimal **synthetic**
   reproducer. Mention whether a workaround exists. Omit secrets,
   production logs, private addresses, real case files and screenshots of
   sensitive material.

Do not test on third-party infrastructure or share live evidence with the
project. If you suspect unauthorized access to real data, stop processing,
preserve the original evidence securely and contact your incident response
team.

Maintainers should reproduce privately in an isolated workspace, assess
which versions and artifacts are affected, prepare a regression test and
review the fix before coordinating disclosure and any advisory with the
reporter. No response deadline or private inbox is guaranteed here.

Read the [threat model and review](docs/security.md) before using local
storage, opening backups or sharing reports.
