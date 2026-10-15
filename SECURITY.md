# Security reporting

Antardrishti is an early-alpha local analyzer. Version 0.1.x receives fixes on main; there is no long-term support commitment.

For vulnerabilities in Antardrishti, use [GitHub private vulnerability reporting](https://github.com/divyanshu-iitian/antardrishti/security/advisories/new). Include version, environment, reproduction, impact and a minimal legally shareable sample. If unavailable, open an issue requesting a private channel without exploit details or sensitive attachments.

Do not post credentials, proprietary binaries or personal data publicly. Vulnerabilities in analyzed software should go to that software's maintainers.

The engine does not execute targets. It parses untrusted data with Python and native dependencies; use an isolated environment for untrusted samples. This project does not provide a sandbox.
