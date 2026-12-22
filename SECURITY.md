# Security Policy

## Supported Versions

TaintLock is currently in v0.1.x development. Security fixes are applied to the `main` branch.

| Version | Supported |
| :--- | :--- |
| 0.1.x | Yes |

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

To report a vulnerability privately, open [Security advisories](https://github.com/karank2512/taintlock/security/advisories) and select **Report a vulnerability**.

Include a clear description of the issue, reproduction steps or a minimal proof of concept, and the affected platform (macOS version or Linux kernel version).

You can expect an acknowledgment within 72 hours and a coordinated disclosure timeline once a fix is verified.

## Scope and Trust Boundaries

Before reporting, please review [THREAT_MODEL.md](THREAT_MODEL.md) for TaintLock's explicit in-scope threats (`T1` through `T5`) and documented non-goals (such as host kernel zero-days, root host compromise, and Linux kernels older than 6.7 without Landlock ABI v4 TCP rules).
