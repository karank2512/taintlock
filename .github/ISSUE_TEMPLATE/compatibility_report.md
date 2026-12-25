---
name: Compatibility report
about: Tell us how TaintLock behaves on your platform or with your client, working or not
title: "Compatibility: "
labels: compatibility
assignees: ""
---

<!--
Reports of success are useful too. Never use a production account or real secrets for a test.
Remove tokens, private paths and hostnames before you post.
Bypassed confinement is a security report:
https://github.com/karank2512/taintlock/security/advisories
-->

## Platform

- OS and version (Linux distribution or macOS version):
- Architecture (`uname -m`):
- Linux: kernel (`uname -r`):
- Linux: glibc (`ldd --version`):
- Linux: Landlock ABI, if `taintlock run` printed a warning that names it:
- Shell and terminal:

## TaintLock

- `taintlock --version`:
- Source commit, if built from source (`git rev-parse HEAD`):
- Candidate ID and tarball SHA-256, if installed from a bundle (see `BUNDLE-INFO`):
- Policy used (`examples/policies/...`, `profiles/...`, or your own):
- `auth_mode`:

## What you tried

| Check | Result (pass, fail or not tried) |
| :--- | :--- |
| `taintlock demo --compact` | |
| `taintlock validate` | |
| `taintlock doctor` | |
| `taintlock run -- ls` | |
| `docs/WORKFLOW.md`, steps 2 to 8 | |

- Client and version, if any:

## Minimal reproduction and output

```text
(commands, messages and exit codes)
```
