# Exports written by TaintLock 0.1.0

Bundles that the released `taintlock replay --export-redacted` wrote, unchanged. The tests check that the
current [reader](../../scripts/replay_reader/README.md) still accepts them. Do not regenerate them with
a newer version.

The inputs are redacted traces of the fictional fixtures in [replay-v1](../replay-v1/) with one or two
fields edited, or short traces in the same form. Each was compared from `recorded.yaml` to:

| File | Input | Candidate |
|---|---|---|
| `unclassified-read-same-policy.json` | F5/5001, first read without a class | `recorded.yaml` |
| `unclassified-read.json` | the same | `handbook-untrusted.yaml` |
| `hooked-mcp-call.json` | F7/7001, second read as a hook reports it | `read_issue` writes externally |
| `http-read-without-method.json` | a trusted HTTP read without a method, then a comment | no trusted hosts |
| `possibly-gated-call.json` | a read of an unnamed host, a tool call, then a comment | trusts a new host, `read_glossary` writes externally |
