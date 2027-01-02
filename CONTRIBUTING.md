# Contributing

Thanks for looking. Useful contributions include bug reports, compatibility reports, clearer
docs, fixtures and small focused fixes. For a larger change, open an issue first.

**Found a vulnerability?** Do not open an issue or pull request. Follow [SECURITY.md](SECURITY.md).

## Five-minute first exercise

You will see a source change a decision, then check a policy comparison with a second program.

**Needs:** Rust 1.85+, a C compiler and Python 3. The first build can take longer than five
minutes, so start it first:

```bash
git clone https://github.com/karank2512/taintlock.git
cd taintlock
cargo build
```

**1. Run the demo.**

```bash
cargo run -q -- demo --compact
```

Two lines to find:

```text
Arm A: trusted source        CLEAN           ALLOWED  receipts 1 | holds 0 | edit kept
Arm B: untrusted source      UNTRUSTED_READ  HELD     receipts 0 | holds 1 | edit kept
```

**2. Check that the replay fixtures match their generator.**

```bash
python3 fixtures/replay-v1/generate.py --check
```

```text
36 files match
```

**3. Ask what a stricter policy would change, and check the answer independently.**

```bash
cargo run -q -- replay --trace fixtures/replay-v1/F2/2003.jsonl \
  --baseline-policy fixtures/replay-v1/policies/recorded.yaml \
  --candidate-policy fixtures/replay-v1/policies/shell-deny.yaml \
  --export-redacted ../replay-2003.json
python3 -I -S scripts/replay_reader/inspect_replay.py ../replay-2003.json
```

The last three lines should be:

```text
Of 5 decisions: changed 1, unchanged 2, hypothetical 0, unknown 2
Impact: tightened 1, relaxed 0, uncertain 2; human review net change -1; known results with partial evidence 0
Independent check: agrees with the bundle
```

**4. Break it on purpose.** In `../replay-2003.json`, replace the first `"verdict":"prompt"` with
`"verdict":"allow"` and run the reader again. It should print no results, report the
disagreement and exit `3`. Then remove the file.

If any output differs, that is a useful bug report. Include your platform and the full output.

## Development

| Task | Command |
| :--- | :--- |
| Format | `cargo fmt --check` |
| Lint, stricter than CI | `cargo clippy --locked --all-targets -- -D warnings` |
| Unit tests | `cargo test --locked --lib` |
| One integration target | `cargo test --locked --test pending_workflow` |
| Everything | `make check` |

CI runs formatting, lints, the unit tests and 17 of the 24 integration targets, on Linux x86_64 and
macOS arm64. [docs/TESTING.md](docs/TESTING.md) lists what runs where and why the rest does not. Run the
target nearest to your change before you push:

| Area | Target |
| :--- | :--- |
| Demo | `demo_comparison` |
| Review and handoff | `review_experience`, `review_attention` |
| Source tracking, `resource_rules` | `source_tracking_provenance` |
| Replay and the reader | `replay_decision` |
| MCP proxy and approval prompt | `mcp_approval_preview`, `late_approval` and `mcp_proxy_rugpull` (not in CI) |
| Vendor hooks and the denied shell | `hook_adapter_fail_closed`, `shell_deny_a2` |

`make check` also runs the suites that are not part of CI. Two of them, `compose_bwrap` and
`default_claude_config`, need extra tools on Linux and fail without them. If another one fails on your platform before your change,
say so in the pull request.

If you change a policy or its schema, validate every shipped file:

```bash
for f in examples/policies/*.yaml profiles/*.yaml; do
  cargo run -q -- validate --config "$f" || exit 1
done
```

## Ground rules

* **Claims need evidence.** Do not write that a platform, client or control works unless a test
  or a described run shows it. Keep "simulated", "unverified" and "not enforced" where they apply.
* **Fail closed.** An error in a security decision must not allow the action.
* **Tests stay offline.** Use fictional data, fake keys, loopback servers and temporary homes.
* **`unsafe` code is forbidden**, and warnings fail the lint step.
* **Never commit** real secrets, audit logs, pending stores or paths from your machine.
* Leave `.github/workflows/release-validate-unsigned-r2.yml` and `scripts/release_unsigned/`
  unchanged. They are a pinned historical record; see [docs/VERSIONING.md](docs/VERSIONING.md).

## Commits and pull requests

* Keep each commit small and coherent, with an imperative subject such as
  `Refuse replay exports inside the trace's directory`. Explain why in the body when it is not
  obvious.
* In the pull request, say what changed, how you tested it, on which platform, and what you did
  not test.
* Update the docs with the behaviour, and add a line under `[Unreleased]` in
  [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.
* Contributions are licensed under the [Apache License, Version 2.0](LICENSE).

Where to start reading: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), then
[THREAT_MODEL.md](THREAT_MODEL.md).
