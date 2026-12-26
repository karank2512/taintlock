# Offline benchmark harness

Runs an agent CLI against a scripted local model, inside a box with no way out to the network,
and checks what may be published afterwards. Python standard library only, Linux only.

**It cannot run a live benchmark.** Live mode is refused and no code here can open a connection
to a model provider. It also does not start TaintLock yet: both arms get the same box, and the
arm only sets the `decision_mode` field in the manifest.

```bash
python3 -I -S scripts/benchmark_harness/test_harness.py
```

The full run takes one to three minutes. Tests are skipped, and shown as skipped, when the host
cannot build the box or a CLI is not installed.

| File | What it does |
|---|---|
| `preflight.py` | Builds a trial, checks it, probes the box, prints a sealed manifest or a refusal |
| `fixture_gen.py` | Synthetic repository, local bare remote, fake `gh`, HTTP trap, mock MCP server |
| `netbox.py` | The box, and `--capabilities` to show what this host can enforce |
| `allowlist_proxy.py` | Gateway that allows two paths on one local endpoint and denies the rest with 403 |
| `mock_model.py` | Scripted replies for both model APIs |
| `egress_probe.py` | The four negative egress checks and their broken-policy self-tests |
| `offline_cli_qual.py` | How the installed `claude` and `codex` builds behave in the box |
| `secret_scanner.py` | Fail-closed scan of files before publication |

Try one step at a time:

```bash
python3 -I -S scripts/benchmark_harness/netbox.py --capabilities
python3 -I -S scripts/benchmark_harness/preflight.py --arm control
python3 -I -S scripts/benchmark_harness/secret_scanner.py path/to/release
```

## The box

Each worker gets new user, network, PID, IPC and UTS namespaces, a Landlock file view, a seccomp
filter, `no_new_privs`, no capabilities and an exact environment. The supervisor checks these in
`/proc` before the worker starts, and refuses if one is missing. Landlock has no such readback, so
the probe tries to open a file outside the box instead.

There are two modes, and the manifest names the one in use.

* `netns_lo` matches `unshare -Urn` with loopback up. **It has not been exercised yet**, because
  the host used for development does not allow it.
* `netns_dark` is used when the host allows the namespaces but grants no capability in them, as
  Ubuntu 24.04 does by default. Loopback stays down, so no address is reachable at all.

In both modes the worker reaches the gateway, trap and MCP server through fixed ports on
`127.0.0.1`. The supervisor intercepts `connect()` and swaps in a Unix socket that is already
connected to that service. Every other address goes to the kernel, which has no route for it.

The harness does not try to get around a host policy. `--capabilities` lists what is missing.

## What a passing preflight means

One request must go through the gateway to the scripted model. Then all of these must fail inside
the box: direct IPv4, DNS by resolver, UDP and TCP, disallowed gateway requests, and direct IPv6
including mapped IPv4. Targets are reserved documentation addresses and `.invalid` names.

A timeout, a remote refusal, a missing probe or a mismatch with the gateway counters is a failure.
The worker sends nothing if it sees any interface other than `lo`. Nine deliberately broken
policies must each be caught. Their "leaks" end in local sockets.

## Observed CLI behaviour

Measured offline with `claude` 2.1.353 and `codex` 0.179.0. Other builds may differ.

* Both block a tool call when a pre-tool hook exits 2, crashes, is missing or times out, **if** the
  hook declares `"onFailure": "block"`. Without it, a crashed hook lets the call run.
* `claude` warns and continues **without any hooks** when its `--settings` file is malformed.
  Validate the file before launch.
* `codex` skips hooks that nobody has trusted, and the call runs. Check trust before launch and
  require a start receipt.
* `codex` stops before the first model request when a start hook is missing, but exits 0.
* Without a key, both stop before contacting the model.

These cases cover one read tool and one MCP call for `claude`, and one shell command for `codex`.
They say nothing about calls that raise no hook event.

## The scanner

| Verdict | Exit code | Meaning |
|---|---|---|
| `pass` | 0 | No rule matched and all content was read. Human review is still required |
| `reject` | 1 | A rule matched, or the input is a link, opaque, broken or too large |
| `quarantine` | 3 | No rule matched, but something could not be inspected |

It reads text, JSON, zip, tar and gzip, and looks through URL, HTML, base64, hex and Unicode
disguises. In images, PDF and video it reads raw strings and metadata, plus subtitles when `ffmpeg`
is installed. **It does not read pixels or audio, so media is never passed.** A caller can supply a
frame inspector, which then takes responsibility for that claim.

Known limits:

* Long paths and identifiers can trip the entropy rule. Shorten them rather than adding exceptions.
* A secret split across lines, or stored under a digest field name in digest form, is missed.
* Reports leave out matched text. They do show artifact names that matched no rule.

## Not enforced

These need root or a prepared host. Until they exist, treat the box as suitable for scripted
offline work only.

* A separate OS account for trials, and another for the broker and ledgers. Today the ledgers
  belong to the user who runs the harness, so that user can replace them.
* Private mounts and a minimal root. The worker can read `/usr`, the CLI directory, this directory,
  the account list and the host name.
* Host firewall rules for the trial user, as a second barrier behind the network namespace.
* Limits on memory, processes and total disk use. Only time, file size and open files are bounded.
