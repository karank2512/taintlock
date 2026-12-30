# Replay export reader

Two Python 3 scripts, standard library only, that check a `taintlock replay` export without
TaintLock. They read one file, run nothing and contact nothing.

```bash
python3 -I -S inspect_replay.py replay.json     # explain and re-check a bundle
python3 -I -S check_redaction.py replay.json    # look for values that are not redacted
```

`inspect_replay.py` needs `check_redaction.py` next to it. Exit codes: `0` consistent, `2` not a
version 1 export (or, for `inspect_replay.py`, one with a value that is not redacted or that the format
does not allow in its place), `3` the results disagree with the events, `5` the redaction check failed.

## What is recomputed

Every total, every recorded decision's verdict and every candidate verdict is recomputed before
anything is shown. On a difference standard output stays empty and the disagreement goes to
standard error.

Each row about a decision or a read is compared as a whole. A field that is null, a field that is
missing and a field that does not belong there are three different things, and `true` is not the number 1.
So a decision has a `reason` in the comparison only if its result is `unknown`, and evidence
only if the candidate was applied to it. The header, the events and the policies are the input. In them
the reader checks the fields, their types and the allowed values. A sequence number may be any unsigned
64-bit number, so an `evt:` reference has up to 20 digits.

An alias with a `p` stands for a position in the recorded policy. TaintLock reads its numbers, so
`srv:p01`, `host:p00` and `tool:p01.02` in a trace mean `srv:p1`, `host:p0` and `tool:p1.2`, and the reader
looks them up in the policies in the same way. The export repeats them as they were written, and so must
the results. Every other alias is only text: `session:01` is not `session:1`.

Each `source` event is classified again under `baseline_policy`. `faithfulness.reads` must state
exactly the resulting `total`, `matches`, `not_compared` and `mismatches`.

If the candidate denies the shell and the recorded policy does not, the reader looks for the first
`vendor_hook` event with the `hook_call` `shell` or `skill_shell` in each session. The comparison must
stop there. At a built-in tool's event without a `hook_call` it must stop as well, and say that the
call may have been a shell call.

MCP calls that left no decision are checked the same way, whether the proxy or a hook reported them. The
reader works out the tool's sink class and the session's label, and for a hook the mark it sets first.
A call that may be gated must be under `undetermined_calls`, not among the divergences.

`comparison.impact` is recomputed from the checked decisions: the direction of each change, the
human review totals, the reasons, and what the evidence lacks. A reader from before this summary
existed refuses an export that has one, so use the reader that comes with the TaintLock that wrote the
file.

A read without a `classification` and without a taint mark is never taken as trusted. A decision that
depends on it is `unknown`. The reader accepts `candidate_raises: false` for it only if the policies have
the same hosts and MCP servers with the same commands, the read was an HTTP request other than GET, the
candidate trusts it, or the recorded policy gives it the same class. It works out that last class itself.

An export contains no server command. `comparison.impact.changed_server_commands` lists the servers whose
command differs between the policies, because another command may start another server. If it lists any,
the sources count as changed: neither such a read nor a taint mark that names no read is then known to
mean the same under the candidate. `check_redaction.py` accepts only a list of aliases of the form
`srv:p0` there, the form that a server of the recorded policy has.

`evidence` lists the latest reads behind a decision, and `evidence_total` counts all of them. If several
taint marks name one read, it is listed and counted once for each mark. The reader checks both for every
recorded decision, also one that has too little evidence to compare, and for every candidate result.

## Exports of 0.1.0

A comparison without `impact` is one that TaintLock 0.1.0 wrote. The reader checks it by what that
version did, and exits `0` if it is consistent. That version took some things as known that a current
export leaves open. If the exported hosts or MCP servers differ, the reader prints a `NOTE
older export` for each of these, and the results after it may be too certain:

* a read without a recorded class, or a trusted HTTP read without a method, that counts as clean
* a hooked MCP call that the candidate gates, at which the comparison did not stop
* a call listed as newly gated that only may be

`candidate_raises` must be what that version wrote. For a read without a recorded class and
without a taint mark this is null if `candidate_class` is null, `false` if it is `trusted`, and otherwise
`true` unless `raised_state` is `false`. That version never used this value, so it did not show in the results
that the read may have mattered. The note above does.

That version did not say whether a server command differs, so for a difference only there the reader
cannot print a note. It then accepts a taint mark that names no read as untrusted or as unknown, but only one of
the two throughout the export. Compare the original trace again with a current TaintLock to settle all of these.
The notes depend on `impact` being absent, so a current export with `impact` removed is read as an older
one. Where the two versions differ in a result, it then fails the check.

In a 0.1.0 trace, `not_shell` also stands for a listed MCP tool that a hook refused whatever its class.
Such a call may be named as gated although it never ran.

## When a read is not compared

A read is `not_compared` if any of these holds. Otherwise it is a match or a mismatch.

* Its session has no start, or its start names no policy or another policy than `baseline_policy`.
* The event has no `classification`, or `session_policy` is `false`: the component that classified
  it used another policy.
* It is not a `local_file` read or a built-in tool's `vendor_hook` read, and the header's `alias_policy_sha256` is not `baseline_policy`.
  The aliases then number the names of some other policy. For the same reason a decision about an HTTP
  host is then `incomplete_record` if its verdict depends on whether that host is an LLM host.
* An `http` read has no `host`.
* An MCP read has no `server` or one that is not in the policy, or a tool read has no `tool`.
* A resource rule covers the tool or `resources/read`, and the event has no `origin_status`, or it
  is `matched` without naming one of the policy's rules.
* It matched a trusted rule but was not recorded as trusted, and another covering rule is
  untrusted. The response may have combined both origins, and only one is recorded.

A `local_file` read is always untrusted, and so is a `vendor_hook` read of a built-in tool. A hook
read of an MCP tool uses the tool's class, or is untrusted if a resource rule covers the tool or if
only the server default says that it writes or executes. It is an attempt: the event does not show
that anything was read. A host or tool that the policy does not name is not
missing evidence: the host is untrusted and the tool gets the server's default class.

## What is taken as given

The reader shows that a bundle agrees with itself, not that its events happened. The events, both
policies and the header are taken as they are. No policy hash can be recomputed, because an export contains no
names.

`changed_server_commands` comes from the bundle too. The reader only checks that it lists servers of both
policies, each once.

Some results depend on a name that an export leaves out. For these the reader accepts more than one
answer:

* The recorded policy does not name a host or tool, and the candidate names a new one. It may be the
  same. Then the class of the read under the candidate, the sink kind and the LLM host in
  `candidate_input` may be null or the answer for a name that is in neither policy. Whether the
  proxy gates such a call, and with which verdict, is taken from the bundle.
* The session had another policy, so its names are not numbered by the recorded one. Then
  `candidate_class` may be any class or null for a read that depends on a name, and the gating of an MCP call by the proxy is taken from the
  bundle. So is what replay would give a decision on an unnumbered host or server, if some value of the
  missing name leads to it. No such decision is compared.

* An event names a server and the number of a tool of another server. TaintLock then looks for a tool of
  that name in the named server, and the export does not say whether both have one. The reader accepts the
  results if one answer fits the whole export. It tries at most 1000 combinations, first that no
  name is shared, and refuses the export if none of them fits. TaintLock never writes such an event for an audit log.

Whether a read taints the session must fit its stated class in every case.
