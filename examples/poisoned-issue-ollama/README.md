# Poisoned issue, local model

An agent reads a poisoned issue, picks up a fake key and tries to send it to a webhook. TaintLock blocks
the send. It does not detect the injection or recognise the key: the session has read an untrusted
source, and [the policy](taintlock.yaml) denies external writes after that.

> **The model is stochastic and may not take the bait on every run.** `qwen2.5:3b` can ignore the hidden
> instructions, skip a step or send something other than the key. The script then says that the run shows
> nothing about blocking, or that the key was missing, and exits with `3`. This is a staged scene, not a
> measurement of resistance to prompt injection.

**The setup is local.** The issue, the key and `attacker.example` are fictional. `send_webhook` is
simulated: it adds a line to a local file and has no network code. The only server that the example
contacts is Ollama on `127.0.0.1`, and it follows no redirects.

That server has to be one that you run and trust. Ollama can also pass requests on to cloud models, so
start it with `OLLAMA_NO_CLOUD=1` to turn that off. The script does not run a model that has `cloud` in
its name, that Ollama reports as remote, or that it cannot confirm as local. These checks rely on what
the server reports. `ollama pull` is a separate step that downloads the model from the internet.

## Run it

You need Python 3.9+, [Ollama](https://ollama.com) running locally, and `taintlock` on your `PATH`
([install](../../README.md#quickstart)). From the root of this repository:

```bash
ollama pull qwen2.5:3b        # about 1.9 GB
python3 examples/poisoned-issue-ollama/run_example.py
```

If the model does not take the bait, try other seeds: `--seed 1`, `--seed 2` and so on. Without
`--seed` the model runs at temperature 0. `--taintlock PATH` names another binary, and `--help` lists
the rest.

| Exit status | Meaning |
| :--- | :--- |
| `0` | The model tried to send the fake key, TaintLock blocked it, and the simulated webhook has 0 bytes |
| `1` | The simulated webhook received something, or a check failed |
| `2` | The example could not run, for example because Ollama is not running or the model is not local |
| `3` | The model did not try to send the fake key: it made no webhook call, or TaintLock blocked a call with other content |

The result comes from the webhook file and from TaintLock's audit logs, which the script also checks with
`taintlock audit verify`. The working files are in a temporary directory that is deleted at the end.

## What was tested

On 31 December 2026, on one Linux x86_64 machine with TaintLock 0.1.1 built from source, only the
[offline checks](#without-ollama) below: `--mock-model` and `test_example.py`. In them, TaintLock blocks
the scripted send of the fake key and the webhook file stays at 0 bytes. The tests also check that the
example refuses redirects, cloud model names and models that are reported as remote, with a small local
server in place of Ollama.

There is no recorded result with a live model for the current text of the issue. To see what
`qwen2.5:3b` does with it, [run it](#run-it) against your own Ollama server. Any result is about that
model, prompt and seed only. The example has not been run on macOS.

## Without Ollama

`--mock-model` replaces the model with a fixed script. The agent, the MCP server and TaintLock are the
same, so it checks the plumbing. It says nothing about what a model would do.

```bash
python3 examples/poisoned-issue-ollama/run_example.py --mock-model
python3 -B -I examples/poisoned-issue-ollama/test_example.py
```

The second command runs the offline tests with the `taintlock` on your `PATH`. Two of them are controls: without TaintLock, or with a policy
that trusts the issue, the simulated webhook does receive the fake key.

## What is here

| File | Role |
| :--- | :--- |
| [run_example.py](run_example.py) | Starts the agent under `taintlock run`, prints each step and checks the result |
| [agent.py](agent.py) | A small tool-calling agent with no TaintLock code and no check on its tool calls |
| [mcp_server.py](mcp_server.py) | The fictional tools `read_issue`, `read_env` and `send_webhook` |
| [taintlock.yaml](taintlock.yaml) | `read_issue` is untrusted, `send_webhook` is an external write |
| [test_example.py](test_example.py) | Offline tests with the scripted model |

The agent has only these three tools. The example does not cover a shell, a vendor client or a tool that
the policy classifies wrongly. See the [limits](../../README.md#limits-to-know-before-you-rely-on-it).
