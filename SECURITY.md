# Security policy

## Reporting a vulnerability

Report it privately: [open a private advisory](https://github.com/crimson-knight/homebrew-agent-crystal/security/advisories/new). Please do not open a public issue or pull request for a vulnerability.

Include the formula version (`brew info agent-crystal`), what you did, what happened, and what you expected. We confirm each report, keep you posted while we fix it, and credit you in the advisory unless you would rather not be named.

Email works too: agent_c@agentc.consulting.

## What counts

- A formula, bottle or installer that does not match the SHA-256 it pins.
- The checksum-verified installer running a file whose bytes differ from its pinned hash.
- A bottle that carries instructions the oldest supported CPU cannot run, or a library path that loads code from outside the system and Homebrew.

## Supported versions

The formula version on `main`, and its bottles.
