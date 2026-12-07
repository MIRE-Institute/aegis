# Report title

Status: draft; replace all placeholders before reporting a completed experiment.

## Objective and scope

State the question, security property, authorized test environment and limits.
Use generic node role labels. Identify whether this is a model, a unit test,
loopback processes, a physical LAN experiment or a WAN experiment.

## Reproduction metadata

| Field | Recorded value |
|---|---|
| Date and time zone | To record |
| Exact code commit | To record |
| Working tree clean or patch identifier | To record |
| Compiler, target and OS | To record |
| Build profile and dependency lockfile | To record |
| Hardware and concurrent workload | To record |
| Sample count and warm-up procedure | To record |
| Network model, limits and stop conditions | To record |

## Method

Supply reproducible commands and sanitized configuration. Use public fixtures
and generated disposable identities. Identify any unavailable inputs or tools.
Never embed credentials, operator identities or real infrastructure addresses.

## Results

Report exit status, assertions, failures and measurements with units and sample
counts. Separate latency, throughput and elapsed suite duration. State whether
results were reproduced or independently verified.

## Interpretation and limitations

Explain what the observations support and which assumptions remain unverified.
Do not infer finality, hashpower security, family independence or power-loss
durability from tests that do not establish those properties.

## Evidence and changes

Link public source files, test names and related reports. Describe sanitization,
any missing provenance, corrections and the recommended next experiment.
