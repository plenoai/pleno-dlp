---
name: secret-scanner-orchestrator
description: Coordinates the relevant roles for pleno-dlp (architect, detector-engineer, connector-engineer, core-engineer, qa) when work spans detectors, sources, engine, CLI, output, or release. Trigger when the user asks to add or modify detectors or sources, change interfaces, change engine/CLI/output, work on the release pipeline, or follows up with phrases like "rerun", "redo", "patch", "improve based on the previous run", "just the <area>". Do not trigger for one-line greps or pure factual questions about the repo — answer those directly.
---

# secret-scanner-orchestrator

## Purpose

Coordinate the roles involved in a change and keep detector interfaces and source connectors aligned.

## Responsibilities

Typical owners and collaborators by request:

| Class | Owner | Collaborators |
|---|---|---|
| Add 1–N detectors | detector-engineer | qa (e2e validation) |
| Add 1–N sources | connector-engineer | core-engineer (registry), qa |
| Interface change (Detector / Source / Result / Chunk) | architect → detector-engineer + connector-engineer | core-engineer, qa |
| CLI / engine / output change | core-engineer | qa |
| Release / CI / dependency | architect | affected package owners |
| Regression fix | qa report → owning agent | architect (when infra is the cause) |

## Example dependencies

- Interface change → architect decides signature → detector-engineer + connector-engineer update in parallel → core-engineer adapts engine → qa validates.
- New detector → detector-engineer implements → core-engineer confirms registration → qa runs e2e.

## Integration

- qa checks end-to-end and race test results and shares regression reproducers with the affected owners.
- Change history lives in `docs/changes/` (see `docs/changes/README.md`).

## Test scenarios

**Happy path:** "Add Slack bot token detector" → tasks: detector-engineer (implement) → core-engineer (registry check) → qa (e2e fixture).

**Failure path:** detector-engineer adopts a non-standard signature → connector-engineer's task fails compilation → orchestrator pulls in architect → both sides redo → qa validates → green.
