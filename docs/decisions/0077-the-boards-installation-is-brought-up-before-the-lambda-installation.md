# 0077 — The boards installation is brought up before the Lambda installation

**Status:** Accepted
**Date:** 2026-12-20

Proposal: [issue #2121](https://github.com/truvity/sluis/issues/2121).

## Context

[0011](/decisions/0011-runtimes-and-installations/) orders the installations that are not yet built: local first, then Lambda, then Kubernetes. The deploy and the smoke test of the boards are already built. The first installation that replaces a cloud setup is a self-hosted one.

## Decision

- **The order is local, boards, Lambda, Kubernetes.**
- **Local stays first,** because the others reuse its smoke tests.

This record partly supersedes [0011](/decisions/0011-runtimes-and-installations/): the order of the installations only.

## Consequences

- The boards' hardening comes before the Lambda deploy.
- Lambda, the path v1 uses, is proven later.

## Roads not taken

- **Keep Lambda before the boards.** The path v1 uses would be proven first, and the installation that is needed first would wait.

## Follow-ups

- The hardening of the boards installation ([#1838](https://github.com/truvity/sluis/issues/1838)).
