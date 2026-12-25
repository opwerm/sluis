# 0084 — The Go module path is on the project's own domain

**Status:** Accepted; partly superseded by 0087
**Date:** 2026-12-24

Proposal: [issue #909](https://github.com/truvity/sluis/issues/909).

## Context

[0013](/decisions/0013-release-train-packaging-and-distribution/#one-version) gives the main Go module a path on the source host, `github.com/truvity/sluis/v2`. Such a path names the owner and the host of the repository, so a move of either breaks every import. [atoom](https://github.com/truvity/atoom) has moved its modules to `atoom.id` for the same reason.

## Decision

- **The main Go module is `sluis.id/v2`.** Any other Go module of the repository has a path under it.
- **Nothing else changes:** the version, the suffix `/v2`, the one tag for all modules, and the address of the repository.
- **`sluis.id` answers a Go client that asks for the path** from the first release that others may import. Until then nothing outside the repository imports the module, and the site says nothing about it.

This record partly supersedes [0013](/decisions/0013-release-train-packaging-and-distribution/): the module path in its section "One version". Every other part of 0013 stands, except the part that [0080](/decisions/0080-the-preview-repository-is-signed-with-a-preview-key-of-its-own/) names.

## Consequences

- The repository can move without a change to an import.
- The path works only while the project holds the domain and serves the answer. Versions that a public module proxy has seen stay available without it.

## Roads not taken

- **The path on the source host.** Nothing to serve. Every move of the repository would then be a breaking change for each program that imports it.
- **A path per kit, such as `sluis.id/kits/v2`.** Shorter imports, and more modules to tag for no reader who needs them today.

## Follow-ups

- The answer for Go clients on `sluis.id`, with the first release that others may import ([#909](https://github.com/truvity/sluis/issues/909)).
