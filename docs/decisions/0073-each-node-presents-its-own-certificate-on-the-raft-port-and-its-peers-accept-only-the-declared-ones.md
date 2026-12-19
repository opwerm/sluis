# 0073 — Each node presents its own certificate on the Raft port, and its peers accept only the certificates of the declared peers

**Status:** Accepted
**Date:** 2026-12-19

Proposal: [issue #2113](https://github.com/truvity/sluis/issues/2113).

## Context

The rqlite Raft port is the only inbound and inter-node port of a bare-metal installation with several nodes. [0003](/decisions/0003-units-transports-and-fusion/#calls-between-nodes) asks for mutual TLS "and a certificate per cluster" on it, and leaves the issuer open. The core has no certificate authority ([0044](/decisions/0044-sluis-is-a-core-and-add-ons/)), and the store is underneath any certificate authority that sluis could run, so sluis cannot issue these certificates itself.

MEASURED 2026-12-19 with rqlite 10.6.6, three nodes on one machine over loopback: with one self-signed leaf certificate per node, a trust file that holds those three certificates and nothing else, and client verification on, the cluster forms and replicates. A node with a certificate outside the file is refused, so is a certificate signed with a peer's key, and so is a connection with no certificate. Not measured: on boards, and whether a running node reads a changed trust file.

## Decision

- **Each node makes its own key and a self-signed certificate.** The private key never leaves the node.
- **The certificate is a leaf,** with basic constraints `CA:FALSE`, so that holding one node's key does not let anybody issue another certificate the peers accept. It names the address the peers dial.
- **A node trusts exactly the certificates of the declared peers, itself included,** and verifies both directions of every connection.
- **A certificate is replaced in three steps:** add the new one to every node's trust file, move the node to it, remove the old one.
- **A lost node is removed by taking its certificate out of every other node's trust file.**

## Consequences

- There is no certificate authority key to keep and no revocation list to serve.
- Every change of a certificate touches every node, one node at a time.
- Until it is shown that a running node reads a changed trust file, a change takes effect at the node's restart.
- Tools that make a self-signed certificate often mark it as a certificate authority. The deploy code must set `CA:FALSE` and check it ([REQ-DEPLOY-063](/requirements/deploy/#REQ-DEPLOY-063)).

## Roads not taken

- **One certificate per cluster, as 0003 says.** Every node holds the same private key, so one lost node means a new key everywhere, and no node can be told from another.
- **A small certificate authority per installation.** It adds a key to keep safe and a revocation path to run for a few machines.
- **Certificates from the `ca` actor of the PKI add-on.** The certificate authority needs the store, and the store needs the certificates to form.

## Follow-ups

- The deploy of the certificates and the trust file on boards ([#1822](https://github.com/truvity/sluis/issues/1822)), part of the boards gate ([#1584](https://github.com/truvity/sluis/issues/1584)).
