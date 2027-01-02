---
title: Where it runs
description: The four places sluis is made for, one computer, three boards, AWS Lambda and Kubernetes, with the state of each and where keys and data are.
status: partial
---

<div class="drawing-beside text-first">
<div class="drawing">
<img class="dark:sl-hidden" src="/drawings/four-shapes-light.svg" alt="One core of sluis and four places. One computer with Docker: released. Three boards or servers: in test, with test keys. AWS Lambda: planned. Kubernetes: planned." width="360" />
<img class="light:sl-hidden" src="/drawings/four-shapes-dark.svg" alt="One core of sluis and four places. One computer with Docker: released. Three boards or servers: in test, with test keys. AWS Lambda: planned. Kubernetes: planned." width="360" />
</div>
<div class="beside">

sluis has one core. The programs and the checks are the same in every place. What changes is the driver behind each port: where the keys are and where the data is. [How it works](/how-it-works/#what-comes-from-atoom) explains ports and drivers.

As of version 0.1.0-alpha.2 of 1 January 2027, one place is released, one is in test and two are planned. The order of the work is: boards, then AWS Lambda, then Kubernetes.

Which place is for you?

- **You want to try sluis, or work on it:** [one computer with Docker](#one-computer-with-docker-released). Test keys and test data only.
- **You have hardware of your own and want to keep keys at home:** [three boards or Linux servers](#three-boards-or-linux-servers-in-test-with-test-keys). Use it with test keys until real keys are released.
- **You want no machines of your own:** [AWS Lambda](#aws-lambda-planned). It is planned.
- **You have a Kubernetes cluster:** [Kubernetes](#kubernetes-planned). It is planned. Access of your people to a cluster is released, and works with sluis in the first two places.

</div>
</div>

## The four places side by side

| | One computer with Docker | Three boards or servers | AWS Lambda | Kubernetes |
|---|---|---|---|---|
| **State** | Released | In test, with test keys | Planned | Planned |
| **Where are the keys?** | In files on the computer. Test keys only | On a key card in each board. Test keys only, until real keys are on the boards | In AWS KMS | In AWS KMS |
| **Where is the data?** | In one store on the disk of the computer | In one store, with a copy on each board | In DynamoDB | In PostgreSQL |
| **Who unlocks after a power cut?** | Nobody | A person gives the PIN to one board. The other boards get it from that board | Nobody | Nobody |
| **How to install and update?** | From the source of a release, with one command (Docker Compose). Until 0.1.0 an update may lose your data | `.deb` and `.rpm` packages on each board. The same limit until 0.1.0 | A zip file for each program | One Helm chart |
| **Backups** | `exporter@` writes a sealed archive to a folder or to a bucket. Restore is one command | The same | The same, to a bucket | The same, to a bucket |
| **How is the sign-in address reached?** | From the same computer only | Through a tunnel or through a forwarder of your own. It can stay private | Through API Gateway | Through the gateway of the cluster |

The cells of a planned place say what the design asks for. No code for them exists yet.

## One computer with Docker: released

This place is for trying sluis and for work on sluis itself. One command starts every program in containers on one Linux computer, with test keys and test data. It is not for real data.

The test behind the word "released": the smoke tests of this installation run on every push to `main` and before a release: they start it, sign a person in and check the log.

Next: [Install on one machine](/runtimes/local/).

## Three boards or Linux servers: in test, with test keys

This place is for an installation on your own hardware. Three small computers share one store, and each has a key card of its own.

- **Released:** the `.deb` and `.rpm` packages.
- **Built, and tested with test keys:** the deploy on three boards with its smoke test, keys on a card, restore from a backup, and the withdrawal of a lost board.
- **Not done yet:** the power test on three boards, updates from the version before, and real keys on the boards.

Real keys on the boards are planned. Until then this place stays in test.

Next: the [roadmap](/roadmap/) for the steps, and [bare-metal](/runtimes/bare-metal/) for the design in full.

## AWS Lambda: planned

Each program becomes a function with a role of its own. The keys are in AWS KMS and the data is in DynamoDB. No code for this place exists yet. It comes after the boards.

The design in full: [serverless](/runtimes/serverless/).

## Kubernetes: planned

Each program becomes a pod with a service account of its own. The keys are in AWS KMS and the data is in PostgreSQL. No code for this place exists yet. It comes after AWS Lambda.

This is about sluis itself on Kubernetes. A program in your cluster that asks sluis for a token is a different thing: see [What works](/what-works/).

The design in full: [kubernetes](/runtimes/kubernetes/).

## Other places

The person who installs sluis chooses the drivers, so other combinations are possible. Only the four places above are tested or planned. atoom shows the same idea for any product: [Five installations](https://atoom.id/installations).
