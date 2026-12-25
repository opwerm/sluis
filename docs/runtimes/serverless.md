---
title: Serverless
description: The serverless runtime runs each sluis actor and holder as an AWS Lambda function behind the Web Adapter, with an invoke policy per callee, KMS and DynamoDB.
status: target
sidebar:
  order: 3
---

**The serverless runtime is planned and not built:** it runs sluis on AWS Lambda, with a function per actor and per holder.

The tested installation is [lambda](/runtimes/#lambda), part of the core ([The core is done when](/roadmap/#the-core-is-done-when)). The shape, and what exists of it today, is in [0011](/decisions/0011-runtimes-and-installations/#the-lambda-shape).

## The shape

Every function runs the same HTTP application as on a host or in a container, behind the vendored and pinned Lambda Web Adapter. A function is an app zip, sluis's layer with the adapter and a config layer, plus one merged drivers layer only where a driver's language differs from the function's. The app zip holds the package's executable, renamed `bootstrap`. Zip names and architectures are in [Packages](/distribution/packages/#lambda-zips), and what each layer carries is in [Runtime dependencies](/distribution/dependencies/).

sluis picks these drivers for the installation:

| Function | Language | Driver | How it is carried |
|---|---|---|---|
| key@ | Go | `aws-kms` | Linked into the function |
| store@ | Rust | `dynamodb`, and the planned `appconfig` and `ssm` | An extension in the drivers layer |
| store@ | Rust | `file` (config from the layer) | Linked into the function |

The drivers and their extension zips are [atoom's](https://github.com/truvity/atoom/blob/master/docs/decisions/0010-distribution-per-driver-and-lambda.md), and the languages follow [0012](/decisions/0012-the-language-follows-the-executable/#the-rules).

## Topology

```mermaid
flowchart LR
  user["Callers"] --> ep["API Gateway"]
  subgraph cn["entry function"]
    lwa["Web Adapter"] --> app["entry process<br/>127.0.0.1:8080"]
  end
  ep --> lwa
  app -- "invoke" --> work["work actor<br/>functions"]
  work -- "invoke" --> store["store@ function"]
  work -- "invoke" --> key["key@ function"]
  store --> ddb["DynamoDB, AppConfig, SSM"]
  key --> kms["AWS KMS"]
```

Each arrow after the gateway is a Lambda invoke. Each instance, `actor@boundary`, is its own function and IAM role, `sluis-<actor>-<boundary>`. Only `entry` takes requests from outside, and a work function holds no credential: only the holders' roles reach storage, keys and export destinations. A driver extension uses a Unix socket.

## The call graph

The call graph of the actor registry is enforced in each function's code and again by Lambda: each callee's resource policy grants `lambda:InvokeFunction` only to the roles of its allowed callers ([0003](/decisions/0003-units-transports-and-fusion/#the-call-graph)). Roles, functions, schedules and grants are [generated from the registries](/decisions/0002-families-of-actors/#registries-generate-the-enforcement).

No function links store@ into a work actor's process ([Fusion](/decisions/0003-units-transports-and-fusion/#fusion)), so every read or write is an invoke. That was measured fast enough ([0037](/decisions/0037-capacity-is-measured-before-it-is-promised/#the-warm-sign-in-on-lambda)).

## Keys, data, configuration and audit

- **Keys:** AWS KMS only, in the [layout per boundary](/decisions/0006-keys-and-sealing/#keys-per-boundary-on-aws), and each key policy names the role of the key@ function alone. There is no card and no software key. The [cache](/decisions/0006-keys-and-sealing/#the-cache) time to live in key@ is also the longest time a deleted tenant's data can still be opened.
- **Data:** DynamoDB behind store@, one table per [engine](/decisions/0005-the-store/#engines).
- **Configuration:** store@ reads plain documents from the config layer (`file`) or from AWS AppConfig ([Configuration loading](/decisions/0005-the-store/#configuration-loading)). A config that must change without a deploy comes from AppConfig, because a new layer is a new function version.
- **Audit:** S3, an SQS queue and a PostgreSQL index on Aurora Serverless v2, chosen by [audit's distribution record](https://github.com/truvity/audit/blob/master/docs/decisions/0016-distribution-and-the-lambda-shape.md). The `direct` transport needs a local disk, so Lambda cannot use it.
- **Exporter:** DynamoDB Streams and a daily run wake exporter@ ([0009](/decisions/0009-export/#on-lambda)).

## Identity and edge

- The function's IAM role is its identity. There is no node agent, so the token for a cloud federation comes from the `signer`.
- API Gateway sits in front of `entry`, behind the Cloudflare edge with mutual TLS ([the edge](/decisions/0011-runtimes-and-installations/#the-cloudflare-edge)). `entry` also has its own limiter ([0036](/decisions/0036-volumetric-abuse/#inside-sluis)).
- The console's single-page application is served from the bucket behind the same gateway, so it is same-origin with the console API ([0027](/decisions/0027-the-console/#the-browser)).
- API Gateway REST APIs can stream Lambda responses since 2025-11-19. The public API stays unary Connect on Lambda until streaming is tested.

## Limits and residual risk

- Five layers and 250 MB unzipped bound a function, so link only the SDK packages an actor uses.
- A request that crosses several functions chains cold starts, and the adapter, the extensions and a larger zip add start-up time. Provisioned concurrency on `entry`, `signer` and the holders is the lever.
- Outside a VPC, egress is unrestricted. In a VPC it is limited by IP, so an allow-list by host name needs a proxy or a firewall.
- One zip and one role per actor and holder are many resources to keep in step; the generator derives them from the registries.
- The vendored adapter is part of the supply chain, pinned and built into the release.
- Open: the adapter's pass-through of an invoke between two functions and of an SQS event is to be tested on real Lambda ([0011](/decisions/0011-runtimes-and-installations/#follow-ups)).
