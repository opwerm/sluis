---
title: Keys for a program
description: "How a program in a Kubernetes cluster seals and opens small values under a key that sluis keeps: the calls, the address, each answer and a Go example."
status: target
sidebar:
  order: 13
---

A program that encrypts its own data has one secret left that it cannot encrypt: the key at the top. **sluis can keep that key.** The program sends its small secret to be sealed and stores what comes back wherever it likes; later it sends that back and gets the secret. The key itself never leaves sluis ([0093](/decisions/0093-sluis-keeps-keys-for-other-programs-behind-atooms-seal-contract-and-signs-nothing-for-them/), [0110](/decisions/0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor/)).

:::caution[For tests only]
The service runs on [boards](/runtimes/bare-metal/#the-port-of-programs) and, for now, only in a development boundary, until the gate for real data is passed ([REQ-DEPLOY-047](/requirements/deploy/#REQ-DEPLOY-047)). Keep no value in it that you cannot lose. The interface may change until 1.0.0.
:::

## What you need

- **The names of your keys,** such as `photos.root` and `photos.index`: the program, a dot, and the key. The operator lists them, and says which ServiceAccount may open and which may seal with each ([Keys for programs](/reference/signed-config/#keys-for-programs)).
- **The address of the service** and the certificate authority of its certificate.
- **A token of your ServiceAccount for the audience of the service.** Kubernetes puts one into a file of your pod and renews it. An hour is the longest life that sluis takes.

```yaml
volumes:
  - name: keys-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: https://keys.example.com
            expirationSeconds: 3600
```

Read the file again for each call, because the token in it changes. Send it as `Authorization: Bearer <token>`.

## The calls

The interface is the service `atoom.seal.v1alpha1.SealService` of [atoom](https://github.com/opwerm/atoom/tree/master/blocks/seal), over TLS 1.3 with Connect, gRPC or gRPC-Web. sluis serves three of its calls and answers every other one with `unimplemented`.

| Call | You send | You get |
|---|---|---|
| `Seal` | `purpose` `program`, `scope`, `address`, `plaintext` | `envelope` |
| `Open` | 1 to 64 `items`, each with `purpose`, `scope`, `address` and `envelope` | `plaintexts`, in the same order |
| `Capabilities` | nothing | the purpose `program`, when your ServiceAccount is listed for any key |

- **`scope` is the name of the key,** `photos.root`.
- **`address` says which value this is,** in 1 to 16 parts of 1 to 1024 octets each, such as `["album", "7"]`. The value opens only with the same scope and the same parts in the same order. Use what you know before you open: the name of the table and the id of the row. Do not put a secret in it.
- **`authorization` stays empty.** Your token is the proof.
- **A message has at most 64 KiB.** Seal a key of your own and encrypt large data with that.
- **An `Open` is all or none.** One value that does not open, or one key that you may not use, refuses the whole call.

Keep the envelope as it is. It names the generation of the key, so an old envelope still opens after the key was renewed.

## The answers

Two kinds of answer look alike and are not: one says *not now*, the other says *no*. **Look at the code first, then at the word.** The word is the `reason` of the detail `atoom.common.v1alpha1.Refusal`.

| Code | Word | What it means | What to do |
|---|---|---|---|
| `unavailable` | `starting` | The service has just started and has not read its configuration | Wait |
| `unavailable` | `keys` | The public keys of the clusters are not loaded | Wait |
| `unavailable` | `locked` | The board has started and nobody has given it its PIN yet, or its card is away | Wait. It can take hours |
| `unavailable` | `store`, `key`, `policy` | A part of sluis does not answer, or has not read the newest configuration | Wait |
| `unavailable` | `wrap` | This board is new and has no copy of your key yet | Wait, or ask another board |
| `unavailable` | `record` | The call could not be written to the audit log | Wait |
| `resource_exhausted` | `rate` | More than 60 calls in a minute, or more than 10 at once, or the service is busy with 100 calls of all programs | Wait the seconds that `Retry-After` names, and open values in batches. It is the whole seconds until a call of the minute is free again, and 1 for too many at once ([REQ-KEYS-366](/requirements/keys/#REQ-KEYS-366)). An answer without the header names no time: wait a minute |
| `unauthenticated` | `token` | The token is missing, over, or not good here | Read the file again and try once more. Then tell the operator |
| `permission_denied` | `rule` | Your ServiceAccount may not do this with one of the keys | Stop. The operator changes the list |
| `permission_denied` | `open` | The value does not open with this scope and address, or it is damaged | Stop. Trying again does not help |
| `invalid_argument` | `purpose`, `scope`, `address`, `items`, `authorization`, `message` | A mistake in your request; the field `path` names the place | Stop, and mend the program |
| `unimplemented` | `unimplemented` | sluis does not serve this call | Stop |

- **To wait is to try again after a second, then after two, four and so on, up to a minute, without end.** A lost connection and `deadline_exceeded` are *not now* as well.
- **Keep one connection and use it again.** A connection without an accepted token has 10 seconds, and one ServiceAccount has 16 connections at most, all its pods together.
- **Any word that you do not know follows its code.** New words may be added.
- **A refusal does not say why in full.** `rule` is the same for a key that does not exist and for one that is not yours, so that nobody can try out names. The operator reads the cause in the audit log.
- **Every use of a key is recorded** with your ServiceAccount, the pod, the names of the keys and the time, and never with the value or its address. If the record cannot be written, you get no value.

## An example in Go

```go
package keys

import (
	"context"
	"net/http"
	"os"
	"strings"

	"connectrpc.com/connect"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"atoom.id/common/refusal"
)

// token adds the token of the pod to each request.
type token struct{ next http.RoundTripper }

func (t token) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := os.ReadFile("/var/run/secrets/keys/token")
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(b)))
	return t.next.RoundTrip(r)
}

// New makes a client. The transport trusts the certificate authority of the service.
func New(url string, trusts http.RoundTripper) sealv1alpha1connect.SealServiceClient {
	return sealv1alpha1connect.NewSealServiceClient(&http.Client{Transport: token{trusts}}, url)
}

// Root opens the root key of the program.
func Root(ctx context.Context, c sealv1alpha1connect.SealServiceClient, envelope []byte) ([]byte, error) {
	res, err := c.Open(ctx, connect.NewRequest(&sealv1alpha1.OpenRequest{Items: []*sealv1alpha1.OpenItem{{
		Purpose: "program", Scope: "photos.root", Address: []string{"root"}, Envelope: envelope,
	}}}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetPlaintexts()[0], nil
}

// Wait says whether the call can succeed later, and the word for the log.
func Wait(err error) (bool, string) {
	word, _ := refusal.Reason(err)
	switch connect.CodeOf(err) {
	case connect.CodeUnavailable, connect.CodeResourceExhausted, connect.CodeDeadlineExceeded:
		return true, word
	}
	return false, word
}
```

## What to plan for

- **Open the root when you start, and keep it in memory.** Then your program runs on while sluis is away, and only a start waits for it.
- **Seal with another ServiceAccount than the one that opens,** when the two are different jobs. A thief of the one then cannot do the other.
- **Keep your old way of opening your data until a backup of sluis holds the new key.** The key is made at your first `Seal`. A restore from an older backup does not have it, and what you sealed is then lost.
- **What was opened cannot be taken back.** When an identity was stolen, make new keys and encrypt again; to take the right away only stops the next call.
- **Plan the connections.** One ServiceAccount has 16, so four that use all of theirs fill the 64 of one address. Every ServiceAccount of a declared cluster that shows a token for the service counts, also one that no `ProgramKeys` names. With IPv6 all nodes inside one /64 share these 64. No setting raises them. Keep one connection in each pod, and put at most 64 pods of programs behind one IPv4 address or one IPv6 /64: more go on other nodes, and with IPv6 on nodes in another /64.
- **Let only the pods of your program reach the service.** The firewall of the board sees the node and not the pod, so the cluster has to say which pods may. Your network plugin must enforce a `NetworkPolicy`. This one, in each namespace that has no program with a key here, lets the pods reach everything but the service. List the address of every board that runs `programs`. The second block is for a cluster with IPv6:

  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata:
    name: not-the-keys
  spec:
    podSelector: {}
    policyTypes: [Egress]
    egress:
      - to:
          - ipBlock:
              cidr: 0.0.0.0/0
              except: [192.0.2.11/32, 192.0.2.12/32] # every board that runs programs
          - ipBlock:
              cidr: ::/0
              except: [2001:db8::11/128, 2001:db8::12/128]
          - namespaceSelector: {}
  ```

  A `NetworkPolicy` does not cover pods on the host network, and some network plugins do not match the address of a node with `ipBlock`. So test it: from a pod that it keeps out, the command of step 8 of [the port of programs](/runtimes/bare-metal/#the-port-of-programs) must not print the certificate.
