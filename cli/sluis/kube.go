package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"time"

	"github.com/opwerm/sluis/v2/kits/go/cli"
)

const (
	// execAPIVersion is the version of the Kubernetes client-go credential plugin protocol that `sluis kube` speaks.
	execAPIVersion = "client.authentication.k8s.io/v1"
	// execEarly is how long before the token ends the credential is declared to end, so that kubectl asks again while
	// the token is still good.
	execEarly = 30 * time.Second
)

// execCredential is the ExecCredential object a credential plugin prints.
type execCredential struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Status     execStatus `json:"status"`
}

type execStatus struct {
	ExpirationTimestamp string `json:"expirationTimestamp"`
	Token               string `json:"token"`
}

// audienceFlags are the flags of the commands that get a token for an audience.
type audienceFlags struct{ issuer, audience string }

func (f *audienceFlags) add(fs *flag.FlagSet) {
	fs.StringVar(&f.issuer, "issuer", "", "the issuer URL; from the cache when only one is signed in")
	fs.StringVar(&f.audience, "audience", "", "the client id of the audience (required)")
}

func (f *audienceFlags) check(command string, positional []string) error {
	if len(positional) > 0 {
		return cli.Usage(errors.New(command + " takes no argument"))
	}
	if f.audience == "" {
		return cli.Usage(errors.New("--audience is required"))
	}
	return nil
}

func (a *app) kubeCommand() command {
	var f audienceFlags
	return command{
		name:  "kube",
		flags: f.add,
		run: func(ctx context.Context, positional []string, res *result) error {
			if err := f.check("kube", positional); err != nil {
				return err
			}
			return a.kube(ctx, f, res)
		},
	}
}

// kube is the credential plugin that a kubeconfig runs: the token of `sluis token` as an ExecCredential. Standard
// output holds that object and nothing else.
func (a *app) kube(ctx context.Context, f audienceFlags, res *result) error {
	// Before any token is asked for: a client that expects another version could not read the answer.
	if err := checkExecInfo(a.getenv("KUBERNETES_EXEC_INFO")); err != nil {
		return err
	}
	e, _, err := a.accessToken(ctx, f.issuer, f.audience, "")
	if err != nil {
		return err
	}
	c := &execCredential{
		APIVersion: execAPIVersion,
		Kind:       "ExecCredential",
		Status: execStatus{
			ExpirationTimestamp: e.ExpiresAt.Add(-execEarly).UTC().Format(time.RFC3339),
			Token:               e.AccessToken,
		},
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	res.ExecCredential, res.Text = c, string(b)
	return nil
}

// checkExecInfo reads KUBERNETES_EXEC_INFO, which kubectl sets for a credential plugin. Unset is fine: a person may
// run the command by hand.
func checkExecInfo(info string) error {
	if info == "" {
		return nil
	}
	var in struct {
		APIVersion string `json:"apiVersion"`
	}
	if err := json.Unmarshal([]byte(info), &in); err != nil {
		return cli.Usage(errors.New("KUBERNETES_EXEC_INFO is not a JSON object"))
	}
	if in.APIVersion != execAPIVersion {
		return cli.Usage(errors.New("KUBERNETES_EXEC_INFO asks for another apiVersion; sluis kube speaks " + execAPIVersion +
			" only: set it as the apiVersion of the exec entry in the kubeconfig"))
	}
	return nil
}
