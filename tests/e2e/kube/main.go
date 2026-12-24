// Command kube is the smoke of `sluis kube`, `sluis kubeconfig` and `sluis aws` against the local installation that
// `just local-up` started, with the identity provider of `just local-idp`: `just local-kube-smoke`.
//
// It starts etcd and a Kubernetes API server in containers on the installation's network, with keys and certificates
// made for the run, and an AuthenticationConfiguration that trusts the installation's issuer. It signs alice in with the
// real `sluis login`, and then runs kubectl with the file `sluis kubeconfig` printed, so that the API server itself
// verifies the token. `sluis aws` is run against a fake STS inside this process, which verifies the token against the
// issuer's /jwks. Nothing here touches another cluster: every kubectl call names the run's own kubeconfig.
//
// Against another installation: SLUIS_E2E_HOST, SLUIS_E2E_FRONT (its HTTPS forwarder, an IP address on port 443) and
// SLUIS_E2E_CA (PEM). It needs the clients k8s:local and aws:local:deployer of the local installation.
//
// It prints no token and no secret. It removes the containers and the temporary directory it made, also after a failure
// or Ctrl-C. It is test code, not product code.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	err := smoke(ctx)
	cancel()
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "kube smoke: FAILED:", err)
		os.Exit(1)
	}
	fmt.Println("kube smoke: ok")
}

// step is one numbered step of the smoke.
type step struct {
	title string
	run   func(context.Context) error
}

func smoke(ctx context.Context) (err error) {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	r, err := newRun(cfg)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			r.cluster.diagnose()
		}
		r.close()
	}()
	steps := []step{
		{"sluis login: alice with a password and a one-time code", r.signIn},
		{"etcd and kube-apiserver, trusting the installation's issuer", r.startCluster},
		{"a ClusterRoleBinding for a group alice has", r.bind},
		{"(a) sluis kubeconfig, then kubectl auth whoami", r.whoami},
		{"(b) a read inside the binding", r.allowedRead},
		{"(c) a read outside the binding is 403", r.forbiddenRead},
		{"(d) a token for another audience is 401", r.otherAudience},
		{"sluis aws against a fake STS (AssumeRoleWithWebIdentity)", r.aws},
		{"(f) kubectl calls at the same time, on an ended access token", r.concurrent},
		{"(e) after sluis logout the next kubectl call fails", r.afterLogout},
	}
	for i, s := range steps {
		fmt.Printf("\n== %d. %s\n", i+1, s.title)
		start := time.Now()
		if err := s.run(ctx); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("step %d: stopped: %w", i+1, ctx.Err())
			}
			return fmt.Errorf("step %d (%s): %w", i+1, s.title, err)
		}
		fmt.Printf("ok (%.1fs)\n", time.Since(start).Seconds())
	}
	return nil
}
