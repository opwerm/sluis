package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/opwerm/sluis/v2/kits/go/cli"
)

type kubeconfigFlags struct {
	audienceFlags
	server, caFile, name string
}

func (a *app) kubeconfigCommand() command {
	var f kubeconfigFlags
	return command{
		name: "kubeconfig",
		flags: func(fs *flag.FlagSet) {
			f.add(fs)
			fs.StringVar(&f.server, "server", "", "the https URL of the cluster's API server (required)")
			fs.StringVar(&f.caFile, "certificate-authority", "", "a PEM file of the certificates that sign the API server's; the system's when not set")
			fs.StringVar(&f.name, "name", "", "the name of the context, the cluster and the user; the audience when not set")
		},
		run: func(_ context.Context, positional []string, res *result) error {
			if err := f.check("kubeconfig", positional); err != nil {
				return err
			}
			return a.kubeconfig(f, res)
		},
	}
}

// The kubeconfig file, the part of it that is written here (kubeconfig v1).
type kubeConfig struct {
	APIVersion     string             `yaml:"apiVersion" json:"apiVersion"`
	Kind           string             `yaml:"kind" json:"kind"`
	CurrentContext string             `yaml:"current-context" json:"current-context"`
	Clusters       []kubeNamedCluster `yaml:"clusters" json:"clusters"`
	Users          []kubeNamedUser    `yaml:"users" json:"users"`
	Contexts       []kubeNamedContext `yaml:"contexts" json:"contexts"`
}

type kubeNamedCluster struct {
	Name    string      `yaml:"name"`
	Cluster kubeCluster `yaml:"cluster"`
}

type kubeCluster struct {
	Server                   string `yaml:"server"`
	CertificateAuthorityData string `yaml:"certificate-authority-data,omitempty"`
}

type kubeNamedUser struct {
	Name string   `yaml:"name"`
	User kubeUser `yaml:"user"`
}

type kubeUser struct {
	Exec kubeExec `yaml:"exec"`
}

type kubeExec struct {
	APIVersion         string   `yaml:"apiVersion"`
	Command            string   `yaml:"command"`
	Args               []string `yaml:"args"`
	InteractiveMode    string   `yaml:"interactiveMode"`
	ProvideClusterInfo bool     `yaml:"provideClusterInfo"`
	InstallHint        string   `yaml:"installHint"`
}

type kubeNamedContext struct {
	Name    string      `yaml:"name"`
	Context kubeContext `yaml:"context"`
}

type kubeContext struct {
	Cluster string `yaml:"cluster"`
	User    string `yaml:"user"`
}

// kubeconfig prints a kubeconfig whose user is `sluis kube`. It reads no sign-in, writes no file and holds no
// credential.
func (a *app) kubeconfig(f kubeconfigFlags, res *result) error {
	u, err := url.Parse(f.server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return cli.Usage(errors.New("--server is required: an https URL without credentials, query or fragment"))
	}
	args := []string{"kube", "--audience", f.audience}
	if f.issuer != "" {
		if _, err := checkEndpoint(f.issuer); err != nil {
			return cli.Usage(fmt.Errorf("--issuer: %w", err))
		}
		args = append(args, "--issuer", f.issuer)
	}
	if a.boundary != "" {
		args = append(args, "--boundary", a.boundary)
	}
	ca, err := readCA(f.caFile)
	if err != nil {
		return err
	}
	name := f.name
	if name == "" {
		name = f.audience
	}
	c := kubeConfig{
		APIVersion:     "v1",
		Kind:           "Config",
		CurrentContext: name,
		Clusters:       []kubeNamedCluster{{Name: name, Cluster: kubeCluster{Server: f.server, CertificateAuthorityData: ca}}},
		Users: []kubeNamedUser{{Name: name, User: kubeUser{Exec: kubeExec{
			APIVersion:      execAPIVersion,
			Command:         "sluis",
			Args:            args,
			InteractiveMode: "Never",
			InstallHint:     "Install sluis, put it on PATH and run `sluis login`.",
		}}}},
		Contexts: []kubeNamedContext{{Name: name, Context: kubeContext{Cluster: name, User: name}}},
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	res.Kubeconfig = string(b)
	res.Text = strings.TrimSuffix(res.Kubeconfig, "\n")
	return nil
}

// readCA reads the certificate authority file and returns its certificates, base64 encoded. Only certificates are
// taken: a file that holds anything else in PEM, such as a private key, is refused, so that no kubeconfig carries one.
func readCA(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	file, err := os.Open(path) //nolint:gosec // the person names the file
	if err != nil {
		return "", fmt.Errorf("--certificate-authority: %w", err)
	}
	defer func() { _ = file.Close() }()
	rest, err := io.ReadAll(io.LimitReader(file, maxBody))
	if err != nil {
		return "", fmt.Errorf("--certificate-authority: %w", err)
	}
	var out []byte
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return "", refused("kubeconfig.certificate_authority")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", refused("kubeconfig.certificate_authority")
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})...)
	}
	if len(out) == 0 {
		return "", refused("kubeconfig.certificate_authority")
	}
	return base64.StdEncoding.EncodeToString(out), nil
}
