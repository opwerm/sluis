// Command config-seed is the config seeder of the local installation and of the boards (docs/runtimes/local.md, "The first
// start"): it writes the config sources of tests/installations/local/config/ as the plain documents the file driver serves,
// and copies the bootstrap file. It is a test harness tool, never part of a product binary.
//
//	go run ./tools/harness/config-seed -config tests/installations/local/config -bootstrap tests/installations/local/bootstrap.yaml \
//	    -out .cache/local/seed/config -bootstrap-out .cache/local/seed/bootstrap.yaml
//
// No configuration is signed: a document is the payload itself, and what makes it trustworthy is the path that delivers it
// (the directory the file driver reads is writable by the operator and read-only to the services). A source file `<segment>.json`
// (JSON in the Protobuf JSON mapping, ADR 0066), `<segment>.cedar` (a policy) or `grant-vocabulary.yaml` becomes
// `<segment>.jws`, the file name the driver reads (the extension is the driver's, not a signature), holding the source as it is
// but for the fills below. The recipients, the slot map and the subjects are filled into the JSON sources structurally; a
// source that nothing fills is copied byte for byte.
//
// The keys of the KeyPlan and of the BackupPlan have one form (ADR 0101): P-384 keys (-recipients, -recovery-keys as
// SubjectPublicKeyInfo), or pairs (-node-keys, -recovery-keys as public pairs, -backup-keys), whose labels this tool
// computes. Mixed input is refused, and nothing is written. -remove-unlisted-wraps sets the switch of the KeyPlan by which
// key@ deletes the wraps for recipients that the plan no longer lists (docs/operations/pairs.md). -new-backup-keys writes a
// file for -backup-keys with new pairs.
//
// A source names a test user's account by the placeholder {{sub:<user>}}, and `-subjects` gives the values: the local
// installation binds its test users by `sub` (REQ-SUBJ-044), and the identity provider makes a user's `sub` when it
// imports its realm, so the harness reads it there first (tools/harness/upstream-subjects) and this tool fills it in.
//
// With -edit it seeds nothing and changes the harness's copy of the sources in -config in place, structurally: each -purpose
// (a JSON object of a KeyPurposePlan) is added to the KeyPlan before the purpose data, and -token-certificate turns the
// Boundary's token certificate on. The preset `certificate` of the local installation and a board run with the intermediate
// use it on their copy (deploy/local/local.sh, deploy/boards/prepare.sh):
//
//	go run ./tools/harness/config-seed -edit -config .cache/local/config \
//	    -purpose '{"purpose": "x509-intermediate", "algorithm": "ES384", "slot": "9c"}' -token-certificate
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	configDir := flag.String("config", "tests/installations/local/config", "the directory of the config sources")
	template := flag.String("bootstrap", "tests/installations/local/bootstrap.yaml", "the bootstrap file that is copied to -bootstrap-out")
	out := flag.String("out", "", "the directory that receives the plain documents <segment>.jws")
	bootstrapOut := flag.String("bootstrap-out", "", "the path of the bootstrap file to write (a copy of -bootstrap); none when empty")
	recipients := flag.String("recipients", "", "a file with the thumbprints of the wrap recipients, one per line (# starts a comment); they fill the empty list of the KeyPlan source")
	recoveryKeys := flag.String("recovery-keys", "", "a file with the public keys of the backup recovery recipients, one per line in base64url without padding (# starts a comment); they become recovery_keys of the KeyPlan: each a SubjectPublicKeyInfo, whose thumbprint goes in -recipients, or a public pair")
	nodeKeys := flag.String("node-keys", "", "a file with the public pairs of the nodes, one per line as key@'s check prints it after \"pair public key: \" (# starts a comment); they become node_keys of the KeyPlan, and the recipients are computed (not with -recipients)")
	backupKeysFile := flag.String("backup-keys", "", "a file with lines `<role> <public pair>` that replace the P-384 keys of the BackupPlan (# starts a comment)")
	removeUnlisted := flag.Bool("remove-unlisted-wraps", false, "set remove_unlisted_wraps of the KeyPlan: key@ then DELETES the wraps for recipients that the plan does not list; it needs recipients in the input")
	newBackup := flag.String("new-backup-keys", "", "make a new pair for each role of a BackupPlan, write the public halves to this new file as -backup-keys reads it, and seed nothing; the private halves are kept nowhere")
	subjectsFile := flag.String("subjects", "", "a file with the subjects of the test users, a user and its sub on each line (# starts a comment); each fills the placeholder {{sub:<user>}} of a source")
	slotMap := flag.String("slot-map", "", "a file with the slot map entries of the nodes, one JSON object per line as key@'s check prints it after \"slot map: \" (# starts a comment); they fill the empty slot map of the KeyPlan source")
	edit := flag.Bool("edit", false, "change the copy of the sources in -config in place (-purpose, -token-certificate) and seed nothing")
	var purposes multi
	flag.Var(&purposes, "purpose", "with -edit: a KeyPurposePlan as a JSON object, added to the KeyPlan before the purpose data (repeatable)")
	tokenCert := flag.Bool("token-certificate", false, "with -edit: turn the Boundary's token certificate on")
	flag.Parse()
	if *newBackup != "" {
		if flag.NArg() != 0 || flag.NFlag() != 1 {
			fmt.Fprintln(os.Stderr, "config-seed: -new-backup-keys goes alone")
			os.Exit(2)
		}
		if err := NewBackupKeys(*newBackup); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *edit {
		if flag.NArg() != 0 || (len(purposes) == 0 && !*tokenCert) {
			fmt.Fprintln(os.Stderr, "config-seed: -edit needs -purpose or -token-certificate, and there are no arguments")
			os.Exit(2)
		}
		if err := Edit(*configDir, purposes, *tokenCert); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(purposes) > 0 || *tokenCert {
		fmt.Fprintln(os.Stderr, "config-seed: -purpose and -token-certificate go with -edit")
		os.Exit(2)
	}
	if flag.NArg() != 0 || *out == "" {
		fmt.Fprintln(os.Stderr, "config-seed: -out is required, and there are no arguments")
		os.Exit(2)
	}
	var ids []string
	if *recipients != "" {
		var err error
		if ids, err = readRecipients(*recipients); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: %v\n", err)
			os.Exit(1)
		}
	}
	var subjects map[string]string
	if *subjectsFile != "" {
		var err error
		if subjects, err = readSubjects(*subjectsFile); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: %v\n", err)
			os.Exit(1)
		}
	}
	var entries []string
	if *slotMap != "" {
		var err error
		if entries, err = readLines(*slotMap); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: slot map: %v\n", err)
			os.Exit(1)
		}
	}
	var recovery []string
	if *recoveryKeys != "" {
		var err error
		if recovery, err = readLines(*recoveryKeys); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: recovery keys: %v\n", err)
			os.Exit(1)
		}
	}
	var nodes, backup []string
	if *nodeKeys != "" {
		var err error
		if nodes, err = readLines(*nodeKeys); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: node keys: %v\n", err)
			os.Exit(1)
		}
	}
	if *backupKeysFile != "" {
		var err error
		if backup, err = readLines(*backupKeysFile); err != nil {
			fmt.Fprintf(os.Stderr, "config-seed: backup keys: %v\n", err)
			os.Exit(1)
		}
	}
	docs, err := Run(Options{
		ConfigDir: *configDir, BootstrapTemplate: *template, Out: *out, BootstrapOut: *bootstrapOut,
		Recipients: ids, RecoveryKeys: recovery, NodeKeys: nodes, BackupKeys: backup, Subjects: subjects, SlotMap: entries,
		RemoveUnlistedWraps: *removeUnlisted,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "config-seed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("config-seed: %d plain documents written (%s)\n", len(docs), strings.Join(docs, " "))
}

// multi is a flag that may be given more than once.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, " ") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// readRecipients reads the thumbprints of a file: one per line, blank lines and # comments left out. A file that
// holds none lists none.
func readRecipients(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the harness's own state file
	if err != nil {
		return nil, fmt.Errorf("recipients: %w", err)
	}
	var ids []string
	for l := range strings.SplitSeq(string(b), "\n") {
		if l, _, _ = strings.Cut(l, "#"); strings.TrimSpace(l) != "" {
			ids = append(ids, strings.TrimSpace(l))
		}
	}
	return ids, nil
}

// readSubjects reads the subjects of the test users: `<user> <sub>` a line, blank lines and # comments left out. A user
// named twice is an error.
func readSubjects(path string) (map[string]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the harness's own state file
	if err != nil {
		return nil, fmt.Errorf("subjects: %w", err)
	}
	out := map[string]string{}
	for l := range strings.SplitSeq(string(b), "\n") {
		l, _, _ = strings.Cut(l, "#")
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, errors.New("subjects: a line is not `<user> <sub>`")
		}
		if _, dup := out[f[0]]; dup {
			return nil, fmt.Errorf("subjects: %q is named twice", f[0])
		}
		out[f[0]] = f[1]
	}
	return out, nil
}

// readLines reads the non-empty lines of a file that do not start with #.
func readLines(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the harness's own state file
	if err != nil {
		return nil, err
	}
	var out []string
	for l := range strings.SplitSeq(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, nil
}
