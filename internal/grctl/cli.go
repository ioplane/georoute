package grctl

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ioplane/georoute/internal/controlplane/client"
)

type commandLine struct {
	input                 io.Reader
	prompt                func(context.Context) ([]byte, error)
	out, stderr           io.Writer
	version, commit, mode string
	executed              bool
}

// Run executes a single invocation without changing process globals.
func Run(ctx context.Context, args []string, version, commit string, in io.Reader, out, stderr io.Writer) int {
	cli := commandLine{
		input: in, out: out, stderr: stderr, version: version, commit: commit,
		mode: os.Getenv("GRCTL_OUTPUT"),
	}
	cli.prompt = cli.password
	return cli.run(ctx, args)
}

func (cli *commandLine) run(ctx context.Context, args []string) int {
	root := cli.tree()
	root.SetArgs(args)
	root.SetIn(cli.input)
	root.SetOut(cli.out)
	root.SetErr(cli.stderr)
	cmd, err := root.ExecuteContextC(ctx)
	if ctx.Err() != nil && client.Classify(err).Code != client.Interrupted {
		err = ctx.Err()
	} else if err != nil && !cli.executed {
		if cmd != nil {
			if mode, ok := lookup(cmd, output); ok {
				cli.mode = mode
			}
		}
		err = invalid(err.Error())
	}
	return report(cli.stderr, cli.mode, err)
}

func (cli *commandLine) tree() *cobra.Command {
	root := &cobra.Command{Use: "grctl", SilenceUsage: true, SilenceErrors: true, Args: cobra.NoArgs}
	root.CompletionOptions.DisableDefaultCmd = true
	root.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
	for _, k := range append(keys(), "config", contextName) {
		if k == country {
			continue
		}
		short := ""
		if k == output {
			short = "o"
		}
		root.PersistentFlags().StringP(flagName(k), short, "", strings.ReplaceAll(k, "_", " "))
	}
	for _, group := range []string{"auth", "keys", "breaker", "targets", "manifest", contextName} {
		parent := &cobra.Command{Use: group, Args: cobra.NoArgs, RunE: root.RunE}
		root.AddCommand(parent)
		var names string
		switch group {
		case auth:
			names = "status whoami test"
		case "breaker":
			names = "list show request-override approve-override"
		case "keys":
			names = "list request-add approve-add revoke"
		case "targets":
			names = "list show"
		case "manifest":
			names = "verify"
		case contextName:
			names = "list use set show delete"
		}
		for name := range strings.FieldsSeq(names) {
			cli.add(parent, name)
		}
	}
	for _, name := range []string{
		"version", "completion", "diff", "health", "status", "run", "prefixes",
		"audit", "watch",
	} {
		cli.add(root, name)
	}
	return root
}

func (cli *commandLine) add(parent *cobra.Command, name string) {
	cmd := &cobra.Command{Use: name, Args: cobra.NoArgs, RunE: cli.execute}
	parent.AddCommand(cmd)
	var flags string
	switch cmd.CommandPath() {
	case "grctl completion", "grctl targets show", "grctl breaker show", "grctl context use", "grctl context delete":
		cmd.Args = cobra.ExactArgs(1)
	case "grctl context show":
		cmd.Args = cobra.MaximumNArgs(1)
	case "grctl context set":
		cmd.Args = cobra.ExactArgs(1)
		flags = country
	case "grctl manifest verify":
		flags = "domain manifest artifact key-file"
	case "grctl diff":
		flags = "prev next max-drop-ratio"
	case "grctl status":
		flags = country
	case "grctl run":
		flags = "country target reason idempotency-key"
		cmd.Flags().Bool("wait", false, "poll until the run finishes")
		cmd.Flags().Bool("dry-run", false, "calculate without publishing")
	case "grctl prefixes":
		flags = "country family policy limit page-token"
	case "grctl breaker list":
		flags = "country target"
	default:
		flags = adminFlags(cmd)
	}
	for k := range strings.FieldsSeq(flags) {
		cmd.Flags().String(k, "", strings.ReplaceAll(k, "-", " "))
	}
}

func adminFlags(cmd *cobra.Command) string {
	var flags string
	switch cmd.CommandPath() {
	case "grctl watch":
		flags = country
		cmd.Flags().StringArray("type", nil, "event type (repeatable)")
	case "grctl audit":
		flags = "since until actor action limit page-token"
	case "grctl keys list":
		flags = "limit page-token"
	case "grctl breaker request-override":
		cmd.Args = cobra.ExactArgs(1)
		flags = "candidate-sha256 reason idempotency-key"
	case "grctl breaker approve-override", "grctl keys approve-add", "grctl keys revoke":
		cmd.Args = cobra.ExactArgs(1)
		flags = "reason idempotency-key"
	case "grctl keys request-add":
		flags = "subject role public-key-file reason idempotency-key"
		cmd.Flags().String("auth-scheme", "ed25519", "new key authentication scheme")
	}
	return flags
}

const retryFlag = "idempotency-key"

func retryKey(cmd *cobra.Command) (string, error) {
	if cmd.Flags().Lookup(retryFlag) == nil {
		return "", nil
	}
	if !cmd.Flags().Changed(retryFlag) {
		if err := cmd.Flags().Set(retryFlag, uuid.NewString()); err != nil {
			return "", invalid(retryFlag)
		}
	}
	key := flag(cmd, retryFlag)
	id, err := uuid.Parse(key)
	if err != nil || id.String() != key {
		return "", invalid(retryFlag)
	}
	return key, nil
}

func (cli *commandLine) execute(cmd *cobra.Command, args []string) error {
	cli.executed = true
	if cmd.Name() == "completion" {
		return cli.completion(cmd.Root(), args[0])
	}
	if mode, ok := lookup(cmd, output); ok {
		cli.mode = mode
	}
	cfg, path, err := readConfig(cmd)
	if err != nil {
		return err
	}
	v, err := cfg.resolve(cmd)
	if v != nil {
		cli.mode = v[output]
	}
	if err != nil {
		return err
	}
	duration, err := time.ParseDuration(v[timeout])
	if err != nil {
		return invalid(timeout)
	}
	if cmd.Name() == "watch" {
		return cli.watch(cmd, v, duration)
	}
	key, err := retryKey(cmd)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), duration)
	defer cancel()
	err = cli.executeTimed(ctx, cmd, args, cfg, path, v)
	if key != "" && err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("command: %w", ctx.Err())
		}
		f := client.Classify(err)
		if f.Code == client.Interrupted || f.Code == client.Runtime {
			f.Message = fmt.Sprintf("%s (Idempotency-Key: %s)", f.Message, key)
			return &f
		}
	}
	return err
}

func (cli *commandLine) executeTimed(ctx context.Context, cmd *cobra.Command, args []string,
	cfg config, path string, v settings,
) error {
	if ctx.Err() != nil {
		return fmt.Errorf("command: %w", ctx.Err())
	}
	result, err := cli.dispatch(ctx, cmd, args, cfg, path, v)
	if result != nil {
		if e := render(cli.out, cli.mode, result); e != nil {
			return e
		}
	}
	if err == nil && ctx.Err() != nil {
		return fmt.Errorf("command: %w", ctx.Err())
	}
	return err
}

func (cli *commandLine) dispatch(ctx context.Context, cmd *cobra.Command, args []string,
	cfg config, path string, v settings,
) (any, error) {
	if cmd.Parent().Name() == contextName {
		return cfg.manage(cmd, args, path)
	}
	switch cmd.CommandPath() {
	case "grctl version":
		return map[string]string{
			"version": cli.version, "commit": cli.commit,
			"go_version": runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH,
		}, nil
	case "grctl diff":
		return diff(cmd)
	case "grctl manifest verify":
		return verify(cmd, cli.stderr)
	case "grctl auth status":
		source := "ssh-agent"
		if v[auth] == automation {
			source = hmacFile
		} else if os.Getenv("SSH_AUTH_SOCK") == "" {
			source = identityFile
		}
		return map[string]string{
			"method": v[auth], principal: v[principal], keyID: v[keyID],
			"fingerprint": v[fingerprint], "key_source": source,
		}, nil
	default:
		return cli.remote(ctx, cmd, args, v)
	}
}

func (cli *commandLine) completion(root *cobra.Command, shell string) error {
	var err error
	switch shell {
	case "bash":
		err = root.GenBashCompletionV2(cli.out, true)
	case "zsh":
		err = root.GenZshCompletion(cli.out)
	case "fish":
		err = root.GenFishCompletion(cli.out, true)
	default:
		return invalid("shell")
	}
	if err != nil {
		return fmt.Errorf("completion: %w", err)
	}
	return nil
}
