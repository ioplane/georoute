package grctl

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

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
	for _, group := range []string{"auth", "breaker", "targets", "manifest", contextName} {
		parent := &cobra.Command{Use: group, Args: cobra.NoArgs, RunE: root.RunE}
		root.AddCommand(parent)
		var names string
		switch group {
		case auth:
			names = "status whoami test"
		case "breaker", "targets":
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
	for _, name := range []string{"version", "completion", "diff", "health", "status", "run", "prefixes"} {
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
	}
	for k := range strings.FieldsSeq(flags) {
		cmd.Flags().String(k, "", strings.ReplaceAll(k, "-", " "))
	}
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
	ctx, cancel := context.WithTimeout(cmd.Context(), duration)
	defer cancel()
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
