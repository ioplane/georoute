// Command metadata captures CI artifacts without shell redirection.
package main

import (
	"context"
	"log"
	"os"
	"os/exec"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected one metadata type")
	}
	const binary = "georoute-linux-amd64"
	ctx := context.Background()
	var cmd *exec.Cmd
	var path string
	switch os.Args[1] {
	case "checksum":
		cmd = exec.CommandContext(ctx, "sha256sum", binary)
		path = "SHA256SUMS"
	case "modules":
		cmd = exec.CommandContext(ctx, "go", "version", "-m", binary)
		path = "modules.txt"
	default:
		log.Fatal("unknown metadata type")
	}
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		log.Fatal(err)
	}
	err = os.WriteFile(path, data, 0o600)
	if err != nil {
		log.Fatal(err)
	}
}
