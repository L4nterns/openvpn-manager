package main

import (
	"os"

	"ovpn-manager/internal/authverify"
)

func main() {
	if len(os.Args) >= 2 && os.Args[1] == authverify.Subcommand {
		os.Exit(authverify.Run(os.Args[2:], nil))
	}
	os.Exit(2)
}
