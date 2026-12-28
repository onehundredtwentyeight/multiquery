package main

import (
	"os"

	"github.com/onehundredtwentyeight/multiquery/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
