# gotestsshd [![CI](https://github.com/raravena80/gotestsshd/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/raravena80/gotestsshd/actions/workflows/ci.yml) [![Go Reference](https://pkg.go.dev/badge/github.com/raravena80/gotestsshd.svg)](https://pkg.go.dev/github.com/raravena80/gotestsshd) [![Go Version](https://img.shields.io/github/go-mod/go-version/raravena80/gotestsshd)](https://github.com/raravena80/gotestsshd/blob/main/go.mod) [![Release](https://img.shields.io/github/v/tag/raravena80/gotestsshd?label=release)](https://github.com/raravena80/gotestsshd/tags) [![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-brightgreen)](https://github.com/raravena80/gotestsshd/actions/workflows/ci.yml) [![Apache Licensed](https://img.shields.io/badge/license-Apache2.0-blue.svg)](https://raw.githubusercontent.com/raravena80/gotestsshd/main/LICENSE)

`gotestsshd` is a lightweight, embeddable SSH and SCP server in Go for integration and unit testing of SSH clients (such as [`ya`](https://github.com/raravena80/ya) and [`sshrunner`](https://github.com/raravena80/sshrunner)).

## Features

- **In-Process Ephemeral Server (`server.StartEphemeral`)**: Spin up an isolated SSH + SCP test server on a random free local port (`127.0.0.1:0`) with a clean `closeFn()` teardown.
- **Built-in `golang.org/x/crypto/ssh/testdata` Keys**: Pre-configured with standard Go `testdata.PEMBytes` (`rsa`, `dsa`, `ecdsa`, `ed25519`) public keys.
- **Fault Injection Modes (`--fail-mode`, `--fail-after`)**: Simulate connection/session drops (`session`), broken pipes (`pipe`), or command startup failures (`start`) after `N` connections.

## Architecture

```mermaid
flowchart LR
    Test["Go Test Suite (ya / sshrunner)"] -->|StartEphemeral| Server["gotestsshd (127.0.0.1:ephemeral)"]
    Server --> Auth["testdata.PEMBytes PublicKey Auth"]
    Auth --> Fault["Fault Injector (none | session | pipe | start)"]
    Fault --> Exec["SSH Command Echo / SCP Sink"]
```

## Library Usage (In Go Tests)

```go
package mypkg_test

import (
	"testing"
	"github.com/raravena80/gotestsshd/server"
)

func TestSSHClient(t *testing.T) {
	port, closeServer, err := server.StartEphemeral(nil, 0, "", 0)
	if err != nil {
		t.Fatalf("failed to start test sshd: %v", err)
	}
	defer closeServer()

	// Connect your SSH/SCP client to 127.0.0.1:port
	_ = port
}
```

## CLI Usage

```text
gotestsshd is a lightweight embeddable SSH and SCP server for testing SSH clients in Go.

Usage:
  gotestsshd [flags]

Flags:
      --config string      config file (default is $HOME/.gotestsshd.yaml)
      --fail-after int     Number of connections to accept before failing (0 = fail immediately)
      --fail-mode string   Failure mode: 'session', 'pipe', 'start', or 'none' (default)
  -h, --help               help for gotestsshd
  -p, --port int           Port to bind server on (default 2224)
  -v, --version            version for gotestsshd
```
