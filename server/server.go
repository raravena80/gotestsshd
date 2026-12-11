// Copyright © 2018-2026 Ricardo Aravena <raravena80@gmail.com>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package server provides an embeddable SSH and SCP server for Go integration tests.
package server

import (
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"sync/atomic"

	glssh "github.com/gliderlabs/ssh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/testdata"
)

// Failure mode configuration
var (
	activeFailMode  string
	activeFailAfter int32
	connectionCount int32
)

// DefaultPublicKeys parses and returns the standard golang.org/x/crypto/ssh/testdata public keys.
func DefaultPublicKeys() (map[string]ssh.PublicKey, error) {
	n := len(testdata.PEMBytes)
	testSigners := make(map[string]ssh.Signer, n)
	testPrivateKeys := make(map[string]interface{}, n)
	testPublicKeys := make(map[string]ssh.PublicKey, n)

	for t, k := range testdata.PEMBytes {
		var err error
		testPrivateKeys[t], err = ssh.ParseRawPrivateKey(k)
		if err != nil {
			return nil, fmt.Errorf("unable to parse test key %s: %w", t, err)
		}
		testSigners[t], err = ssh.NewSignerFromKey(testPrivateKeys[t])
		if err != nil {
			return nil, fmt.Errorf("unable to create signer for test key %s: %w", t, err)
		}
		testPublicKeys[t] = testSigners[t].PublicKey()
	}
	return testPublicKeys, nil
}

func makeSSHHandler() glssh.Handler {
	rp := regexp.MustCompile("scp")
	return func(s glssh.Session) {
		connNum := atomic.AddInt32(&connectionCount, 1)

		// Check if we should fail at session creation
		if activeFailMode == "session" {
			currentFailAfter := atomic.LoadInt32(&activeFailAfter)
			if currentFailAfter == 0 || connNum > currentFailAfter {
				_ = s.Close()
				return
			}
		}

		cmdline := s.Command()
		if len(cmdline) == 0 {
			_ = s.Close()
			return
		}

		// Handle scp sink commands
		if rp.MatchString(cmdline[0]) {
			if activeFailMode == "pipe" {
				currentFailAfter := atomic.LoadInt32(&activeFailAfter)
				if currentFailAfter == 0 || connNum > currentFailAfter {
					_ = s.Close()
					return
				}
			}

			cmd := exec.Command(cmdline[0], cmdline[1:]...)

			if activeFailMode == "start" {
				currentFailAfter := atomic.LoadInt32(&activeFailAfter)
				if currentFailAfter == 0 || connNum > currentFailAfter {
					_ = s.Close()
					return
				}
			}

			f, err := cmd.StdinPipe()
			if err != nil {
				_ = s.Exit(1)
				return
			}
			if err := cmd.Start(); err != nil {
				_ = f.Close()
				_ = s.Exit(1)
				return
			}
			_, _ = io.Copy(f, s)
			_ = f.Close()
			_ = s.Close()
			_ = cmd.Wait()
			return
		}

		// Standard SSH command echo response for tests
		if s.PublicKey() != nil {
			authorizedKey := ssh.MarshalAuthorizedKey(s.PublicKey())
			_, _ = io.WriteString(s, fmt.Sprintf("public key used by %s:\n", s.User()))
			_, _ = s.Write(authorizedKey)
		}
		_, _ = io.WriteString(s, fmt.Sprintf("Command used %s:\n", cmdline))
		_ = s.Exit(0)
	}
}

func makePublicKeyAuth(publicKeys map[string]ssh.PublicKey) glssh.Option {
	return glssh.PublicKeyAuth(func(ctx glssh.Context, key glssh.PublicKey) bool {
		for _, pubk := range publicKeys {
			if glssh.KeysEqual(key, pubk) {
				return true
			}
		}
		return false
	})
}

// StartEphemeral starts an SSH/SCP test server on a random free local port (or the given port)
// in the background and returns its bound port, a shutdown function, and any error.
func StartEphemeral(publicKeys map[string]ssh.PublicKey, port int, mode string, after int32) (int, func() error, error) {
	if publicKeys == nil {
		var err error
		publicKeys, err = DefaultPublicKeys()
		if err != nil {
			return 0, nil, err
		}
	}

	activeFailMode = mode
	atomic.StoreInt32(&connectionCount, 0)
	atomic.StoreInt32(&activeFailAfter, after)

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, nil, err
	}
	boundPort := ln.Addr().(*net.TCPAddr).Port

	srv := &glssh.Server{
		Addr:    ln.Addr().String(),
		Handler: makeSSHHandler(),
	}
	if err := srv.SetOption(makePublicKeyAuth(publicKeys)); err != nil {
		_ = ln.Close()
		return 0, nil, err
	}

	go func() {
		_ = srv.Serve(ln)
	}()

	return boundPort, srv.Close, nil
}

// StartServer starts the SSH server blocking on the specified port.
func StartServer(publicKeys map[string]ssh.PublicKey, port int, mode string, after int32) {
	activeFailMode = mode
	atomic.StoreInt32(&connectionCount, 0)
	atomic.StoreInt32(&activeFailAfter, after)

	fmt.Println("starting ssh server for scp tests on port", port, "...")
	if activeFailMode != "" {
		fmt.Println("FAIL MODE:", activeFailMode)
	}
	addr := fmt.Sprintf(":%d", port)
	panic(glssh.ListenAndServe(addr, makeSSHHandler(), makePublicKeyAuth(publicKeys)))
}

// Sshd initializes default test keys and starts the blocking server.
func Sshd(port int, mode string, after int32) {
	testPublicKeys, err := DefaultPublicKeys()
	if err != nil {
		panic(err)
	}
	StartServer(testPublicKeys, port, mode, after)
}
