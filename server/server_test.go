package server

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/testdata"
)

func dialTestServer(port int, keyType string) (*ssh.Client, error) {
	priv, err := ssh.ParseRawPrivateKey(testdata.PEMBytes[keyType])
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            "testuser",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	return ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), cfg)
}

func TestStartEphemeralSSH(t *testing.T) {
	port, closeFn, err := StartEphemeral(nil, 0, "", 0)
	if err != nil {
		t.Fatalf("StartEphemeral failed: %v", err)
	}
	defer func() { _ = closeFn() }()

	client, err := dialTestServer(port, "rsa")
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession failed: %v", err)
	}
	defer func() { _ = sess.Close() }()

	var out bytes.Buffer
	sess.Stdout = &out
	if err := sess.Run("uptime"); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !bytes.Contains(out.Bytes(), []byte("Command used [uptime]")) {
		t.Fatalf("unexpected output: %s", out.String())
	}
}

func TestStartEphemeralFailModeSession(t *testing.T) {
	port, closeFn, err := StartEphemeral(nil, 0, "session", 1)
	if err != nil {
		t.Fatalf("StartEphemeral failed: %v", err)
	}
	defer func() { _ = closeFn() }()

	// Connection 1 succeeds
	c1, err := dialTestServer(port, "rsa")
	if err != nil {
		t.Fatalf("dial 1 failed: %v", err)
	}
	s1, err := c1.NewSession()
	if err != nil {
		t.Fatalf("session 1 failed: %v", err)
	}
	_ = s1.Run("ls")
	_ = s1.Close()
	_ = c1.Close()

	// Connection 2 (> failAfter=1) closes immediately
	c2, err := dialTestServer(port, "rsa")
	if err != nil {
		t.Fatalf("dial 2 failed: %v", err)
	}
	defer func() { _ = c2.Close() }()
	s2, err := c2.NewSession()
	if err == nil {
		_ = s2.Run("ls")
		_ = s2.Close()
	}
}

func TestDefaultPublicKeys(t *testing.T) {
	keys, err := DefaultPublicKeys()
	if err != nil {
		t.Fatalf("DefaultPublicKeys failed: %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("expected non-empty public keys map")
	}
}
