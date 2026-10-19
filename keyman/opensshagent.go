package keyman

import (
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const OpenSSHAgentPipe = `\\.\pipe\openssh-ssh-agent`

// Only identity discovery and signing are delegated. Key management remains
// with the upstream agent, which must listen on a different pipe from ours.
type upstreamAgent interface {
	List() ([]*agent.Key, error)
	SignWithFlags(ssh.PublicKey, []byte, agent.SignatureFlags) (*ssh.Signature, error)
}

type openSSHAgent struct {
	dial func() (net.Conn, error)
}

func newOpenSSHAgent() *openSSHAgent {
	return &openSSHAgent{dial: func() (net.Conn, error) {
		timeout := 500 * time.Millisecond
		return winio.DialPipe(OpenSSHAgentPipe, &timeout)
	}}
}

func (a *openSSHAgent) List() ([]*agent.Key, error) {
	conn, err := a.dial()
	if err != nil {
		return nil, fmt.Errorf("connect to Windows OpenSSH agent: %w", err)
	}
	defer conn.Close()
	// An unavailable upstream must not hold up discovery of local keys.
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, err
	}
	return agent.NewClient(conn).List()
}

func (a *openSSHAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	conn, err := a.dial()
	if err != nil {
		return nil, fmt.Errorf("connect to Windows OpenSSH agent: %w", err)
	}
	defer conn.Close()
	// Do not impose the discovery deadline on a hardware touch/PIN interaction.
	signature, err := agent.NewClient(conn).SignWithFlags(key, data, flags)
	if err != nil {
		return nil, fmt.Errorf("Windows OpenSSH agent signing failed: %w", err)
	}
	return signature, nil
}
