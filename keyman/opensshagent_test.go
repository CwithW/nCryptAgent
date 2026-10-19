package keyman

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"ncryptagent/keyman/listeners"
	"net"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type observedUpstream struct {
	agent.ExtendedAgent
	listErr error
	signErr error
	signs   int
}

func (u *observedUpstream) List() ([]*agent.Key, error) {
	if u.listErr != nil {
		return nil, u.listErr
	}
	return u.ExtendedAgent.List()
}

func (u *observedUpstream) SignWithFlags(k ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	u.signs++
	if u.signErr != nil {
		return nil, u.signErr
	}
	return u.ExtendedAgent.SignWithFlags(k, data, flags)
}

func testUpstream(t *testing.T, keys ...*Key) *observedUpstream {
	t.Helper()
	ring := agent.NewKeyring()
	for _, k := range keys {
		if err := ring.Add(agent.AddedKey{PrivateKey: *k.signer, Comment: "upstream"}); err != nil {
			t.Fatal(err)
		}
	}
	return &observedUpstream{ExtendedAgent: ring.(agent.ExtendedAgent)}
}

func TestAgentListMergesUpstreamAndPrefersLocalDuplicates(t *testing.T) {
	a, local := newRecoveryTestAgent(t)
	_, external := newRecoveryTestAgent(t)
	a.upstream = testUpstream(t, local, external)
	ids, err := a.List()
	if err != nil || len(ids) != 2 {
		t.Fatalf("identities = %d, error = %v; want two unique keys", len(ids), err)
	}
	if ids[0].Comment != local.Name || !bytes.Equal(ids[0].Blob, (*local.SSHPublicKey).Marshal()) {
		t.Fatal("local identity must take precedence over upstream duplicate")
	}
}

func TestAgentForwardsUnknownKeyAndPreservesRSAFlags(t *testing.T) {
	a, _ := newRecoveryTestAgent(t)
	_, external := newRecoveryTestAgent(t)
	u := testUpstream(t, external)
	a.upstream = u
	data := []byte("forwarded SSH request")
	sig, err := a.SignWithFlags(*external.SSHPublicKey, data, agent.SignatureFlagRsaSha512)
	if err != nil {
		t.Fatal(err)
	}
	if u.signs != 1 || sig.Format != ssh.KeyAlgoRSASHA512 {
		t.Fatalf("sign count = %d, format = %s", u.signs, sig.Format)
	}
	if err := (*external.SSHPublicKey).Verify(data, sig); err != nil {
		t.Fatal(err)
	}
}

func TestLocalFailuresNeverFallThroughToUpstream(t *testing.T) {
	a, local := newRecoveryTestAgent(t)
	u := testUpstream(t, local)
	a.upstream = u
	absent := errors.New("local reader unavailable")
	_, err := a.signWithFlags(*local.SSHPublicKey, nil, 0, func(*KeyConfig) (*Key, error) {
		return nil, absent
	})
	if !errors.Is(err, absent) || u.signs != 0 {
		t.Fatalf("local recovery error = %v, upstream signs = %d", err, u.signs)
	}
	a.km.setKey(local)
	if _, err := a.Sign(*local.SSHPublicKey, nil); err != nil {
		t.Fatal(err)
	}
	if u.signs != 0 {
		t.Fatal("local duplicate was forwarded")
	}
	cancelled := errors.New("PIN cancelled")
	signer := crypto.Signer(rejectedSigner{Signer: *local.signer, err: cancelled})
	local.signer = &signer
	if _, err := a.Sign(*local.SSHPublicKey, nil); !errors.Is(err, cancelled) || u.signs != 0 {
		t.Fatalf("local PIN error = %v, upstream signs = %d", err, u.signs)
	}
}

func TestUnavailableUpstreamDoesNotHideLocalIdentities(t *testing.T) {
	a, _ := newRecoveryTestAgent(t)
	_, external := newRecoveryTestAgent(t)
	unavailable := errors.New("OpenSSH service stopped")
	a.upstream = &observedUpstream{listErr: unavailable, signErr: unavailable}
	ids, err := a.List()
	if err != nil || len(ids) != 1 {
		t.Fatalf("local list = %v, error = %v", ids, err)
	}
	if _, err := a.Sign(*external.SSHPublicKey, nil); !errors.Is(err, unavailable) {
		t.Fatalf("unknown key error = %v, want upstream connection error", err)
	}
	a.km.Keys = nil
	a.upstream = testUpstream(t, external)
	ids, err = a.List()
	if err != nil || len(ids) != 1 {
		t.Fatal("an empty local store must still list upstream keys")
	}
}

type countedUpstreamConn struct {
	net.Conn
	closed *int32
}

func (c *countedUpstreamConn) Close() error {
	atomic.AddInt32(c.closed, 1)
	return c.Conn.Close()
}

func pipeUpstream(serverAgent agent.Agent, closed *int32) *openSSHAgent {
	return &openSSHAgent{dial: func() (net.Conn, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			agent.ServeAgent(serverAgent, server)
		}()
		return &countedUpstreamConn{Conn: client, closed: closed}, nil
	}}
}

func TestOpenSSHTransportClosesConnectionsAndPreservesSignatures(t *testing.T) {
	_, external := newRecoveryTestAgent(t)
	var closed int32
	u := pipeUpstream(testUpstream(t, external), &closed)
	ids, err := u.List()
	if err != nil || len(ids) != 1 {
		t.Fatalf("upstream identities = %v, error = %v", ids, err)
	}
	data := []byte("agent protocol transport")
	sig, err := u.SignWithFlags(*external.SSHPublicKey, data, agent.SignatureFlagRsaSha256)
	if err != nil {
		t.Fatal(err)
	}
	if err := (*external.SSHPublicKey).Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if count := atomic.LoadInt32(&closed); count != 2 {
		t.Fatalf("closed connections = %d, want 2", count)
	}
	if listeners.NAMED_PIPE == OpenSSHAgentPipe {
		t.Fatal("listening and upstream pipes must differ to prevent forwarding loops")
	}
}

type fidoUpstream struct {
	agent.ExtendedAgent
	key       ssh.PublicKey
	signature *ssh.Signature
}

func (u *fidoUpstream) List() ([]*agent.Key, error) {
	return []*agent.Key{{Format: u.key.Type(), Blob: u.key.Marshal(), Comment: "FIDO test"}}, nil
}

func (u *fidoUpstream) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if !bytes.Equal(key.Marshal(), u.key.Marshal()) || string(data) != "FIDO request" || flags != 0 {
		return nil, errors.New("FIDO request changed during forwarding")
	}
	return u.signature, nil
}

func TestFIDOForwardingPreservesAuthenticatorFlagsAndCounter(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Type        string
		Curve       string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", elliptic.Marshal(elliptic.P256(), private.X, private.Y), "ssh:test"}))
	if err != nil {
		t.Fatal(err)
	}
	want := &ssh.Signature{Format: ssh.KeyAlgoSKECDSA256, Blob: []byte{1, 2, 3}, Rest: []byte{5, 0, 0, 0, 42}}
	var closed int32
	u := pipeUpstream(&fidoUpstream{key: key, signature: want}, &closed)
	a, _ := newRecoveryTestAgent(t)
	a.upstream = u
	ids, err := a.List()
	if err != nil || len(ids) != 2 || !bytes.Equal(ids[1].Blob, key.Marshal()) {
		t.Fatalf("FIDO identity discovery failed: %v", err)
	}
	got, err := a.Sign(key, []byte("FIDO request"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != want.Format || !bytes.Equal(got.Blob, want.Blob) || !bytes.Equal(got.Rest, want.Rest) {
		t.Fatalf("FIDO signature changed: got %#v, want %#v", got, want)
	}
}
