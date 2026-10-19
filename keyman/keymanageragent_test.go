package keyman

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func newRecoveryTestAgent(t *testing.T) (*KeyManagerAgent, *Key) {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signer := crypto.Signer(private)
	k := &Key{
		Name: "test", Type: "NCRYPT", SSHPublicKey: &public, signer: &signer,
		config: &KeyConfig{Name: "test", Type: "NCRYPT", NoPin: true},
	}
	km := &KeyManager{
		Keys:   map[string]*Key{},
		config: &KeyManagerConfig{DisableNotifications: true},
	}
	km.sshAgent.km = km
	missing := *k
	missing.Missing, missing.signer = true, nil
	missing.LoadError = errors.New("reader absent at startup")
	km.setKey(&missing)
	return &km.sshAgent, k
}

func TestSigningRecoversMissingKeyInSameRequest(t *testing.T) {
	for _, flags := range []agent.SignatureFlags{0, agent.SignatureFlagRsaSha256, agent.SignatureFlagRsaSha512} {
		t.Run(fmt.Sprint(flags), func(t *testing.T) {
			a, recovered := newRecoveryTestAgent(t)
			loads := 0
			load := func(kc *KeyConfig) (*Key, error) {
				loads++
				if kc != recovered.config {
					t.Fatal("reloaded an unrelated key")
				}
				a.km.setKey(recovered)
				return recovered, nil
			}
			data := []byte("SSH agent recovery regression")
			for i := 0; i < 2; i++ {
				sig, err := a.signWithFlags(*recovered.SSHPublicKey, data, flags, load)
				if err != nil {
					t.Fatal(err)
				}
				if err := (*recovered.SSHPublicKey).Verify(data, sig); err != nil {
					t.Fatalf("signature verification failed: %v", err)
				}
			}
			if loads != 1 {
				t.Fatalf("loads = %d, want one recovery followed by reuse", loads)
			}
		})
	}
}

func TestFailedRecoveryCanSucceedOnNextSigningRequest(t *testing.T) {
	a, recovered := newRecoveryTestAgent(t)
	absent := errors.New("SCARD_E_NO_READERS_AVAILABLE")
	loads := 0
	load := func(*KeyConfig) (*Key, error) {
		loads++
		if loads == 1 {
			return nil, absent
		}
		a.km.setKey(recovered)
		return recovered, nil
	}
	if _, err := a.signWithFlags(*recovered.SSHPublicKey, nil, 0, load); !errors.Is(err, absent) {
		t.Fatalf("error = %v, want underlying reader error", err)
	}
	if loads != 1 || !a.km.keyByName("test").Missing || !errors.Is(a.km.keyByName("test").LoadError, absent) {
		t.Fatal("failed request must record its error and stop after one load")
	}
	if _, err := a.signWithFlags(*recovered.SSHPublicKey, nil, 0, load); err != nil {
		t.Fatal(err)
	}
	if loads != 2 || a.km.keyByName("test").Missing || a.km.keyByName("test").LoadError != nil {
		t.Fatal("next request did not recover the missing key")
	}
}

func TestSigningRecoversNilSignerEvenWithoutMissingFlag(t *testing.T) {
	a, recovered := newRecoveryTestAgent(t)
	a.km.keyByName("test").Missing = false
	loads := 0
	_, err := a.signWithFlags(*recovered.SSHPublicKey, nil, 0, func(*KeyConfig) (*Key, error) {
		loads++
		a.km.setKey(recovered)
		return recovered, nil
	})
	if err != nil || loads != 1 {
		t.Fatalf("error = %v, loads = %d; want successful recovery", err, loads)
	}
}

type rejectedSigner struct {
	crypto.Signer
	err error
}

func (s rejectedSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, s.err
}

func TestSigningErrorDoesNotRetryOrReloadHealthyKey(t *testing.T) {
	a, available := newRecoveryTestAgent(t)
	cancelled := errors.New("PIN cancelled")
	signer := crypto.Signer(rejectedSigner{Signer: *available.signer, err: cancelled})
	available.signer = &signer
	a.km.setKey(available)
	_, err := a.signWithFlags(*available.SSHPublicKey, nil, 0, func(*KeyConfig) (*Key, error) {
		t.Fatal("a PIN or signing failure must not trigger reloading")
		return nil, nil
	})
	if !errors.Is(err, cancelled) {
		t.Fatalf("error = %v, want PIN cancellation", err)
	}
}

func TestRecoverySkipsUnrelatedKeysAndHandlesNilPublicKey(t *testing.T) {
	a, recovered := newRecoveryTestAgent(t)
	a.km.setKey(&Key{Name: "unknown", Type: "NCRYPT", Missing: true})
	_, unrelated := newRecoveryTestAgent(t)
	load := func(*KeyConfig) (*Key, error) {
		t.Fatal("unrelated or invalid request must not reload any key")
		return nil, nil
	}
	if _, err := a.signWithFlags(*unrelated.SSHPublicKey, nil, 0, load); err == nil {
		t.Fatal("expected unknown identity error")
	}
	if _, err := a.signWithFlags(*recovered.SSHPublicKey, nil, 0x80, load); err == nil {
		t.Fatal("expected invalid flags error")
	}
}

func TestRecoveryAcceptsCertificateAndRejectsChangedIdentity(t *testing.T) {
	a, recovered := newRecoveryTestAgent(t)
	cert := &ssh.Certificate{Key: *recovered.SSHPublicKey, CertType: ssh.UserCert}
	authority, err := ssh.NewSignerFromSigner(*recovered.signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	recovered.SSHCertificate = cert
	a.km.keyByName("test").SSHCertificate = cert
	data := []byte("certificate request")
	sig, err := a.signWithFlags(cert, data, agent.SignatureFlagRsaSha256, func(*KeyConfig) (*Key, error) {
		a.km.setKey(recovered)
		return recovered, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := (*recovered.SSHPublicKey).Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	a.km.markNCryptKeyMissing(recovered, errors.New("disconnected"))
	_, changed := newRecoveryTestAgent(t)
	if _, err := a.signWithFlags(cert, data, 0, func(*KeyConfig) (*Key, error) {
		return changed, nil
	}); err == nil {
		t.Fatal("must not sign with a different identity after recovery")
	}
}

func TestConcurrentSigningRecoversOnlyOnce(t *testing.T) {
	a, recovered := newRecoveryTestAgent(t)
	loads := 0
	load := func(*KeyConfig) (*Key, error) {
		loads++
		a.km.setKey(recovered)
		return recovered, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := []byte("concurrent request")
			sig, err := a.signWithFlags(*recovered.SSHPublicKey, data, agent.SignatureFlagRsaSha256, load)
			if err != nil {
				t.Error(err)
				return
			}
			if err := (*recovered.SSHPublicKey).Verify(data, sig); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if loads != 1 {
		t.Fatalf("loads = %d, want 1", loads)
	}
}

// Opt in to a read-only recovery check with a connected smart card. No signing
// or PIN verification is performed and public metadata goes to a temporary dir.
func TestConnectedSmartCardRecovery(t *testing.T) {
	configPath := os.Getenv("NCRYPTAGENT_RECOVERY_TEST_CONFIG")
	if configPath == "" {
		t.Skip("set NCRYPTAGENT_RECOVERY_TEST_CONFIG for the hardware check")
	}
	km, err := NewKeyManager(configPath)
	if err != nil {
		t.Fatal(err)
	}
	km.publicKeysDir = t.TempDir()
	for _, kc := range km.config.Keys {
		if kc.Type != "NCRYPT" {
			continue
		}
		public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(kc.SSHPublicKey))
		if err != nil {
			t.Fatal(err)
		}
		km.setKey(&Key{Name: kc.Name, Type: kc.Type, config: kc, SSHPublicKey: &public, Missing: true})
		recovered, err := km.sshAgent.keyForSigning(public, km.LoadNCryptKey)
		if err != nil {
			t.Fatal(err)
		}
		defer recovered.Close()
		if recovered.Missing || recovered.signer == nil || recovered.LoadError != nil {
			t.Fatal("hardware recovery did not produce an available signer")
		}
		t.Logf("Recovered %s (%s) without PIN or signature", kc.Name, ssh.FingerprintSHA256(public))
		return
	}
	t.Fatal("no NCrypt key in the supplied configuration")
}
