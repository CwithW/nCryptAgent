package keyman

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/lxn/win"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"log"
	"sync"
)

type KeyManagerAgent struct {
	km       *KeyManager
	upstream upstreamAgent
	locked   bool
	mu       sync.Mutex
}

// List returns the identities known to the agent.
func (kma *KeyManagerAgent) List() ([]*agent.Key, error) {
	ids := kma.localIdentities()
	if kma.upstream == nil {
		return ids, nil
	}
	upstream, err := kma.upstream.List()
	if err != nil {
		// The OpenSSH service is optional; local keys remain usable when stopped.
		return ids, nil
	}
	seen := make(map[string]bool, len(ids))
	for _, key := range ids {
		seen[string(key.Blob)] = true
	}
	for _, key := range upstream {
		if !seen[string(key.Blob)] {
			ids = append(ids, key)
			seen[string(key.Blob)] = true
		}
	}
	return ids, nil
}

func (kma *KeyManagerAgent) localIdentities() []*agent.Key {
	kma.mu.Lock()
	defer kma.mu.Unlock()

	if kma.km.Keys == nil {
		return nil
	}

	var ids []*agent.Key
	for _, k := range kma.km.KeysList() {
		if k.SSHPublicKey != nil {
			pub := *k.SSHPublicKey
			ids = append(ids, &agent.Key{
				Format:  pub.Type(),
				Blob:    pub.Marshal(),
				Comment: k.Name})
		}

		// Check for a cert
		k.LoadCertificate("")

		if k.SSHCertificate != nil {
			pub := *k.SSHCertificate
			ids = append(ids, &agent.Key{
				Format:  pub.Type(),
				Blob:    pub.Marshal(),
				Comment: k.Name})
		}
	}
	return ids
}

// Sign has the agent sign the data using a protocol 2 key as defined
// in [PROTOCOL.agent] section 2.6.2.
func (kma *KeyManagerAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return kma.SignWithFlags(key, data, 0)
}

// KeysChangedMessage asks the UI thread to refresh after an on-demand reload.
const KeysChangedMessage = win.WM_APP + 0x351

func (kma *KeyManagerAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return kma.signWithFlags(key, data, flags, kma.km.LoadNCryptKey)
}

func (kma *KeyManagerAgent) signWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, load func(*KeyConfig) (*Key, error)) (*ssh.Signature, error) {
	var algorithm string
	switch flags {
	case 0:
	case agent.SignatureFlagRsaSha256:
		algorithm = ssh.KeyAlgoRSASHA256
	case agent.SignatureFlagRsaSha512:
		algorithm = ssh.KeyAlgoRSASHA512
	default:
		return nil, fmt.Errorf("agent: unsupported signature flags: %d", flags)
	}

	k, err := kma.keyForSigning(key, load)
	if errors.Is(err, errKeyNotFound) && kma.upstream != nil {
		return kma.upstream.SignWithFlags(key, data, flags)
	}
	if err != nil {
		return nil, err
	}

	var sig *ssh.Signature
	if flags == 0 {
		sig, err = k.SignSSH(data)
	} else {
		sig, err = k.SignWithAlgorithmSSH(data, algorithm)
	}

	title, message, iconIndex := "SSH Sign Successful", fmt.Sprintf("Signed message with key %q", k.Name), int32(101)
	if err != nil {
		log.Printf("SSH Sign with %s FAILED: %v", k.Name, err)
		title, message, iconIndex = "SSH Sign Failed", fmt.Sprintf("Failed to sign message with key %q", k.Name), 100
	} else {
		log.Printf("SSH Sign with %s SUCCEEDED", k.Name)
	}
	kma.km.Notify(NotifyMsg{
		Title:   title,
		Message: message,
		Icon: struct {
			DLL   string
			Index int32
			Size  int
		}{DLL: "imageres", Index: iconIndex, Size: 32},
	})
	return sig, err
}

func matchesSSHKey(k *Key, requested ssh.PublicKey) bool {
	// Clients may request either the public key or its certificate.
	return (k.SSHPublicKey != nil && bytes.Equal((*k.SSHPublicKey).Marshal(), requested.Marshal())) ||
		(k.SSHCertificate != nil && bytes.Equal(k.SSHCertificate.Marshal(), requested.Marshal()))
}

var errKeyNotFound = errors.New("not found")

func (kma *KeyManagerAgent) keyForSigning(requested ssh.PublicKey, load func(*KeyConfig) (*Key, error)) (*Key, error) {
	// Serialize recovery and identity listing, but release before any PIN prompt.
	kma.mu.Lock()
	defer kma.mu.Unlock()

	for _, k := range kma.km.KeysList() {
		if !matchesSSHKey(k, requested) {
			continue
		}
		if k.Type != "NCRYPT" || (!k.Missing && k.signer != nil) {
			return k, nil
		}

		log.Printf("Retrying unavailable NCrypt key %s for SSH signing", k.Name)
		reloaded, err := load(k.config)
		if err != nil {
			kma.km.markNCryptKeyMissing(k, err)
		} else {
			log.Printf("Recovered NCrypt key %s for SSH signing", k.Name)
		}
		if kma.km.hwnd != 0 {
			win.PostMessage(kma.km.hwnd, KeysChangedMessage, 0, 0)
		}
		if err != nil {
			return nil, fmt.Errorf("unable to reload NCrypt key %q for signing: %w", k.Name, err)
		}
		// A container must still refer to the identity requested by the client.
		if !matchesSSHKey(reloaded, requested) {
			return nil, fmt.Errorf("reloaded NCrypt key %q no longer matches the requested SSH identity", k.Name)
		}
		return reloaded, nil
	}
	return nil, errKeyNotFound
}

// Add adds a private key to the agent.
func (kma *KeyManagerAgent) Add(key agent.AddedKey) error {
	return fmt.Errorf("not implemented")
}

// Remove removes all identities with the given public key.
func (kma *KeyManagerAgent) Remove(key ssh.PublicKey) error {
	return fmt.Errorf("not implemented")
}

// RemoveAll removes all identities.
func (kma *KeyManagerAgent) RemoveAll() error {
	return fmt.Errorf("not implemented")
}

// Lock locks the agent. Sign and Remove will fail, and List will empty an empty list.
func (kma *KeyManagerAgent) Lock(passphrase []byte) error {
	kma.locked = true
	return nil
}

// Unlock undoes the effect of Lock
func (kma *KeyManagerAgent) Unlock(passphrase []byte) error {
	kma.locked = false
	return nil
}

// Signers returns signers for all the known keys.
func (kma *KeyManagerAgent) Signers() ([]ssh.Signer, error) {
	return nil, fmt.Errorf("not implemented")
}

func (kma *KeyManagerAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
