// Package ssh provides secure SSH key generation and format conversion utilities
// for authentication and secure communication with remote systems.
//
// This package implements SSH key operations with proper security considerations
// and best practices for key generation, format conversion, and marshaling.
// All functions use cryptographically secure random sources and provide
// detailed error information for troubleshooting.
//
// The package supports multiple SSH key formats:
// - Ed25519: Modern, fast elliptic curve keys (recommended)
// - ECDSA: Traditional elliptic curve keys with configurable curves
//
// Security considerations:
// - All random number generation uses crypto/rand for cryptographic security
// - Key marshaling follows OpenSSH format specifications
// - Private keys are generated with secure padding and check values
package ssh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// GenerateECDSAKeys generates ECDSA public and private key pair with given size for SSH.
func GenerateECDSAKeysForSSH(ecdsaPrivateKey *ecdsa.PrivateKey) (publicKeyString string, privateKeyString string, err error) {
	// encode public key
	var (
		bytes     []byte
		publicKey ssh.PublicKey
	)

	if publicKey, err = ssh.NewPublicKey(ecdsaPrivateKey.Public()); err != nil {
		return
	}

	publicKeyAsBytes := ssh.MarshalAuthorizedKey(publicKey)

	// encode private key
	if bytes, err = x509.MarshalECPrivateKey(ecdsaPrivateKey); err != nil {
		return
	}

	privateKeyAsBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "ECDSA PRIVATE KEY",
		Bytes: bytes,
	})

	return string(publicKeyAsBytes), string(privateKeyAsBytes), nil
}

// GenerateEd25519KeysForSSH generates ED25519 public and private key pair for use in SSH.
func GenerateEd25519KeysForSSH(privateKey *ed25519.PrivateKey) (publicKeyAsBytes []byte, privateKeyAsBytes []byte, err error) {
	// encode public key
	var (
		bytes     []byte
		publicKey ssh.PublicKey
	)

	if publicKey, err = ssh.NewPublicKey(privateKey.Public()); err != nil {
		return
	}

	publicKeyAsBytes = ssh.MarshalAuthorizedKey(publicKey)

	// encode private key
	// x509.MarshalPKCS8PrivateKey(*ed25519PrivateKey) doesn't currently work.
	// a custom function has been created as a temporary measure to handle this.
	if bytes, err = marshalEd25519PrivateKey(*privateKey); err != nil {
		return
	}

	privateKeyAsBytes = pem.EncodeToMemory(&pem.Block{
		Type:  "OPENSSH PRIVATE KEY",
		Bytes: bytes,
	})

	_, err = ssh.ParsePrivateKey(privateKeyAsBytes)

	return
}

// Marshals an ED25519 private key for use in SSH.
func marshalEd25519PrivateKey(privateKey ed25519.PrivateKey) ([]byte, error) {
	// Add key header (followed by a null byte)
	bytes := append([]byte("openssh-key-v1"), 0)

	var w struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
	}

	// PK1 private key fields
	pk1 := struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Pub     []byte
		Priv    []byte
		Comment string
		Pad     []byte `ssh:"rest"`
	}{}

	// Set check integers using cryptographically secure random generation
	// These values are used by SSH to verify successful decryption of the private key
	var checkIntegerBytes [4]byte
	_, err := rand.Read(checkIntegerBytes[:])
	if err != nil {
		return nil, err
	}
	checkIntegers := binary.BigEndian.Uint32(checkIntegerBytes[:])
	pk1.Check1 = checkIntegers
	pk1.Check2 = checkIntegers

	// Set our key type
	pk1.Keytype = ssh.KeyAlgoED25519

	// Add the pubkey to the optionally-encrypted block
	publicKey, success := privateKey.Public().(ed25519.PublicKey)

	if !success {
		return nil, fmt.Errorf("type assertion failed: expected ed25519.PublicKey but got %T", privateKey.Public())
	}

	publicKeyAsBytes := []byte(publicKey)
	pk1.Pub = publicKeyAsBytes

	// Add our private key
	pk1.Priv = []byte(privateKey)

	// Might be useful to put something in here at some point
	pk1.Comment = ""

	// Add some padding to match the encryption block size within PrivKeyBlock (without Pad field)
	// 8 doesn't match the documentation, but that's what ssh-keygen uses for unencrypted keys. *shrug*
	blockSize := 8
	blockLength := len(ssh.Marshal(pk1))
	paddingLength := (blockSize - (blockLength % blockSize)) % blockSize
	pk1.Pad = make([]byte, paddingLength)

	// Padding is a sequence of bytes like: 1, 2, 3...
	for index := 0; index < paddingLength; index++ {
		pk1.Pad[index] = byte(index + 1)
	}

	// Generate the pubkey prefix "\0\0\0\nssh-ed25519\0\0\0 "
	prefix := []byte{0x0, 0x0, 0x0, 0x0b}
	prefix = append(prefix, []byte(ssh.KeyAlgoED25519)...)
	prefix = append(prefix, []byte{0x0, 0x0, 0x0, 0x20}...)

	// Only going to support unencrypted keys for now
	w.CipherName = "none"
	w.KdfName = "none"
	w.KdfOpts = ""
	w.NumKeys = 1
	w.PubKey = append(prefix, publicKeyAsBytes...)
	w.PrivKeyBlock = ssh.Marshal(pk1)

	bytes = append(bytes, ssh.Marshal(w)...)

	return bytes, nil
}
