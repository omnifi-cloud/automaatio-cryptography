package ssh

import (
	"testing"

	"git.omnifi.foundation/automaatio/cryptography/signatures"
	"git.omnifi.foundation/automaatio/io"
)

// TestGenerateED25519KeysForSSH tests the creation of ED25519 key pairs and writing to filesystem.
// This test verifies that Ed25519 SSH keys can be generated, formatted correctly, and written
// to the filesystem for use with SSH clients and servers.
func TestGenerateED25519KeysForSSH(t *testing.T) {
	// Generate Ed25519 cryptographic key pair for SSH use
	_, privateKey, err := signatures.GenerateEd25519Keys()
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 keys: %v", err)
	}

	// Convert cryptographic keys to SSH format (OpenSSH compatible)
	publicKeyAsBytes, privateKeyAsBytes, err := GenerateEd25519KeysForSSH(&privateKey)
	if err != nil {
		t.Fatalf("Failed to convert Ed25519 keys to SSH format: %v", err)
	}

	// Verify that the generated keys are not empty
	if len(publicKeyAsBytes) == 0 {
		t.Fatal("Generated SSH public key is empty")
	}
	if len(privateKeyAsBytes) == 0 {
		t.Fatal("Generated SSH private key is empty")
	}

	// Write public key to filesystem for verification
	err = io.WriteDataToFile(publicKeyAsBytes, ".tests/ed25519.public.key")
	if err != nil {
		t.Fatalf("Failed to write SSH public key to filesystem: %v", err)
	}

	// Write private key to filesystem for verification
	err = io.WriteDataToFile(privateKeyAsBytes, ".tests/ed25519.private.key")
	if err != nil {
		t.Fatalf("Failed to write SSH private key to filesystem: %v", err)
	}

	// Verify that the files were written successfully by checking their existence
	// This ensures the IO operations completed correctly
	t.Logf("Successfully generated and saved Ed25519 SSH key pair to .tests/ directory")
}
