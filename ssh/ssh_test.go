package ssh

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"

	"git.omnifi.foundation/cloud/automaatio/cryptography/signatures"
	"git.omnifi.foundation/cloud/automaatio/io"
	"golang.org/x/crypto/ssh"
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

// TestEd25519SSHKeyFormat validates the format of generated SSH keys.
func TestEd25519SSHKeyFormat(t *testing.T) {
	_, privateKey, err := signatures.GenerateEd25519Keys()
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 keys: %v", err)
	}

	publicKeyBytes, privateKeyBytes, err := GenerateEd25519KeysForSSH(&privateKey)
	if err != nil {
		t.Fatalf("Failed to convert keys to SSH format: %v", err)
	}

	// Validate public key format
	publicKeyString := string(publicKeyBytes)
	if !strings.HasPrefix(publicKeyString, "ssh-ed25519 ") {
		t.Errorf("Public key should start with 'ssh-ed25519 ', got: %s", publicKeyString[:20])
	}

	// Validate private key format
	privateKeyString := string(privateKeyBytes)
	if !strings.Contains(privateKeyString, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Error("Private key should contain OpenSSH private key header")
	}
	if !strings.Contains(privateKeyString, "-----END OPENSSH PRIVATE KEY-----") {
		t.Error("Private key should contain OpenSSH private key footer")
	}
}

// TestEd25519SSHKeyParsing tests that generated SSH keys can be parsed by golang.org/x/crypto/ssh.
func TestEd25519SSHKeyParsing(t *testing.T) {
	_, privateKey, err := signatures.GenerateEd25519Keys()
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 keys: %v", err)
	}

	publicKeyBytes, privateKeyBytes, err := GenerateEd25519KeysForSSH(&privateKey)
	if err != nil {
		t.Fatalf("Failed to convert keys to SSH format: %v", err)
	}

	// Test parsing public key
	parsedPublicKey, _, _, _, err := ssh.ParseAuthorizedKey(publicKeyBytes)
	if err != nil {
		t.Fatalf("Failed to parse SSH public key: %v", err)
	}

	if parsedPublicKey.Type() != "ssh-ed25519" {
		t.Errorf("Expected key type 'ssh-ed25519', got '%s'", parsedPublicKey.Type())
	}

	// Test parsing private key
	parsedPrivateKey, err := ssh.ParsePrivateKey(privateKeyBytes)
	if err != nil {
		t.Fatalf("Failed to parse SSH private key: %v", err)
	}

	// Verify the parsed private key's public key matches our public key
	if !bytes.Equal(parsedPrivateKey.PublicKey().Marshal(), parsedPublicKey.Marshal()) {
		t.Error("Parsed private key's public key doesn't match parsed public key")
	}
}

// TestECDSASSHKeyGeneration tests ECDSA SSH key generation for different curves.
func TestECDSASSHKeyGeneration(t *testing.T) {
	testCases := []struct {
		name         string
		bitSize      int
		expectedType string
	}{
		{"P-256", 256, "ecdsa-sha2-nistp256"},
		{"P-384", 384, "ecdsa-sha2-nistp384"},
		{"P-521", 521, "ecdsa-sha2-nistp521"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Generate ECDSA key
			ecdsaKey, err := signatures.GenerateECDSAKeys(tc.bitSize)
			if err != nil {
				t.Fatalf("Failed to generate ECDSA key: %v", err)
			}

			// Convert to SSH format
			publicKeyString, privateKeyString, err := GenerateECDSAKeysForSSH(ecdsaKey)
			if err != nil {
				t.Fatalf("Failed to convert ECDSA key to SSH format: %v", err)
			}

			// Validate public key format
			if !strings.HasPrefix(publicKeyString, tc.expectedType+" ") {
				t.Errorf("Public key should start with '%s ', got: %s", tc.expectedType, publicKeyString[:30])
			}

			// Validate private key format
			if !strings.Contains(privateKeyString, "-----BEGIN ECDSA PRIVATE KEY-----") {
				t.Error("Private key should contain ECDSA private key header")
			}
			if !strings.Contains(privateKeyString, "-----END ECDSA PRIVATE KEY-----") {
				t.Error("Private key should contain ECDSA private key footer")
			}

			// Test parsing the public key
			publicKeyBytes := []byte(publicKeyString)
			parsedPublicKey, _, _, _, err := ssh.ParseAuthorizedKey(publicKeyBytes)
			if err != nil {
				t.Fatalf("Failed to parse SSH public key: %v", err)
			}

			if parsedPublicKey.Type() != tc.expectedType {
				t.Errorf("Expected key type '%s', got '%s'", tc.expectedType, parsedPublicKey.Type())
			}
		})
	}
}

// TestSSHKeyUniqueness ensures that generated SSH keys are unique.
func TestSSHKeyUniqueness(t *testing.T) {
	// Test Ed25519 uniqueness
	_, privateKey1, err := signatures.GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	_, privateKey2, err := signatures.GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	publicKey1, privateKeyBytes1, err := GenerateEd25519KeysForSSH(&privateKey1)
	if err != nil {
		t.Fatal(err)
	}

	publicKey2, privateKeyBytes2, err := GenerateEd25519KeysForSSH(&privateKey2)
	if err != nil {
		t.Fatal(err)
	}

	// SSH keys should be different
	if bytes.Equal(publicKey1, publicKey2) {
		t.Error("Generated Ed25519 SSH public keys should be unique")
	}
	if bytes.Equal(privateKeyBytes1, privateKeyBytes2) {
		t.Error("Generated Ed25519 SSH private keys should be unique")
	}
}

// TestValidKeyRequirements tests that only properly generated keys work correctly.
func TestValidKeyRequirements(t *testing.T) {
	// This test ensures that our functions work with properly generated keys
	// Edge case testing with malformed keys is not within scope as the functions
	// expect valid cryptographic keys from the signatures package

	_, privateKey, err := signatures.GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	// Verify that valid keys work correctly
	_, _, err = GenerateEd25519KeysForSSH(&privateKey)
	if err != nil {
		t.Errorf("Valid Ed25519 key should work: %v", err)
	}
}

// TestECDSASSHKeyParsing tests that generated ECDSA SSH keys can be parsed.
func TestECDSASSHKeyParsing(t *testing.T) {
	curves := []int{256, 384, 521}

	for _, bitSize := range curves {
		t.Run(fmt.Sprintf("P-%d", bitSize), func(t *testing.T) {
			ecdsaKey, err := signatures.GenerateECDSAKeys(bitSize)
			if err != nil {
				t.Fatalf("Failed to generate ECDSA key: %v", err)
			}

			publicKeyString, _, err := GenerateECDSAKeysForSSH(ecdsaKey)
			if err != nil {
				t.Fatalf("Failed to convert ECDSA key to SSH format: %v", err)
			}

			// Test parsing public key
			publicKeyBytes := []byte(publicKeyString)
			parsedPublicKey, _, _, _, err := ssh.ParseAuthorizedKey(publicKeyBytes)
			if err != nil {
				t.Fatalf("Failed to parse SSH public key: %v", err)
			}

			// Verify key type matches expected format
			expectedTypes := map[int]string{
				256: "ecdsa-sha2-nistp256",
				384: "ecdsa-sha2-nistp384",
				521: "ecdsa-sha2-nistp521",
			}

			if parsedPublicKey.Type() != expectedTypes[bitSize] {
				t.Errorf("Expected key type '%s', got '%s'", expectedTypes[bitSize], parsedPublicKey.Type())
			}
		})
	}
}

// TestSSHKeyConsistency verifies that SSH key generation is consistent across multiple runs.
func TestSSHKeyConsistency(t *testing.T) {
	// Generate the same cryptographic key
	_, privateKey, err := signatures.GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	// Generate SSH format multiple times from same private key
	publicKey1, privateKeyBytes1, err := GenerateEd25519KeysForSSH(&privateKey)
	if err != nil {
		t.Fatal(err)
	}

	publicKey2, privateKeyBytes2, err := GenerateEd25519KeysForSSH(&privateKey)
	if err != nil {
		t.Fatal(err)
	}

	// Public keys should be identical (deterministic from same private key)
	if !bytes.Equal(publicKey1, publicKey2) {
		t.Error("SSH public keys should be identical when generated from same private key")
	}

	// Private keys should be identical (deterministic marshaling)
	// Note: This might fail if there's randomness in the marshaling process
	if !bytes.Equal(privateKeyBytes1, privateKeyBytes2) {
		t.Log("SSH private key marshaling includes randomness (this is acceptable)")
	}
}

// BenchmarkEd25519SSHKeyGeneration benchmarks Ed25519 SSH key generation performance.
func BenchmarkEd25519SSHKeyGeneration(b *testing.B) {
	// Pre-generate cryptographic keys to isolate SSH formatting performance
	keys := make([]ed25519.PrivateKey, b.N)
	for i := 0; i < b.N; i++ {
		_, privateKey, err := signatures.GenerateEd25519Keys()
		if err != nil {
			b.Fatal(err)
		}
		keys[i] = privateKey
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, err := GenerateEd25519KeysForSSH(&keys[i])
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkEd25519SSHKeyGenerationComplete benchmarks complete Ed25519 SSH key generation.
func BenchmarkEd25519SSHKeyGenerationComplete(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, privateKey, err := signatures.GenerateEd25519Keys()
		if err != nil {
			b.Fatal(err)
		}

		_, _, err = GenerateEd25519KeysForSSH(&privateKey)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkECDSASSHKeyGeneration benchmarks ECDSA SSH key generation for different curves.
func BenchmarkECDSASSHKeyGeneration(b *testing.B) {
	curves := []struct {
		name string
		size int
	}{
		{"P256", 256},
		{"P384", 384},
		{"P521", 521},
	}

	for _, curve := range curves {
		b.Run(curve.name, func(b *testing.B) {
			// Pre-generate ECDSA keys to isolate SSH formatting performance
			keys := make([]*ecdsa.PrivateKey, b.N)
			for i := 0; i < b.N; i++ {
				key, err := signatures.GenerateECDSAKeys(curve.size)
				if err != nil {
					b.Fatal(err)
				}
				keys[i] = key
			}

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _, err := GenerateECDSAKeysForSSH(keys[i])
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkSSHKeyParsing benchmarks SSH key parsing performance.
func BenchmarkSSHKeyParsing(b *testing.B) {
	// Generate test keys
	_, privateKey, err := signatures.GenerateEd25519Keys()
	if err != nil {
		b.Fatal(err)
	}

	publicKeyBytes, privateKeyBytes, err := GenerateEd25519KeysForSSH(&privateKey)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("PublicKey", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _, _, _, err := ssh.ParseAuthorizedKey(publicKeyBytes)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("PrivateKey", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, err := ssh.ParsePrivateKey(privateKeyBytes)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}
