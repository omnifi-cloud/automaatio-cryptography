package signatures

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"
)

// TestED25519KeyGeneration tests the creation of ED25519 key pairs.
func TestED25519KeyGeneration(t *testing.T) {
	publicKey, privateKey, err := GenerateEd25519Keys()

	if err != nil {
		t.Fatal(err)
	}

	message := []byte("The quick brown fox jumps over the lazy dog")

	signature, err := privateKey.Sign(nil, message, &ed25519.Options{
		Context: "Example_ed25519ctx",
	})

	if err != nil {
		t.Fatal(err)
	}

	if err := ed25519.VerifyWithOptions(publicKey, message, signature, &ed25519.Options{
		Context: "Example_ed25519ctx",
	}); err != nil {
		t.Fatal("invalid signature")
	}
}

// TestEd25519KeySizes validates the expected key sizes for Ed25519.
func TestEd25519KeySizes(t *testing.T) {
	publicKey, privateKey, err := GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	// Ed25519 public keys should be exactly 32 bytes
	if len(publicKey) != ed25519.PublicKeySize {
		t.Errorf("expected public key size %d, got %d", ed25519.PublicKeySize, len(publicKey))
	}

	// Ed25519 private keys should be exactly 64 bytes
	if len(privateKey) != ed25519.PrivateKeySize {
		t.Errorf("expected private key size %d, got %d", ed25519.PrivateKeySize, len(privateKey))
	}
}

// TestEd25519SignatureVerification tests signature creation and verification with various message sizes.
func TestEd25519SignatureVerification(t *testing.T) {
	publicKey, privateKey, err := GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	testMessages := [][]byte{
		{},          // Empty message
		[]byte("a"), // Single character
		[]byte("The quick brown fox jumps over the lazy dog"), // Standard test message
		make([]byte, 1024),      // 1KB of zeros
		make([]byte, 1024*1024), // 1MB of zeros
	}

	for i, message := range testMessages {
		t.Run(fmt.Sprintf("message_size_%d", len(message)), func(t *testing.T) {
			signature := ed25519.Sign(privateKey, message)
			if !ed25519.Verify(publicKey, message, signature) {
				t.Errorf("signature verification failed for message %d (size: %d bytes)", i, len(message))
			}

			// Verify signature is correct length (64 bytes for Ed25519)
			if len(signature) != ed25519.SignatureSize {
				t.Errorf("expected signature size %d, got %d", ed25519.SignatureSize, len(signature))
			}
		})
	}
}

// TestEd25519InvalidSignature tests that invalid signatures are properly rejected.
func TestEd25519InvalidSignature(t *testing.T) {
	publicKey, privateKey, err := GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("test message")
	signature := ed25519.Sign(privateKey, message)

	// Test with corrupted signature
	corruptedSignature := make([]byte, len(signature))
	copy(corruptedSignature, signature)
	corruptedSignature[0] ^= 0xFF // Flip all bits in first byte

	if ed25519.Verify(publicKey, message, corruptedSignature) {
		t.Error("corrupted signature should not verify")
	}

	// Test with wrong message
	wrongMessage := []byte("wrong message")
	if ed25519.Verify(publicKey, wrongMessage, signature) {
		t.Error("signature should not verify with wrong message")
	}

	// Test with wrong public key
	_, wrongPrivateKey, err := GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}
	wrongPublicKey := wrongPrivateKey.Public().(ed25519.PublicKey)

	if ed25519.Verify(wrongPublicKey, message, signature) {
		t.Error("signature should not verify with wrong public key")
	}
}

// TestECDSAKeyGeneration tests ECDSA key generation with different curve sizes.
func TestECDSAKeyGeneration(t *testing.T) {
	testCases := []struct {
		name     string
		bitSize  int
		expected elliptic.Curve
	}{
		{"P-224", 224, elliptic.P224()},
		{"P-256", 256, elliptic.P256()},
		{"P-384", 384, elliptic.P384()},
		{"P-521", 521, elliptic.P521()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			privateKey, err := GenerateECDSAKeys(tc.bitSize)
			if err != nil {
				t.Fatalf("failed to generate %s key: %v", tc.name, err)
			}

			if privateKey == nil {
				t.Fatal("private key should not be nil")
			}

			if privateKey.PublicKey.Curve != tc.expected {
				t.Errorf("expected curve %v, got %v", tc.expected, privateKey.PublicKey.Curve)
			}

			// Verify the key can sign and verify
			message := []byte("test message for " + tc.name)
			signature, err := ecdsa.SignASN1(rand.Reader, privateKey, message)
			if err != nil {
				t.Fatalf("failed to sign message: %v", err)
			}

			if !ecdsa.VerifyASN1(&privateKey.PublicKey, message, signature) {
				t.Error("signature verification failed")
			}
		})
	}
}

// TestECDSAInvalidBitSize tests that invalid bit sizes default to P-384.
func TestECDSAInvalidBitSize(t *testing.T) {
	invalidSizes := []int{128, 192, 400, 512, 1024}

	for _, size := range invalidSizes {
		t.Run(fmt.Sprintf("bitsize_%d", size), func(t *testing.T) {
			privateKey, err := GenerateECDSAKeys(size)
			if err != nil {
				t.Fatalf("key generation should not fail for invalid size %d: %v", size, err)
			}

			// Should default to P-384
			if privateKey.PublicKey.Curve != elliptic.P384() {
				t.Errorf("expected default curve P-384, got %v", privateKey.PublicKey.Curve)
			}
		})
	}
}

// TestECDSAKeyUniqueness ensures that generated keys are unique.
func TestECDSAKeyUniqueness(t *testing.T) {
	key1, err := GenerateECDSAKeys(256)
	if err != nil {
		t.Fatal(err)
	}

	key2, err := GenerateECDSAKeys(256)
	if err != nil {
		t.Fatal(err)
	}

	// Private keys should be different
	if key1.D.Cmp(key2.D) == 0 {
		t.Error("generated private keys should be unique")
	}

	// Public keys should be different
	if key1.PublicKey.X.Cmp(key2.PublicKey.X) == 0 && key1.PublicKey.Y.Cmp(key2.PublicKey.Y) == 0 {
		t.Error("generated public keys should be unique")
	}
}

// TestEd25519KeyUniqueness ensures that generated Ed25519 keys are unique.
func TestEd25519KeyUniqueness(t *testing.T) {
	publicKey1, privateKey1, err := GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	publicKey2, privateKey2, err := GenerateEd25519Keys()
	if err != nil {
		t.Fatal(err)
	}

	// Private keys should be different
	if string(privateKey1) == string(privateKey2) {
		t.Error("generated Ed25519 private keys should be unique")
	}

	// Public keys should be different
	if string(publicKey1) == string(publicKey2) {
		t.Error("generated Ed25519 public keys should be unique")
	}
}

// BenchmarkEd25519KeyGeneration benchmarks Ed25519 key generation performance.
func BenchmarkEd25519KeyGeneration(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _, err := GenerateEd25519Keys()
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkEd25519Signing benchmarks Ed25519 signature creation performance.
func BenchmarkEd25519Signing(b *testing.B) {
	_, privateKey, err := GenerateEd25519Keys()
	if err != nil {
		b.Fatal(err)
	}

	message := []byte("benchmark message for signing performance")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ed25519.Sign(privateKey, message)
	}
}

// BenchmarkEd25519Verification benchmarks Ed25519 signature verification performance.
func BenchmarkEd25519Verification(b *testing.B) {
	publicKey, privateKey, err := GenerateEd25519Keys()
	if err != nil {
		b.Fatal(err)
	}

	message := []byte("benchmark message for verification performance")
	signature := ed25519.Sign(privateKey, message)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ed25519.Verify(publicKey, message, signature)
	}
}

// BenchmarkECDSAKeyGeneration benchmarks ECDSA key generation for different curves.
func BenchmarkECDSAKeyGeneration(b *testing.B) {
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
			for i := 0; i < b.N; i++ {
				_, err := GenerateECDSAKeys(curve.size)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkECDSASigning benchmarks ECDSA signature creation performance.
func BenchmarkECDSASigning(b *testing.B) {
	curves := []struct {
		name string
		size int
	}{
		{"P256", 256},
		{"P384", 384},
		{"P521", 521},
	}

	message := []byte("benchmark message for ECDSA signing performance")

	for _, curve := range curves {
		b.Run(curve.name, func(b *testing.B) {
			privateKey, err := GenerateECDSAKeys(curve.size)
			if err != nil {
				b.Fatal(err)
			}

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, err := ecdsa.SignASN1(rand.Reader, privateKey, message)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
