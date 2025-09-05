// Package signatures provides secure digital signature operations and cryptographic
// key generation for authentication and data integrity verification.
//
// This package implements cryptographic operations with proper error handling,
// security considerations, and best practices for digital signature schemes.
// All functions are designed to use cryptographically secure random sources and
// provide detailed error information for troubleshooting.
//
// The package supports multiple signature algorithms:
// - Ed25519: Modern, fast elliptic curve signature scheme (recommended)
// - ECDSA: Traditional elliptic curve signatures with configurable curve sizes
//
// Security considerations:
// - All key generation uses crypto/rand for cryptographically secure randomness
// - Ed25519 is preferred for new applications due to security and performance
// - ECDSA curve selection affects security level (P-384 recommended minimum)
package signatures

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
)

// GenerateEd25519Keys creates a new Ed25519 cryptographic key pair using secure random
// number generation. Ed25519 is a modern elliptic curve signature scheme that provides
// high security with excellent performance characteristics.
//
// This function performs the following operations:
// 1. Generates a cryptographically secure Ed25519 key pair
// 2. Tests the key pair by signing and verifying a test message
// 3. Returns both public and private keys for immediate use
//
// The test signature operation ensures that the generated keys are functional and
// correctly paired. This validation step prevents returning defective keys that
// could cause signature verification failures in production.
//
// Ed25519 advantages:
// - Fixed 32-byte public keys and 64-byte signatures
// - Immune to timing attacks by design
// - Fast signature generation and verification
// - No parameter selection required (unlike ECDSA)
//
// Returns:
//   - publicKey: The Ed25519 public key for signature verification
//   - privateKey: The Ed25519 private key for signature generation (keep secure)
//   - error: Any error that occurs during key generation or validation
//
// Security considerations:
// - The private key must be kept confidential and stored securely
// - Private keys should be rotated according to security policies
// - Consider using hardware security modules for high-value private keys
func GenerateEd25519Keys() (publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, err error) {
	publicKey, privateKey, err = ed25519.GenerateKey(rand.Reader)

	if err != nil {
		return
	}

	message := []byte("The quick brown fox jumps over the lazy dog")

	signature, err := privateKey.Sign(nil, message, &ed25519.Options{
		Context: "Example_ed25519ctx",
	})

	if err != nil {
		return
	}

	if err = ed25519.VerifyWithOptions(publicKey, message, signature, &ed25519.Options{
		Context: "Example_ed25519ctx",
	}); err != nil {
		return
	}

	return publicKey, privateKey, err
}

// GenerateECDSAKeys creates a new ECDSA (Elliptic Curve Digital Signature Algorithm)
// cryptographic key pair using the specified key size. ECDSA provides digital signatures
// based on elliptic curve mathematics with configurable security levels.
//
// This function performs the following operations:
// 1. Maps the provided bit size to the appropriate elliptic curve
// 2. Generates a cryptographically secure ECDSA key pair using the selected curve
// 3. Returns the private key which contains both private and public key components
//
// Supported key sizes and their corresponding curves:
// - 224 bits: P-224 curve (not recommended for new applications)
// - 256 bits: P-256 curve (acceptable for most applications)
// - 384 bits: P-384 curve (recommended minimum for high security)
// - 521 bits: P-521 curve (maximum security, slower performance)
//
// Parameters:
//   - bitSize: The desired key size in bits (224, 256, 384, or 521)
//
// Returns:
//   - ecdsaPrivateKey: The ECDSA private key containing both private and public components
//   - error: Any error that occurs during key generation
//
// Security considerations:
// - P-384 or P-521 curves are recommended for new applications
// - The private key must be kept confidential and stored securely
// - ECDSA signatures require secure random nonce generation for each signature
// - Consider Ed25519 for better performance and security properties
func GenerateECDSAKeys(bitSize int) (ecdsaPrivateKey *ecdsa.PrivateKey, err error) {
	// Generate the ECDSA private key using the curve corresponding to the requested bit size
	// The curveFromLength function maps bit sizes to appropriate elliptic curves
	ecdsaPrivateKey, err = ecdsa.GenerateKey(curveFromLength(bitSize), rand.Reader)
	if err != nil {
		return nil, err
	}

	return ecdsaPrivateKey, nil
}

// curveFromLength maps a bit size to the corresponding NIST-standardized elliptic curve
// for ECDSA key generation. This function provides a convenient way to select appropriate
// curves based on desired security levels.
//
// The function maps bit sizes to the following NIST P-curves:
// - 224 bits → P-224: Provides ~112-bit security level (legacy, not recommended)
// - 256 bits → P-256: Provides ~128-bit security level (secp256r1)
// - 384 bits → P-384: Provides ~192-bit security level (secp384r1, recommended minimum)
// - 521 bits → P-521: Provides ~256-bit security level (secp521r1, maximum security)
//
// For unrecognized bit sizes, the function defaults to P-384 as a secure fallback.
// P-384 provides strong security while maintaining reasonable performance characteristics.
//
// Parameters:
//   - length: The desired key size in bits
//
// Returns:
//   - elliptic.Curve: The corresponding NIST P-curve implementation
//
// Security note: The bit size directly correlates to the computational difficulty of
// breaking the cryptographic scheme. Higher bit sizes provide greater security but
// require more computational resources for key generation and signature operations.
func curveFromLength(length int) elliptic.Curve {
	switch length {
	case 224:
		return elliptic.P224()
	case 256:
		return elliptic.P256()
	case 384:
		return elliptic.P384()
	case 521:
		return elliptic.P521()
	default:
		// Default to P-384 for unrecognized bit sizes as a secure fallback
		// P-384 provides strong security (192-bit security level) with reasonable performance
		return elliptic.P384()
	}
}
