//! Cryptographic algorithm registry

//
// Authenticated Encryption with Associated Data Algorithms
//

/// AES-128 in Galois Counter Mode (GCM)
pub const AES128GCM_ALG_ID: &str = "aes128gcm";

/// AES-256 in Galois Counter Mode (GCM)
pub const AES256GCM_ALG_ID: &str = "aes256gcm";

/// ChaCha20Poly1305 AEAD
pub const CHACHA20POLY1305_ALG_ID: &str = "chacha20poly1305";

//
// Hash Algorithms
//

/// NIST SHA-256 digest algorithm (FIPS 180-4)
pub const SHA256_ALG_ID: &str = "sha256";

//
// Key Derivation Algorithms
//

/// HKDF (RFC 5869) instantiated with HMAC-SHA-256
pub const HKDFSHA256_ALG_ID: &str = "hkdfsha256";

//
// Key Encapsulation Mechanisms
//

/// ML-KEM-512 (FIPS 203)
pub const MLKEM512_ALG_ID: &str = "mlkem512";

/// ML-KEM-768 (FIPS 203)
pub const MLKEM768_ALG_ID: &str = "mlkem768";

/// ML-KEM-1024 (FIPS 203)
pub const MLKEM1024_ALG_ID: &str = "mlkem1024";

//
// Signature Algorithms
//

/// Ed25519 elliptic curve digital signature algorithm (RFC 8032)
pub const ED25519_ALG_ID: &str = "ed25519";
