const std = @import("std");
const testing = std.testing;
const rsa = @import("rsa");

// Basic RSA functionality tests
test "RSA key generation" {
    const allocator = testing.allocator;
    
    const key = try rsa.RsaKey.generateKey(64, allocator);
    
    // Basic sanity checks
    try testing.expect(key.n > 0);
    try testing.expect(key.e == 65537); // Standard public exponent
    try testing.expect(key.d > 0);
    try testing.expect(key.p > 0);
    try testing.expect(key.q > 0);
    
    // Verify n = p * q
    try testing.expect(key.n == key.p * key.q);
    
    // Verify p and q are different
    try testing.expect(key.p != key.q);
}

test "RSA encrypt/decrypt round trip" {
    const allocator = testing.allocator;
    
    const key = try rsa.RsaKey.generateKey(64, allocator);
    const plaintext: u64 = 12345;
    
    const ciphertext = key.encrypt(plaintext);
    const decrypted = key.decrypt(ciphertext);
    
    try testing.expect(decrypted == plaintext);
}

test "RSA sign/verify round trip" {
    const allocator = testing.allocator;
    
    const key = try rsa.RsaKey.generateKey(64, allocator);
    const message: u64 = 98765;
    
    const signature = key.sign(message);
    const verified = key.verify(signature);
    
    try testing.expect(verified == message);
}

test "RSA different keys produce different results" {
    const allocator = testing.allocator;
    
    const key1 = try rsa.RsaKey.generateKey(64, allocator);
    const key2 = try rsa.RsaKey.generateKey(64, allocator);
    const plaintext: u64 = 12345;
    
    const ciphertext1 = key1.encrypt(plaintext);
    const ciphertext2 = key2.encrypt(plaintext);
    
    // Different keys should produce different ciphertext (very high probability)
    try testing.expect(ciphertext1 != ciphertext2);
}

test "RSA primality testing" {
    // Test known primes
    try testing.expect(rsa.isPrime(2));
    try testing.expect(rsa.isPrime(3));
    try testing.expect(rsa.isPrime(5));
    try testing.expect(rsa.isPrime(7));
    try testing.expect(rsa.isPrime(11));
    try testing.expect(rsa.isPrime(13));
    try testing.expect(rsa.isPrime(17));
    try testing.expect(rsa.isPrime(19));
    try testing.expect(rsa.isPrime(23));
    try testing.expect(rsa.isPrime(29));
    
    // Test known composites
    try testing.expect(!rsa.isPrime(4));
    try testing.expect(!rsa.isPrime(6));
    try testing.expect(!rsa.isPrime(8));
    try testing.expect(!rsa.isPrime(9));
    try testing.expect(!rsa.isPrime(10));
    try testing.expect(!rsa.isPrime(12));
    try testing.expect(!rsa.isPrime(14));
    try testing.expect(!rsa.isPrime(15));
    try testing.expect(!rsa.isPrime(16));
    try testing.expect(!rsa.isPrime(18));
}

test "RSA primality testing with probability" {
    // Test with different probability thresholds
    try testing.expect(rsa.testPrimality(17, 0.95));
    try testing.expect(rsa.testPrimality(19, 0.99));
    try testing.expect(!rsa.testPrimality(15, 0.95));
    try testing.expect(!rsa.testPrimality(21, 0.99));
}

test "RSA PEM encoding/decoding" {
    const allocator = testing.allocator;
    
    const original_key = try rsa.RsaKey.generateKey(64, allocator);
    
    const pem_data = try rsa.encodePem(original_key, allocator);
    defer allocator.free(pem_data);
    
    // Should contain PEM headers
    try testing.expect(std.mem.indexOf(u8, pem_data, "-----BEGIN RSA PRIVATE KEY-----") != null);
    try testing.expect(std.mem.indexOf(u8, pem_data, "-----END RSA PRIVATE KEY-----") != null);
    
    const decoded_key = try rsa.decodePem(pem_data, allocator);
    
    // Should match original key
    try testing.expect(decoded_key.n == original_key.n);
    try testing.expect(decoded_key.e == original_key.e);
    try testing.expect(decoded_key.d == original_key.d);
    try testing.expect(decoded_key.p == original_key.p);
    try testing.expect(decoded_key.q == original_key.q);
}

test "RSA encryption with different messages" {
    const allocator = testing.allocator;
    
    const key = try rsa.RsaKey.generateKey(64, allocator);
    
    const messages = [_]u64{ 1, 100, 1000, 12345, 65535, 123456 };
    
    for (messages) |message| {
        // Skip if message >= modulus
        if (message >= key.n) continue;
        
        const ciphertext = key.encrypt(message);
        const decrypted = key.decrypt(ciphertext);
        
        try testing.expect(decrypted == message);
    }
}

test "RSA key generation multiple times" {
    const allocator = testing.allocator;
    
    // Generate multiple keys and verify they're different
    const key1 = try rsa.RsaKey.generateKey(64, allocator);
    const key2 = try rsa.RsaKey.generateKey(64, allocator);
    const key3 = try rsa.RsaKey.generateKey(64, allocator);
    
    // Keys should be different (very high probability)
    try testing.expect(key1.n != key2.n or key1.p != key2.p or key1.q != key2.q);
    try testing.expect(key2.n != key3.n or key2.p != key3.p or key2.q != key3.q);
    try testing.expect(key1.n != key3.n or key1.p != key3.p or key1.q != key3.q);
}

test "RSA invalid key size" {
    const allocator = testing.allocator;
    
    // Should fail for unsupported key sizes
    try testing.expectError(rsa.RsaError.InvalidKeySize, rsa.RsaKey.generateKey(128, allocator));
    try testing.expectError(rsa.RsaError.InvalidKeySize, rsa.RsaKey.generateKey(32, allocator));
}

test "RSA edge cases" {
    const allocator = testing.allocator;
    
    const key = try rsa.RsaKey.generateKey(64, allocator);
    
    // Test with 0 (should work)
    const ciphertext_0 = key.encrypt(0);
    const decrypted_0 = key.decrypt(ciphertext_0);
    try testing.expect(decrypted_0 == 0);
    
    // Test with 1 (should work)
    const ciphertext_1 = key.encrypt(1);
    const decrypted_1 = key.decrypt(ciphertext_1);
    try testing.expect(decrypted_1 == 1);
}

test "RSA mathematical properties" {
    const allocator = testing.allocator;
    
    const key = try rsa.RsaKey.generateKey(64, allocator);
    
    // Test that e and φ(n) are coprime
    const phi = (key.p - 1) * (key.q - 1);
    
    // gcd(e, φ(n)) should be 1
    var a = key.e;
    var b = phi;
    while (b != 0) {
        const temp = b;
        b = a % b;
        a = temp;
    }
    try testing.expect(a == 1); // gcd should be 1
}

test "RSA consistency across operations" {
    const allocator = testing.allocator;
    
    const key = try rsa.RsaKey.generateKey(64, allocator);
    const message: u64 = 42424;
    
    // Skip if message >= modulus
    if (message >= key.n) return;
    
    // Encrypt then decrypt should give original
    const encrypted = key.encrypt(message);
    const decrypted = key.decrypt(encrypted);
    try testing.expect(decrypted == message);
    
    // Sign then verify should give original
    const signature = key.sign(message);
    const verified = key.verify(signature);
    try testing.expect(verified == message);
    
    // For RSA, encryption and signing are related but not identical operations
    // This test was incorrect - let's verify the mathematical relationship instead
    
    // Verify that (m^e)^d ≡ m (mod n) - encryption then decryption
    const encrypted_then_decrypted = key.decrypt(key.encrypt(message));
    try testing.expect(encrypted_then_decrypted == message);
    
    // Verify that (m^d)^e ≡ m (mod n) - signing then verification
    const signed_then_verified = key.verify(key.sign(message));
    try testing.expect(signed_then_verified == message);
}