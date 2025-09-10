const std = @import("std");
const testing = std.testing;
const des = @import("des");

// Basic DES functionality tests
test "DES key generation" {
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const des_cipher = des.Des.init(key);
    
    // Just verify it doesn't crash during initialization
    _ = des_cipher;
}

test "DES encrypt/decrypt single block" {
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const plaintext = [_]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
    
    const des_cipher = des.Des.init(key);
    const ciphertext = des_cipher.encryptBlock(plaintext);
    const decrypted = des_cipher.decryptBlock(ciphertext);
    
    try testing.expectEqualSlices(u8, &plaintext, &decrypted);
}

test "DES ECB mode encryption/decryption" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64 }; // "abcdabcd"
    const plaintext = "foo bar";
    
    const encrypted = try des.Des.encryptEcb(key, plaintext, allocator);
    defer allocator.free(encrypted);
    
    const decrypted = try des.Des.decryptEcb(key, encrypted, allocator);
    defer allocator.free(decrypted);
    
    try testing.expectEqualStrings(plaintext, decrypted);
}

test "DES CBC mode encryption/decryption" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64 }; // "abcdabcd"
    const iv = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
    const plaintext = "one deep secret";
    
    const encrypted = try des.Des.encryptCbc(key, iv, plaintext, allocator);
    defer allocator.free(encrypted);
    
    const decrypted = try des.Des.decryptCbc(key, iv, encrypted, allocator);
    defer allocator.free(decrypted);
    
    try testing.expectEqualStrings(plaintext, decrypted);
}

test "DES empty input" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const plaintext = "";
    
    const encrypted = try des.Des.encryptEcb(key, plaintext, allocator);
    defer allocator.free(encrypted);
    
    // Should have 8 bytes due to padding
    try testing.expect(encrypted.len == 8);
    
    const decrypted = try des.Des.decryptEcb(key, encrypted, allocator);
    defer allocator.free(decrypted);
    
    try testing.expectEqualStrings(plaintext, decrypted);
}

test "DES single byte input" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const plaintext = "a";
    
    const encrypted = try des.Des.encryptEcb(key, plaintext, allocator);
    defer allocator.free(encrypted);
    
    const decrypted = try des.Des.decryptEcb(key, encrypted, allocator);
    defer allocator.free(decrypted);
    
    try testing.expectEqualStrings(plaintext, decrypted);
}

test "DES exactly 8 bytes input" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const plaintext = "12345678";
    
    const encrypted = try des.Des.encryptEcb(key, plaintext, allocator);
    defer allocator.free(encrypted);
    
    // Should have 16 bytes due to padding (8 original + 8 padding)
    try testing.expect(encrypted.len == 16);
    
    const decrypted = try des.Des.decryptEcb(key, encrypted, allocator);
    defer allocator.free(decrypted);
    
    try testing.expectEqualStrings(plaintext, decrypted);
}

test "DES multiple blocks" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const plaintext = "The quick brown fox jumps over the lazy dog";
    
    const encrypted = try des.Des.encryptEcb(key, plaintext, allocator);
    defer allocator.free(encrypted);
    
    const decrypted = try des.Des.decryptEcb(key, encrypted, allocator);
    defer allocator.free(decrypted);
    
    try testing.expectEqualStrings(plaintext, decrypted);
}

test "DES CBC vs ECB different results" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const iv = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
    const plaintext = "identical blocks identical blocks";
    
    const ecb_encrypted = try des.Des.encryptEcb(key, plaintext, allocator);
    defer allocator.free(ecb_encrypted);
    
    const cbc_encrypted = try des.Des.encryptCbc(key, iv, plaintext, allocator);
    defer allocator.free(cbc_encrypted);
    
    // CBC should produce different ciphertext than ECB for identical blocks
    try testing.expect(!std.mem.eql(u8, ecb_encrypted, cbc_encrypted));
}

test "DES hex utility functions" {
    const hex_string = "0102030405060708";
    var bytes: [8]u8 = undefined;
    
    try des.hexToBytes(hex_string, &bytes);
    
    const expected = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    try testing.expectEqualSlices(u8, &expected, &bytes);
    
    var hex_result: [16]u8 = undefined;
    des.bytesToHex(&bytes, &hex_result);
    
    try testing.expectEqualStrings(hex_string, &hex_result);
}

test "DES invalid key length" {
    const hex_string = "010203"; // Too short
    var bytes: [8]u8 = undefined;
    
    try testing.expectError(des.DesError.InvalidKeyLength, des.hexToBytes(hex_string, &bytes));
}

test "DES PKCS#7 padding verification" {
    const allocator = testing.allocator;
    
    // Test various input sizes to verify padding
    const test_inputs = [_][]const u8{
        "",
        "a",
        "ab",
        "abc",
        "abcd",
        "abcde",
        "abcdef",
        "abcdefg",
        "abcdefgh", // Exactly 8 bytes
        "abcdefghi",
    };
    
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    
    for (test_inputs) |input| {
        const encrypted = try des.Des.encryptEcb(key, input, allocator);
        defer allocator.free(encrypted);
        
        // Encrypted length should be multiple of 8
        try testing.expect(encrypted.len % 8 == 0);
        
        const decrypted = try des.Des.decryptEcb(key, encrypted, allocator);
        defer allocator.free(decrypted);
        
        try testing.expectEqualStrings(input, decrypted);
    }
}

test "DES different keys produce different results" {
    const allocator = testing.allocator;
    const key1 = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const key2 = [_]u8{ 0xFE, 0xFD, 0xFC, 0xFB, 0x01, 0x02, 0x03, 0x04 };
    const plaintext = "test message";
    
    const encrypted1 = try des.Des.encryptEcb(key1, plaintext, allocator);
    defer allocator.free(encrypted1);
    
    const encrypted2 = try des.Des.encryptEcb(key2, plaintext, allocator);
    defer allocator.free(encrypted2);
    
    // Different keys should produce different ciphertext
    try testing.expect(!std.mem.eql(u8, encrypted1, encrypted2));
}

test "DES CBC different IVs produce different results" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    const iv1 = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
    const iv2 = [_]u8{ 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00 };
    const plaintext = "test message";
    
    const encrypted1 = try des.Des.encryptCbc(key, iv1, plaintext, allocator);
    defer allocator.free(encrypted1);
    
    const encrypted2 = try des.Des.encryptCbc(key, iv2, plaintext, allocator);
    defer allocator.free(encrypted2);
    
    // Different IVs should produce different ciphertext
    try testing.expect(!std.mem.eql(u8, encrypted1, encrypted2));
}

test "DES large input performance" {
    const allocator = testing.allocator;
    const key = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0xFE, 0xFD, 0xFC, 0xFB };
    
    // Test with 1KB of data
    const large_size = 1024;
    const large_input = try allocator.alloc(u8, large_size);
    defer allocator.free(large_input);
    
    // Fill with pattern
    for (large_input, 0..) |*byte, i| {
        byte.* = @intCast(i % 256);
    }
    
    const encrypted = try des.Des.encryptEcb(key, large_input, allocator);
    defer allocator.free(encrypted);
    
    const decrypted = try des.Des.decryptEcb(key, encrypted, allocator);
    defer allocator.free(decrypted);
    
    try testing.expectEqualSlices(u8, large_input, decrypted);
}