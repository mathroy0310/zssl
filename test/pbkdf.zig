const std = @import("std");
const testing = std.testing;
const pbkdf = @import("pbkdf");

// Basic PBKDF functionality tests
test "PBKDF derive key basic" {
    const allocator = testing.allocator;
    const password = "password";
    const salt = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    
    const key = try pbkdf.deriveKey(password, &salt, 8, allocator);
    defer allocator.free(key);
    
    // Should produce 8 bytes
    try testing.expect(key.len == 8);
    
    // Should not be all zeros
    var has_non_zero = false;
    for (key) |byte| {
        if (byte != 0) {
            has_non_zero = true;
            break;
        }
    }
    try testing.expect(has_non_zero);
}

test "PBKDF derive key and IV" {
    const allocator = testing.allocator;
    const password = "password";
    const salt = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    
    const key_iv = try pbkdf.deriveKeyAndIv(password, &salt, allocator);
    
    // Should produce different key and IV
    try testing.expect(!std.mem.eql(u8, &key_iv.key, &key_iv.iv));
}

test "PBKDF different passwords produce different keys" {
    const allocator = testing.allocator;
    const salt = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    
    const key1 = try pbkdf.deriveKey("password1", &salt, 8, allocator);
    defer allocator.free(key1);
    
    const key2 = try pbkdf.deriveKey("password2", &salt, 8, allocator);
    defer allocator.free(key2);
    
    try testing.expect(!std.mem.eql(u8, key1, key2));
}

test "PBKDF different salts produce different keys" {
    const allocator = testing.allocator;
    const password = "password";
    const salt1 = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    const salt2 = [_]u8{ 0x3E, 0xB3, 0x17, 0xA1, 0x3C, 0x39, 0xA7, 0xD8 };
    
    const key1 = try pbkdf.deriveKey(password, &salt1, 8, allocator);
    defer allocator.free(key1);
    
    const key2 = try pbkdf.deriveKey(password, &salt2, 8, allocator);
    defer allocator.free(key2);
    
    try testing.expect(!std.mem.eql(u8, key1, key2));
}

test "PBKDF same inputs produce same keys" {
    const allocator = testing.allocator;
    const password = "password";
    const salt = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    
    const key1 = try pbkdf.deriveKey(password, &salt, 8, allocator);
    defer allocator.free(key1);
    
    const key2 = try pbkdf.deriveKey(password, &salt, 8, allocator);
    defer allocator.free(key2);
    
    try testing.expectEqualSlices(u8, key1, key2);
}

test "PBKDF various key lengths" {
    const allocator = testing.allocator;
    const password = "password";
    const salt = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    
    const key_lengths = [_]usize{ 1, 8, 16, 24, 32, 64 };
    
    for (key_lengths) |len| {
        const key = try pbkdf.deriveKey(password, &salt, len, allocator);
        defer allocator.free(key);
        
        try testing.expect(key.len == len);
        
        // Should not be all zeros
        var has_non_zero = false;
        for (key) |byte| {
            if (byte != 0) {
                has_non_zero = true;
                break;
            }
        }
        try testing.expect(has_non_zero);
    }
}

test "PBKDF hex utility functions" {
    const hex_string = "EDCFEEFCA1850351";
    var bytes: [8]u8 = undefined;
    
    try pbkdf.hexToBytes(hex_string, &bytes);
    
    const expected = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    try testing.expectEqualSlices(u8, &expected, &bytes);
    
    var hex_result: [16]u8 = undefined;
    pbkdf.bytesToHex(&bytes, &hex_result);
    
    try testing.expectEqualStrings(hex_string, &hex_result);
}

test "PBKDF invalid hex length" {
    const hex_string = "EDCFEEF"; // Odd length
    var bytes: [8]u8 = undefined;
    
    try testing.expectError(error.InvalidLength, pbkdf.hexToBytes(hex_string, &bytes));
}

test "PBKDF invalid salt length" {
    const allocator = testing.allocator;
    const password = "password";
    const salt = [_]u8{ 0xED, 0xCF, 0xEE }; // Too short
    
    try testing.expectError(pbkdf.PbkdfError.InvalidSaltLength, pbkdf.deriveKey(password, &salt, 8, allocator));
}

test "PBKDF generate salt" {
    const allocator = testing.allocator;
    
    const salt1 = try pbkdf.generateSalt(allocator);
    defer allocator.free(salt1);
    
    const salt2 = try pbkdf.generateSalt(allocator);
    defer allocator.free(salt2);
    
    // Should be 8 bytes
    try testing.expect(salt1.len == 8);
    try testing.expect(salt2.len == 8);
    
    // Should be different (very high probability)
    try testing.expect(!std.mem.eql(u8, salt1, salt2));
}

test "PBKDF generate salt hex" {
    const allocator = testing.allocator;
    
    const salt_hex = try pbkdf.generateSaltHex(allocator);
    defer allocator.free(salt_hex);
    
    // Should be 16 hex characters
    try testing.expect(salt_hex.len == 16);
    
    // Should be valid hex
    for (salt_hex) |char| {
        try testing.expect(std.ascii.isHex(char));
    }
}

test "PBKDF empty password" {
    const allocator = testing.allocator;
    const password = "";
    const salt = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    
    const key = try pbkdf.deriveKey(password, &salt, 8, allocator);
    defer allocator.free(key);
    
    try testing.expect(key.len == 8);
}

test "PBKDF long password" {
    const allocator = testing.allocator;
    const password = "this is a very long password that should still work correctly with the PBKDF implementation";
    const salt = [_]u8{ 0xED, 0xCF, 0xEE, 0xFC, 0xA1, 0x85, 0x03, 0x51 };
    
    const key = try pbkdf.deriveKey(password, &salt, 8, allocator);
    defer allocator.free(key);
    
    try testing.expect(key.len == 8);
}

test "PBKDF consistency across multiple calls" {
    const allocator = testing.allocator;
    const password = "test123";
    const salt = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 };
    
    // Generate key multiple times
    for (0..5) |_| {
        const key1 = try pbkdf.deriveKey(password, &salt, 16, allocator);
        defer allocator.free(key1);
        
        const key2 = try pbkdf.deriveKey(password, &salt, 16, allocator);
        defer allocator.free(key2);
        
        try testing.expectEqualSlices(u8, key1, key2);
    }
}

test "PBKDF key derivation with various lengths" {
    const allocator = testing.allocator;
    const password = "testpass";
    const salt = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    
    // Test that longer keys contain the shorter key as prefix
    const key8 = try pbkdf.deriveKey(password, &salt, 8, allocator);
    defer allocator.free(key8);
    
    const key16 = try pbkdf.deriveKey(password, &salt, 16, allocator);
    defer allocator.free(key16);
    
    // First 8 bytes should be the same
    try testing.expectEqualSlices(u8, key8, key16[0..8]);
}