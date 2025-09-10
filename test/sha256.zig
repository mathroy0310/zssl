const std = @import("std");
const testing = std.testing;
const sha256 = @import("sha256");

fn hashToHexString(hash: [32]u8, buf: []u8) []u8 {
    return std.fmt.bufPrint(buf, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        hash[8], hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15],
        hash[16], hash[17], hash[18], hash[19], hash[20], hash[21], hash[22], hash[23],
        hash[24], hash[25], hash[26], hash[27], hash[28], hash[29], hash[30], hash[31]
    }) catch unreachable;
}

// Basic SHA-256 functionality tests
test "SHA-256 empty string" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 single character" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("a", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 abc" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("abc", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 message digest" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("message digest", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "f7846f55cf23e14eebeab5b4e1550cad5b509e3348fbc4efa3a1413d393cb650";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 alphabet" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("abcdefghijklmnopqrstuvwxyz", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "71c480df93d6ae2f1efad1447c66c9525e316218cf51fc8d9ed832f2daf18b73";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 alphanumeric" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "db4bfcbd4da0cd85a60c3c37d3fbd8805c77f15fc6b1fdfe614ee0a7c8fdb4c0";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 long string" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("12345678901234567890123456789012345678901234567890123456789012345678901234567890", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "f371bc4a311f2b009eef952dd83ca80e2b60026c8e935592d0f9c308453c813e";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 wubba lubba dub dub (from PDF)" {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash("wubba lubba dub dub", &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "23a0944d11b5a54f1970492b5265c732044ae824b7d5656acb193e7f0e51e5fa";
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 incremental hashing" {
    var sha256_hasher = sha256.Sha256.init();
    sha256_hasher.update("abc");
    sha256_hasher.update("def");
    sha256_hasher.update("ghi");
    
    var hash: [32]u8 = undefined;
    sha256_hasher.final(&hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    
    // Compare with single hash of "abcdefghi"
    var expected_hash: [32]u8 = undefined;
    sha256.Sha256.hash("abcdefghi", &expected_hash);
    var expected_buf: [64]u8 = undefined;
    const expected = hashToHexString(expected_hash, &expected_buf);
    
    try testing.expectEqualStrings(expected, actual);
}

test "SHA-256 large block boundary" {
    // Test with exactly 64 bytes (one block)
    const input = "1234567890123456789012345678901234567890123456789012345678901234";
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash(input, &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    
    // Just verify it produces a consistent hash (not checking against OpenSSL here)
    var hash2: [32]u8 = undefined;
    sha256.Sha256.hash(input, &hash2);
    var actual_buf2: [64]u8 = undefined;
    const actual2 = hashToHexString(hash2, &actual_buf2);
    
    try testing.expectEqualStrings(actual, actual2);
}

test "SHA-256 multiple blocks" {
    // Test with more than 64 bytes (multiple blocks)
    const input = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash(input, &hash);
    
    var actual_buf: [64]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "f371bc4a311f2b009eef952dd83ca80e2b60026c8e935592d0f9c308453c813e";
    
    try testing.expectEqualStrings(expected, actual);
}

// Integration tests for the ft_ssl application
test "SHA-256 formatHash function" {
    const hash: [32]u8 = .{ 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };
    
    var buf: [1024]u8 = undefined;
    var stream = std.io.fixedBufferStream(&buf);
    const writer = stream.writer();
    
    try sha256.formatHash(hash, writer);
    const result = stream.getWritten();
    
    try testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result);
}

test "SHA-256 hash consistency" {
    // Test that multiple calls with same input produce same result
    var hash1: [32]u8 = undefined;
    var hash2: [32]u8 = undefined;
    
    sha256.Sha256.hash("test string", &hash1);
    sha256.Sha256.hash("test string", &hash2);
    
    try testing.expectEqualSlices(u8, &hash1, &hash2);
}

test "SHA-256 incremental vs single hash" {
    const test_string = "The quick brown fox jumps over the lazy dog";
    
    // Single hash
    var single_hash: [32]u8 = undefined;
    sha256.Sha256.hash(test_string, &single_hash);
    
    // Incremental hash
    var incremental_hasher = sha256.Sha256.init();
    incremental_hasher.update("The quick brown fox ");
    incremental_hasher.update("jumps over the lazy dog");
    var incremental_hash: [32]u8 = undefined;
    incremental_hasher.final(&incremental_hash);
    
    try testing.expectEqualSlices(u8, &single_hash, &incremental_hash);
}

test "SHA-256 empty vs non-empty" {
    var empty_hash: [32]u8 = undefined;
    var non_empty_hash: [32]u8 = undefined;
    
    sha256.Sha256.hash("", &empty_hash);
    sha256.Sha256.hash("a", &non_empty_hash);
    
    // Hashes should be different
    try testing.expect(!std.mem.eql(u8, &empty_hash, &non_empty_hash));
}

test "SHA-256 boundary conditions" {
    // Test various input sizes around block boundaries
    const allocator = testing.allocator;
    
    // Test sizes: 0, 1, 55, 56, 63, 64, 65, 119, 120, 128
    const test_sizes = [_]usize{ 0, 1, 55, 56, 63, 64, 65, 119, 120, 128 };
    
    for (test_sizes) |size| {
        const input = try allocator.alloc(u8, size);
        defer allocator.free(input);
        
        // Fill with pattern
        for (input, 0..) |*byte, i| {
            byte.* = @intCast(i % 256);
        }
        
        var hash: [32]u8 = undefined;
        sha256.Sha256.hash(input, &hash);
        
        // Just verify it doesn't crash and produces some output
        var non_zero = false;
        for (hash) |byte| {
            if (byte != 0) {
                non_zero = true;
                break;
            }
        }
        try testing.expect(non_zero or size == 0); // Empty string has a specific hash
    }
}

test "SHA-256 known test vectors" {
    const TestVector = struct {
        input: []const u8,
        expected: []const u8,
    };
    
    const test_vectors = [_]TestVector{
        .{ .input = "", .expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        .{ .input = "a", .expected = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb" },
        .{ .input = "abc", .expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        .{ .input = "message digest", .expected = "f7846f55cf23e14eebeab5b4e1550cad5b509e3348fbc4efa3a1413d393cb650" },
        .{ .input = "abcdefghijklmnopqrstuvwxyz", .expected = "71c480df93d6ae2f1efad1447c66c9525e316218cf51fc8d9ed832f2daf18b73" },
        .{ .input = "The quick brown fox jumps over the lazy dog", .expected = "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592" },
    };
    
    for (test_vectors) |vector| {
        var hash: [32]u8 = undefined;
        sha256.Sha256.hash(vector.input, &hash);
        
        var actual_buf: [64]u8 = undefined;
        const actual = hashToHexString(hash, &actual_buf);
        
        try testing.expectEqualStrings(vector.expected, actual);
    }
}

test "SHA-256 large input performance" {
    const allocator = testing.allocator;
    
    // Test with 1MB of data
    const large_size = 1024 * 1024;
    const large_input = try allocator.alloc(u8, large_size);
    defer allocator.free(large_input);
    
    // Fill with pattern
    for (large_input, 0..) |*byte, i| {
        byte.* = @intCast(i % 256);
    }
    
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash(large_input, &hash);
    
    // Verify it produces a valid hash (not all zeros)
    var has_non_zero = false;
    for (hash) |byte| {
        if (byte != 0) {
            has_non_zero = true;
            break;
        }
    }
    try testing.expect(has_non_zero);
}

test "SHA-256 incremental update with various chunk sizes" {
    const test_string = "abcdefghijklmnopqrstuvwxyz0123456789";
    
    // Reference hash
    var reference_hash: [32]u8 = undefined;
    sha256.Sha256.hash(test_string, &reference_hash);
    
    // Test different chunk sizes
    const chunk_sizes = [_]usize{ 1, 2, 3, 5, 8, 13, 21 };
    
    for (chunk_sizes) |chunk_size| {
        var hasher = sha256.Sha256.init();
        var pos: usize = 0;
        
        while (pos < test_string.len) {
            const end = @min(pos + chunk_size, test_string.len);
            hasher.update(test_string[pos..end]);
            pos = end;
        }
        
        var hash: [32]u8 = undefined;
        hasher.final(&hash);
        
        try testing.expectEqualSlices(u8, &reference_hash, &hash);
    }
}