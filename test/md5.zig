const std = @import("std");
const testing = std.testing;
const md5 = @import("md5");

fn hashToHexString(hash: [16]u8, buf: []u8) []u8 {
    return std.fmt.bufPrint(buf, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        hash[8], hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15]
    }) catch unreachable;
}

// Basic MD5 functionality tests
test "MD5 empty string" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "d41d8cd98f00b204e9800998ecf8427e";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 single character" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("a", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "0cc175b9c0f1b6a831c399e269772661";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 abc" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("abc", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "900150983cd24fb0d6963f7d28e17f72";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 message digest" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("message digest", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "f96b697d7cb7938d525a2f31aaf161d0";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 alphabet" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("abcdefghijklmnopqrstuvwxyz", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "c3fcd3d76192e4007dfb496cca67e13b";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 alphanumeric" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "d174ab98d277d9f5a5611c2c9f419d9f";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 long string" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("12345678901234567890123456789012345678901234567890123456789012345678901234567890", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "57edf4a22be3c955ac49da2e2107b67a";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 pickle rick (from PDF)" {
    var hash: [16]u8 = undefined;
    md5.Md5.hash("pickle rick\n", &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "c5e433c1dbd7ba01e3763a9483e74b04";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 incremental hashing" {
    var md5_hasher = md5.Md5.init();
    md5_hasher.update("abc");
    md5_hasher.update("def");
    md5_hasher.update("ghi");
    
    var hash: [16]u8 = undefined;
    md5_hasher.final(&hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    
    // Compare with single hash of "abcdefghi"
    var expected_hash: [16]u8 = undefined;
    md5.Md5.hash("abcdefghi", &expected_hash);
    var expected_buf: [32]u8 = undefined;
    const expected = hashToHexString(expected_hash, &expected_buf);
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 large block boundary" {
    // Test with exactly 64 bytes (one block)
    const input = "1234567890123456789012345678901234567890123456789012345678901234";
    var hash: [16]u8 = undefined;
    md5.Md5.hash(input, &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "eb6c4179c0a7c82cc2828c1e6338e165";
    
    try testing.expectEqualStrings(expected, actual);
}

test "MD5 multiple blocks" {
    // Test with more than 64 bytes (multiple blocks)
    const input = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    var hash: [16]u8 = undefined;
    md5.Md5.hash(input, &hash);
    
    var actual_buf: [32]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "57edf4a22be3c955ac49da2e2107b67a";
    
    try testing.expectEqualStrings(expected, actual);
}

// Integration tests for the ft_ssl application
test "MD5 formatHash function" {
    const hash: [16]u8 = .{ 0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72 };
    
    var buf: [1024]u8 = undefined;
    var stream = std.io.fixedBufferStream(&buf);
    const writer = stream.writer();
    
    try md5.formatHash(hash, writer);
    const result = stream.getWritten();
    
    try testing.expectEqualStrings("900150983cd24fb0d6963f7d28e17f72", result);
}

test "MD5 hash consistency" {
    // Test that multiple calls with same input produce same result
    var hash1: [16]u8 = undefined;
    var hash2: [16]u8 = undefined;
    
    md5.Md5.hash("test string", &hash1);
    md5.Md5.hash("test string", &hash2);
    
    try testing.expectEqualSlices(u8, &hash1, &hash2);
}

test "MD5 incremental vs single hash" {
    const test_string = "The quick brown fox jumps over the lazy dog";
    
    // Single hash
    var single_hash: [16]u8 = undefined;
    md5.Md5.hash(test_string, &single_hash);
    
    // Incremental hash
    var incremental_hasher = md5.Md5.init();
    incremental_hasher.update("The quick brown fox ");
    incremental_hasher.update("jumps over the lazy dog");
    var incremental_hash: [16]u8 = undefined;
    incremental_hasher.final(&incremental_hash);
    
    try testing.expectEqualSlices(u8, &single_hash, &incremental_hash);
}

test "MD5 empty vs non-empty" {
    var empty_hash: [16]u8 = undefined;
    var non_empty_hash: [16]u8 = undefined;
    
    md5.Md5.hash("", &empty_hash);
    md5.Md5.hash("a", &non_empty_hash);
    
    // Hashes should be different
    try testing.expect(!std.mem.eql(u8, &empty_hash, &non_empty_hash));
}

test "MD5 boundary conditions" {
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
        
        var hash: [16]u8 = undefined;
        md5.Md5.hash(input, &hash);
        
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

test "MD5 known test vectors" {
    const TestVector = struct {
        input: []const u8,
        expected: []const u8,
    };
    
    const test_vectors = [_]TestVector{
        .{ .input = "", .expected = "d41d8cd98f00b204e9800998ecf8427e" },
        .{ .input = "a", .expected = "0cc175b9c0f1b6a831c399e269772661" },
        .{ .input = "abc", .expected = "900150983cd24fb0d6963f7d28e17f72" },
        .{ .input = "message digest", .expected = "f96b697d7cb7938d525a2f31aaf161d0" },
        .{ .input = "abcdefghijklmnopqrstuvwxyz", .expected = "c3fcd3d76192e4007dfb496cca67e13b" },
        .{ .input = "The quick brown fox jumps over the lazy dog", .expected = "9e107d9d372bb6826bd81d3542a419d6" },
    };
    
    for (test_vectors) |vector| {
        var hash: [16]u8 = undefined;
        md5.Md5.hash(vector.input, &hash);
        
        var actual_buf: [32]u8 = undefined;
        const actual = hashToHexString(hash, &actual_buf);
        
        try testing.expectEqualStrings(vector.expected, actual);
    }
}

test "MD5 large input performance" {
    const allocator = testing.allocator;
    
    // Test with 1MB of data
    const large_size = 1024 * 1024;
    const large_input = try allocator.alloc(u8, large_size);
    defer allocator.free(large_input);
    
    // Fill with pattern
    for (large_input, 0..) |*byte, i| {
        byte.* = @intCast(i % 256);
    }
    
    var hash: [16]u8 = undefined;
    md5.Md5.hash(large_input, &hash);
    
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

test "MD5 incremental update with various chunk sizes" {
    const test_string = "abcdefghijklmnopqrstuvwxyz0123456789";
    
    // Reference hash
    var reference_hash: [16]u8 = undefined;
    md5.Md5.hash(test_string, &reference_hash);
    
    // Test different chunk sizes
    const chunk_sizes = [_]usize{ 1, 2, 3, 5, 8, 13, 21 };
    
    for (chunk_sizes) |chunk_size| {
        var hasher = md5.Md5.init();
        var pos: usize = 0;
        
        while (pos < test_string.len) {
            const end = @min(pos + chunk_size, test_string.len);
            hasher.update(test_string[pos..end]);
            pos = end;
        }
        
        var hash: [16]u8 = undefined;
        hasher.final(&hash);
        
        try testing.expectEqualSlices(u8, &reference_hash, &hash);
    }
}