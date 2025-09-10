const std = @import("std");
const testing = std.testing;
const sha512 = @import("sha512.zig");

fn hashToHexString(hash: [64]u8, buf: []u8) []u8 {
    return std.fmt.bufPrint(buf, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{ hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7], hash[8], hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15], hash[16], hash[17], hash[18], hash[19], hash[20], hash[21], hash[22], hash[23], hash[24], hash[25], hash[26], hash[27], hash[28], hash[29], hash[30], hash[31], hash[32], hash[33], hash[34], hash[35], hash[36], hash[37], hash[38], hash[39], hash[40], hash[41], hash[42], hash[43], hash[44], hash[45], hash[46], hash[47], hash[48], hash[49], hash[50], hash[51], hash[52], hash[53], hash[54], hash[55], hash[56], hash[57], hash[58], hash[59], hash[60], hash[61], hash[62], hash[63] }) catch unreachable;
}

// Basic SHA-512 functionality tests
test "SHA-512 empty string" {
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash("", &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 single character" {
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash("a", &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f5302860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75";

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 abc" {
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash("abc", &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 message digest" {
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash("message digest", &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "107dbf389d9e9f71a3a95f6c055b9251bc5268c2be16d6c13492ea45b0199f3309e16455ab1e96118e8a905d5597b72038ddb372a89826046de66687bb420e7c";

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 alphabet" {
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash("abcdefghijklmnopqrstuvwxyz", &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "4dbff86cc2ca1bae1e16468a05cb9881c97f1753bce3619034898faa1aabe429955a1bf8ec483d7421fe3c1646613a59ed5441fb0f321389f77f48a879c7b1f1";

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 alphanumeric" {
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "1e07be23c26a86ea37ea810c8ec7809352515a970e9253c26f536cfc7a9996c45c8370583e0a78fa4a90041d71a4ceab7423f19c71b9d5a3e01249f0bebd5894";

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 long string" {
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash("12345678901234567890123456789012345678901234567890123456789012345678901234567890", &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);
    const expected = "72ec1ef1124a45b047e8b7c75a932195135bb61de24ec0d1914042246e0aec3a2354e093d76f3048b456764346900cb130d2a4fd5dd16abb5e30bcb850dee843";

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 incremental hashing" {
    var sha512_hasher = sha512.Sha512.init();
    sha512_hasher.update("abc");
    sha512_hasher.update("def");
    sha512_hasher.update("ghi");

    var hash: [64]u8 = undefined;
    sha512_hasher.final(&hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);

    // Compare with single hash of "abcdefghi"
    var expected_hash: [64]u8 = undefined;
    sha512.Sha512.hash("abcdefghi", &expected_hash);
    var expected_buf: [128]u8 = undefined;
    const expected = hashToHexString(expected_hash, &expected_buf);

    try testing.expectEqualStrings(expected, actual);
}

test "SHA-512 large block boundary" {
    // Test with exactly 128 bytes (one block)
    const input = "12345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678";
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash(input, &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);

    // Just verify it produces a consistent hash
    var hash2: [64]u8 = undefined;
    sha512.Sha512.hash(input, &hash2);
    var actual_buf2: [128]u8 = undefined;
    const actual2 = hashToHexString(hash2, &actual_buf2);

    try testing.expectEqualStrings(actual, actual2);
}

test "SHA-512 multiple blocks" {
    // Test with more than 128 bytes (multiple blocks)
    const input = "123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890";
    var hash: [64]u8 = undefined;
    sha512.Sha512.hash(input, &hash);

    var actual_buf: [128]u8 = undefined;
    const actual = hashToHexString(hash, &actual_buf);

    // Just verify it produces a consistent hash
    var hash2: [64]u8 = undefined;
    sha512.Sha512.hash(input, &hash2);
    var actual_buf2: [128]u8 = undefined;
    const actual2 = hashToHexString(hash2, &actual_buf2);

    try testing.expectEqualStrings(actual, actual2);
}

// Integration tests for the zssl application
test "SHA-512 formatHash function" {
    const hash: [64]u8 = .{ 0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f };

    var buf: [1024]u8 = undefined;
    var stream = std.io.fixedBufferStream(&buf);
    const writer = stream.writer();

    try sha512.formatHash(hash, writer);
    const result = stream.getWritten();

    try testing.expectEqualStrings("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", result);
}

test "SHA-512 hash consistency" {
    // Test that multiple calls with same input produce same result
    var hash1: [64]u8 = undefined;
    var hash2: [64]u8 = undefined;

    sha512.Sha512.hash("test string", &hash1);
    sha512.Sha512.hash("test string", &hash2);

    try testing.expectEqualSlices(u8, &hash1, &hash2);
}

test "SHA-512 incremental vs single hash" {
    const test_string = "The quick brown fox jumps over the lazy dog";

    // Single hash
    var single_hash: [64]u8 = undefined;
    sha512.Sha512.hash(test_string, &single_hash);

    // Incremental hash
    var incremental_hasher = sha512.Sha512.init();
    incremental_hasher.update("The quick brown fox ");
    incremental_hasher.update("jumps over the lazy dog");
    var incremental_hash: [64]u8 = undefined;
    incremental_hasher.final(&incremental_hash);

    try testing.expectEqualSlices(u8, &single_hash, &incremental_hash);
}

test "SHA-512 empty vs non-empty" {
    var empty_hash: [64]u8 = undefined;
    var non_empty_hash: [64]u8 = undefined;

    sha512.Sha512.hash("", &empty_hash);
    sha512.Sha512.hash("a", &non_empty_hash);

    // Hashes should be different
    try testing.expect(!std.mem.eql(u8, &empty_hash, &non_empty_hash));
}

test "SHA-512 boundary conditions" {
    // Test various input sizes around block boundaries
    const allocator = testing.allocator;

    // Test sizes: 0, 1, 111, 112, 127, 128, 129, 239, 240, 256
    const test_sizes = [_]usize{ 0, 1, 111, 112, 127, 128, 129, 239, 240, 256 };

    for (test_sizes) |size| {
        const input = try allocator.alloc(u8, size);
        defer allocator.free(input);

        // Fill with pattern
        for (input, 0..) |*byte, i| {
            byte.* = @intCast(i % 256);
        }

        var hash: [64]u8 = undefined;
        sha512.Sha512.hash(input, &hash);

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

test "SHA-512 known test vectors" {
    const TestVector = struct {
        input: []const u8,
        expected: []const u8,
    };

    const test_vectors = [_]TestVector{
        .{ .input = "", .expected = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e" },
        .{ .input = "a", .expected = "1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f5302860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75" },
        .{ .input = "abc", .expected = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" },
        .{ .input = "message digest", .expected = "107dbf389d9e9f71a3a95f6c055b9251bc5268c2be16d6c13492ea45b0199f3309e16455ab1e96118e8a905d5597b72038ddb372a89826046de66687bb420e7c" },
        .{ .input = "abcdefghijklmnopqrstuvwxyz", .expected = "4dbff86cc2ca1bae1e16468a05cb9881c97f1753bce3619034898faa1aabe429955a1bf8ec483d7421fe3c1646613a59ed5441fb0f321389f77f48a879c7b1f1" },
        .{ .input = "The quick brown fox jumps over the lazy dog", .expected = "07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb642e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6" },
    };

    for (test_vectors) |vector| {
        var hash: [64]u8 = undefined;
        sha512.Sha512.hash(vector.input, &hash);

        var actual_buf: [128]u8 = undefined;
        const actual = hashToHexString(hash, &actual_buf);

        try testing.expectEqualStrings(vector.expected, actual);
    }
}

test "SHA-512 large input performance" {
    const allocator = testing.allocator;

    // Test with 1MB of data
    const large_size = 1024 * 1024;
    const large_input = try allocator.alloc(u8, large_size);
    defer allocator.free(large_input);

    // Fill with pattern
    for (large_input, 0..) |*byte, i| {
        byte.* = @intCast(i % 256);
    }

    var hash: [64]u8 = undefined;
    sha512.Sha512.hash(large_input, &hash);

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

test "SHA-512 incremental update with various chunk sizes" {
    const test_string = "abcdefghijklmnopqrstuvwxyz0123456789";

    // Reference hash
    var reference_hash: [64]u8 = undefined;
    sha512.Sha512.hash(test_string, &reference_hash);

    // Test different chunk sizes
    const chunk_sizes = [_]usize{ 1, 2, 3, 5, 8, 13, 21 };

    for (chunk_sizes) |chunk_size| {
        var hasher = sha512.Sha512.init();
        var pos: usize = 0;

        while (pos < test_string.len) {
            const end = @min(pos + chunk_size, test_string.len);
            hasher.update(test_string[pos..end]);
            pos = end;
        }

        var hash: [64]u8 = undefined;
        hasher.final(&hash);

        try testing.expectEqualSlices(u8, &reference_hash, &hash);
    }
}