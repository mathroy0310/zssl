const std = @import("std");
const testing = std.testing;
const base64 = @import("base64");

// Basic Base64 functionality tests
test "Base64 encode empty string" {
    const input = "";
    var output: [4]u8 = undefined;
    const result = base64.encode(&output, input);
    
    try testing.expectEqualStrings("", result);
}

test "Base64 encode single character" {
    const input = "a";
    var output: [4]u8 = undefined;
    const result = base64.encode(&output, input);
    
    try testing.expectEqualStrings("YQ==", result);
}

test "Base64 encode two characters" {
    const input = "ab";
    var output: [4]u8 = undefined;
    const result = base64.encode(&output, input);
    
    try testing.expectEqualStrings("YWI=", result);
}

test "Base64 encode three characters" {
    const input = "abc";
    var output: [4]u8 = undefined;
    const result = base64.encode(&output, input);
    
    try testing.expectEqualStrings("YWJj", result);
}

test "Base64 encode longer string" {
    const input = "Hello, World!";
    var output: [20]u8 = undefined;
    const result = base64.encode(&output, input);
    
    try testing.expectEqualStrings("SGVsbG8sIFdvcmxkIQ==", result);
}

test "Base64 encode binary data" {
    const input = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD };
    var output: [12]u8 = undefined;
    const result = base64.encode(&output, &input);
    
    try testing.expectEqualStrings("AAECA//+/Q==", result);
}

test "Base64 decode empty string" {
    const input = "";
    var output: [4]u8 = undefined;
    const result = try base64.decode(&output, input);
    
    try testing.expectEqualStrings("", result);
}

test "Base64 decode single character" {
    const input = "YQ==";
    var output: [4]u8 = undefined;
    const result = try base64.decode(&output, input);
    
    try testing.expectEqualStrings("a", result);
}

test "Base64 decode two characters" {
    const input = "YWI=";
    var output: [4]u8 = undefined;
    const result = try base64.decode(&output, input);
    
    try testing.expectEqualStrings("ab", result);
}

test "Base64 decode three characters" {
    const input = "YWJj";
    var output: [4]u8 = undefined;
    const result = try base64.decode(&output, input);
    
    try testing.expectEqualStrings("abc", result);
}

test "Base64 decode longer string" {
    const input = "SGVsbG8sIFdvcmxkIQ==";
    var output: [20]u8 = undefined;
    const result = try base64.decode(&output, input);
    
    try testing.expectEqualStrings("Hello, World!", result);
}

test "Base64 decode binary data" {
    const input = "AAECA//+/Q==";
    var output: [10]u8 = undefined;
    const result = try base64.decode(&output, input);
    
    const expected = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD };
    try testing.expectEqualSlices(u8, &expected, result);
}

test "Base64 decode with whitespace" {
    const input = "SGVs bG8s\nIFdv cmxk IQ==";
    var output: [20]u8 = undefined;
    const result = try base64.decode(&output, input);
    
    try testing.expectEqualStrings("Hello, World!", result);
}

test "Base64 round trip" {
    const original = "The quick brown fox jumps over the lazy dog";
    
    // Encode
    var encoded: [60]u8 = undefined;
    const encoded_result = base64.encode(&encoded, original);
    
    // Decode
    var decoded: [50]u8 = undefined;
    const decoded_result = try base64.decode(&decoded, encoded_result);
    
    try testing.expectEqualStrings(original, decoded_result);
}

test "Base64 encode length calculation" {
    try testing.expectEqual(@as(usize, 0), base64.encodeLen(0));
    try testing.expectEqual(@as(usize, 4), base64.encodeLen(1));
    try testing.expectEqual(@as(usize, 4), base64.encodeLen(2));
    try testing.expectEqual(@as(usize, 4), base64.encodeLen(3));
    try testing.expectEqual(@as(usize, 8), base64.encodeLen(4));
    try testing.expectEqual(@as(usize, 8), base64.encodeLen(5));
    try testing.expectEqual(@as(usize, 8), base64.encodeLen(6));
    try testing.expectEqual(@as(usize, 12), base64.encodeLen(7));
}

test "Base64 decode length calculation" {
    try testing.expectEqual(@as(usize, 0), base64.decodeLen(0));
    try testing.expectEqual(@as(usize, 3), base64.decodeLen(4));
    try testing.expectEqual(@as(usize, 6), base64.decodeLen(8));
    try testing.expectEqual(@as(usize, 9), base64.decodeLen(12));
}

test "Base64 invalid character error" {
    const input = "YWJ@"; // @ is not a valid base64 character
    var output: [4]u8 = undefined;
    
    try testing.expectError(base64.Base64Error.InvalidCharacter, base64.decode(&output, input));
}

test "Base64 invalid length error" {
    const input = "YWJ"; // Length not multiple of 4
    var output: [4]u8 = undefined;
    
    try testing.expectError(base64.Base64Error.InvalidLength, base64.decode(&output, input));
}

test "Base64 invalid padding error" {
    const input = "YWJ=Z"; // Invalid padding sequence
    var output: [4]u8 = undefined;
    
    try testing.expectError(base64.Base64Error.InvalidLength, base64.decode(&output, input));
}

test "Base64 encode allocator" {
    const allocator = testing.allocator;
    const input = "Hello, World!";
    
    const result = try base64.encodeAlloc(allocator, input);
    defer allocator.free(result);
    
    try testing.expectEqualStrings("SGVsbG8sIFdvcmxkIQ==", result);
}

test "Base64 decode allocator" {
    const allocator = testing.allocator;
    const input = "SGVsbG8sIFdvcmxkIQ==";
    
    const result = try base64.decodeAlloc(allocator, input);
    defer allocator.free(result);
    
    try testing.expectEqualStrings("Hello, World!", result);
}

test "Base64 streaming encoder" {
    var encoder = base64.Encoder.init(0); // No line breaks
    var output: [100]u8 = undefined;
    
    // Process in chunks
    var total_len: usize = 0;
    total_len += encoder.update(output[total_len..], "Hello");
    total_len += encoder.update(output[total_len..], ", ");
    total_len += encoder.update(output[total_len..], "World!");
    total_len += encoder.final(output[total_len..]);
    
    try testing.expectEqualStrings("SGVsbG8sIFdvcmxkIQ==", output[0..total_len]);
}

test "Base64 streaming encoder with line breaks" {
    var encoder = base64.Encoder.init(8); // Line break every 8 characters
    var output: [100]u8 = undefined;
    
    // Process longer input
    const input = "The quick brown fox jumps over the lazy dog";
    const update_len = encoder.update(&output, input);
    const final_len = encoder.final(output[update_len..]);
    const total_len = update_len + final_len;
    
    // Should contain newlines
    var has_newline = false;
    for (output[0..total_len]) |char| {
        if (char == '\n') {
            has_newline = true;
            break;
        }
    }
    try testing.expect(has_newline);
}

test "Base64 known test vectors" {
    const TestVector = struct {
        input: []const u8,
        expected: []const u8,
    };
    
    const test_vectors = [_]TestVector{
        .{ .input = "", .expected = "" },
        .{ .input = "f", .expected = "Zg==" },
        .{ .input = "fo", .expected = "Zm8=" },
        .{ .input = "foo", .expected = "Zm9v" },
        .{ .input = "foob", .expected = "Zm9vYg==" },
        .{ .input = "fooba", .expected = "Zm9vYmE=" },
        .{ .input = "foobar", .expected = "Zm9vYmFy" },
        .{ .input = "sure.", .expected = "c3VyZS4=" },
        .{ .input = "sure", .expected = "c3VyZQ==" },
        .{ .input = "sur", .expected = "c3Vy" },
        .{ .input = "su", .expected = "c3U=" },
        .{ .input = "leasure.", .expected = "bGVhc3VyZS4=" },
        .{ .input = "easure.", .expected = "ZWFzdXJlLg==" },
        .{ .input = "asure.", .expected = "YXN1cmUu" },
    };
    
    for (test_vectors) |vector| {
        var output: [20]u8 = undefined;
        const result = base64.encode(&output, vector.input);
        try testing.expectEqualStrings(vector.expected, result);
        
        // Test round trip
        var decoded: [20]u8 = undefined;
        const decoded_result = try base64.decode(&decoded, result);
        try testing.expectEqualStrings(vector.input, decoded_result);
    }
}

test "Base64 large input performance" {
    const allocator = testing.allocator;
    
    // Test with 1KB of data
    const large_size = 1024;
    const large_input = try allocator.alloc(u8, large_size);
    defer allocator.free(large_input);
    
    // Fill with pattern
    for (large_input, 0..) |*byte, i| {
        byte.* = @intCast(i % 256);
    }
    
    const encoded = try base64.encodeAlloc(allocator, large_input);
    defer allocator.free(encoded);
    
    const decoded = try base64.decodeAlloc(allocator, encoded);
    defer allocator.free(decoded);
    
    try testing.expectEqualSlices(u8, large_input, decoded);
}