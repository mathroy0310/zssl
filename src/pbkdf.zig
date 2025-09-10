const std = @import("std");
const md5 = @import("md5.zig");

// OpenSSL-compatible PBKDF implementation
// This is the simple (and not very secure) PBKDF that OpenSSL uses
// as mentioned in the PDF: "re-creating OpenSSL's PBKDF will not be very hard: it's not really secure. Really."

pub const PbkdfError = error{
    InvalidSaltLength,
    OutOfMemory,
};

// Generate a random salt
pub fn generateSalt(allocator: std.mem.Allocator) ![]u8 {
    const salt = try allocator.alloc(u8, 8);
    
    // Use /dev/urandom for cryptographically secure random bytes
    const random_file = std.fs.openFileAbsolute("/dev/urandom", .{}) catch |err| {
        // Fallback to less secure method if /dev/urandom is not available
        std.log.warn("Could not open /dev/urandom: {s}, using fallback", .{@errorName(err)});
        var prng = std.Random.DefaultPrng.init(@intCast(std.time.timestamp()));
        const random = prng.random();
        for (salt) |*byte| {
            byte.* = random.int(u8);
        }
        return salt;
    };
    defer random_file.close();
    
    _ = try random_file.readAll(salt);
    return salt;
}

// OpenSSL-style PBKDF using MD5
// This is intentionally simple and not secure, matching OpenSSL's approach
pub fn deriveKey(password: []const u8, salt: []const u8, key_len: usize, allocator: std.mem.Allocator) ![]u8 {
    if (salt.len != 8) {
        return PbkdfError.InvalidSaltLength;
    }

    const key = try allocator.alloc(u8, key_len);
    var derived_bytes: usize = 0;
    var iteration: u32 = 0;

    while (derived_bytes < key_len) {
        var hasher = md5.Md5.init();
        
        // Add previous hash if not first iteration
        if (iteration > 0) {
            hasher.update(key[derived_bytes - 16..derived_bytes]);
        }
        
        // Add password and salt
        hasher.update(password);
        hasher.update(salt);
        
        var hash: [16]u8 = undefined;
        hasher.final(&hash);
        
        // Copy as many bytes as needed
        const bytes_to_copy = @min(16, key_len - derived_bytes);
        @memcpy(key[derived_bytes..derived_bytes + bytes_to_copy], hash[0..bytes_to_copy]);
        derived_bytes += bytes_to_copy;
        iteration += 1;
    }

    return key;
}

// Generate key and IV from password and salt (for DES)
const KeyIvResult = struct { key: [8]u8, iv: [8]u8 };

pub fn deriveKeyAndIv(password: []const u8, salt: []const u8, allocator: std.mem.Allocator) !KeyIvResult {
    const derived = try deriveKey(password, salt, 16, allocator);
    defer allocator.free(derived);
    
    var result = KeyIvResult{
        .key = undefined,
        .iv = undefined,
    };
    
    @memcpy(&result.key, derived[0..8]);
    @memcpy(&result.iv, derived[8..16]);
    
    return result;
}

// Parse hex string to bytes
pub fn hexToBytes(hex: []const u8, bytes: []u8) !void {
    if (hex.len != bytes.len * 2) {
        return error.InvalidLength;
    }

    for (0..bytes.len) |i| {
        const hex_byte = hex[i * 2..i * 2 + 2];
        bytes[i] = try std.fmt.parseInt(u8, hex_byte, 16);
    }
}

// Convert bytes to hex string
pub fn bytesToHex(bytes: []const u8, hex: []u8) void {
    for (bytes, 0..) |byte, i| {
        _ = std.fmt.bufPrint(hex[i * 2..i * 2 + 2], "{X:0>2}", .{byte}) catch unreachable;
    }
}

// Generate a random salt and return it as hex string
pub fn generateSaltHex(allocator: std.mem.Allocator) ![]u8 {
    const salt_bytes = try generateSalt(allocator);
    defer allocator.free(salt_bytes);
    
    const salt_hex = try allocator.alloc(u8, 16);
    bytesToHex(salt_bytes, salt_hex);
    
    return salt_hex;
}

// Simulate OpenSSL's key derivation display (for -P flag)
pub fn displayKeyDerivation(password: []const u8, salt_hex: []const u8, allocator: std.mem.Allocator) !void {
    var salt_bytes: [8]u8 = undefined;
    try hexToBytes(salt_hex, &salt_bytes);
    
    const key_iv = try deriveKeyAndIv(password, &salt_bytes, allocator);
    
    var key_hex: [16]u8 = undefined;
    var iv_hex: [16]u8 = undefined;
    
    bytesToHex(&key_iv.key, &key_hex);
    bytesToHex(&key_iv.iv, &iv_hex);
    
    std.debug.print("salt={s}\n", .{salt_hex});
    std.debug.print("key={s}\n", .{key_hex});
    std.debug.print("iv={s}\n", .{iv_hex});
}

// Test function to verify PBKDF implementation
pub fn testPbkdf() !void {
    const allocator = std.heap.page_allocator;
    
    // Test with known values
    const password = "password";
    const salt_hex = "EDCFEEFCA1850351";
    
    var salt_bytes: [8]u8 = undefined;
    try hexToBytes(salt_hex, &salt_bytes);
    
    const key_iv = try deriveKeyAndIv(password, &salt_bytes, allocator);
    
    var key_hex: [16]u8 = undefined;
    bytesToHex(&key_iv.key, &key_hex);
    
    std.debug.print("Password: {s}\n", .{password});
    std.debug.print("Salt: {s}\n", .{salt_hex});
    std.debug.print("Derived Key: {s}\n", .{key_hex});
}