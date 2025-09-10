const std = @import("std");

// Standard Base64 alphabet
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const pad_char = '=';

// Lookup table for decoding (maps ASCII values to 6-bit values)
const decode_table = blk: {
    var table: [256]u8 = [_]u8{0xFF} ** 256;
    for (alphabet, 0..) |char, i| {
        table[char] = @intCast(i);
    }
    break :blk table;
};

pub const Base64Error = error{
    InvalidCharacter,
    InvalidPadding,
    InvalidLength,
    OutOfMemory,
};

pub fn encodeLen(source_len: usize) usize {
    return ((source_len + 2) / 3) * 4;
}

pub fn decodeLen(source_len: usize) usize {
    return (source_len * 3) / 4;
}

pub fn encode(dest: []u8, source: []const u8) []u8 {
    var dest_idx: usize = 0;
    var i: usize = 0;

    // Process groups of 3 bytes
    while (i + 2 < source.len) {
        const b1 = source[i];
        const b2 = source[i + 1];
        const b3 = source[i + 2];

        dest[dest_idx] = alphabet[b1 >> 2];
        dest[dest_idx + 1] = alphabet[((b1 & 0x03) << 4) | (b2 >> 4)];
        dest[dest_idx + 2] = alphabet[((b2 & 0x0F) << 2) | (b3 >> 6)];
        dest[dest_idx + 3] = alphabet[b3 & 0x3F];

        i += 3;
        dest_idx += 4;
    }

    // Handle remaining bytes
    if (i < source.len) {
        const b1 = source[i];
        dest[dest_idx] = alphabet[b1 >> 2];

        if (i + 1 < source.len) {
            // Two bytes remaining
            const b2 = source[i + 1];
            dest[dest_idx + 1] = alphabet[((b1 & 0x03) << 4) | (b2 >> 4)];
            dest[dest_idx + 2] = alphabet[(b2 & 0x0F) << 2];
            dest[dest_idx + 3] = pad_char;
            dest_idx += 4;
        } else {
            // One byte remaining
            dest[dest_idx + 1] = alphabet[(b1 & 0x03) << 4];
            dest[dest_idx + 2] = pad_char;
            dest[dest_idx + 3] = pad_char;
            dest_idx += 4;
        }
    }

    return dest[0..dest_idx];
}

pub fn decode(dest: []u8, source: []const u8) Base64Error![]u8 {
    // Remove whitespace and validate input
    var clean_source = std.ArrayList(u8).init(std.heap.page_allocator);
    defer clean_source.deinit();

    for (source) |char| {
        if (!std.ascii.isWhitespace(char)) {
            clean_source.append(char) catch |err| switch (err) {
                error.OutOfMemory => return Base64Error.OutOfMemory,
            };
        }
    }

    const clean = clean_source.items;
    
    if (clean.len == 0) {
        return dest[0..0];
    }

    if (clean.len % 4 != 0) {
        return Base64Error.InvalidLength;
    }

    var dest_idx: usize = 0;
    var i: usize = 0;

    while (i < clean.len) {
        const c1 = clean[i];
        const c2 = clean[i + 1];
        const c3 = clean[i + 2];
        const c4 = clean[i + 3];

        // Validate characters
        if (decode_table[c1] == 0xFF or decode_table[c2] == 0xFF) {
            return Base64Error.InvalidCharacter;
        }

        const v1 = decode_table[c1];
        const v2 = decode_table[c2];

        dest[dest_idx] = (v1 << 2) | (v2 >> 4);
        dest_idx += 1;

        if (c3 != pad_char) {
            if (decode_table[c3] == 0xFF) {
                return Base64Error.InvalidCharacter;
            }
            const v3 = decode_table[c3];
            dest[dest_idx] = ((v2 & 0x0F) << 4) | (v3 >> 2);
            dest_idx += 1;

            if (c4 != pad_char) {
                if (decode_table[c4] == 0xFF) {
                    return Base64Error.InvalidCharacter;
                }
                const v4 = decode_table[c4];
                dest[dest_idx] = ((v3 & 0x03) << 6) | v4;
                dest_idx += 1;
            }
        } else if (c4 != pad_char) {
            return Base64Error.InvalidPadding;
        }

        i += 4;
    }

    return dest[0..dest_idx];
}

pub fn encodeAlloc(allocator: std.mem.Allocator, source: []const u8) ![]u8 {
    const dest = try allocator.alloc(u8, encodeLen(source.len));
    return encode(dest, source);
}

pub fn decodeAlloc(allocator: std.mem.Allocator, source: []const u8) ![]u8 {
    const dest = try allocator.alloc(u8, decodeLen(source.len));
    const result = try decode(dest, source);
    return allocator.realloc(dest, result.len);
}

// Streaming encoder for large data
pub const Encoder = struct {
    buffer: [3]u8,
    buffer_len: u8,
    line_len: u8,
    max_line_len: u8,

    const Self = @This();

    pub fn init(max_line_len: u8) Self {
        return Self{
            .buffer = undefined,
            .buffer_len = 0,
            .line_len = 0,
            .max_line_len = max_line_len,
        };
    }

    pub fn update(self: *Self, dest: []u8, source: []const u8) usize {
        var dest_idx: usize = 0;
        var src_idx: usize = 0;

        // Process buffered data first
        while (self.buffer_len > 0 and src_idx < source.len and self.buffer_len < 3) {
            self.buffer[self.buffer_len] = source[src_idx];
            self.buffer_len += 1;
            src_idx += 1;
        }

        if (self.buffer_len == 3) {
            const encoded = encode(dest[dest_idx..dest_idx + 4], self.buffer[0..3]);
            dest_idx += encoded.len;
            self.line_len += 4;
            self.buffer_len = 0;

            // Add newline if needed
            if (self.max_line_len > 0 and self.line_len >= self.max_line_len) {
                dest[dest_idx] = '\n';
                dest_idx += 1;
                self.line_len = 0;
            }
        }

        // Process remaining complete groups
        while (src_idx + 2 < source.len) {
            const encoded = encode(dest[dest_idx..dest_idx + 4], source[src_idx..src_idx + 3]);
            dest_idx += encoded.len;
            src_idx += 3;
            self.line_len += 4;

            // Add newline if needed
            if (self.max_line_len > 0 and self.line_len >= self.max_line_len) {
                dest[dest_idx] = '\n';
                dest_idx += 1;
                self.line_len = 0;
            }
        }

        // Buffer remaining bytes
        while (src_idx < source.len) {
            self.buffer[self.buffer_len] = source[src_idx];
            self.buffer_len += 1;
            src_idx += 1;
        }

        return dest_idx;
    }

    pub fn final(self: *Self, dest: []u8) usize {
        if (self.buffer_len == 0) {
            return 0;
        }

        const encoded = encode(dest, self.buffer[0..self.buffer_len]);
        return encoded.len;
    }
};