const std = @import("std");

// MD5 constants
const S: [64]u32 = .{
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

const K: [64]u32 = .{
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};

pub const Md5 = struct {
    h: [4]u32,
    total_len: u64,
    buffer: [64]u8,
    buffer_len: u8,

    const Self = @This();

    pub fn init() Self {
        return Self{
            .h = .{
                0x67452301,
                0xefcdab89,
                0x98badcfe,
                0x10325476,
            },
            .total_len = 0,
            .buffer = std.mem.zeroes([64]u8),
            .buffer_len = 0,
        };
    }

    pub fn update(self: *Self, input: []const u8) void {
        var data = input;
        self.total_len += data.len;

        // If we have buffered data, try to fill the buffer first
        if (self.buffer_len > 0) {
            const space_in_buffer = 64 - self.buffer_len;
            const to_copy = @min(space_in_buffer, data.len);
            
            @memcpy(self.buffer[self.buffer_len..self.buffer_len + to_copy], data[0..to_copy]);
            self.buffer_len += @intCast(to_copy);
            data = data[to_copy..];

            if (self.buffer_len == 64) {
                self.processBlock(self.buffer[0..64]);
                self.buffer_len = 0;
            }
        }

        // Process complete 64-byte blocks
        while (data.len >= 64) {
            self.processBlock(data[0..64]);
            data = data[64..];
        }

        // Buffer remaining data
        if (data.len > 0) {
            @memcpy(self.buffer[0..data.len], data);
            self.buffer_len = @intCast(data.len);
        }
    }

    pub fn final(self: *Self, out: *[16]u8) void {
        // Padding
        const msg_bit_len = self.total_len * 8;
        
        // Add the '1' bit (plus zero padding to make it a byte)
        self.update(&[_]u8{0x80});

        // Add zero padding until we have 56 bytes (448 bits) in the buffer
        while (self.buffer_len != 56) {
            if (self.buffer_len > 56) {
                // Need to process current block and start a new one
                while (self.buffer_len < 64) {
                    self.buffer[self.buffer_len] = 0;
                    self.buffer_len += 1;
                }
                self.processBlock(self.buffer[0..64]);
                self.buffer_len = 0;
            } else {
                self.buffer[self.buffer_len] = 0;
                self.buffer_len += 1;
            }
        }

        // Append length in bits as 64-bit little-endian
        std.mem.writeInt(u64, self.buffer[56..64], msg_bit_len, .little);
        self.buffer_len = 64;
        self.processBlock(self.buffer[0..64]);

        // Output hash in little-endian format
        for (self.h, 0..) |h, i| {
            std.mem.writeInt(u32, out[i * 4..][0..4], h, .little);
        }
    }

    fn processBlock(self: *Self, block: []const u8) void {
        var w: [16]u32 = undefined;
        
        // Convert block to 32-bit words (little-endian)
        for (0..16) |i| {
            w[i] = std.mem.readInt(u32, block[i * 4..][0..4], .little);
        }

        var a = self.h[0];
        var b = self.h[1];
        var c = self.h[2];
        var d = self.h[3];

        for (0..64) |i| {
            var f: u32 = undefined;
            var g: u32 = undefined;

            if (i < 16) {
                f = (b & c) | ((~b) & d);
                g = @intCast(i);
            } else if (i < 32) {
                f = (d & b) | ((~d) & c);
                g = @intCast((5 * i + 1) % 16);
            } else if (i < 48) {
                f = b ^ c ^ d;
                g = @intCast((3 * i + 5) % 16);
            } else {
                f = c ^ (b | (~d));
                g = @intCast((7 * i) % 16);
            }

            f = f +% a +% K[i] +% w[g];
            a = d;
            d = c;
            c = b;
            b = b +% std.math.rotl(u32, f, S[i]);
        }

        self.h[0] +%= a;
        self.h[1] +%= b;
        self.h[2] +%= c;
        self.h[3] +%= d;
    }

    pub fn hash(input: []const u8, out: *[16]u8) void {
        var md5 = init();
        md5.update(input);
        md5.final(out);
    }
};

pub fn formatHash(hash: [16]u8, writer: anytype) !void {
    for (hash) |byte| {
        try writer.print("{x:0>2}", .{byte});
    }
}
