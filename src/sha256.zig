const std = @import("std");

// SHA-256 constants
const K: [64]u32 = .{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

pub const Sha256 = struct {
    h: [8]u32,
    total_len: u64,
    buffer: [64]u8,
    buffer_len: u8,

    const Self = @This();

    pub fn init() Self {
        return Self{
            .h = .{
                0x6a09e667,
                0xbb67ae85,
                0x3c6ef372,
                0xa54ff53a,
                0x510e527f,
                0x9b05688c,
                0x1f83d9ab,
                0x5be0cd19,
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

    pub fn final(self: *Self, out: *[32]u8) void {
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

        // Append length in bits as 64-bit big-endian
        std.mem.writeInt(u64, self.buffer[56..64], msg_bit_len, .big);
        self.buffer_len = 64;
        self.processBlock(self.buffer[0..64]);

        // Output hash in big-endian format
        for (self.h, 0..) |h, i| {
            std.mem.writeInt(u32, out[i * 4..][0..4], h, .big);
        }
    }

    fn processBlock(self: *Self, block: []const u8) void {
        var w: [64]u32 = undefined;
        
        // Convert first 16 words from big-endian
        for (0..16) |i| {
            w[i] = std.mem.readInt(u32, block[i * 4..][0..4], .big);
        }

        // Extend the first 16 words into the remaining 48 words
        for (16..64) |i| {
            const s0 = std.math.rotr(u32, w[i - 15], 7) ^ std.math.rotr(u32, w[i - 15], 18) ^ (w[i - 15] >> 3);
            const s1 = std.math.rotr(u32, w[i - 2], 17) ^ std.math.rotr(u32, w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] +% s0 +% w[i - 7] +% s1;
        }

        // Initialize working variables
        var a = self.h[0];
        var b = self.h[1];
        var c = self.h[2];
        var d = self.h[3];
        var e = self.h[4];
        var f = self.h[5];
        var g = self.h[6];
        var h = self.h[7];

        // Main loop
        for (0..64) |i| {
            const S1 = std.math.rotr(u32, e, 6) ^ std.math.rotr(u32, e, 11) ^ std.math.rotr(u32, e, 25);
            const ch = (e & f) ^ ((~e) & g);
            const temp1 = h +% S1 +% ch +% K[i] +% w[i];
            const S0 = std.math.rotr(u32, a, 2) ^ std.math.rotr(u32, a, 13) ^ std.math.rotr(u32, a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = S0 +% maj;

            h = g;
            g = f;
            f = e;
            e = d +% temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 +% temp2;
        }

        // Add the compressed chunk to the current hash value
        self.h[0] +%= a;
        self.h[1] +%= b;
        self.h[2] +%= c;
        self.h[3] +%= d;
        self.h[4] +%= e;
        self.h[5] +%= f;
        self.h[6] +%= g;
        self.h[7] +%= h;
    }

    pub fn hash(input: []const u8, out: *[32]u8) void {
        var sha256 = init();
        sha256.update(input);
        sha256.final(out);
    }
};

pub fn formatHash(hash: [32]u8, writer: anytype) !void {
    for (hash) |byte| {
        try writer.print("{x:0>2}", .{byte});
    }
}