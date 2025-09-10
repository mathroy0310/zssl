const std = @import("std");

// SHA-512 constants
const K: [80]u64 = .{
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
};

pub const Sha512 = struct {
    h: [8]u64,
    total_len: u128,
    buffer: [128]u8,
    buffer_len: u8,

    const Self = @This();

    pub fn init() Self {
        return Self{
            .h = .{
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            },
            .total_len = 0,
            .buffer = std.mem.zeroes([128]u8),
            .buffer_len = 0,
        };
    }

    pub fn update(self: *Self, input: []const u8) void {
        var data = input;
        self.total_len += data.len;

        // If we have buffered data, try to fill the buffer first
        if (self.buffer_len > 0) {
            const space_in_buffer = 128 - self.buffer_len;
            const to_copy = @min(space_in_buffer, data.len);
            
            @memcpy(self.buffer[self.buffer_len..self.buffer_len + to_copy], data[0..to_copy]);
            self.buffer_len += @intCast(to_copy);
            data = data[to_copy..];

            if (self.buffer_len == 128) {
                self.processBlock(self.buffer[0..128]);
                self.buffer_len = 0;
            }
        }

        // Process complete 128-byte blocks
        while (data.len >= 128) {
            self.processBlock(data[0..128]);
            data = data[128..];
        }

        // Buffer remaining data
        if (data.len > 0) {
            @memcpy(self.buffer[0..data.len], data);
            self.buffer_len = @intCast(data.len);
        }
    }

    pub fn final(self: *Self, out: *[64]u8) void {
        // Padding
        const msg_bit_len = self.total_len * 8;
        
        // Add the '1' bit (plus zero padding to make it a byte)
        self.update(&[_]u8{0x80});

        // Add zero padding until we have 112 bytes (896 bits) in the buffer
        while (self.buffer_len != 112) {
            if (self.buffer_len > 112) {
                // Need to process current block and start a new one
                while (self.buffer_len < 128) {
                    self.buffer[self.buffer_len] = 0;
                    self.buffer_len += 1;
                }
                self.processBlock(self.buffer[0..128]);
                self.buffer_len = 0;
            } else {
                self.buffer[self.buffer_len] = 0;
                self.buffer_len += 1;
            }
        }

        // Append length in bits as 128-bit big-endian (high 64 bits first, then low 64 bits)
        const high_bits: u64 = @intCast(msg_bit_len >> 64);
        const low_bits: u64 = @intCast(msg_bit_len & 0xFFFFFFFFFFFFFFFF);
        std.mem.writeInt(u64, self.buffer[112..120], high_bits, .big);
        std.mem.writeInt(u64, self.buffer[120..128], low_bits, .big);
        self.buffer_len = 128;
        self.processBlock(self.buffer[0..128]);

        // Output hash in big-endian format
        for (self.h, 0..) |h, i| {
            std.mem.writeInt(u64, out[i * 8..][0..8], h, .big);
        }
    }

    fn processBlock(self: *Self, block: []const u8) void {
        var w: [80]u64 = undefined;
        
        // Convert first 16 words from big-endian
        for (0..16) |i| {
            w[i] = std.mem.readInt(u64, block[i * 8..][0..8], .big);
        }

        // Extend the first 16 words into the remaining 64 words
        for (16..80) |i| {
            const s0 = std.math.rotr(u64, w[i - 15], 1) ^ std.math.rotr(u64, w[i - 15], 8) ^ (w[i - 15] >> 7);
            const s1 = std.math.rotr(u64, w[i - 2], 19) ^ std.math.rotr(u64, w[i - 2], 61) ^ (w[i - 2] >> 6);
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
        for (0..80) |i| {
            const S1 = std.math.rotr(u64, e, 14) ^ std.math.rotr(u64, e, 18) ^ std.math.rotr(u64, e, 41);
            const ch = (e & f) ^ ((~e) & g);
            const temp1 = h +% S1 +% ch +% K[i] +% w[i];
            const S0 = std.math.rotr(u64, a, 28) ^ std.math.rotr(u64, a, 34) ^ std.math.rotr(u64, a, 39);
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

    pub fn hash(input: []const u8, out: *[64]u8) void {
        var sha512 = init();
        sha512.update(input);
        sha512.final(out);
    }
};

pub fn formatHash(hash: [64]u8, writer: anytype) !void {
    for (hash) |byte| {
        try writer.print("{x:0>2}", .{byte});
    }
}