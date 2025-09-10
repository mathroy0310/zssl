const std = @import("std");

// DES constants and tables

// Initial Permutation (IP)
const IP: [64]u8 = .{
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
};

// Final Permutation (FP) - inverse of IP
const FP: [64]u8 = .{
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25
};

// Expansion table (E)
const E: [48]u8 = .{
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1
};

// Permutation table (P)
const P: [32]u8 = .{
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25
};

// S-boxes
const S: [8][4][16]u8 = .{
    .{ // S1
        .{ 14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7 },
        .{ 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8 },
        .{ 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0 },
        .{ 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13 }
    },
    .{ // S2
        .{ 15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10 },
        .{ 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5 },
        .{ 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15 },
        .{ 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9 }
    },
    .{ // S3
        .{ 10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8 },
        .{ 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1 },
        .{ 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7 },
        .{ 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12 }
    },
    .{ // S4
        .{ 7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15 },
        .{ 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9 },
        .{ 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4 },
        .{ 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14 }
    },
    .{ // S5
        .{ 2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9 },
        .{ 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6 },
        .{ 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14 },
        .{ 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3 }
    },
    .{ // S6
        .{ 12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11 },
        .{ 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8 },
        .{ 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6 },
        .{ 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13 }
    },
    .{ // S7
        .{ 4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1 },
        .{ 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6 },
        .{ 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2 },
        .{ 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12 }
    },
    .{ // S8
        .{ 13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7 },
        .{ 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2 },
        .{ 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8 },
        .{ 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11 }
    }
};

// Permuted Choice 1 (PC1)
const PC1: [56]u8 = .{
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4
};

// Permuted Choice 2 (PC2)
const PC2: [48]u8 = .{
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
};

// Left shifts for key schedule
const LEFT_SHIFTS: [16]u8 = .{ 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

pub const DesError = error{
    InvalidKeyLength,
    InvalidBlockSize,
    OutOfMemory,
};

pub const Des = struct {
    subkeys: [16][48]u1,

    const Self = @This();

    pub fn init(key: [8]u8) Self {
        var des = Self{
            .subkeys = undefined,
        };
        des.generateSubkeys(key);
        return des;
    }

    fn generateSubkeys(self: *Self, key: [8]u8) void {
        // Convert key to bit array
        var key_bits: [64]u1 = undefined;
        for (key, 0..) |byte, i| {
            for (0..8) |j| {
                key_bits[i * 8 + j] = @intCast((byte >> @intCast(7 - j)) & 1);
            }
        }

        // Apply PC1 permutation
        var pc1_key: [56]u1 = undefined;
        for (PC1, 0..) |pos, i| {
            pc1_key[i] = key_bits[pos - 1];
        }

        // Split into left and right halves
        var left = pc1_key[0..28].*;
        var right = pc1_key[28..56].*;

        // Generate 16 subkeys
        for (0..16) |round| {
            // Left shift both halves
            const shift_amount = LEFT_SHIFTS[round];
            for (0..shift_amount) |_| {
                const temp_left = left[0];
                for (0..27) |i| {
                    left[i] = left[i + 1];
                }
                left[27] = temp_left;

                const temp_right = right[0];
                for (0..27) |i| {
                    right[i] = right[i + 1];
                }
                right[27] = temp_right;
            }

            // Combine and apply PC2
            var combined: [56]u1 = undefined;
            @memcpy(combined[0..28], &left);
            @memcpy(combined[28..56], &right);

            for (PC2, 0..) |pos, i| {
                self.subkeys[round][i] = combined[pos - 1];
            }
        }
    }

    pub fn encryptBlock(self: *const Self, block: [8]u8) [8]u8 {
        return self.processBlock(block, false);
    }

    pub fn decryptBlock(self: *const Self, block: [8]u8) [8]u8 {
        return self.processBlock(block, true);
    }

    fn processBlock(self: *const Self, block: [8]u8, decrypt: bool) [8]u8 {
        // Convert block to bit array
        var block_bits: [64]u1 = undefined;
        for (block, 0..) |byte, i| {
            for (0..8) |j| {
                block_bits[i * 8 + j] = @intCast((byte >> @intCast(7 - j)) & 1);
            }
        }

        // Apply initial permutation
        var ip_block: [64]u1 = undefined;
        for (IP, 0..) |pos, i| {
            ip_block[i] = block_bits[pos - 1];
        }

        // Split into left and right halves
        var left = ip_block[0..32].*;
        var right = ip_block[32..64].*;

        // 16 rounds of Feistel network
        for (0..16) |round| {
            const subkey_index = if (decrypt) 15 - round else round;
            const new_right = self.feistelFunction(right, self.subkeys[subkey_index]);
            
            // XOR with left half
            var new_left: [32]u1 = undefined;
            for (0..32) |i| {
                new_left[i] = @intCast(@as(u8, left[i]) ^ @as(u8, new_right[i]));
            }

            // Swap for next round (except last round)
            if (round < 15) {
                left = right;
                right = new_left;
            } else {
                left = new_left;
                // right stays the same
            }
        }

        // Combine halves and apply final permutation
        var final_block: [64]u1 = undefined;
        @memcpy(final_block[0..32], &left);
        @memcpy(final_block[32..64], &right);

        var fp_block: [64]u1 = undefined;
        for (FP, 0..) |pos, i| {
            fp_block[i] = final_block[pos - 1];
        }

        // Convert back to bytes
        var result: [8]u8 = undefined;
        for (0..8) |i| {
            var byte: u8 = 0;
            for (0..8) |j| {
                byte |= @as(u8, fp_block[i * 8 + j]) << @intCast(7 - j);
            }
            result[i] = byte;
        }

        return result;
    }

    fn feistelFunction(self: *const Self, right: [32]u1, subkey: [48]u1) [32]u1 {
        _ = self;
        
        // Expansion
        var expanded: [48]u1 = undefined;
        for (E, 0..) |pos, i| {
            expanded[i] = right[pos - 1];
        }

        // XOR with subkey
        var xored: [48]u1 = undefined;
        for (0..48) |i| {
            xored[i] = @intCast(@as(u8, expanded[i]) ^ @as(u8, subkey[i]));
        }

        // S-box substitution
        var sbox_output: [32]u1 = undefined;
        for (0..8) |i| {
            const start = i * 6;
            const row = (@as(u8, xored[start]) << 1) | @as(u8, xored[start + 5]);
            const col = (@as(u8, xored[start + 1]) << 3) | 
                       (@as(u8, xored[start + 2]) << 2) | 
                       (@as(u8, xored[start + 3]) << 1) | 
                       @as(u8, xored[start + 4]);
            
            const sbox_value = S[i][row][col];
            for (0..4) |j| {
                sbox_output[i * 4 + j] = @intCast((sbox_value >> @intCast(3 - j)) & 1);
            }
        }

        // Permutation
        var result: [32]u1 = undefined;
        for (P, 0..) |pos, i| {
            result[i] = sbox_output[pos - 1];
        }

        return result;
    }

    // ECB mode encryption
    pub fn encryptEcb(key: [8]u8, plaintext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        const des = Des.init(key);
        const padded = try addPkcs7Padding(plaintext, 8, allocator);
        defer allocator.free(padded);

        const result = try allocator.alloc(u8, padded.len);
        var i: usize = 0;
        while (i < padded.len) {
            const block = padded[i..i + 8];
            const encrypted_block = des.encryptBlock(block[0..8].*);
            @memcpy(result[i..i + 8], &encrypted_block);
            i += 8;
        }

        return result;
    }

    // ECB mode decryption
    pub fn decryptEcb(key: [8]u8, ciphertext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        if (ciphertext.len % 8 != 0) {
            return DesError.InvalidBlockSize;
        }

        const des = Des.init(key);
        const temp_result = try allocator.alloc(u8, ciphertext.len);
        defer allocator.free(temp_result);

        var i: usize = 0;
        while (i < ciphertext.len) {
            const block = ciphertext[i..i + 8];
            const decrypted_block = des.decryptBlock(block[0..8].*);
            @memcpy(temp_result[i..i + 8], &decrypted_block);
            i += 8;
        }

        return try removePkcs7Padding(temp_result, allocator);
    }

    // CBC mode encryption
    pub fn encryptCbc(key: [8]u8, iv: [8]u8, plaintext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        const des = Des.init(key);
        const padded = try addPkcs7Padding(plaintext, 8, allocator);
        defer allocator.free(padded);

        const result = try allocator.alloc(u8, padded.len);
        var prev_block = iv;

        var i: usize = 0;
        while (i < padded.len) {
            const block = padded[i..i + 8];
            
            // XOR with previous ciphertext block (or IV for first block)
            var xored_block: [8]u8 = undefined;
            for (0..8) |j| {
                xored_block[j] = block[j] ^ prev_block[j];
            }

            const encrypted_block = des.encryptBlock(xored_block);
            @memcpy(result[i..i + 8], &encrypted_block);
            prev_block = encrypted_block;
            i += 8;
        }

        return result;
    }

    // CBC mode decryption
    pub fn decryptCbc(key: [8]u8, iv: [8]u8, ciphertext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        if (ciphertext.len % 8 != 0) {
            return DesError.InvalidBlockSize;
        }

        const des = Des.init(key);
        const temp_result = try allocator.alloc(u8, ciphertext.len);
        defer allocator.free(temp_result);
        var prev_block = iv;

        var i: usize = 0;
        while (i < ciphertext.len) {
            const block = ciphertext[i..i + 8];
            const decrypted_block = des.decryptBlock(block[0..8].*);
            
            // XOR with previous ciphertext block (or IV for first block)
            for (0..8) |j| {
                temp_result[i + j] = decrypted_block[j] ^ prev_block[j];
            }

            prev_block = block[0..8].*;
            i += 8;
        }

        return try removePkcs7Padding(temp_result, allocator);
    }

    // CFB mode encryption
    pub fn encryptCfb(key: [8]u8, iv: [8]u8, plaintext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        const des = Des.init(key);
        const result = try allocator.alloc(u8, plaintext.len);
        var feedback = iv;

        var i: usize = 0;
        while (i < plaintext.len) {
            const encrypted_feedback = des.encryptBlock(feedback);
            const bytes_to_process = @min(8, plaintext.len - i);
            
            for (0..bytes_to_process) |j| {
                result[i + j] = plaintext[i + j] ^ encrypted_feedback[j];
            }
            
            // Update feedback register
            if (bytes_to_process == 8) {
                feedback = result[i..i + 8][0..8].*;
            } else {
                // Shift feedback and add new ciphertext
                std.mem.copyForwards(u8, feedback[0..8 - bytes_to_process], feedback[bytes_to_process..8]);
                @memcpy(feedback[8 - bytes_to_process..8], result[i..i + bytes_to_process]);
            }
            
            i += bytes_to_process;
        }

        return result;
    }

    // CFB mode decryption
    pub fn decryptCfb(key: [8]u8, iv: [8]u8, ciphertext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        const des = Des.init(key);
        const result = try allocator.alloc(u8, ciphertext.len);
        var feedback = iv;

        var i: usize = 0;
        while (i < ciphertext.len) {
            const encrypted_feedback = des.encryptBlock(feedback);
            const bytes_to_process = @min(8, ciphertext.len - i);
            
            for (0..bytes_to_process) |j| {
                result[i + j] = ciphertext[i + j] ^ encrypted_feedback[j];
            }
            
            // Update feedback register with ciphertext
            if (bytes_to_process == 8) {
                feedback = ciphertext[i..i + 8][0..8].*;
            } else {
                // Shift feedback and add new ciphertext
                std.mem.copyForwards(u8, feedback[0..8 - bytes_to_process], feedback[bytes_to_process..8]);
                @memcpy(feedback[8 - bytes_to_process..8], ciphertext[i..i + bytes_to_process]);
            }
            
            i += bytes_to_process;
        }

        return result;
    }

    // OFB mode encryption
    pub fn encryptOfb(key: [8]u8, iv: [8]u8, plaintext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        const des = Des.init(key);
        const result = try allocator.alloc(u8, plaintext.len);
        var feedback = iv;

        var i: usize = 0;
        while (i < plaintext.len) {
            feedback = des.encryptBlock(feedback);
            const bytes_to_process = @min(8, plaintext.len - i);
            
            for (0..bytes_to_process) |j| {
                result[i + j] = plaintext[i + j] ^ feedback[j];
            }
            
            i += bytes_to_process;
        }

        return result;
    }

    // OFB mode decryption (same as encryption)
    pub fn decryptOfb(key: [8]u8, iv: [8]u8, ciphertext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        return encryptOfb(key, iv, ciphertext, allocator);
    }

    // CTR mode encryption
    pub fn encryptCtr(key: [8]u8, nonce: [8]u8, plaintext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        const des = Des.init(key);
        const result = try allocator.alloc(u8, plaintext.len);
        var counter = nonce;

        var i: usize = 0;
        while (i < plaintext.len) {
            const encrypted_counter = des.encryptBlock(counter);
            const bytes_to_process = @min(8, plaintext.len - i);
            
            for (0..bytes_to_process) |j| {
                result[i + j] = plaintext[i + j] ^ encrypted_counter[j];
            }
            
            // Increment counter (big-endian)
            incrementCounter(&counter);
            i += bytes_to_process;
        }

        return result;
    }

    // CTR mode decryption (same as encryption)
    pub fn decryptCtr(key: [8]u8, nonce: [8]u8, ciphertext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        return encryptCtr(key, nonce, ciphertext, allocator);
    }

    // PCBC mode encryption
    pub fn encryptPcbc(key: [8]u8, iv: [8]u8, plaintext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        const des = Des.init(key);
        const padded = try addPkcs7Padding(plaintext, 8, allocator);
        defer allocator.free(padded);

        const result = try allocator.alloc(u8, padded.len);
        var prev_plaintext = iv;
        var prev_ciphertext = iv;

        var i: usize = 0;
        while (i < padded.len) {
            const block = padded[i..i + 8];
            
            // XOR with previous plaintext XOR previous ciphertext
            var xored_block: [8]u8 = undefined;
            for (0..8) |j| {
                xored_block[j] = block[j] ^ prev_plaintext[j] ^ prev_ciphertext[j];
            }

            const encrypted_block = des.encryptBlock(xored_block);
            @memcpy(result[i..i + 8], &encrypted_block);
            
            prev_plaintext = block[0..8].*;
            prev_ciphertext = encrypted_block;
            i += 8;
        }

        return result;
    }

    // PCBC mode decryption
    pub fn decryptPcbc(key: [8]u8, iv: [8]u8, ciphertext: []const u8, allocator: std.mem.Allocator) ![]u8 {
        if (ciphertext.len % 8 != 0) {
            return DesError.InvalidBlockSize;
        }

        const des = Des.init(key);
        const temp_result = try allocator.alloc(u8, ciphertext.len);
        defer allocator.free(temp_result);
        var prev_plaintext = iv;
        var prev_ciphertext = iv;

        var i: usize = 0;
        while (i < ciphertext.len) {
            const block = ciphertext[i..i + 8];
            const decrypted_block = des.decryptBlock(block[0..8].*);
            
            // XOR with previous plaintext XOR previous ciphertext
            for (0..8) |j| {
                temp_result[i + j] = decrypted_block[j] ^ prev_plaintext[j] ^ prev_ciphertext[j];
            }

            prev_plaintext = temp_result[i..i + 8][0..8].*;
            prev_ciphertext = block[0..8].*;
            i += 8;
        }

        return try removePkcs7Padding(temp_result, allocator);
    }
};

// Helper function for CTR mode
fn incrementCounter(counter: *[8]u8) void {
    var carry: u16 = 1;
    var i: usize = 8;
    while (i > 0 and carry > 0) {
        i -= 1;
        const sum = @as(u16, counter[i]) + carry;
        counter[i] = @intCast(sum & 0xFF);
        carry = sum >> 8;
    }
}

// PKCS#7 padding
fn addPkcs7Padding(data: []const u8, block_size: u8, allocator: std.mem.Allocator) ![]u8 {
    const padding_len = block_size - (data.len % block_size);
    const padded = try allocator.alloc(u8, data.len + padding_len);
    
    @memcpy(padded[0..data.len], data);
    for (padded[data.len..]) |*byte| {
        byte.* = @intCast(padding_len);
    }
    
    return padded;
}

fn removePkcs7Padding(data: []const u8, allocator: std.mem.Allocator) ![]u8 {
    if (data.len == 0) {
        const result = try allocator.alloc(u8, 0);
        return result;
    }

    const padding_len = data[data.len - 1];
    if (padding_len == 0 or padding_len > 8 or padding_len > data.len) {
        return try allocator.dupe(u8, data);
    }

    // Verify padding
    for (data[data.len - padding_len..]) |byte| {
        if (byte != padding_len) {
            return try allocator.dupe(u8, data);
        }
    }

    return try allocator.dupe(u8, data[0..data.len - padding_len]);
}

// Utility functions for hex conversion
pub fn hexToBytes(hex: []const u8, bytes: []u8) !void {
    if (hex.len != bytes.len * 2) {
        return DesError.InvalidKeyLength;
    }

    for (0..bytes.len) |i| {
        const hex_byte = hex[i * 2..i * 2 + 2];
        bytes[i] = try std.fmt.parseInt(u8, hex_byte, 16);
    }
}

pub fn bytesToHex(bytes: []const u8, hex: []u8) void {
    for (bytes, 0..) |byte, i| {
        _ = std.fmt.bufPrint(hex[i * 2..i * 2 + 2], "{x:0>2}", .{byte}) catch unreachable;
    }
}