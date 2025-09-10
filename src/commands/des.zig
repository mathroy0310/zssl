const std = @import("std");
const des = @import("../des.zig");
const base64 = @import("../base64.zig");
const common = @import("../common.zig");

pub fn handleEcb(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleCommon(allocator, args, .ecb);
}

pub fn handleCbc(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleCommon(allocator, args, .cbc);
}

pub fn handleCfb(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleCommon(allocator, args, .cfb);
}

pub fn handleOfb(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleCommon(allocator, args, .ofb);
}

pub fn handleCtr(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleCommon(allocator, args, .ctr);
}

pub fn handlePcbc(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleCommon(allocator, args, .pcbc);
}

pub fn handleGendes(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    _ = allocator;
    var output_file: ?[]const u8 = null;
    var hex_output = false;

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-out")) {
            output_file = try parser.expectNext("out");
        } else if (std.mem.eql(u8, arg, "-hex")) {
            hex_output = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printGendesHelp();
            return;
        } else if (arg[0] == '-') {
            std.debug.print("zssl: gendes: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            std.debug.print("zssl: gendes: unexpected argument -- '{s}'\n", .{arg});
            return;
        }
    }

    // Generate random 8-byte DES key
    var prng = std.Random.DefaultPrng.init(blk: {
        var seed: u64 = undefined;
        std.posix.getrandom(std.mem.asBytes(&seed)) catch {
            seed = @intCast(std.time.milliTimestamp());
        };
        break :blk seed;
    });
    const random = prng.random();

    var key: [8]u8 = undefined;
    random.bytes(&key);

    // Ensure proper DES key parity (optional but good practice)
    for (&key) |*byte| {
        var parity: u8 = 0;
        var temp = byte.*;
        for (0..7) |_| {
            parity ^= temp & 1;
            temp >>= 1;
        }
        // Set the least significant bit to make odd parity
        byte.* = (byte.* & 0xFE) | (parity ^ 1);
    }

    // Format output
    if (hex_output) {
        var hex_key: [16]u8 = undefined;
        des.bytesToHex(&key, &hex_key);
        
        if (output_file) |file_path| {
            try common.writeFile(file_path, &hex_key);
        } else {
            const stdout = std.io.getStdOut().writer();
            try stdout.writeAll(&hex_key);
            try stdout.print("\n", .{});
        }
    } else {
        if (output_file) |file_path| {
            try common.writeFile(file_path, &key);
        } else {
            const stdout = std.io.getStdOut().writer();
            try stdout.writeAll(&key);
        }
    }
}

const CipherMode = enum {
    ecb,
    cbc,
    cfb,
    ofb,
    ctr,
    pcbc,
};

fn handleCommon(allocator: std.mem.Allocator, args: [][:0]u8, mode: CipherMode) !void {
    var base64_mode = false;
    var decrypt_mode = false;
    var encrypt_mode = true; // Default mode
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;
    var key_hex: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    var salt_hex: ?[]const u8 = null;
    var iv_hex: ?[]const u8 = null;

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-a")) {
            base64_mode = true;
        } else if (std.mem.eql(u8, arg, "-d")) {
            decrypt_mode = true;
            encrypt_mode = false;
        } else if (std.mem.eql(u8, arg, "-e")) {
            encrypt_mode = true;
            decrypt_mode = false;
        } else if (std.mem.eql(u8, arg, "-i")) {
            input_file = try parser.expectNext("i");
        } else if (std.mem.eql(u8, arg, "-k")) {
            key_hex = try parser.expectNext("k");
        } else if (std.mem.eql(u8, arg, "-o")) {
            output_file = try parser.expectNext("o");
        } else if (std.mem.eql(u8, arg, "-p")) {
            password = try parser.expectNext("p");
        } else if (std.mem.eql(u8, arg, "-s")) {
            salt_hex = try parser.expectNext("s");
        } else if (std.mem.eql(u8, arg, "-v")) {
            iv_hex = try parser.expectNext("v");
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printHelp(mode);
            return;
        } else if (arg[0] == '-') {
            std.debug.print("zssl: des: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            std.debug.print("zssl: des: unexpected argument -- '{s}'\n", .{arg});
            return;
        }
    }

    // Determine key
    var key: [8]u8 = undefined;
    if (key_hex) |hex| {
        if (hex.len > 16) {
            // Truncate if too long
            try des.hexToBytes(hex[0..16], &key);
        } else if (hex.len < 16) {
            // Pad with zeros if too short
            var padded_hex: [16]u8 = [_]u8{'0'} ** 16;
            @memcpy(padded_hex[0..hex.len], hex);
            try des.hexToBytes(&padded_hex, &key);
        } else {
            try des.hexToBytes(hex, &key);
        }
    } else if (password) |pass| {
        // TODO: Implement PBKDF for password-based key derivation
        // For now, use a simple approach
        @memset(&key, 0);
        const copy_len = @min(pass.len, 8);
        @memcpy(key[0..copy_len], pass[0..copy_len]);
    } else {
        std.debug.print("zssl: des: no key or password provided\n", .{});
        return;
    }

    // Determine IV/nonce for modes that need it
    var iv: [8]u8 = [_]u8{0} ** 8;
    if ((mode == .cbc or mode == .cfb or mode == .ofb or mode == .ctr or mode == .pcbc) and iv_hex != null) {
        const hex = iv_hex.?;
        if (hex.len >= 16) {
            try des.hexToBytes(hex[0..16], &iv);
        } else {
            var padded_hex: [16]u8 = [_]u8{'0'} ** 16;
            @memcpy(padded_hex[0..hex.len], hex);
            try des.hexToBytes(&padded_hex, &iv);
        }
    }

    // Read input
    var input_data = if (input_file) |file_path|
        try common.readFileAlloc(allocator, file_path)
    else
        try common.readStdinAlloc(allocator);
    defer allocator.free(input_data);

    // Handle base64 decoding for input if in decrypt mode and base64 flag is set
    if (decrypt_mode and base64_mode) {
        const decoded = try base64.decodeAlloc(allocator, input_data);
        allocator.free(input_data);
        input_data = decoded;
    }

    // Process data
    const output_data = if (encrypt_mode) blk: {
        break :blk switch (mode) {
            .ecb => try des.Des.encryptEcb(key, input_data, allocator),
            .cbc => try des.Des.encryptCbc(key, iv, input_data, allocator),
            .cfb => try des.Des.encryptCfb(key, iv, input_data, allocator),
            .ofb => try des.Des.encryptOfb(key, iv, input_data, allocator),
            .ctr => try des.Des.encryptCtr(key, iv, input_data, allocator),
            .pcbc => try des.Des.encryptPcbc(key, iv, input_data, allocator),
        };
    } else blk: {
        break :blk switch (mode) {
            .ecb => try des.Des.decryptEcb(key, input_data, allocator),
            .cbc => try des.Des.decryptCbc(key, iv, input_data, allocator),
            .cfb => try des.Des.decryptCfb(key, iv, input_data, allocator),
            .ofb => try des.Des.decryptOfb(key, iv, input_data, allocator),
            .ctr => try des.Des.decryptCtr(key, iv, input_data, allocator),
            .pcbc => try des.Des.decryptPcbc(key, iv, input_data, allocator),
        };
    };
    defer allocator.free(output_data);

    // Handle base64 encoding for output if in encrypt mode and base64 flag is set
    const final_output = if (encrypt_mode and base64_mode)
        try base64.encodeAlloc(allocator, output_data)
    else
        try allocator.dupe(u8, output_data);
    defer allocator.free(final_output);

    // Write output
    if (output_file) |file_path| {
        try common.writeFile(file_path, final_output);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(final_output);
        if (encrypt_mode and base64_mode) {
            try stdout.print("\n", .{});
        }
    }
}

fn printHelp(mode: CipherMode) void {
    const ModeInfo = struct {
        name: []const u8,
        desc: []const u8,
    };
    
    const mode_info = switch (mode) {
        .ecb => ModeInfo{ .name = "des-ecb", .desc = "ECB (Electronic Codebook)" },
        .cbc => ModeInfo{ .name = "des-cbc", .desc = "CBC (Cipher Block Chaining)" },
        .cfb => ModeInfo{ .name = "des-cfb", .desc = "CFB (Cipher Feedback)" },
        .ofb => ModeInfo{ .name = "des-ofb", .desc = "OFB (Output Feedback)" },
        .ctr => ModeInfo{ .name = "des-ctr", .desc = "CTR (Counter)" },
        .pcbc => ModeInfo{ .name = "des-pcbc", .desc = "PCBC (Propagating CBC)" },
    };

    std.debug.print(
        \\  ╭─ DES Encryption Tool ({s}) ─────────────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl {s} [options]                                  │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Data Encryption Standard using {s: <27}                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  -a              Use Base64 encoding for input/output       │
        \\  │  -d              Decrypt mode                               │
        \\  │  -e              Encrypt mode [default]                     │
        \\  │  -i <file>       Input file for message                     │
        \\  │  -k <hex>        Encryption key in hexadecimal              │
        \\  │  -o <file>       Output file for message                    │
        \\  │  -p <pass>       Password in ASCII (key derivation)         │
        \\  │  -s <hex>        Salt in hexadecimal                        │
    , .{ mode_info.name, mode_info.name, mode_info.desc });

    if (mode != .ecb) {
        const iv_desc = if (mode == .ctr) "nonce" else "initialization vector";
        std.debug.print(
        \\  │  -v <hex>        {s: <32} in hexadecimal                    │
        , .{iv_desc});
    }

    std.debug.print(
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  zssl {s} -e -k 0123456789abcdef -i plain.txt               │
        \\  │  zssl {s} -d -a -p mypassword -i encrypted.b64              │
    , .{ mode_info.name, mode_info.name });

    if (mode != .ecb) {
        std.debug.print(
        \\  │  zssl {s} -e -k fedcba9876543210 -v 1234567890abcdef        │
        , .{mode_info.name});
    }

    std.debug.print(
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}

fn printGendesHelp() void {
    std.debug.print(
        \\  ╭─ DES Key Generation Tool ───────────────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl gendes [options]                               │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Generate a random 64-bit DES encryption key              │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  -out <file>     Output file for the generated key          │
        \\  │  -hex            Output key in hexadecimal format           │
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  zssl gendes -hex                                           │
        \\  │  zssl gendes -out mykey.bin                                 │
        \\  │  zssl gendes -hex -out mykey.hex                            │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}
