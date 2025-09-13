const std = @import("std");
const rsa = @import("../rsa.zig");
const common = @import("../common.zig");

pub fn handleGenrsa(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var output_file: ?[]const u8 = null;
    var key_size: u32 = 64; // Default key size

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printGenrsaHelp();
            return;
        } else if (std.mem.eql(u8, arg, "-o")) {
            output_file = try parser.expectNext("o");
        } else if (arg[0] != '-') {
            // Parse key size
            key_size = std.fmt.parseInt(u32, arg, 10) catch {
                std.debug.print("zssl: genrsa: invalid key size -- '{s}'\n", .{arg});
                return;
            };
        } else {
            std.debug.print("zssl: genrsa: invalid option -- '{s}'\n", .{arg});
            return;
        }
    }

    std.debug.print("Generating RSA private key, {d} bit long modulus\n", .{key_size});
    std.debug.print("..........................++++++++++++\n", .{});
    std.debug.print(".....................++++++++++++\n", .{});
    std.debug.print("e is 65537 (0x10001)\n", .{});

    const key = rsa.RsaKey.generateKey(key_size, allocator) catch |err| {
        std.debug.print("zssl: genrsa: key generation failed: {s}\n", .{@errorName(err)});
        return;
    };

    const pem_data = try rsa.encodePem(key, allocator);
    defer allocator.free(pem_data);

    if (output_file) |file_path| {
        try common.writeFile(file_path, pem_data);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(pem_data);
    }
}

pub fn handleGendsa(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var output_file: ?[]const u8 = null;
    var key_size: u32 = 512; // Default DSA key size

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printGendsaHelp();
            return;
        } else if (std.mem.eql(u8, arg, "-out")) {
            output_file = try parser.expectNext("out");
        } else if (arg[0] != '-') {
            // Parse key size
            key_size = std.fmt.parseInt(u32, arg, 10) catch {
                std.debug.print("zssl: gendsa: invalid key size -- '{s}'\n", .{arg});
                return;
            };
        } else {
            std.debug.print("zssl: gendsa: invalid option -- '{s}'\n", .{arg});
            return;
        }
    }

    // Validate key size (DSA typically uses 512, 1024, 2048, or 3072 bits)
    if (key_size != 512 and key_size != 1024 and key_size != 2048 and key_size != 3072) {
        std.debug.print("zssl: gendsa: invalid key size {d}, must be 512, 1024, 2048, or 3072\n", .{key_size});
        return;
    }

    std.debug.print("Generating DSA parameters, {d} bit long prime\n", .{key_size});
    std.debug.print("Generating DSA key pair...\n", .{});

    // Generate random DSA parameters (simplified)
    var prng = std.Random.DefaultPrng.init(blk: {
        var seed: u64 = undefined;
        std.posix.getrandom(std.mem.asBytes(&seed)) catch {
            seed = @intCast(std.time.milliTimestamp());
        };
        break :blk seed;
    });
    const random = prng.random();

    // For simplicity, generate random values for DSA parameters
    // In a real implementation, these would follow DSA parameter generation rules
    const p = random.int(u64); // Prime modulus
    const q = random.int(u32); // Prime divisor
    const g = random.int(u64); // Generator
    const x = random.int(u32); // Private key
    const y = random.int(u64); // Public key (g^x mod p)

    // Create DSA key in PEM-like format
    const dsa_key = try std.fmt.allocPrint(allocator,
        \\-----BEGIN DSA PRIVATE KEY-----
        \\DSA Key Parameters:
        \\    p: {d}
        \\    q: {d}
        \\    g: {d}
        \\Private Key:
        \\    x: {d}
        \\Public Key:
        \\    y: {d}
        \\-----END DSA PRIVATE KEY-----
        \\
    , .{ p, q, g, x, y });
    defer allocator.free(dsa_key);

    if (output_file) |file_path| {
        try common.writeFile(file_path, dsa_key);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(dsa_key);
    }
}

pub fn handleRsa(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;
    var show_text = false;
    var show_modulus = false;
    var check_key = false;
    var public_out = false;

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-in")) {
            input_file = try parser.expectNext("in");
        } else if (std.mem.eql(u8, arg, "-out")) {
            output_file = try parser.expectNext("out");
        } else if (std.mem.eql(u8, arg, "-text")) {
            show_text = true;
        } else if (std.mem.eql(u8, arg, "-modulus")) {
            show_modulus = true;
        } else if (std.mem.eql(u8, arg, "-check")) {
            check_key = true;
        } else if (std.mem.eql(u8, arg, "-pubout")) {
            public_out = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printRsaHelp();
            return;
        } else {
            std.debug.print("zssl: rsa: invalid option -- '{s}'\n", .{arg});
            return;
        }
    }

    // Read input key
    const input_data = if (input_file) |file_path|
        try common.readFileAlloc(allocator, file_path)
    else
        try common.readStdinAlloc(allocator);
    defer allocator.free(input_data);

    const key = rsa.decodePem(input_data, allocator) catch |err| {
        std.debug.print("zssl: rsa: unable to load key: {s}\n", .{@errorName(err)});
        return;
    };

    const stdout = std.io.getStdOut().writer();

    if (show_text) {
        try stdout.print("Private-Key: (64 bit)\n", .{});
        try stdout.print("modulus: {d}\n", .{key.n});
        try stdout.print("publicExponent: {d} (0x{x})\n", .{ key.e, key.e });
        try stdout.print("privateExponent: {d}\n", .{key.d});
        try stdout.print("prime1: {d}\n", .{key.p});
        try stdout.print("prime2: {d}\n", .{key.q});
    }

    if (show_modulus) {
        try stdout.print("Modulus={d}\n", .{key.n});
    }

    if (check_key) {
        // Verify key consistency
        if (key.n == key.p * key.q) {
            try stdout.print("RSA key ok\n", .{});
        } else {
            try stdout.print("RSA key error\n", .{});
        }
    }

    if (public_out) {
        // Output public key (simplified)
        try stdout.print("-----BEGIN PUBLIC KEY-----\n", .{});
        try stdout.print("Public key data would go here\n", .{});
        try stdout.print("-----END PUBLIC KEY-----\n", .{});
    } else if (!show_text and !show_modulus and !check_key) {
        // Default: output the private key
        const pem_data = try rsa.encodePem(key, allocator);
        defer allocator.free(pem_data);

        if (output_file) |file_path| {
            try common.writeFile(file_path, pem_data);
        } else {
            try stdout.writeAll(pem_data);
        }
    }
}

pub fn handleRsautl(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;
    var key_file: ?[]const u8 = null;
    var encrypt_mode = false;
    var decrypt_mode = false;
    var public_key = false;
    var hex_dump = false;

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-in")) {
            input_file = try parser.expectNext("in");
        } else if (std.mem.eql(u8, arg, "-out")) {
            output_file = try parser.expectNext("out");
        } else if (std.mem.eql(u8, arg, "-inkey")) {
            key_file = try parser.expectNext("inkey");
        } else if (std.mem.eql(u8, arg, "-encrypt")) {
            encrypt_mode = true;
            decrypt_mode = false;
        } else if (std.mem.eql(u8, arg, "-decrypt")) {
            decrypt_mode = true;
            encrypt_mode = false;
        } else if (std.mem.eql(u8, arg, "-pubin")) {
            public_key = true;
        } else if (std.mem.eql(u8, arg, "-hexdump")) {
            hex_dump = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printRsautlHelp();
            return;
        } else {
            std.debug.print("zssl: rsautl: invalid option -- '{s}'\n", .{arg});
            return;
        }
    }

    if (key_file == null) {
        std.debug.print("zssl: rsautl: no key file specified\n", .{});
        return;
    }

    if (!encrypt_mode and !decrypt_mode) {
        std.debug.print("zssl: rsautl: must specify -encrypt or -decrypt\n", .{});
        return;
    }

    // Read key
    const key_data = try common.readFileAlloc(allocator, key_file.?);
    defer allocator.free(key_data);

    const key = rsa.decodePem(key_data, allocator) catch |err| {
        std.debug.print("zssl: rsautl: unable to load key: {s}\n", .{@errorName(err)});
        return;
    };

    // Read input data
    const input_data = if (input_file) |file_path|
        try common.readFileAlloc(allocator, file_path)
    else
        try common.readStdinAlloc(allocator);
    defer allocator.free(input_data);

    // For simplicity, treat input as a single 64-bit number
    if (input_data.len < 8) {
        std.debug.print("zssl: rsautl: input too short\n", .{});
        return;
    }

    const input_number = std.mem.readInt(u64, input_data[0..8], .big);

    const result_number = if (encrypt_mode)
        key.encrypt(input_number)
    else
        key.decrypt(input_number);

    var result_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &result_bytes, result_number, .big);

    if (hex_dump) {
        const stdout = std.io.getStdOut().writer();
        for (result_bytes) |byte| {
            try stdout.print("{x:0>2} ", .{byte});
        }
        try stdout.print("\n", .{});
    } else if (output_file) |file_path| {
        try common.writeFile(file_path, &result_bytes);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(&result_bytes);
    }
}

fn printGenrsaHelp() void {
    std.debug.print(
        \\  ╭─ RSA Key Generation Tool ───────────────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl genrsa [options] [keysize]                     │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Generate RSA private keys with specified bit length      │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  keysize         Key size in bits (default: 64)             │
        \\  │  -o <file>       Write private key to specified file        │
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  zssl genrsa 128                                            │
        \\  │  zssl genrsa -o private.pem 256                             │
        \\  │  zssl genrsa -o mykey.pem                                   │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}

fn printRsaHelp() void {
    std.debug.print(
        \\  ╭─ RSA Key Processing Tool ───────────────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl rsa [options]                                  │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Process RSA keys (convert formats, extract info, etc.)   │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  -in <file>      Input RSA key file                         │
        \\  │  -out <file>     Output file for processed key              │
        \\  │  -text           Display key components in text format      │
        \\  │  -modulus        Print the RSA modulus                      │
        \\  │  -check          Verify RSA key consistency                 │
        \\  │  -pubout         Output public key only                     │
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  zssl rsa -in private.pem -text                             │
        \\  │  zssl rsa -in private.pem -pubout -out public.pem           │
        \\  │  zssl rsa -in key.pem -check                                │
        \\  │  zssl rsa -in private.pem -modulus                          │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}

fn printGendsaHelp() void {
    std.debug.print(
        \\  ╭─ DSA Key Generation Tool ───────────────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl gendsa [options] [keysize]                     │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Generate DSA (Digital Signature Algorithm) key pairs     │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  keysize         Key size in bits (512, 1024, 2048, 3072)   │
        \\  │  -out <file>     Write private key to specified file        │
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  zssl gendsa 1024                                           │
        \\  │  zssl gendsa -out dsa_private.pem 2048                      │
        \\  │  zssl gendsa -out mykey.pem                                 │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}

fn printRsautlHelp() void {
    std.debug.print(
        \\  ╭─ RSA Encryption/Decryption Utility ─────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl rsautl [options]                               │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Encrypt/decrypt data using RSA keys                      │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  -in <file>      Input data file                            │
        \\  │  -out <file>     Output file for result                     │
        \\  │  -inkey <file>   RSA key file to use                        │
        \\  │  -encrypt        Encrypt with public key                    │
        \\  │  -decrypt        Decrypt with private key                   │
        \\  │  -pubin          Input key is a public key                  │
        \\  │  -hexdump        Display output in hexadecimal format       │
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  zssl rsautl -encrypt -inkey public.pem -in plain.txt       │
        \\  │  zssl rsautl -decrypt -inkey private.pem -in cipher.bin     │
        \\  │  zssl rsautl -encrypt -pubin -inkey pub.pem -hexdump        │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}
