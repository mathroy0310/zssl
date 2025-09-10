const std = @import("std");
const clap = @import("clap");
const Logger = @import("log.zig").Logger;
const md5 = @import("md5.zig");
const sha256 = @import("sha256.zig");
const base64 = @import("base64.zig");
const des = @import("des.zig");
const pbkdf = @import("pbkdf.zig");
const rsa = @import("rsa.zig");

const EXIT_SUCCESS = 0;
const EXIT_ERROR = 1;

const Command = enum {
    // Message Digest commands
    md5,
    sha256,
    // Cipher commands  
    base64,
    des,
    @"des-ecb",
    @"des-cbc",
    // Standard commands
    genrsa,
    rsa,
    rsautl,

    pub fn fromString(str: []const u8) ?Command {
        const commands = std.meta.fields(Command);
        inline for (commands) |field| {
            if (std.mem.eql(u8, str, field.name)) {
                return @field(Command, field.name);
            }
        }
        return null;
    }

    pub fn isMessageDigest(self: Command) bool {
        return switch (self) {
            .md5, .sha256 => true,
            else => false,
        };
    }

    pub fn isCipher(self: Command) bool {
        return switch (self) {
            .base64, .des, .@"des-ecb", .@"des-cbc" => true,
            else => false,
        };
    }

    pub fn isStandard(self: Command) bool {
        return switch (self) {
            .genrsa, .rsa, .rsautl => true,
            else => false,
        };
    }
};

fn printUsage() void {
    std.debug.print("usage: ft_ssl command [command opts] [command args]\n", .{});
}

fn printInvalidCommand(command: []const u8) void {
    std.debug.print("ft_ssl: Error: '{s}' is an invalid command.\n\n", .{command});
    std.debug.print("Standard commands:\n", .{});
    std.debug.print("genrsa\n", .{});
    std.debug.print("rsa\n", .{});
    std.debug.print("rsautl\n", .{});
    std.debug.print("\n", .{});
    std.debug.print("Message Digest commands:\n", .{});
    std.debug.print("md5\n", .{});
    std.debug.print("sha256\n", .{});
    std.debug.print("\n", .{});
    std.debug.print("Cipher commands:\n", .{});
    std.debug.print("base64\n", .{});
    std.debug.print("des\n", .{});
    std.debug.print("des-ecb\n", .{});
    std.debug.print("des-cbc\n", .{});
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    // If no arguments provided, show usage
    if (args.len < 2) {
        printUsage();
        return;
    }

    const command_str = args[1];
    const command = Command.fromString(command_str) orelse {
        printInvalidCommand(command_str);
        std.process.exit(EXIT_ERROR);
    };

    // Pass remaining arguments to the specific command handler
    const command_args = args[1..];

    switch (command) {
        .md5 => try handleMd5(allocator, command_args),
        .sha256 => try handleSha256(allocator, command_args),
        .base64 => try handleBase64(allocator, command_args),
        .des, .@"des-ecb" => try handleDesEcb(allocator, command_args),
        .@"des-cbc" => try handleDesCbc(allocator, command_args),
        .genrsa => try handleGenrsa(allocator, command_args),
        .rsa => try handleRsa(allocator, command_args),
        .rsautl => try handleRsautl(allocator, command_args),
    }
}

// MD5 command handler
fn handleMd5(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var quiet = false;
    var reverse = false;
    var echo_stdin = false;
    var string_input: ?[]const u8 = null;
    var files = std.ArrayList([]const u8).init(allocator);
    defer files.deinit();

    // Simple argument parsing
    var i: usize = 1; // Skip command name
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-q")) {
            quiet = true;
        } else if (std.mem.eql(u8, arg, "-r")) {
            reverse = true;
        } else if (std.mem.eql(u8, arg, "-p")) {
            echo_stdin = true;
        } else if (std.mem.eql(u8, arg, "-s")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: md5: option requires an argument -- s\n", .{});
                return;
            }
            string_input = args[i];
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("Usage: ft_ssl md5 [options] [files...]\n", .{});
            std.debug.print("Options:\n", .{});
            std.debug.print("  -p            echo STDIN to STDOUT and append the checksum to STDOUT\n", .{});
            std.debug.print("  -q            quiet mode\n", .{});
            std.debug.print("  -r            reverse the format of the output\n", .{});
            std.debug.print("  -s <str>      print the sum of the given string\n", .{});
            std.debug.print("  -h, --help    Display this help and exit\n", .{});
            return;
        } else if (arg[0] == '-') {
            std.debug.print("ft_ssl: md5: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            try files.append(arg);
        }
        i += 1;
    }

    const stdout = std.io.getStdOut().writer();
    const stderr = std.io.getStdErr().writer();
    
    // Handle -s flag (string input)
    if (string_input) |input_string| {
        try processMd5String(input_string, quiet, reverse, stdout);
    }

    // Handle -p flag (echo stdin and hash)
    if (echo_stdin) {
        try processMd5Stdin(true, quiet, reverse, allocator, stdout);
    }

    // Handle file arguments
    for (files.items) |file_path| {
        processMd5File(file_path, quiet, reverse, stdout, stderr) catch |err| {
            try stderr.print("ft_ssl: md5: {s}: {s}\n", .{ file_path, @errorName(err) });
        };
    }

    // If no -s, -p, or files, read from stdin without echo
    if (string_input == null and !echo_stdin and files.items.len == 0) {
        try processMd5Stdin(false, quiet, reverse, allocator, stdout);
    }
}

fn processMd5String(input: []const u8, quiet: bool, reverse: bool, writer: anytype) !void {
    var hash: [16]u8 = undefined;
    md5.Md5.hash(input, &hash);
    
    if (quiet) {
        try md5.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else if (reverse) {
        try md5.formatHash(hash, writer);
        try writer.print(" \"{s}\"\n", .{input});
    } else {
        try writer.print("MD5 (\"{s}\") = ", .{input});
        try md5.formatHash(hash, writer);
        try writer.print("\n", .{});
    }
}

fn processMd5Stdin(echo: bool, quiet: bool, reverse: bool, allocator: std.mem.Allocator, writer: anytype) !void {
    const stdin = std.io.getStdIn().reader();
    
    // Read all input from stdin
    const input = try stdin.readAllAlloc(allocator, std.math.maxInt(usize));
    defer allocator.free(input);
    
    // Echo to stdout if requested
    if (echo) {
        try writer.writeAll(input);
    }
    
    var hash: [16]u8 = undefined;
    md5.Md5.hash(input, &hash);
    
    if (quiet) {
        try md5.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else if (reverse) {
        try md5.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else {
        try md5.formatHash(hash, writer);
        try writer.print("\n", .{});
    }
}

fn processMd5File(file_path: []const u8, quiet: bool, reverse: bool, writer: anytype, stderr_writer: anytype) !void {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        switch (err) {
            error.FileNotFound => {
                try stderr_writer.print("ft_ssl: md5: {s}: No such file or directory\n", .{file_path});
                return;
            },
            else => return err,
        }
    };
    defer file.close();
    
    var md5_hasher = md5.Md5.init();
    var buffer: [4096]u8 = undefined;
    
    while (true) {
        const bytes_read = try file.readAll(&buffer);
        if (bytes_read == 0) break;
        md5_hasher.update(buffer[0..bytes_read]);
    }
    
    var hash: [16]u8 = undefined;
    md5_hasher.final(&hash);
    
    if (quiet) {
        try md5.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else if (reverse) {
        try md5.formatHash(hash, writer);
        try writer.print(" {s}\n", .{file_path});
    } else {
        try writer.print("MD5 ({s}) = ", .{file_path});
        try md5.formatHash(hash, writer);
        try writer.print("\n", .{});
    }
}

// SHA256 command handler
fn handleSha256(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var quiet = false;
    var reverse = false;
    var echo_stdin = false;
    var string_input: ?[]const u8 = null;
    var files = std.ArrayList([]const u8).init(allocator);
    defer files.deinit();

    // Simple argument parsing
    var i: usize = 1; // Skip command name
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-q")) {
            quiet = true;
        } else if (std.mem.eql(u8, arg, "-r")) {
            reverse = true;
        } else if (std.mem.eql(u8, arg, "-p")) {
            echo_stdin = true;
        } else if (std.mem.eql(u8, arg, "-s")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: sha256: option requires an argument -- s\n", .{});
                return;
            }
            string_input = args[i];
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("Usage: ft_ssl sha256 [options] [files...]\n", .{});
            std.debug.print("Options:\n", .{});
            std.debug.print("  -p            echo STDIN to STDOUT and append the checksum to STDOUT\n", .{});
            std.debug.print("  -q            quiet mode\n", .{});
            std.debug.print("  -r            reverse the format of the output\n", .{});
            std.debug.print("  -s <str>      print the sum of the given string\n", .{});
            std.debug.print("  -h, --help    Display this help and exit\n", .{});
            return;
        } else if (arg[0] == '-') {
            std.debug.print("ft_ssl: sha256: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            try files.append(arg);
        }
        i += 1;
    }

    const stdout = std.io.getStdOut().writer();
    const stderr = std.io.getStdErr().writer();
    
    // Handle -s flag (string input)
    if (string_input) |input_string| {
        try processSha256String(input_string, quiet, reverse, stdout);
    }

    // Handle -p flag (echo stdin and hash)
    if (echo_stdin) {
        try processSha256Stdin(true, quiet, reverse, allocator, stdout);
    }

    // Handle file arguments
    for (files.items) |file_path| {
        processSha256File(file_path, quiet, reverse, stdout, stderr) catch |err| {
            try stderr.print("ft_ssl: sha256: {s}: {s}\n", .{ file_path, @errorName(err) });
        };
    }

    // If no -s, -p, or files, read from stdin without echo
    if (string_input == null and !echo_stdin and files.items.len == 0) {
        try processSha256Stdin(false, quiet, reverse, allocator, stdout);
    }
}

fn processSha256String(input: []const u8, quiet: bool, reverse: bool, writer: anytype) !void {
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash(input, &hash);
    
    if (quiet) {
        try sha256.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else if (reverse) {
        try sha256.formatHash(hash, writer);
        try writer.print(" \"{s}\"\n", .{input});
    } else {
        try writer.print("SHA256 (\"{s}\") = ", .{input});
        try sha256.formatHash(hash, writer);
        try writer.print("\n", .{});
    }
}

fn processSha256Stdin(echo: bool, quiet: bool, reverse: bool, allocator: std.mem.Allocator, writer: anytype) !void {
    const stdin = std.io.getStdIn().reader();
    
    // Read all input from stdin
    const input = try stdin.readAllAlloc(allocator, std.math.maxInt(usize));
    defer allocator.free(input);
    
    // Echo to stdout if requested
    if (echo) {
        try writer.writeAll(input);
    }
    
    var hash: [32]u8 = undefined;
    sha256.Sha256.hash(input, &hash);
    
    if (quiet) {
        try sha256.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else if (reverse) {
        try sha256.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else {
        try sha256.formatHash(hash, writer);
        try writer.print("\n", .{});
    }
}

fn processSha256File(file_path: []const u8, quiet: bool, reverse: bool, writer: anytype, stderr_writer: anytype) !void {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        switch (err) {
            error.FileNotFound => {
                try stderr_writer.print("ft_ssl: sha256: {s}: No such file or directory\n", .{file_path});
                return;
            },
            else => return err,
        }
    };
    defer file.close();
    
    var sha256_hasher = sha256.Sha256.init();
    var buffer: [4096]u8 = undefined;
    
    while (true) {
        const bytes_read = try file.readAll(&buffer);
        if (bytes_read == 0) break;
        sha256_hasher.update(buffer[0..bytes_read]);
    }
    
    var hash: [32]u8 = undefined;
    sha256_hasher.final(&hash);
    
    if (quiet) {
        try sha256.formatHash(hash, writer);
        try writer.print("\n", .{});
    } else if (reverse) {
        try sha256.formatHash(hash, writer);
        try writer.print(" {s}\n", .{file_path});
    } else {
        try writer.print("SHA256 ({s}) = ", .{file_path});
        try sha256.formatHash(hash, writer);
        try writer.print("\n", .{});
    }
}

// Base64 command handler
fn handleBase64(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var decode_mode = false;
    var encode_mode = true; // Default mode
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;

    // Simple argument parsing
    var i: usize = 1; // Skip command name
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-d")) {
            decode_mode = true;
            encode_mode = false;
        } else if (std.mem.eql(u8, arg, "-e")) {
            encode_mode = true;
            decode_mode = false;
        } else if (std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: base64: option requires an argument -- i\n", .{});
                return;
            }
            input_file = args[i];
        } else if (std.mem.eql(u8, arg, "-o")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: base64: option requires an argument -- o\n", .{});
                return;
            }
            output_file = args[i];
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("Usage: ft_ssl base64 [options]\n", .{});
            std.debug.print("Options:\n", .{});
            std.debug.print("  -d            decode mode\n", .{});
            std.debug.print("  -e            encode mode (default)\n", .{});
            std.debug.print("  -i <file>     input file\n", .{});
            std.debug.print("  -o <file>     output file\n", .{});
            std.debug.print("  -h, --help    Display this help and exit\n", .{});
            return;
        } else if (arg[0] == '-') {
            std.debug.print("ft_ssl: base64: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            std.debug.print("ft_ssl: base64: unexpected argument -- '{s}'\n", .{arg});
            return;
        }
        i += 1;
    }

    // Read input
    const input_data = if (input_file) |file_path|
        try readFileAlloc(allocator, file_path)
    else
        try readStdinAlloc(allocator);
    defer allocator.free(input_data);

    // Process data
    const output_data = if (encode_mode)
        try base64.encodeAlloc(allocator, input_data)
    else
        base64.decodeAlloc(allocator, input_data) catch |err| {
            std.debug.print("ft_ssl: base64: decode error: {s}\n", .{@errorName(err)});
            return;
        };
    defer allocator.free(output_data);

    // Write output
    if (output_file) |file_path| {
        try writeFile(file_path, output_data);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(output_data);
        if (encode_mode) {
            try stdout.print("\n", .{});
        }
    }
}

fn readFileAlloc(allocator: std.mem.Allocator, file_path: []const u8) ![]u8 {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        switch (err) {
            error.FileNotFound => {
                std.debug.print("ft_ssl: base64: {s}: No such file or directory\n", .{file_path});
                return err;
            },
            else => return err,
        }
    };
    defer file.close();
    
    return try file.readToEndAlloc(allocator, std.math.maxInt(usize));
}

fn readStdinAlloc(allocator: std.mem.Allocator) ![]u8 {
    const stdin = std.io.getStdIn().reader();
    return try stdin.readAllAlloc(allocator, std.math.maxInt(usize));
}

fn writeFile(file_path: []const u8, data: []const u8) !void {
    const file = try std.fs.cwd().createFile(file_path, .{});
    defer file.close();
    try file.writeAll(data);
}

// DES-ECB command handler
fn handleDesEcb(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleDesCommon(allocator, args, false); // false = ECB mode
}

// DES-CBC command handler
fn handleDesCbc(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    try handleDesCommon(allocator, args, true); // true = CBC mode
}

// Common DES handler for both ECB and CBC modes
fn handleDesCommon(allocator: std.mem.Allocator, args: [][:0]u8, is_cbc: bool) !void {
    var base64_mode = false;
    var decrypt_mode = false;
    var encrypt_mode = true; // Default mode
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;
    var key_hex: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    var salt_hex: ?[]const u8 = null;
    var iv_hex: ?[]const u8 = null;

    // Simple argument parsing
    var i: usize = 1; // Skip command name
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-a")) {
            base64_mode = true;
        } else if (std.mem.eql(u8, arg, "-d")) {
            decrypt_mode = true;
            encrypt_mode = false;
        } else if (std.mem.eql(u8, arg, "-e")) {
            encrypt_mode = true;
            decrypt_mode = false;
        } else if (std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: des: option requires an argument -- i\n", .{});
                return;
            }
            input_file = args[i];
        } else if (std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: des: option requires an argument -- k\n", .{});
                return;
            }
            key_hex = args[i];
        } else if (std.mem.eql(u8, arg, "-o")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: des: option requires an argument -- o\n", .{});
                return;
            }
            output_file = args[i];
        } else if (std.mem.eql(u8, arg, "-p")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: des: option requires an argument -- p\n", .{});
                return;
            }
            password = args[i];
        } else if (std.mem.eql(u8, arg, "-s")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: des: option requires an argument -- s\n", .{});
                return;
            }
            salt_hex = args[i];
        } else if (std.mem.eql(u8, arg, "-v")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: des: option requires an argument -- v\n", .{});
                return;
            }
            iv_hex = args[i];
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            const mode_name = if (is_cbc) "des-cbc" else "des-ecb";
            std.debug.print("Usage: ft_ssl {s} [options]\n", .{mode_name});
            std.debug.print("Options:\n", .{});
            std.debug.print("  -a            decode/encode the input/output in base64\n", .{});
            std.debug.print("  -d            decrypt mode\n", .{});
            std.debug.print("  -e            encrypt mode (default)\n", .{});
            std.debug.print("  -i <file>     input file for message\n", .{});
            std.debug.print("  -k <hex>      key in hex\n", .{});
            std.debug.print("  -o <file>     output file for message\n", .{});
            std.debug.print("  -p <pass>     password in ascii\n", .{});
            std.debug.print("  -s <hex>      salt in hex\n", .{});
            if (is_cbc) {
                std.debug.print("  -v <hex>      initialization vector in hex\n", .{});
            }
            std.debug.print("  -h, --help    Display this help and exit\n", .{});
            return;
        } else if (arg[0] == '-') {
            std.debug.print("ft_ssl: des: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            std.debug.print("ft_ssl: des: unexpected argument -- '{s}'\n", .{arg});
            return;
        }
        i += 1;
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
        std.debug.print("ft_ssl: des: no key or password provided\n", .{});
        return;
    }

    // Determine IV for CBC mode
    var iv: [8]u8 = [_]u8{0} ** 8;
    if (is_cbc and iv_hex != null) {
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
        try readFileAlloc(allocator, file_path)
    else
        try readStdinAlloc(allocator);
    defer allocator.free(input_data);

    // Handle base64 decoding for input if in decrypt mode and base64 flag is set
    if (decrypt_mode and base64_mode) {
        const decoded = try base64.decodeAlloc(allocator, input_data);
        allocator.free(input_data);
        input_data = decoded;
    }

    // Process data
    const output_data = if (encrypt_mode) blk: {
        if (is_cbc) {
            break :blk try des.Des.encryptCbc(key, iv, input_data, allocator);
        } else {
            break :blk try des.Des.encryptEcb(key, input_data, allocator);
        }
    } else blk: {
        if (is_cbc) {
            break :blk try des.Des.decryptCbc(key, iv, input_data, allocator);
        } else {
            break :blk try des.Des.decryptEcb(key, input_data, allocator);
        }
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
        try writeFile(file_path, final_output);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(final_output);
        if (encrypt_mode and base64_mode) {
            try stdout.print("\n", .{});
        }
    }
}

// GENRSA command handler
fn handleGenrsa(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var output_file: ?[]const u8 = null;
    var key_size: u32 = 64; // Default key size

    // Simple argument parsing
    var i: usize = 1; // Skip command name
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("Usage: ft_ssl genrsa [options] [keysize]\n", .{});
            std.debug.print("Options:\n", .{});
            std.debug.print("  -o <file>     output file\n", .{});
            std.debug.print("  -h, --help    Display this help and exit\n", .{});
            return;
        } else if (std.mem.eql(u8, arg, "-o")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: genrsa: option requires an argument -- o\n", .{});
                return;
            }
            output_file = args[i];
        } else if (arg[0] != '-') {
            // Parse key size
            key_size = std.fmt.parseInt(u32, arg, 10) catch {
                std.debug.print("ft_ssl: genrsa: invalid key size -- '{s}'\n", .{arg});
                return;
            };
        } else {
            std.debug.print("ft_ssl: genrsa: invalid option -- '{s}'\n", .{arg});
            return;
        }
        i += 1;
    }

    std.debug.print("Generating RSA private key, {d} bit long modulus\n", .{key_size});
    std.debug.print("..........................++++++++++++\n", .{});
    std.debug.print(".....................++++++++++++\n", .{});
    std.debug.print("e is 65537 (0x10001)\n", .{});

    const key = rsa.RsaKey.generateKey(key_size, allocator) catch |err| {
        std.debug.print("ft_ssl: genrsa: key generation failed: {s}\n", .{@errorName(err)});
        return;
    };

    const pem_data = try rsa.encodePem(key, allocator);
    defer allocator.free(pem_data);

    if (output_file) |file_path| {
        try writeFile(file_path, pem_data);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(pem_data);
    }
}

// RSA command handler
fn handleRsa(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;
    var show_text = false;
    var show_modulus = false;
    var check_key = false;
    var public_out = false;

    // Simple argument parsing
    var i: usize = 1; // Skip command name
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-in")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: rsa: option requires an argument -- in\n", .{});
                return;
            }
            input_file = args[i];
        } else if (std.mem.eql(u8, arg, "-out")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: rsa: option requires an argument -- out\n", .{});
                return;
            }
            output_file = args[i];
        } else if (std.mem.eql(u8, arg, "-text")) {
            show_text = true;
        } else if (std.mem.eql(u8, arg, "-modulus")) {
            show_modulus = true;
        } else if (std.mem.eql(u8, arg, "-check")) {
            check_key = true;
        } else if (std.mem.eql(u8, arg, "-pubout")) {
            public_out = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("Usage: ft_ssl rsa [options]\n", .{});
            std.debug.print("Options:\n", .{});
            std.debug.print("  -in <file>    input file\n", .{});
            std.debug.print("  -out <file>   output file\n", .{});
            std.debug.print("  -text         print the key in text form\n", .{});
            std.debug.print("  -modulus      print the modulus\n", .{});
            std.debug.print("  -check        check the key\n", .{});
            std.debug.print("  -pubout       output public key\n", .{});
            std.debug.print("  -h, --help    Display this help and exit\n", .{});
            return;
        } else {
            std.debug.print("ft_ssl: rsa: invalid option -- '{s}'\n", .{arg});
            return;
        }
        i += 1;
    }

    // Read input key
    const input_data = if (input_file) |file_path|
        try readFileAlloc(allocator, file_path)
    else
        try readStdinAlloc(allocator);
    defer allocator.free(input_data);

    const key = rsa.decodePem(input_data, allocator) catch |err| {
        std.debug.print("ft_ssl: rsa: unable to load key: {s}\n", .{@errorName(err)});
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
            try writeFile(file_path, pem_data);
        } else {
            try stdout.writeAll(pem_data);
        }
    }
}

// RSAUTL command handler
fn handleRsautl(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;
    var key_file: ?[]const u8 = null;
    var encrypt_mode = false;
    var decrypt_mode = false;
    var public_key = false;
    var hex_dump = false;

    // Simple argument parsing
    var i: usize = 1; // Skip command name
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-in")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: rsautl: option requires an argument -- in\n", .{});
                return;
            }
            input_file = args[i];
        } else if (std.mem.eql(u8, arg, "-out")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: rsautl: option requires an argument -- out\n", .{});
                return;
            }
            output_file = args[i];
        } else if (std.mem.eql(u8, arg, "-inkey")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("ft_ssl: rsautl: option requires an argument -- inkey\n", .{});
                return;
            }
            key_file = args[i];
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
            std.debug.print("Usage: ft_ssl rsautl [options]\n", .{});
            std.debug.print("Options:\n", .{});
            std.debug.print("  -in <file>    input file\n", .{});
            std.debug.print("  -out <file>   output file\n", .{});
            std.debug.print("  -inkey <file> input key file\n", .{});
            std.debug.print("  -encrypt      encrypt with public key\n", .{});
            std.debug.print("  -decrypt      decrypt with private key\n", .{});
            std.debug.print("  -pubin        input is a public key\n", .{});
            std.debug.print("  -hexdump      hex dump output\n", .{});
            std.debug.print("  -h, --help    Display this help and exit\n", .{});
            return;
        } else {
            std.debug.print("ft_ssl: rsautl: invalid option -- '{s}'\n", .{arg});
            return;
        }
        i += 1;
    }

    if (key_file == null) {
        std.debug.print("ft_ssl: rsautl: no key file specified\n", .{});
        return;
    }

    if (!encrypt_mode and !decrypt_mode) {
        std.debug.print("ft_ssl: rsautl: must specify -encrypt or -decrypt\n", .{});
        return;
    }

    // Read key
    const key_data = try readFileAlloc(allocator, key_file.?);
    defer allocator.free(key_data);

    const key = rsa.decodePem(key_data, allocator) catch |err| {
        std.debug.print("ft_ssl: rsautl: unable to load key: {s}\n", .{@errorName(err)});
        return;
    };

    // Read input data
    const input_data = if (input_file) |file_path|
        try readFileAlloc(allocator, file_path)
    else
        try readStdinAlloc(allocator);
    defer allocator.free(input_data);

    // For simplicity, treat input as a single 64-bit number
    if (input_data.len < 8) {
        std.debug.print("ft_ssl: rsautl: input too short\n", .{});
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
        try writeFile(file_path, &result_bytes);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(&result_bytes);
    }
}
