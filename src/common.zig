const std = @import("std");

// Common file I/O utilities
pub fn readFileAlloc(allocator: std.mem.Allocator, file_path: []const u8) ![]u8 {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        switch (err) {
            error.FileNotFound => {
                std.debug.print("zssl: {s}: No such file or directory\n", .{file_path});
                return err;
            },
            else => return err,
        }
    };
    defer file.close();

    return try file.readToEndAlloc(allocator, std.math.maxInt(usize));
}

pub fn readStdinAlloc(allocator: std.mem.Allocator) ![]u8 {
    const stdin = std.io.getStdIn().reader();
    return try stdin.readAllAlloc(allocator, std.math.maxInt(usize));
}

pub fn writeFile(file_path: []const u8, data: []const u8) !void {
    const file = try std.fs.cwd().createFile(file_path, .{});
    defer file.close();
    try file.writeAll(data);
}

// Common argument parsing utilities
pub const ArgParser = struct {
    args: [][:0]u8,
    index: usize,

    pub fn init(args: [][:0]u8) ArgParser {
        return ArgParser{
            .args = args,
            .index = 1, // Skip command name
        };
    }

    pub fn hasNext(self: *const ArgParser) bool {
        return self.index < self.args.len;
    }

    pub fn next(self: *ArgParser) ?[]const u8 {
        if (self.index >= self.args.len) return null;
        const arg = self.args[self.index];
        self.index += 1;
        return arg;
    }

    pub fn peek(self: *const ArgParser) ?[]const u8 {
        if (self.index >= self.args.len) return null;
        return self.args[self.index];
    }

    pub fn expectNext(self: *ArgParser, option_name: []const u8) ![]const u8 {
        const arg = self.next() orelse {
            std.debug.print("zssl: option requires an argument -- {s}\n", .{option_name});
            return error.MissingArgument;
        };
        return arg;
    }
};

// Common help utilities
pub fn printGlobalHelp() void {
    std.debug.print(
        \\┌─────────────────────────────────────────────────────────────┐
        \\│                           ZSSL                              │
        \\│                OpenSSL-like cryptographic tool              │
        \\└─────────────────────────────────────────────────────────────┘
        \\USAGE:
        \\    zssl <command> [options] [args...]
        \\
        \\COMMANDS:
        \\  ╭─ Key Generation Commands ───────────────────────────────╮
        \\  │                                                         │
        \\  │  gendes     Generate DES encryption key                 │
        \\  │  gendsa     Generate DSA key pair                       │
        \\  │  genrsa     Generate RSA private key                    │
        \\  │                                                         │
        \\  ╰─────────────────────────────────────────────────────────╯
        \\  ╭─ Standard Commands ─────────────────────────────────────╮
        \\  │                                                         │
        \\  │  rsa        Process RSA keys                            │
        \\  │  rsautl     RSA encryption/decryption utility           │
        \\  │                                                         │
        \\  ╰─────────────────────────────────────────────────────────╯
        \\  ╭─ Message Digest Commands ───────────────────────────────╮
        \\  │                                                         │
        \\  │  md5        MD5 message digest                          │
        \\  │  sha256     SHA-256 message digest                      │
        \\  │  sha512     SHA-512 message digest                      │
        \\  │                                                         │
        \\  ╰─────────────────────────────────────────────────────────╯
        \\  ╭─ Cipher Commands ───────────────────────────────────────╮
        \\  │                                                         │
        \\  │  base64     Base64 encoding/decoding                    │
        \\  │  des        DES encryption (CBC mode)                   │
        \\  │  des-ecb    DES encryption (ECB mode)                   │
        \\  │  des-cbc    DES encryption (CBC mode)                   │
        \\  │  des-cfb    DES encryption (CFB mode)                   │
        \\  │  des-ofb    DES encryption (OFB mode)                   │
        \\  │  des-ctr    DES encryption (CTR mode)                   │
        \\  │  des-pcbc   DES encryption (PCBC mode)                  │
        \\  │                                                         │
        \\  ╰─────────────────────────────────────────────────────────╯
        \\
        \\HELP:
        \\    Use 'zssl <command> -h' for detailed help on any command.
    , .{});
}

pub fn printInvalidCommand(command: []const u8) void {
    std.debug.print("zssl: Error: '{s}' is an invalid command.\n\n", .{command});
    printGlobalHelp();
}

// Exit codes
pub const EXIT_SUCCESS = 0;
pub const EXIT_ERROR = 1;
