const std = @import("std");
const common = @import("common.zig");

// Import command modules
const md5_cmd = @import("commands/md5.zig");
const sha256_cmd = @import("commands/sha256.zig");
const sha512_cmd = @import("commands/sha512.zig");
const base64_cmd = @import("commands/base64.zig");
const des_cmd = @import("commands/des.zig");
const rsa_cmd = @import("commands/rsa.zig");

const Command = enum {
    // Message Digest commands
    md5,
    sha256,
    sha512,
    // Cipher commands
    base64,
    des,
    @"des-ecb",
    @"des-cbc",
    @"des-cfb",
    @"des-ofb",
    @"des-ctr",
    @"des-pcbc",
    // Key generation commands
    gendes,
    gendsa,
    genrsa,
    // Standard commands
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
            .md5, .sha256, .sha512 => true,
            else => false,
        };
    }

    pub fn isCipher(self: Command) bool {
        return switch (self) {
            .base64, .des, .@"des-ecb", .@"des-cbc", .@"des-cfb", .@"des-ofb", .@"des-ctr", .@"des-pcbc" => true,
            else => false,
        };
    }

    pub fn isKeyGeneration(self: Command) bool {
        return switch (self) {
            .gendes, .gendsa, .genrsa => true,
            else => false,
        };
    }

    pub fn isStandard(self: Command) bool {
        return switch (self) {
            .rsa, .rsautl => true,
            else => false,
        };
    }
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    // If no arguments provided, show usage
    if (args.len < 2) {
        common.printGlobalHelp();
        return;
    }

    const command_str = args[1];

    // Handle global help flags
    if (std.mem.eql(u8, command_str, "-h") or
        std.mem.eql(u8, command_str, "--help") or
        std.mem.eql(u8, command_str, "help"))
    {
        common.printGlobalHelp();
        return;
    }

    const command = Command.fromString(command_str) orelse {
        common.printInvalidCommand(command_str);
        std.process.exit(common.EXIT_ERROR);
    };

    // Pass remaining arguments to the specific command handler
    const command_args = args[1..];

    switch (command) {
        .md5 => try md5_cmd.handle(allocator, command_args),
        .sha256 => try sha256_cmd.handle(allocator, command_args),
        .sha512 => try sha512_cmd.handle(allocator, command_args),
        .base64 => try base64_cmd.handle(allocator, command_args),
        .des, .@"des-ecb" => try des_cmd.handleEcb(allocator, command_args),
        .@"des-cbc" => try des_cmd.handleCbc(allocator, command_args),
        .@"des-cfb" => try des_cmd.handleCfb(allocator, command_args),
        .@"des-ofb" => try des_cmd.handleOfb(allocator, command_args),
        .@"des-ctr" => try des_cmd.handleCtr(allocator, command_args),
        .@"des-pcbc" => try des_cmd.handlePcbc(allocator, command_args),
        .gendes => try des_cmd.handleGendes(allocator, command_args),
        .gendsa => try rsa_cmd.handleGendsa(allocator, command_args),
        .genrsa => try rsa_cmd.handleGenrsa(allocator, command_args),
        .rsa => try rsa_cmd.handleRsa(allocator, command_args),
        .rsautl => try rsa_cmd.handleRsautl(allocator, command_args),
    }
    std.process.exit(common.EXIT_ERROR);
}