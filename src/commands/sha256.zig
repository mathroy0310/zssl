const std = @import("std");
const sha256 = @import("../sha256.zig");
const common = @import("../common.zig");

pub fn handle(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var quiet = false;
    var reverse = false;
    var echo_stdin = false;
    var string_input: ?[]const u8 = null;
    var files = std.ArrayList([]const u8).init(allocator);
    defer files.deinit();

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-q")) {
            quiet = true;
        } else if (std.mem.eql(u8, arg, "-r")) {
            reverse = true;
        } else if (std.mem.eql(u8, arg, "-p")) {
            echo_stdin = true;
        } else if (std.mem.eql(u8, arg, "-s")) {
            string_input = try parser.expectNext("s");
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printHelp();
            return;
        } else if (arg[0] == '-') {
            std.debug.print("zssl: sha256: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            try files.append(arg);
        }
    }

    const stdout = std.io.getStdOut().writer();
    const stderr = std.io.getStdErr().writer();

    // Handle -s flag (string input)
    if (string_input) |input_string| {
        try processString(input_string, quiet, reverse, stdout);
    }

    // Handle -p flag (echo stdin and hash)
    if (echo_stdin) {
        try processStdin(true, quiet, reverse, allocator, stdout);
    }

    // Handle file arguments
    for (files.items) |file_path| {
        processFile(file_path, quiet, reverse, stdout, stderr) catch |err| {
            try stderr.print("zssl: sha256: {s}: {s}\n", .{ file_path, @errorName(err) });
        };
    }

    // If no -s, -p, or files, read from stdin without echo
    if (string_input == null and !echo_stdin and files.items.len == 0) {
        try processStdin(false, quiet, reverse, allocator, stdout);
    }
}

fn printHelp() void {
    std.debug.print(
        \\  ╭─ SHA-256 Message Digest Tool ───────────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl sha256 [options] [files...]                    │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Generate SHA-256 (256-bit) message digest checksums      │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  -p              Echo STDIN to STDOUT and append checksum   │
        \\  │  -q              Quiet mode (only output the hash)          │
        \\  │  -r              Reverse output format (hash first)         │
        \\  │  -s <string>     Calculate hash of given string             │
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  zssl sha256 file.txt                                       │
        \\  │  zssl sha256 -s "Hello World"                               │
        \\  │  echo "data" | zssl sha256 -p                               │
        \\  │  zssl sha256 -q *.txt                                       │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}

fn processString(input: []const u8, quiet: bool, reverse: bool, writer: anytype) !void {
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

fn processStdin(echo: bool, quiet: bool, reverse: bool, allocator: std.mem.Allocator, writer: anytype) !void {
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

fn processFile(file_path: []const u8, quiet: bool, reverse: bool, writer: anytype, stderr_writer: anytype) !void {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        switch (err) {
            error.FileNotFound => {
                try stderr_writer.print("zssl: sha256: {s}: No such file or directory\n", .{file_path});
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
