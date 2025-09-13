const std = @import("std");
const base64 = @import("../base64.zig");
const common = @import("../common.zig");

pub fn handle(allocator: std.mem.Allocator, args: [][:0]u8) !void {
    var decode_mode = false;
    var encode_mode = true; // Default mode
    var input_file: ?[]const u8 = null;
    var output_file: ?[]const u8 = null;

    var parser = common.ArgParser.init(args);

    while (parser.hasNext()) {
        const arg = parser.next().?;
        if (std.mem.eql(u8, arg, "-d")) {
            decode_mode = true;
            encode_mode = false;
        } else if (std.mem.eql(u8, arg, "-e")) {
            encode_mode = true;
            decode_mode = false;
        } else if (std.mem.eql(u8, arg, "-i")) {
            input_file = try parser.expectNext("i");
        } else if (std.mem.eql(u8, arg, "-o")) {
            output_file = try parser.expectNext("o");
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printHelp();
            return;
        } else if (arg[0] == '-') {
            std.debug.print("zssl: base64: invalid option -- '{s}'\n", .{arg});
            return;
        } else {
            std.debug.print("zssl: base64: unexpected argument -- '{s}'\n", .{arg});
            return;
        }
    }

    // Read input
    const input_data = if (input_file) |file_path|
        try common.readFileAlloc(allocator, file_path)
    else
        try common.readStdinAlloc(allocator);
    defer allocator.free(input_data);

    // Process data
    const output_data = if (encode_mode)
        try base64.encodeAlloc(allocator, input_data)
    else
        base64.decodeAlloc(allocator, input_data) catch |err| {
            std.debug.print("zssl: base64: decode error: {s}\n", .{@errorName(err)});
            return;
        };
    defer allocator.free(output_data);

    // Write output
    if (output_file) |file_path| {
        try common.writeFile(file_path, output_data);
    } else {
        const stdout = std.io.getStdOut().writer();
        try stdout.writeAll(output_data);
        if (encode_mode) {
            try stdout.print("\n", .{});
        }
    }
}

fn printHelp() void {
    std.debug.print(
        \\  ╭─ Base64 Encoding/Decoding Tool ─────────────────────────────╮
        \\  │                                                             │
        \\  │  USAGE: zssl base64 [options]                               │
        \\  │                                                             │
        \\  │  DESCRIPTION:                                               │
        \\  │    Encode binary data to Base64 or decode Base64 to binary  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Options ───────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  -d              Decode mode (Base64 → binary)              │
        \\  │  -e              Encode mode (binary → Base64) [default]    │
        \\  │  -i <file>       Read input from specified file             │
        \\  │  -o <file>       Write output to specified file             │
        \\  │  -h, --help      Display this help message                  │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
        \\  ╭─ Examples ──────────────────────────────────────────────────╮
        \\  │                                                             │
        \\  │  echo "Hello" | zssl base64                                 │
        \\  │  zssl base64 -e -i input.txt -o encoded.b64                 │
        \\  │  zssl base64 -d -i encoded.b64 -o decoded.txt               │
        \\  │                                                             │
        \\  ╰─────────────────────────────────────────────────────────────╯
    , .{});
}
