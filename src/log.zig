const ANSI = struct {
    pub const reset = "\x1b[0m";
    pub const red = "\x1b[31m";
    pub const green = "\x1b[32m";
    pub const yellow = "\x1b[33m";
    pub const blue = "\x1b[34m";
    pub const cyan = "\x1b[36m";
};

const LogLevel = enum {
    info,
    err,
};

pub const Logger = struct {
    debug: bool,
    writer: std.fs.File.Writer,

    const Self = @This();

    pub fn init(debug: bool, writer: std.fs.File.Writer) Self {
        return Self{
            .debug = debug,
            .writer = writer,
        };
    }

    pub fn log(self: *const Self, comptime fmt: []const u8, args: anytype) void {
        self.printWithLevel(.info, fmt, args);
    }

    pub fn logError(self: *const Self, comptime fmt: []const u8, args: anytype) void {
        self.printWithLevel(.err, fmt, args);
    }

    fn printWithLevel(self: *const Self, level: LogLevel, comptime fmt: []const u8, args: anytype) void {
        if (!self.debug) return;

        const color = switch (level) {
            .info => ANSI.cyan,
            .err => ANSI.red,
        };

        const prefix = switch (level) {
            .info => "LOG",
            .err => "ERROR",
        };

        var timestamp_buf: [32]u8 = undefined;
        const timestamp = getTimestamp(&timestamp_buf);
        self.writer.print("{s}[{s}][{s}]{s} " ++ fmt ++ "\n", .{ color, timestamp, prefix, ANSI.reset } ++ args) catch {};
    }
};

fn getTimestamp(buf: []u8) []const u8 {
    const timestamp = std.time.timestamp();
    const epoch_seconds = @as(u64, @intCast(timestamp));
    const days_since_epoch = epoch_seconds / 86400;
    const seconds_today = epoch_seconds % 86400;

    // Calculate date (simplified, assumes Unix epoch)
    const days_since_1970 = days_since_epoch;
    // Simple approximation for year/month/day
    const years_since_1970 = days_since_1970 / 365;
    const year = 1970 + years_since_1970;
    const day_of_year = days_since_1970 % 365;
    const month = (day_of_year / 30) + 1;
    const day = (day_of_year % 30) + 1;

    // Calculate time
    const hours = seconds_today / 3600;
    const minutes = (seconds_today % 3600) / 60;
    const seconds = seconds_today % 60;

    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{ year, month, day, hours, minutes, seconds }) catch "INVALID_TIME";
}

const std = @import("std");
