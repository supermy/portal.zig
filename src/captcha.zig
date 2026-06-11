//! 验证码引擎模块 — 占位实现
//!
//! 提供最小可用接口，实际验证码逻辑由 server.zig 中的 CaptchaEngine 实现。

const std = @import("std");

const store_mod = @import("store");

pub const CaptchaEngine = struct {
    store: *store_mod.Store,

    pub fn init(store: *store_mod.Store) CaptchaEngine {
        return .{ .store = store };
    }

    pub fn deinit(self: *CaptchaEngine) void {
        _ = self;
    }

    /// 生成验证码，返回 captcha_id 和 base64 图片占位
    pub fn generate(self: CaptchaEngine, allocator: std.mem.Allocator) !struct { id: []const u8, image: []const u8 } {
        _ = self;
        // 生成随机 captcha_id
        var id_bytes: [16]u8 = undefined;
        var prng = std.Random.DefaultPrng.init(blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.MONOTONIC, &ts);
            break :blk @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
        });
        prng.fill(&id_bytes);
        const id = try std.fmt.allocPrint(allocator, "{s}", .{std.fmt.bytesToHex(id_bytes, .lower)});

        // 占位图片（1x1 透明 PNG base64）
        const image = try allocator.dupe(u8, "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");

        return .{ .id = id, .image = image };
    }

    /// 验证验证码
    pub fn verify(self: CaptchaEngine, allocator: std.mem.Allocator, captcha_id: []const u8, code: []const u8) !bool {
        _ = self;
        _ = allocator;
        _ = captcha_id;
        _ = code;
        // 占位实现：始终返回 true
        return true;
    }
};
