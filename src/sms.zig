//! SMS 验证码模块 — RBAC 权限管理服务的短信验证码发送与校验
//!
//! 功能概述：
//!   - 6 位数字验证码生成与发送
//!   - 频率限制：60 秒间隔、每日 10 次上限
//!   - 验证码 5 分钟有效期
//!   - 验证成功后立即删除，防止重放攻击
//!   - SMS 网关抽象接口，默认使用 Mock 实现
//!
//! 存储设计：
//!   - SmsCode → CF_SMS_CODES，key = 手机号
//!   - SmsRateLimit → CF_CONFIG，key = "sms_rate:{phone}"
//!
//! 安全要点：
//!   - 验证码仅精确匹配，不做模糊匹配
//!   - 验证成功后立即删除记录，防止同一验证码被重复使用
//!   - 频率限制在应用层强制执行，防止短信轰炸

const std = @import("std");

const store_mod = @import("store");
const json_mod = @import("json_mod");

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

/// 验证码有效期（秒）
const CODE_EXPIRY_SECONDS: i64 = 300; // 5 分钟

/// 发送间隔（秒）
const SEND_INTERVAL_SECONDS: i64 = 60; // 60 秒

/// 每日发送上限
const DAILY_LIMIT: u32 = 10;

/// 验证码最小值（6 位数字）
const CODE_MIN: u32 = 100000;

/// 验证码最大值（6 位数字）
const CODE_MAX: u32 = 999999;

/// 每日计数重置周期（秒），24 小时滚动窗口
const DAILY_WINDOW_SECONDS: i64 = 86400;

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

pub const SmsError = error{
    InvalidPhoneFormat,
    RateLimitInterval,
    RateLimitDaily,
    CodeNotFound,
    CodeExpired,
    CodeMismatch,
    StoreError,
    OutOfMemory,
    JsonError,
};

// ---------------------------------------------------------------------------
// SmsCode — 验证码记录
// ---------------------------------------------------------------------------

pub const SmsCode = struct {
    phone: []const u8,
    code: []const u8,
    created_at: i64,
    expires_at: i64,
    sent_at: i64,
};

// ---------------------------------------------------------------------------
// SmsRateLimit — 频率限制记录
// ---------------------------------------------------------------------------

pub const SmsRateLimit = struct {
    phone: []const u8,
    last_sent_at: i64,
    daily_count: u32,
    daily_reset_at: i64,
};

// ---------------------------------------------------------------------------
// SmsGateway — SMS 网关抽象接口
// ---------------------------------------------------------------------------

pub const SmsGateway = struct {
    ptr: *anyopaque,
    sendFn: *const fn (ptr: *anyopaque, phone: []const u8, code: []const u8) anyerror!void,

    pub fn send(self: SmsGateway, phone: []const u8, code: []const u8) anyerror!void {
        return self.sendFn(self.ptr, phone, code);
    }
};

// ---------------------------------------------------------------------------
// MockSmsGateway — 测试用模拟网关
// ---------------------------------------------------------------------------

pub const SentRecord = struct {
    phone: []const u8,
    code: []const u8,
    sent_at: i64,
};

pub const MockSmsGateway = struct {
    allocator: std.mem.Allocator,
    sent_codes: std.ArrayList(SentRecord),

    pub fn init(allocator: std.mem.Allocator) MockSmsGateway {
        return .{
            .allocator = allocator,
            .sent_codes = .empty,
        };
    }

    pub fn deinit(self: *MockSmsGateway) void {
        self.clear();
        self.sent_codes.deinit(self.allocator);
    }

    pub fn gateway(self: *MockSmsGateway) SmsGateway {
        return .{
            .ptr = self,
            .sendFn = mockSend,
        };
    }

    fn mockSend(ptr: *anyopaque, phone: []const u8, code: []const u8) anyerror!void {
        const self: *MockSmsGateway = @ptrCast(@alignCast(ptr));
        const phone_copy = try self.allocator.dupe(u8, phone);
        const code_copy = try self.allocator.dupe(u8, code);
        try self.sent_codes.append(self.allocator, .{
            .phone = phone_copy,
            .code = code_copy,
            .sent_at = blk: {
                var ts: std.c.timespec = undefined;
                _ = std.c.clock_gettime(.REALTIME, &ts);
                break :blk ts.sec;
            },
        });
    }

    /// 返回所有已发送的验证码记录（用于测试断言）
    pub fn getSentCodes(self: MockSmsGateway) []const SentRecord {
        return self.sent_codes.items;
    }

    /// 清空已发送记录
    pub fn clear(self: *MockSmsGateway) void {
        for (self.sent_codes.items) |record| {
            self.allocator.free(record.phone);
            self.allocator.free(record.code);
        }
        self.sent_codes.clearRetainingCapacity();
    }
};

// ---------------------------------------------------------------------------
// SmsEngine — SMS 验证码引擎
// ---------------------------------------------------------------------------

pub const SmsEngine = struct {
    store: *store_mod.Store,
    sms_gateway: SmsGateway,

    pub fn init(store: *store_mod.Store, gateway: SmsGateway) SmsEngine {
        return .{
            .store = store,
            .sms_gateway = gateway,
        };
    }

    /// 发送验证码
    ///
    /// 流程：
    ///   1. 校验手机号格式（纯数字，10-15 位）
    ///   2. 检查频率限制（60 秒间隔、每日 10 次上限）
    ///   3. 生成 6 位随机验证码
    ///   4. 调用 SMS 网关发送
    ///   5. 存储验证码记录（5 分钟有效期）
    ///   6. 更新频率限制计数器
    ///   7. 返回验证码（测试用；生产环境仅通过网关发送）
    pub fn sendCode(self: SmsEngine, allocator: std.mem.Allocator, phone: []const u8) SmsError![]const u8 {
        // 1. 校验手机号格式
        if (!isValidPhone(phone)) return SmsError.InvalidPhoneFormat;

        const now = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        };

        // 2. 检查频率限制
        const rate_limit = try self.loadRateLimit(allocator, phone);
        if (rate_limit) |rl| {
            defer {
                allocator.free(rl.phone);
            }
            // 60 秒间隔检查
            if (now - rl.last_sent_at < SEND_INTERVAL_SECONDS) {
                return SmsError.RateLimitInterval;
            }
            // 每日上限检查（24 小时滚动窗口）
            if (now < rl.daily_reset_at and rl.daily_count >= DAILY_LIMIT) {
                return SmsError.RateLimitDaily;
            }
        }

        // 3. 生成 6 位随机验证码
        var prng = std.Random.DefaultPrng.init(blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.MONOTONIC, &ts);
            break :blk @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
        });
        const code_int = CODE_MIN + (prng.random().int(u32) % (CODE_MAX - CODE_MIN + 1));
        var code_buf: [6]u8 = undefined;
        const code = std.fmt.bufPrint(&code_buf, "{d}", .{code_int}) catch unreachable;
        const code_owned = allocator.dupe(u8, code) catch return SmsError.OutOfMemory;

        // 4. 调用 SMS 网关发送
        self.sms_gateway.send(phone, code_owned) catch {
            allocator.free(code_owned);
            return SmsError.StoreError;
        };

        // 5. 存储验证码记录
        const phone_owned = allocator.dupe(u8, phone) catch {
            allocator.free(code_owned);
            return SmsError.OutOfMemory;
        };

        const sms_code = SmsCode{
            .phone = phone_owned,
            .code = code_owned,
            .created_at = now,
            .expires_at = now + CODE_EXPIRY_SECONDS,
            .sent_at = now,
        };

        const json_str = serializeSmsCode(allocator, sms_code) catch {
            allocator.free(phone_owned);
            allocator.free(code_owned);
            return SmsError.OutOfMemory;
        };
        defer allocator.free(json_str);
        // phone_owned no longer needed after serialization
        allocator.free(phone_owned);

        self.store.put(.sms_codes, phone, json_str) catch {
            allocator.free(code_owned);
            return SmsError.StoreError;
        };

        // 6. 更新频率限制计数器
        const new_daily_count: u32 = blk: {
            if (rate_limit) |rl| {
                if (now >= rl.daily_reset_at) {
                    break :blk 1; // 窗口已重置
                } else {
                    break :blk rl.daily_count + 1;
                }
            }
            break :blk 1;
        };

        const new_daily_reset_at: i64 = blk: {
            if (rate_limit) |rl| {
                if (now >= rl.daily_reset_at) {
                    break :blk now + DAILY_WINDOW_SECONDS;
                } else {
                    break :blk rl.daily_reset_at;
                }
            }
            break :blk now + DAILY_WINDOW_SECONDS;
        };

        const rate_phone_owned = allocator.dupe(u8, phone) catch {
            // 验证码已存储，频率限制更新失败不影响主流程
            return code_owned;
        };

        const new_rate_limit = SmsRateLimit{
            .phone = rate_phone_owned,
            .last_sent_at = now,
            .daily_count = new_daily_count,
            .daily_reset_at = new_daily_reset_at,
        };

        const rate_json = serializeRateLimit(allocator, new_rate_limit) catch {
            allocator.free(rate_phone_owned);
            return code_owned;
        };
        defer allocator.free(rate_json);
        defer allocator.free(rate_phone_owned);

        const rate_key = std.fmt.allocPrint(allocator, "sms_rate:{s}", .{phone}) catch {
            return code_owned;
        };
        defer allocator.free(rate_key);

        self.store.put(.config, rate_key, rate_json) catch {
            return code_owned;
        };

        // 7. 返回验证码
        return code_owned;
    }

    /// 验证验证码
    ///
    /// 流程：
    ///   1. 按手机号查找验证码记录
    ///   2. 检查是否过期
    ///   3. 精确匹配验证码
    ///   4. 验证成功后立即删除，防止重放
    pub fn verifyCode(self: SmsEngine, allocator: std.mem.Allocator, phone: []const u8, input_code: []const u8) SmsError!bool {
        const raw = self.store.get(.sms_codes, phone) catch return SmsError.StoreError;
        if (raw) |data| {
            defer allocator.free(data);
            const sms_code = deserializeSmsCode(allocator, data) catch return SmsError.JsonError;
            defer freeSmsCode(allocator, sms_code);

            // 检查过期
            const now = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        };
            if (now >= sms_code.expires_at) {
                // 过期则删除
                _ = self.store.delete(.sms_codes, phone) catch {};
                return SmsError.CodeExpired;
            }

            // 精确匹配
            if (!std.mem.eql(u8, sms_code.code, input_code)) {
                return SmsError.CodeMismatch;
            }

            // 验证成功，立即删除防止重放
            self.store.delete(.sms_codes, phone) catch return SmsError.StoreError;

            return true;
        }

        return SmsError.CodeNotFound;
    }

    /// 清理过期验证码
    ///
    /// 遍历 CF_SMS_CODES，删除所有 expires_at < 当前时间的记录。
    /// 返回清理的记录数量。
    pub fn cleanExpired(self: SmsEngine, allocator: std.mem.Allocator) SmsError!u32 {
        const now = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        };
        var count: u32 = 0;

        var iter = self.store.iterator(.sms_codes) catch return SmsError.StoreError;
        defer iter.deinit();

        // 收集需要删除的 key（不能在迭代中删除）
        var keys_to_delete = std.ArrayList([]u8).initCapacity(allocator, 16) catch return SmsError.OutOfMemory;
        defer {
            for (keys_to_delete.items) |k| allocator.free(k);
            keys_to_delete.deinit(allocator);
        }

        iter.seekToFirst();
        while (iter.valid()) {
            const key = iter.key() catch break;
            const val = iter.value() catch {
                allocator.free(key);
                break;
            };
            errdefer allocator.free(key);

            const sms_code = deserializeSmsCode(allocator, val) catch {
                allocator.free(key);
                allocator.free(val);
                iter.next();
                continue;
            };
            defer freeSmsCode(allocator, sms_code);
            allocator.free(val);

            if (sms_code.expires_at < now) {
                keys_to_delete.append(allocator, key) catch {
                    allocator.free(key);
                    break;
                };
            } else {
                allocator.free(key);
            }

            iter.next();
        }

        for (keys_to_delete.items) |key| {
            self.store.delete(.sms_codes, key) catch continue;
            count += 1;
        }

        return count;
    }

    // ── 内部辅助方法 ────────────────────────────────────────

    /// 加载频率限制记录
    fn loadRateLimit(self: SmsEngine, allocator: std.mem.Allocator, phone: []const u8) SmsError!?SmsRateLimit {
        const rate_key = std.fmt.allocPrint(allocator, "sms_rate:{s}", .{phone}) catch return SmsError.OutOfMemory;
        defer allocator.free(rate_key);

        const raw = self.store.get(.config, rate_key) catch return SmsError.StoreError;
        if (raw) |data| {
            defer allocator.free(data);
            const rl = deserializeRateLimit(allocator, data) catch return SmsError.JsonError;
            return rl;
        }
        return null;
    }
};

// ---------------------------------------------------------------------------
// 手机号格式校验
// ---------------------------------------------------------------------------

fn isValidPhone(phone: []const u8) bool {
    if (phone.len < 10 or phone.len > 15) return false;
    for (phone) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// JSON 序列化/反序列化 — SmsCode
// ---------------------------------------------------------------------------

fn serializeSmsCode(allocator: std.mem.Allocator, code: SmsCode) ![]const u8 {
    var map: json_mod.JsonObject = .{};
    try map.put(allocator, try allocator.dupe(u8, "phone"), .{ .string = try allocator.dupe(u8, code.phone) });
    try map.put(allocator, try allocator.dupe(u8, "code"), .{ .string = try allocator.dupe(u8, code.code) });
    try map.put(allocator, try allocator.dupe(u8, "created_at"), .{ .integer = code.created_at });
    try map.put(allocator, try allocator.dupe(u8, "expires_at"), .{ .integer = code.expires_at });
    try map.put(allocator, try allocator.dupe(u8, "sent_at"), .{ .integer = code.sent_at });

    const value = json_mod.JsonValue{ .object = map };
    defer value.deinit(allocator);

    return try json_mod.serialize(allocator, value);
}

fn deserializeSmsCode(allocator: std.mem.Allocator, data: []const u8) !SmsCode {
    const value = try json_mod.parse(allocator, data);
    defer value.deinit(allocator);

    if (value != .object) return SmsError.JsonError;

    const phone_val = value.getObjectKey("phone") orelse return SmsError.JsonError;
    const code_val = value.getObjectKey("code") orelse return SmsError.JsonError;
    const created_at_val = value.getObjectKey("created_at") orelse return SmsError.JsonError;
    const expires_at_val = value.getObjectKey("expires_at") orelse return SmsError.JsonError;
    const sent_at_val = value.getObjectKey("sent_at") orelse return SmsError.JsonError;

    return SmsCode{
        .phone = try allocator.dupe(u8, phone_val.asString() orelse return SmsError.JsonError),
        .code = try allocator.dupe(u8, code_val.asString() orelse return SmsError.JsonError),
        .created_at = created_at_val.asInt() orelse return SmsError.JsonError,
        .expires_at = expires_at_val.asInt() orelse return SmsError.JsonError,
        .sent_at = sent_at_val.asInt() orelse return SmsError.JsonError,
    };
}

fn freeSmsCode(allocator: std.mem.Allocator, code: SmsCode) void {
    allocator.free(code.phone);
    allocator.free(code.code);
}

// ---------------------------------------------------------------------------
// JSON 序列化/反序列化 — SmsRateLimit
// ---------------------------------------------------------------------------

fn serializeRateLimit(allocator: std.mem.Allocator, rl: SmsRateLimit) ![]const u8 {
    var map: json_mod.JsonObject = .{};
    try map.put(allocator, try allocator.dupe(u8, "phone"), .{ .string = try allocator.dupe(u8, rl.phone) });
    try map.put(allocator, try allocator.dupe(u8, "last_sent_at"), .{ .integer = rl.last_sent_at });
    try map.put(allocator, try allocator.dupe(u8, "daily_count"), .{ .integer = @as(i64, @intCast(rl.daily_count)) });
    try map.put(allocator, try allocator.dupe(u8, "daily_reset_at"), .{ .integer = rl.daily_reset_at });

    const value = json_mod.JsonValue{ .object = map };
    defer value.deinit(allocator);

    return try json_mod.serialize(allocator, value);
}

fn deserializeRateLimit(allocator: std.mem.Allocator, data: []const u8) !SmsRateLimit {
    const value = try json_mod.parse(allocator, data);
    defer value.deinit(allocator);

    if (value != .object) return SmsError.JsonError;

    const phone_val = value.getObjectKey("phone") orelse return SmsError.JsonError;
    const last_sent_at_val = value.getObjectKey("last_sent_at") orelse return SmsError.JsonError;
    const daily_count_val = value.getObjectKey("daily_count") orelse return SmsError.JsonError;
    const daily_reset_at_val = value.getObjectKey("daily_reset_at") orelse return SmsError.JsonError;

    return SmsRateLimit{
        .phone = try allocator.dupe(u8, phone_val.asString() orelse return SmsError.JsonError),
        .last_sent_at = last_sent_at_val.asInt() orelse return SmsError.JsonError,
        .daily_count = @intCast(daily_count_val.asInt() orelse return SmsError.JsonError),
        .daily_reset_at = daily_reset_at_val.asInt() orelse return SmsError.JsonError,
    };
}

fn freeRateLimit(allocator: std.mem.Allocator, rl: SmsRateLimit) void {
    allocator.free(rl.phone);
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

test "isValidPhone: valid phones" {
    try std.testing.expect(isValidPhone("13800138000"));
    try std.testing.expect(isValidPhone("1234567890"));
    try std.testing.expect(isValidPhone("123456789012345"));
}

test "isValidPhone: too short" {
    try std.testing.expect(!isValidPhone("123456789"));
}

test "isValidPhone: too long" {
    try std.testing.expect(!isValidPhone("1234567890123456"));
}

test "isValidPhone: non-digit characters" {
    try std.testing.expect(!isValidPhone("1380013800a"));
    try std.testing.expect(!isValidPhone("+8613800138000"));
    try std.testing.expect(!isValidPhone("138-00138000"));
}

test "isValidPhone: empty string" {
    try std.testing.expect(!isValidPhone(""));
}

test "SmsCode: serialize and deserialize round-trip" {
    const allocator = std.testing.allocator;

    const original = SmsCode{
        .phone = "13800138000",
        .code = "123456",
        .created_at = 1000000,
        .expires_at = 1000300,
        .sent_at = 1000000,
    };

    const json_str = try serializeSmsCode(allocator, original);
    defer allocator.free(json_str);

    const decoded = try deserializeSmsCode(allocator, json_str);
    defer freeSmsCode(allocator, decoded);

    try std.testing.expectEqualStrings("13800138000", decoded.phone);
    try std.testing.expectEqualStrings("123456", decoded.code);
    try std.testing.expectEqual(@as(i64, 1000000), decoded.created_at);
    try std.testing.expectEqual(@as(i64, 1000300), decoded.expires_at);
    try std.testing.expectEqual(@as(i64, 1000000), decoded.sent_at);
}

test "SmsRateLimit: serialize and deserialize round-trip" {
    const allocator = std.testing.allocator;

    const original = SmsRateLimit{
        .phone = "13800138000",
        .last_sent_at = 1000000,
        .daily_count = 5,
        .daily_reset_at = 1008640,
    };

    const json_str = try serializeRateLimit(allocator, original);
    defer allocator.free(json_str);

    const decoded = try deserializeRateLimit(allocator, json_str);
    defer freeRateLimit(allocator, decoded);

    try std.testing.expectEqualStrings("13800138000", decoded.phone);
    try std.testing.expectEqual(@as(i64, 1000000), decoded.last_sent_at);
    try std.testing.expectEqual(@as(u32, 5), decoded.daily_count);
    try std.testing.expectEqual(@as(i64, 1008640), decoded.daily_reset_at);
}

test "MockSmsGateway: send and getSentCodes" {
    const allocator = std.testing.allocator;
    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    const gw = mock.gateway();
    try gw.send("13800138000", "123456");

    const codes = mock.getSentCodes();
    try std.testing.expectEqual(@as(usize, 1), codes.len);
    try std.testing.expectEqualStrings("13800138000", codes[0].phone);
    try std.testing.expectEqualStrings("123456", codes[0].code);

    try gw.send("13900139000", "654321");
    try std.testing.expectEqual(@as(usize, 2), mock.getSentCodes().len);
}

test "MockSmsGateway: clear" {
    const allocator = std.testing.allocator;
    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    const gw = mock.gateway();
    try gw.send("13800138000", "123456");
    try std.testing.expectEqual(@as(usize, 1), mock.getSentCodes().len);

    mock.clear();
    try std.testing.expectEqual(@as(usize, 0), mock.getSentCodes().len);
}

test "SmsEngine: sendCode stores and returns code" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);

    // 验证码应为 6 位数字
    try std.testing.expectEqual(@as(usize, 6), code.len);
    for (code) |ch| {
        try std.testing.expect(ch >= '0' and ch <= '9');
    }

    // Mock 网关应收到发送记录
    const sent = mock.getSentCodes();
    try std.testing.expectEqual(@as(usize, 1), sent.len);
    try std.testing.expectEqualStrings("13800138000", sent[0].phone);
    try std.testing.expectEqualStrings(code, sent[0].code);

    // 验证码应存储在 CF_SMS_CODES 中
    const stored = try tmp.store.get(.sms_codes, "13800138000");
    try std.testing.expect(stored != null);
    if (stored) |data| {
        allocator.free(data);
    }
}

test "SmsEngine: sendCode rejects invalid phone" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 过短
    const result1 = engine.sendCode(allocator, "123456789");
    try std.testing.expectError(SmsError.InvalidPhoneFormat, result1);

    // 过长
    const result2 = engine.sendCode(allocator, "1234567890123456");
    try std.testing.expectError(SmsError.InvalidPhoneFormat, result2);

    // 含非数字字符
    const result3 = engine.sendCode(allocator, "1380013800a");
    try std.testing.expectError(SmsError.InvalidPhoneFormat, result3);

    // 空
    const result4 = engine.sendCode(allocator, "");
    try std.testing.expectError(SmsError.InvalidPhoneFormat, result4);
}

test "SmsEngine: verifyCode succeeds with correct code" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);

    const result = try engine.verifyCode(allocator, "13800138000", code);
    try std.testing.expect(result);
}

test "SmsEngine: verifyCode fails with wrong code" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);

    const result = engine.verifyCode(allocator, "13800138000", "000000");
    try std.testing.expectError(SmsError.CodeMismatch, result);
}

test "SmsEngine: verifyCode fails for non-existent phone" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const result = engine.verifyCode(allocator, "13800138000", "123456");
    try std.testing.expectError(SmsError.CodeNotFound, result);
}

test "SmsEngine: verifyCode deletes code after successful verification" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);

    // 第一次验证成功
    const result1 = try engine.verifyCode(allocator, "13800138000", code);
    try std.testing.expect(result1);

    // 第二次验证同一验证码应失败（已删除）
    const result2 = engine.verifyCode(allocator, "13800138000", code);
    try std.testing.expectError(SmsError.CodeNotFound, result2);
}

test "SmsEngine: sendCode rate limit - 60s interval" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 第一次发送成功
    const code1 = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code1);

    // 立即再次发送应被限流
    const result = engine.sendCode(allocator, "13800138000");
    try std.testing.expectError(SmsError.RateLimitInterval, result);
}

test "SmsEngine: sendCode rate limit - daily cap" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 手动设置频率限制记录，模拟已发送 10 次
    const rate_key = "sms_rate:13800138000";
    const now = blk: {
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(.REALTIME, &ts);
        break :blk ts.sec;
    };
    const rl = SmsRateLimit{
        .phone = "13800138000",
        .last_sent_at = now - 120, // 超过 60 秒间隔
        .daily_count = 10,
        .daily_reset_at = now + 3600, // 窗口未过期
    };
    const rl_json = try serializeRateLimit(allocator, rl);
    defer allocator.free(rl_json);

    try tmp.store.put(.config, rate_key, rl_json);

    // 发送应被每日上限拒绝
    const result = engine.sendCode(allocator, "13800138000");
    try std.testing.expectError(SmsError.RateLimitDaily, result);
}

test "SmsEngine: sendCode resets daily count after window expires" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 手动设置频率限制记录，窗口已过期
    const rate_key = "sms_rate:13800138000";
    const now = blk: {
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(.REALTIME, &ts);
        break :blk ts.sec;
    };
    const rl = SmsRateLimit{
        .phone = "13800138000",
        .last_sent_at = now - 120, // 超过 60 秒间隔
        .daily_count = 10,
        .daily_reset_at = now - 1, // 窗口已过期
    };
    const rl_json = try serializeRateLimit(allocator, rl);
    defer allocator.free(rl_json);

    try tmp.store.put(.config, rate_key, rl_json);

    // 窗口过期后应能重新发送
    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);
}

test "SmsEngine: cleanExpired removes expired codes" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 手动插入一个已过期的验证码
    const now = blk: {
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(.REALTIME, &ts);
        break :blk ts.sec;
    };
    const expired_code = SmsCode{
        .phone = "13800138000",
        .code = "111111",
        .created_at = now - 600,
        .expires_at = now - 300, // 已过期
        .sent_at = now - 600,
    };
    const expired_json = try serializeSmsCode(allocator, expired_code);
    defer allocator.free(expired_json);

    try tmp.store.put(.sms_codes, "13800138000", expired_json);

    // 插入一个未过期的验证码
    const valid_code = SmsCode{
        .phone = "13900139000",
        .code = "222222",
        .created_at = now,
        .expires_at = now + 300,
        .sent_at = now,
    };
    const valid_json = try serializeSmsCode(allocator, valid_code);
    defer allocator.free(valid_json);

    try tmp.store.put(.sms_codes, "13900139000", valid_json);

    // 清理过期
    const cleaned = try engine.cleanExpired(allocator);
    try std.testing.expectEqual(@as(u32, 1), cleaned);

    // 已过期的应被删除
    const expired_result = try tmp.store.get(.sms_codes, "13800138000");
    try std.testing.expect(expired_result == null);

    // 未过期的应保留
    const valid_result = try tmp.store.get(.sms_codes, "13900139000");
    try std.testing.expect(valid_result != null);
    if (valid_result) |data| allocator.free(data);
}

test "SmsEngine: cleanExpired returns 0 when no expired codes" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 发送一个有效验证码
    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);

    // 清理应返回 0
    const cleaned = try engine.cleanExpired(allocator);
    try std.testing.expectEqual(@as(u32, 0), cleaned);
}

test "SmsEngine: cleanExpired on empty store" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const cleaned = try engine.cleanExpired(allocator);
    try std.testing.expectEqual(@as(u32, 0), cleaned);
}

test "SmsEngine: sendCode updates rate limit in store" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);

    // 检查频率限制记录是否存储
    const rate_key = "sms_rate:13800138000";
    const stored = try tmp.store.get(.config, rate_key);
    try std.testing.expect(stored != null);
    if (stored) |data| {
        const rl = try deserializeRateLimit(allocator, data);
        defer freeRateLimit(allocator, rl);
        defer allocator.free(data);

        try std.testing.expectEqualStrings("13800138000", rl.phone);
        try std.testing.expectEqual(@as(u32, 1), rl.daily_count);
    }
}

test "SmsEngine: multiple sends increment daily count" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 第一次发送
    const code1 = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code1);

    // 手动修改频率限制，使间隔已过但窗口未过
    const rate_key = "sms_rate:13800138000";
    const now = blk: {
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(.REALTIME, &ts);
        break :blk ts.sec;
    };
    const rl = SmsRateLimit{
        .phone = "13800138000",
        .last_sent_at = now - 120,
        .daily_count = 1,
        .daily_reset_at = now + 82800,
    };
    const rl_json = try serializeRateLimit(allocator, rl);
    defer allocator.free(rl_json);

    try tmp.store.put(.config, rate_key, rl_json);

    // 第二次发送
    const code2 = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code2);

    // 检查 daily_count 是否递增
    const stored = try tmp.store.get(.config, rate_key);
    try std.testing.expect(stored != null);
    if (stored) |data| {
        const rl2 = try deserializeRateLimit(allocator, data);
        defer freeRateLimit(allocator, rl2);
        defer allocator.free(data);

        try std.testing.expectEqual(@as(u32, 2), rl2.daily_count);
    }
}

test "SmsEngine: different phones have independent rate limits" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    const code1 = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code1);

    // 不同手机号不受第一个号码的限流影响
    const code2 = try engine.sendCode(allocator, "13900139000");
    defer allocator.free(code2);

    try std.testing.expect(code1.len == 6);
    try std.testing.expect(code2.len == 6);
}

test "SmsEngine: full send-verify lifecycle" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var mock = MockSmsGateway.init(allocator);
    defer mock.deinit();

    var engine = SmsEngine.init(&tmp.store, mock.gateway());

    // 发送
    const code = try engine.sendCode(allocator, "13800138000");
    defer allocator.free(code);

    // 验证码存在于存储中
    const stored = try tmp.store.get(.sms_codes, "13800138000");
    try std.testing.expect(stored != null);
    if (stored) |data| allocator.free(data);

    // 验证成功
    const result = try engine.verifyCode(allocator, "13800138000", code);
    try std.testing.expect(result);

    // 验证后记录已删除
    const after = try tmp.store.get(.sms_codes, "13800138000");
    try std.testing.expect(after == null);
}
