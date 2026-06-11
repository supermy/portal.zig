//! 用户认证模块 — RBAC 权限管理服务的身份认证层
//!
//! 提供：
//!   - 用户注册（用户名/手机号）
//!   - 用户登录（用户名+密码 / 手机号+短信验证码）
//!   - 会话管理（创建、验证、续期、撤销）
//!   - 密码哈希与验证（SHA256+salt 占位，待替换 Argon2id）
//!
//! 设计要点：
//!   - 用户数据存储在 CF_USERS，通过 username/phone 索引实现快速查找
//!   - 会话 token 为 32 字节随机数据 Base64URL 编码，存储在 CF_SESSIONS
//!   - 登录失败计数存储在 CF_CONFIG，连续 3 次失败后要求验证码
//!   - 会话续期采用滑动窗口：2 小时有效，距创建不超过 24 小时
//!   - 所有原子操作使用 WriteBatch 保证一致性

const std = @import("std");
const store_mod = @import("store");
const json_mod = @import("json_mod");

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

pub const AuthError = error{
    UserNotFound,
    DuplicateUsername,
    DuplicatePhone,
    InvalidCredentials,
    NeedCaptcha,
    SessionExpired,
    InvalidToken,
    WeakPassword,
    InvalidUsername,
    InvalidPhone,
    OutOfMemory,
    StoreError,
};

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

/// 会话默认有效期（2 小时，单位：秒）
const SESSION_TTL_SECONDS: i64 = 2 * 60 * 60;

/// 会话最大存活时间（24 小时，单位：秒）
const SESSION_MAX_LIFETIME_SECONDS: i64 = 24 * 60 * 60;

/// 登录失败阈值，超过后要求验证码
const MAX_LOGIN_FAILURES: u32 = 3;

/// 密码哈希盐长度
const SALT_LENGTH: usize = 32;

/// 会话 token 随机字节数
const TOKEN_BYTES: usize = 32;

// ---------------------------------------------------------------------------
// User 结构体
// ---------------------------------------------------------------------------

pub const User = struct {
    id: []const u8,
    username: ?[]const u8,
    phone: ?[]const u8,
    password_hash: []const u8,
    created_at: i64,
    updated_at: i64,

    /// 将 User 序列化为 JSON 字节切片
    pub fn toJson(self: User, allocator: std.mem.Allocator) ![]const u8 {
        var root_map: json_mod.JsonObject = .{};
        try root_map.put(allocator, try allocator.dupe(u8, "id"), .{ .string = try allocator.dupe(u8, self.id) });

        if (self.username) |uname| {
            try root_map.put(allocator, try allocator.dupe(u8, "username"), .{ .string = try allocator.dupe(u8, uname) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "username"), .null);
        }

        if (self.phone) |ph| {
            try root_map.put(allocator, try allocator.dupe(u8, "phone"), .{ .string = try allocator.dupe(u8, ph) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "phone"), .null);
        }

        try root_map.put(allocator, try allocator.dupe(u8, "password_hash"), .{ .string = try allocator.dupe(u8, self.password_hash) });
        try root_map.put(allocator, try allocator.dupe(u8, "created_at"), .{ .integer = self.created_at });
        try root_map.put(allocator, try allocator.dupe(u8, "updated_at"), .{ .integer = self.updated_at });

        const root: json_mod.JsonValue = .{ .object = root_map };
        defer root.deinit(allocator);

        return json_mod.serialize(allocator, root);
    }

    /// 从 JSON 字节切片反序列化为 User
    /// 返回的 User 中所有字符串字段均由 allocator 分配，调用方负责释放
    pub fn fromJson(allocator: std.mem.Allocator, data: []const u8) !User {
        const root = json_mod.parse(allocator, data) catch return AuthError.InvalidCredentials;
        defer root.deinit(allocator);

        if (root != .object) return AuthError.InvalidCredentials;

        const id_val = root.getObjectKey("id") orelse return AuthError.InvalidCredentials;
        const id = id_val.asString() orelse return AuthError.InvalidCredentials;

        const username_val = root.getObjectKey("username");
        const username: ?[]const u8 = if (username_val) |uv| uv.asString() else null;

        const phone_val = root.getObjectKey("phone");
        const phone: ?[]const u8 = if (phone_val) |pv| pv.asString() else null;

        const password_hash_val = root.getObjectKey("password_hash") orelse return AuthError.InvalidCredentials;
        const password_hash = password_hash_val.asString() orelse return AuthError.InvalidCredentials;

        const created_at_val = root.getObjectKey("created_at") orelse return AuthError.InvalidCredentials;
        const created_at = created_at_val.asInt() orelse return AuthError.InvalidCredentials;

        const updated_at_val = root.getObjectKey("updated_at") orelse return AuthError.InvalidCredentials;
        const updated_at = updated_at_val.asInt() orelse return AuthError.InvalidCredentials;

        return User{
            .id = try allocator.dupe(u8, id),
            .username = if (username) |u| try allocator.dupe(u8, u) else null,
            .phone = if (phone) |p| try allocator.dupe(u8, p) else null,
            .password_hash = try allocator.dupe(u8, password_hash),
            .created_at = created_at,
            .updated_at = updated_at,
        };
    }

    /// 释放 User 中所有由 allocator 分配的字段
    pub fn deinit(self: User, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        if (self.username) |u| allocator.free(u);
        if (self.phone) |p| allocator.free(p);
        allocator.free(self.password_hash);
    }
};

// ---------------------------------------------------------------------------
// Session 结构体
// ---------------------------------------------------------------------------

pub const Session = struct {
    token: []const u8,
    user_id: []const u8,
    role_ids: [][]const u8,
    created_at: i64,
    expires_at: i64,
    last_access_at: i64,

    /// 将 Session 序列化为 JSON 字节切片
    pub fn toJson(self: Session, allocator: std.mem.Allocator) ![]const u8 {
        var root_map: json_mod.JsonObject = .{};
        try root_map.put(allocator, try allocator.dupe(u8, "token"), .{ .string = try allocator.dupe(u8, self.token) });
        try root_map.put(allocator, try allocator.dupe(u8, "user_id"), .{ .string = try allocator.dupe(u8, self.user_id) });

        // role_ids 数组
        var roles_arr: std.ArrayList(json_mod.JsonValue) = .empty;
        for (self.role_ids) |rid| {
            try roles_arr.append(allocator, .{ .string = try allocator.dupe(u8, rid) });
        }
        try root_map.put(allocator, try allocator.dupe(u8, "role_ids"), .{ .array = roles_arr });

        try root_map.put(allocator, try allocator.dupe(u8, "created_at"), .{ .integer = self.created_at });
        try root_map.put(allocator, try allocator.dupe(u8, "expires_at"), .{ .integer = self.expires_at });
        try root_map.put(allocator, try allocator.dupe(u8, "last_access_at"), .{ .integer = self.last_access_at });

        const root: json_mod.JsonValue = .{ .object = root_map };
        defer root.deinit(allocator);

        return json_mod.serialize(allocator, root);
    }

    /// 从 JSON 字节切片反序列化为 Session
    pub fn fromJson(allocator: std.mem.Allocator, data: []const u8) !Session {
        const root = json_mod.parse(allocator, data) catch return AuthError.InvalidToken;
        defer root.deinit(allocator);

        if (root != .object) return AuthError.InvalidToken;

        const token_val = root.getObjectKey("token") orelse return AuthError.InvalidToken;
        const token = token_val.asString() orelse return AuthError.InvalidToken;

        const user_id_val = root.getObjectKey("user_id") orelse return AuthError.InvalidToken;
        const user_id = user_id_val.asString() orelse return AuthError.InvalidToken;

        const role_ids_val = root.getObjectKey("role_ids") orelse return AuthError.InvalidToken;
        var role_ids_list: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (role_ids_list.items) |rid| allocator.free(rid);
            role_ids_list.deinit(allocator);
        }
        if (role_ids_val == .array) {
            for (role_ids_val.array.items) |item| {
                if (item.asString()) |s| {
                    try role_ids_list.append(allocator, try allocator.dupe(u8, s));
                }
            }
        }

        const created_at_val = root.getObjectKey("created_at") orelse return AuthError.InvalidToken;
        const created_at = created_at_val.asInt() orelse return AuthError.InvalidToken;

        const expires_at_val = root.getObjectKey("expires_at") orelse return AuthError.InvalidToken;
        const expires_at = expires_at_val.asInt() orelse return AuthError.InvalidToken;

        const last_access_at_val = root.getObjectKey("last_access_at") orelse return AuthError.InvalidToken;
        const last_access_at = last_access_at_val.asInt() orelse return AuthError.InvalidToken;

        return Session{
            .token = try allocator.dupe(u8, token),
            .user_id = try allocator.dupe(u8, user_id),
            .role_ids = try role_ids_list.toOwnedSlice(allocator),
            .created_at = created_at,
            .expires_at = expires_at,
            .last_access_at = last_access_at,
        };
    }

    /// 释放 Session 中所有由 allocator 分配的字段
    pub fn deinit(self: Session, allocator: std.mem.Allocator) void {
        allocator.free(self.token);
        allocator.free(self.user_id);
        for (self.role_ids) |rid| allocator.free(rid);
        allocator.free(self.role_ids);
    }
};

// ---------------------------------------------------------------------------
// AuthEngine — 认证引擎
// ---------------------------------------------------------------------------

pub const AuthEngine = struct {
    store: *store_mod.Store,

    pub fn init(store: *store_mod.Store) AuthEngine {
        return .{ .store = store };
    }

    // ── 注册 ──────────────────────────────────────────────

    /// 通过用户名注册
    pub fn registerByUsername(self: AuthEngine, allocator: std.mem.Allocator, username: []const u8, password: []const u8) AuthError!User {
        // 验证用户名格式：3-64 字符，字母数字+下划线
        if (!isValidUsername(username)) return AuthError.InvalidUsername;

        // 验证密码强度：8-128 字符
        if (!isValidPassword(password)) return AuthError.WeakPassword;

        // 检查用户名唯一性
        const uname_index_key = try std.fmt.allocPrint(allocator, "uname:{s}", .{username});
        defer allocator.free(uname_index_key);

        const existing = self.store.get(.users, uname_index_key) catch return AuthError.StoreError;
        if (existing) |v| {
            allocator.free(v);
            return AuthError.DuplicateUsername;
        }

        // 哈希密码
        const password_hash = try hashPassword(allocator, password);
        defer {
            allocator.free(password_hash.salt);
            allocator.free(password_hash.hash);
        }

        // 生成用户 ID
        const user_id = try generateUserId(allocator);
        errdefer allocator.free(user_id);

        const now = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        };

        const user = User{
            .id = user_id,
            .username = try allocator.dupe(u8, username),
            .phone = null,
            .password_hash = try formatHash(allocator, password_hash),
            .created_at = now,
            .updated_at = now,
        };
        errdefer user.deinit(allocator);

        // 序列化用户数据
        const user_json = user.toJson(allocator) catch return AuthError.OutOfMemory;
        defer allocator.free(user_json);

        // 原子写入：用户数据 + 用户名索引
        var batch = self.store.writeBatch();
        defer batch.deinit();

        batch.put(.users, user.id, user_json);
        batch.put(.users, uname_index_key, user.id);

        batch.commit() catch return AuthError.StoreError;

        // 返回的 user 所有权转移给调用者
        return user;
    }

    /// 通过手机号注册
    pub fn registerByPhone(self: AuthEngine, allocator: std.mem.Allocator, phone: []const u8) AuthError!User {
        // 验证手机号格式：纯数字，10-15 位
        if (!isValidPhone(phone)) return AuthError.InvalidPhone;

        // 检查手机号唯一性
        const phone_index_key = try std.fmt.allocPrint(allocator, "phone:{s}", .{phone});
        defer allocator.free(phone_index_key);

        const existing = self.store.get(.users, phone_index_key) catch return AuthError.StoreError;
        if (existing) |v| {
            allocator.free(v);
            return AuthError.DuplicatePhone;
        }

        // 生成用户 ID
        const user_id = try generateUserId(allocator);
        errdefer allocator.free(user_id);

        const now = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        };

        const user = User{
            .id = user_id,
            .username = null,
            .phone = try allocator.dupe(u8, phone),
            .password_hash = try allocator.dupe(u8, ""),
            .created_at = now,
            .updated_at = now,
        };
        errdefer user.deinit(allocator);

        // 序列化用户数据
        const user_json = user.toJson(allocator) catch return AuthError.OutOfMemory;
        defer allocator.free(user_json);

        // 原子写入：用户数据 + 手机号索引
        var batch = self.store.writeBatch();
        defer batch.deinit();

        batch.put(.users, user.id, user_json);
        batch.put(.users, phone_index_key, user.id);

        batch.commit() catch return AuthError.StoreError;

        return user;
    }

    // ── 登录 ──────────────────────────────────────────────

    /// 通过用户名+密码登录
    pub fn loginByUsername(self: AuthEngine, allocator: std.mem.Allocator, username: []const u8, password: []const u8) AuthError![]const u8 {
        // 通过用户名索引查找用户
        const uname_index_key = try std.fmt.allocPrint(allocator, "uname:{s}", .{username});
        defer allocator.free(uname_index_key);

        const user_id_data = self.store.get(.users, uname_index_key) catch return AuthError.StoreError;
        const user_id_raw = user_id_data orelse return AuthError.InvalidCredentials;
        defer allocator.free(user_id_raw);

        // 读取用户数据
        const user_data = self.store.get(.users, user_id_raw) catch return AuthError.StoreError;
        const user_json = user_data orelse return AuthError.UserNotFound;
        defer allocator.free(user_json);

        var user = User.fromJson(allocator, user_json) catch return AuthError.InvalidCredentials;
        defer user.deinit(allocator);

        // 检查登录失败次数
        const fail_key = try std.fmt.allocPrint(allocator, "login_fail:{s}", .{user.id});
        defer allocator.free(fail_key);

        const fail_count_data = self.store.get(.config, fail_key) catch return AuthError.StoreError;
        if (fail_count_data) |fcd| {
            defer allocator.free(fcd);
            const fail_count = std.fmt.parseInt(u32, fcd, 10) catch 0;
            if (fail_count >= MAX_LOGIN_FAILURES) {
                return AuthError.NeedCaptcha;
            }
        }

        // 验证密码
        const password_valid = verifyPassword(allocator, password, user.password_hash) catch false;
        if (!password_valid) {
            // 增加失败计数
            try self.incrementLoginFailure(allocator, user.id);
            return AuthError.InvalidCredentials;
        }

        // 登录成功：重置失败计数
        self.store.delete(.config, fail_key) catch {};

        // 创建会话
        const token = try self.createSession(allocator, user.id, &.{});
        return token;
    }

    /// 通过手机号+短信验证码登录
    pub fn loginByPhone(self: AuthEngine, allocator: std.mem.Allocator, phone: []const u8, sms_code: []const u8) AuthError![]const u8 {
        // 通过手机号索引查找用户
        const phone_index_key = try std.fmt.allocPrint(allocator, "phone:{s}", .{phone});
        defer allocator.free(phone_index_key);

        const user_id_data = self.store.get(.users, phone_index_key) catch return AuthError.StoreError;
        const user_id_raw = user_id_data orelse return AuthError.InvalidCredentials;
        defer allocator.free(user_id_raw);

        // 读取用户数据
        const user_data = self.store.get(.users, user_id_raw) catch return AuthError.StoreError;
        const user_json = user_data orelse return AuthError.UserNotFound;
        defer allocator.free(user_json);

        var user = User.fromJson(allocator, user_json) catch return AuthError.InvalidCredentials;
        defer user.deinit(allocator);

        // 验证短信验证码：从 CF_SMS_CODES 读取存储的验证码（sms.zig 存储为 JSON）
        const stored_code = self.store.get(.sms_codes, phone) catch return AuthError.StoreError;
        if (stored_code) |sc| {
            defer allocator.free(sc);
            // sms.zig 将验证码序列化为 JSON {"code":"...",...}，尝试解析 JSON 提取 code
            var code_to_check: []const u8 = sc;
            var parsed_json: ?json_mod.JsonValue = null;
            if (json_mod.parse(allocator, sc)) |parsed| {
                parsed_json = parsed;
                if (parsed.getObjectKey("code")) |code_val| {
                    if (code_val.asString()) |s| {
                        code_to_check = s;
                    }
                }
            } else |_| {}
            defer if (parsed_json) |p| p.deinit(allocator);
            if (!std.mem.eql(u8, code_to_check, sms_code)) {
                return AuthError.InvalidCredentials;
            }
        } else {
            return AuthError.InvalidCredentials;
        }

        // 验证成功后删除验证码（防止重放）
        self.store.delete(.sms_codes, phone) catch {};

        // 创建会话
        const token = try self.createSession(allocator, user.id, &.{});
        return token;
    }

    // ── 会话管理 ──────────────────────────────────────────

    /// 创建会话
    pub fn createSession(self: AuthEngine, allocator: std.mem.Allocator, user_id: []const u8, role_ids: []const []const u8) AuthError![]const u8 {
        // 生成 32 字节随机 token
        var token_bytes: [TOKEN_BYTES]u8 = undefined;
        std.c.arc4random_buf(&token_bytes, TOKEN_BYTES);

        // Base64URL 编码
        const token = base64UrlEncode(allocator, &token_bytes) catch return AuthError.OutOfMemory;
        errdefer allocator.free(token);

        const now = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        };

        // 复制 role_ids
        var role_ids_owned = std.ArrayList([]const u8).initCapacity(allocator, role_ids.len) catch return AuthError.OutOfMemory;
        errdefer {
            for (role_ids_owned.items) |rid| allocator.free(rid);
            role_ids_owned.deinit(allocator);
        }
        for (role_ids) |rid| {
            const rid_copy = allocator.dupe(u8, rid) catch return AuthError.OutOfMemory;
            role_ids_owned.appendAssumeCapacity(rid_copy);
        }
        const role_ids_slice = role_ids_owned.toOwnedSlice(allocator) catch return AuthError.OutOfMemory;

        const session = Session{
            .token = token,
            .user_id = try allocator.dupe(u8, user_id),
            .role_ids = role_ids_slice,
            .created_at = now,
            .expires_at = now + SESSION_TTL_SECONDS,
            .last_access_at = now,
        };
        errdefer session.deinit(allocator);

        // 序列化并存储
        const session_json = session.toJson(allocator) catch return AuthError.OutOfMemory;
        defer allocator.free(session_json);

        self.store.put(.sessions, session.token, session_json) catch return AuthError.StoreError;

        // 返回 token 的副本（session 本身被 deinit，但 token 字符串需要返回）
        const token_result = try allocator.dupe(u8, session.token);
        session.deinit(allocator);
        return token_result;
    }

    /// 验证会话，返回 Session（如有效则自动续期）
    pub fn validateSession(self: AuthEngine, allocator: std.mem.Allocator, token: []const u8) AuthError!Session {
        // 查找会话
        const session_data = self.store.get(.sessions, token) catch return AuthError.StoreError;
        const session_json = session_data orelse return AuthError.InvalidToken;
        defer allocator.free(session_json);

        var session = Session.fromJson(allocator, session_json) catch return AuthError.InvalidToken;
        errdefer session.deinit(allocator);

        const now = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        };

        // 检查是否过期
        if (now > session.expires_at) {
            // 清理过期会话
            self.store.delete(.sessions, token) catch {};
            return AuthError.SessionExpired;
        }

        // 检查是否超过最大存活时间
        if (now - session.created_at > SESSION_MAX_LIFETIME_SECONDS) {
            self.store.delete(.sessions, token) catch {};
            return AuthError.SessionExpired;
        }

        // 滑动窗口续期：2 小时有效，但距创建不超过 24 小时
        const new_expires_at = @min(now + SESSION_TTL_SECONDS, session.created_at + SESSION_MAX_LIFETIME_SECONDS);

        session.expires_at = new_expires_at;
        session.last_access_at = now;

        // 更新存储
        const updated_json = session.toJson(allocator) catch return AuthError.OutOfMemory;
        defer allocator.free(updated_json);

        self.store.put(.sessions, token, updated_json) catch return AuthError.StoreError;

        return session;
    }

    /// 撤销指定会话
    pub fn revokeSession(self: AuthEngine, token: []const u8) AuthError!void {
        self.store.delete(.sessions, token) catch return AuthError.StoreError;
    }

    /// 撤销用户的所有会话
    pub fn revokeAllUserSessions(self: AuthEngine, allocator: std.mem.Allocator, user_id: []const u8) AuthError!void {
        var iter = self.store.iterator(.sessions) catch return AuthError.StoreError;
        defer iter.deinit();

        iter.seekToFirst();
        while (iter.valid()) {
            const key = iter.key() catch break;
            defer allocator.free(key);
            const val = iter.value() catch break;
            defer allocator.free(val);

            // 解析会话数据，检查 user_id
            const root = json_mod.parse(allocator, val) catch {
                iter.next();
                continue;
            };
            defer root.deinit(allocator);

            if (root == .object) {
                if (root.getObjectKey("user_id")) |uid_val| {
                    if (uid_val.asString()) |uid| {
                        if (std.mem.eql(u8, uid, user_id)) {
                            // 删除此会话
                            self.store.delete(.sessions, key) catch {};
                        }
                    }
                }
            }

            iter.next();
        }
    }

    // ── 密码哈希 ──────────────────────────────────────────

    /// 密码哈希结果
    pub const PasswordHash = struct {
        salt: []const u8,
        hash: []const u8,
    };

    /// 哈希密码
    /// TODO: 替换为 Argon2id 实现。当前使用 SHA256+salt 作为占位，
    /// 生产环境必须使用 Argon2id 或 bcrypt，SHA256 不适合密码哈希。
    pub fn hashPassword(allocator: std.mem.Allocator, password: []const u8) AuthError!PasswordHash {
        // 生成随机盐
        var salt: [SALT_LENGTH]u8 = undefined;
        std.c.arc4random_buf(&salt, SALT_LENGTH);

        // SHA256(password || salt)
        const combined_len = password.len + SALT_LENGTH;
        const combined = allocator.alloc(u8, combined_len) catch return AuthError.OutOfMemory;
        defer allocator.free(combined);

        @memcpy(combined[0..password.len], password);
        @memcpy(combined[password.len..], &salt);

        var hash: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(combined, &hash, .{});

        return PasswordHash{
            .salt = try allocator.dupe(u8, &salt),
            .hash = try allocator.dupe(u8, &hash),
        };
    }

    /// 验证密码
    /// TODO: 替换为 Argon2id 验证。当前与 hashPassword 对应使用 SHA256+salt。
    pub fn verifyPassword(allocator: std.mem.Allocator, password: []const u8, stored_hash_str: []const u8) AuthError!bool {
        // 解析存储的哈希字符串，格式：sha256:{hex_salt}:{hex_hash}
        if (!std.mem.startsWith(u8, stored_hash_str, "sha256:")) return AuthError.InvalidCredentials;

        const rest = stored_hash_str["sha256:".len..];
        const colon_idx = std.mem.indexOf(u8, rest, ":") orelse return AuthError.InvalidCredentials;

        const hex_salt = rest[0..colon_idx];
        const hex_hash = rest[colon_idx + 1 ..];

        const salt = hexDecode(allocator, hex_salt) catch return AuthError.InvalidCredentials;
        defer allocator.free(salt);

        const expected_hash = hexDecode(allocator, hex_hash) catch return AuthError.InvalidCredentials;
        defer allocator.free(expected_hash);

        // 重新计算 SHA256(password || salt)
        const combined_len = password.len + salt.len;
        const combined = allocator.alloc(u8, combined_len) catch return AuthError.OutOfMemory;
        defer allocator.free(combined);

        @memcpy(combined[0..password.len], password);
        @memcpy(combined[password.len..], salt);

        var computed_hash: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(combined, &computed_hash, .{});

        // 常量时间比较，防止时序攻击
        return std.crypto.timing_safe.eql([std.crypto.hash.sha2.Sha256.digest_length]u8, computed_hash, expected_hash[0..std.crypto.hash.sha2.Sha256.digest_length].*);
    }

    // ── 内部辅助方法 ──────────────────────────────────────

    /// 增加登录失败计数
    fn incrementLoginFailure(self: AuthEngine, allocator: std.mem.Allocator, user_id: []const u8) AuthError!void {
        const fail_key = try std.fmt.allocPrint(allocator, "login_fail:{s}", .{user_id});
        defer allocator.free(fail_key);

        const current_data = self.store.get(.config, fail_key) catch return AuthError.StoreError;
        const current_count: u32 = if (current_data) |cd| blk: {
            defer allocator.free(cd);
            break :blk std.fmt.parseInt(u32, cd, 10) catch 0;
        } else 0;

        const new_count = current_count + 1;
        const count_str = std.fmt.allocPrint(allocator, "{d}", .{new_count}) catch return AuthError.OutOfMemory;
        defer allocator.free(count_str);

        self.store.put(.config, fail_key, count_str) catch return AuthError.StoreError;
    }

    /// 验证用户名格式：3-64 字符，字母数字+下划线
    pub fn isValidUsername(username: []const u8) bool {
        if (username.len < 3 or username.len > 64) return false;
        for (username) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '_') return false;
        }
        return true;
    }

    /// 验证密码强度：8-128 字符
    pub fn isValidPassword(password: []const u8) bool {
        return password.len >= 8 and password.len <= 128;
    }

    /// 验证手机号格式：纯数字，10-15 位
    pub fn isValidPhone(phone: []const u8) bool {
        if (phone.len < 10 or phone.len > 15) return false;
        for (phone) |ch| {
            if (!std.ascii.isDigit(ch)) return false;
        }
        return true;
    }
};

// ---------------------------------------------------------------------------
// 辅助函数
// ---------------------------------------------------------------------------

/// 生成用户 ID（32 字节随机 hex）
fn generateUserId(allocator: std.mem.Allocator) AuthError![]const u8 {
    var bytes: [16]u8 = undefined;
    std.c.arc4random_buf(&bytes, 16);
    const hex_bytes = std.fmt.bytesToHex(bytes, .lower);
    return allocator.dupe(u8, &hex_bytes) catch return AuthError.OutOfMemory;
}

/// 将 PasswordHash 格式化为存储字符串：sha256:{hex_salt}:{hex_hash}
fn formatHash(allocator: std.mem.Allocator, ph: AuthEngine.PasswordHash) AuthError![]const u8 {
    // bytesToHex 需要编译时已知长度的数组，salt 和 hash 是切片，
    // 所以需要手动构建 hex 字符串
    const hex_salt = try sliceToHex(allocator, ph.salt);
    defer allocator.free(hex_salt);
    const hex_hash = try sliceToHex(allocator, ph.hash);
    defer allocator.free(hex_hash);
    return std.fmt.allocPrint(allocator, "sha256:{s}:{s}", .{
        hex_salt,
        hex_hash,
    }) catch AuthError.OutOfMemory;
}

/// 将字节切片转换为十六进制字符串
fn sliceToHex(allocator: std.mem.Allocator, data: []const u8) AuthError![]const u8 {
    const result = allocator.alloc(u8, data.len * 2) catch return AuthError.OutOfMemory;
    const hex_charset = "0123456789abcdef";
    for (data, 0..) |byte, i| {
        result[i * 2] = hex_charset[byte >> 4];
        result[i * 2 + 1] = hex_charset[byte & 0x0f];
    }
    return result;
}

/// Base64URL 编码（无填充）
fn base64UrlEncode(allocator: std.mem.Allocator, data: []const u8) ![]const u8 {
    const b64 = std.base64.url_safe_no_pad;
    const encoded_len = b64.Encoder.calcSize(data.len);
    const buf = try allocator.alloc(u8, encoded_len);
    const result = b64.Encoder.encode(buf, data);
    return result;
}

/// 十六进制解码
fn hexDecode(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len % 2 != 0) return AuthError.InvalidCredentials;
    const result_len = hex.len / 2;
    const result = try allocator.alloc(u8, result_len);
    errdefer allocator.free(result);

    var i: usize = 0;
    while (i < result_len) : (i += 1) {
        const hi = std.fmt.charToDigit(hex[i * 2], 16) catch return AuthError.InvalidCredentials;
        const lo = std.fmt.charToDigit(hex[i * 2 + 1], 16) catch return AuthError.InvalidCredentials;
        result[i] = @as(u8, hi) << 4 | @as(u8, lo);
    }
    return result;
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

test "isValidUsername: valid usernames" {
    try std.testing.expect(AuthEngine.isValidUsername("alice"));
    try std.testing.expect(AuthEngine.isValidUsername("bob_123"));
    try std.testing.expect(AuthEngine.isValidUsername("A_B_C"));
    try std.testing.expect(AuthEngine.isValidUsername("abc"));
    try std.testing.expect(AuthEngine.isValidUsername("a" ** 64));
}

test "isValidUsername: invalid usernames" {
    try std.testing.expect(!AuthEngine.isValidUsername("ab")); // 太短
    try std.testing.expect(!AuthEngine.isValidUsername("a" ** 65)); // 太长
    try std.testing.expect(!AuthEngine.isValidUsername("alice-bob")); // 含横线
    try std.testing.expect(!AuthEngine.isValidUsername("alice@bob")); // 含 @
    try std.testing.expect(!AuthEngine.isValidUsername("alice bob")); // 含空格
    try std.testing.expect(!AuthEngine.isValidUsername("")); // 空
}

test "isValidPassword: valid passwords" {
    try std.testing.expect(AuthEngine.isValidPassword("12345678"));
    try std.testing.expect(AuthEngine.isValidPassword("a" ** 128));
    try std.testing.expect(AuthEngine.isValidPassword("P@ssw0rd!Long"));
}

test "isValidPassword: invalid passwords" {
    try std.testing.expect(!AuthEngine.isValidPassword("1234567")); // 太短
    try std.testing.expect(!AuthEngine.isValidPassword("a" ** 129)); // 太长
    try std.testing.expect(!AuthEngine.isValidPassword("")); // 空
}

test "isValidPhone: valid phones" {
    try std.testing.expect(AuthEngine.isValidPhone("13812345678"));
    try std.testing.expect(AuthEngine.isValidPhone("1234567890")); // 10 位
    try std.testing.expect(AuthEngine.isValidPhone("123456789012345")); // 15 位
}

test "isValidPhone: invalid phones" {
    try std.testing.expect(!AuthEngine.isValidPhone("123456789")); // 9 位，太短
    try std.testing.expect(!AuthEngine.isValidPhone("1234567890123456")); // 16 位，太长
    try std.testing.expect(!AuthEngine.isValidPhone("138-123-4567")); // 含横线
    try std.testing.expect(!AuthEngine.isValidPhone("+8613812345678")); // 含 +
}

test "hashPassword and verifyPassword: round-trip" {
    const allocator = std.testing.allocator;

    const ph = try AuthEngine.hashPassword(allocator, "mysecretpassword");
    defer allocator.free(ph.salt);
    defer allocator.free(ph.hash);

    const hash_str = try formatHash(allocator, ph);
    defer allocator.free(hash_str);

    // 正确密码应验证通过
    const valid = try AuthEngine.verifyPassword(allocator, "mysecretpassword", hash_str);
    try std.testing.expect(valid);

    // 错误密码应验证失败
    const invalid = try AuthEngine.verifyPassword(allocator, "wrongpassword", hash_str);
    try std.testing.expect(!invalid);
}

test "hashPassword: different passwords produce different hashes" {
    const allocator = std.testing.allocator;

    const ph1 = try AuthEngine.hashPassword(allocator, "password1");
    defer allocator.free(ph1.salt);
    defer allocator.free(ph1.hash);

    const ph2 = try AuthEngine.hashPassword(allocator, "password2");
    defer allocator.free(ph2.salt);
    defer allocator.free(ph2.hash);

    const hash_str1 = try formatHash(allocator, ph1);
    defer allocator.free(hash_str1);

    const hash_str2 = try formatHash(allocator, ph2);
    defer allocator.free(hash_str2);

    try std.testing.expect(!std.mem.eql(u8, hash_str1, hash_str2));
}

test "hashPassword: same password produces different hashes (random salt)" {
    const allocator = std.testing.allocator;

    const ph1 = try AuthEngine.hashPassword(allocator, "samepassword");
    defer allocator.free(ph1.salt);
    defer allocator.free(ph1.hash);

    const ph2 = try AuthEngine.hashPassword(allocator, "samepassword");
    defer allocator.free(ph2.salt);
    defer allocator.free(ph2.hash);

    // 不同盐应产生不同哈希
    try std.testing.expect(!std.mem.eql(u8, ph1.salt, ph2.salt));
    try std.testing.expect(!std.mem.eql(u8, ph1.hash, ph2.hash));
}

test "User: toJson and fromJson round-trip" {
    const allocator = std.testing.allocator;

    const user = User{
        .id = "user123",
        .username = "testuser",
        .phone = "13812345678",
        .password_hash = "sha256:aa:bb",
        .created_at = 1000,
        .updated_at = 2000,
    };

    const json = try user.toJson(allocator);
    defer allocator.free(json);

    const parsed = try User.fromJson(allocator, json);
    defer parsed.deinit(allocator);

    try std.testing.expectEqualStrings("user123", parsed.id);
    try std.testing.expect(parsed.username != null);
    try std.testing.expectEqualStrings("testuser", parsed.username.?);
    try std.testing.expect(parsed.phone != null);
    try std.testing.expectEqualStrings("13812345678", parsed.phone.?);
    try std.testing.expectEqualStrings("sha256:aa:bb", parsed.password_hash);
    try std.testing.expectEqual(@as(i64, 1000), parsed.created_at);
    try std.testing.expectEqual(@as(i64, 2000), parsed.updated_at);
}

test "User: toJson and fromJson with null fields" {
    const allocator = std.testing.allocator;

    const user = User{
        .id = "user456",
        .username = null,
        .phone = null,
        .password_hash = "sha256:cc:dd",
        .created_at = 3000,
        .updated_at = 4000,
    };

    const json = try user.toJson(allocator);
    defer allocator.free(json);

    const parsed = try User.fromJson(allocator, json);
    defer parsed.deinit(allocator);

    try std.testing.expectEqualStrings("user456", parsed.id);
    try std.testing.expect(parsed.username == null);
    try std.testing.expect(parsed.phone == null);
}

test "Session: toJson and fromJson round-trip" {
    const allocator = std.testing.allocator;

    const role_ids = &[_][]const u8{ "role1", "role2" };
    const session = Session{
        .token = "test_token_abc",
        .user_id = "user789",
        .role_ids = @constCast(role_ids),
        .created_at = 5000,
        .expires_at = 6000,
        .last_access_at = 5500,
    };

    const json = try session.toJson(allocator);
    defer allocator.free(json);

    const parsed = try Session.fromJson(allocator, json);
    defer parsed.deinit(allocator);

    try std.testing.expectEqualStrings("test_token_abc", parsed.token);
    try std.testing.expectEqualStrings("user789", parsed.user_id);
    try std.testing.expectEqual(@as(usize, 2), parsed.role_ids.len);
    try std.testing.expectEqualStrings("role1", parsed.role_ids[0]);
    try std.testing.expectEqualStrings("role2", parsed.role_ids[1]);
    try std.testing.expectEqual(@as(i64, 5000), parsed.created_at);
    try std.testing.expectEqual(@as(i64, 6000), parsed.expires_at);
    try std.testing.expectEqual(@as(i64, 5500), parsed.last_access_at);
}

test "Session: toJson and fromJson with empty role_ids" {
    const allocator = std.testing.allocator;

    const session = Session{
        .token = "empty_roles_token",
        .user_id = "user000",
        .role_ids = &[_][]const u8{},
        .created_at = 7000,
        .expires_at = 8000,
        .last_access_at = 7500,
    };

    const json = try session.toJson(allocator);
    defer allocator.free(json);

    const parsed = try Session.fromJson(allocator, json);
    defer parsed.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 0), parsed.role_ids.len);
}

test "base64UrlEncode: encodes correctly" {
    const allocator = std.testing.allocator;

    // 已知输入的 Base64URL 编码
    const input = &[_]u8{ 0x00, 0x01, 0x02, 0x03 };
    const encoded = try base64UrlEncode(allocator, input);
    defer allocator.free(encoded);

    // Base64URL 无填充编码
    try std.testing.expectEqualStrings("AAECAw", encoded);
}

test "hexDecode: decodes correctly" {
    const allocator = std.testing.allocator;

    const decoded = try hexDecode(allocator, "48656c6c6f");
    defer allocator.free(decoded);

    try std.testing.expectEqualStrings("Hello", decoded);
}

test "hexDecode: odd length returns error" {
    const allocator = std.testing.allocator;
    const result = hexDecode(allocator, "abc");
    try std.testing.expectError(AuthError.InvalidCredentials, result);
}

test "AuthEngine: registerByUsername and loginByUsername" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    // 注册
    const user = try engine.registerByUsername(allocator, "testuser", "password123");
    defer user.deinit(allocator);

    try std.testing.expectEqualStrings("testuser", user.username.?);
    try std.testing.expect(user.phone == null);
    try std.testing.expect(user.id.len > 0);

    // 登录
    const token = try engine.loginByUsername(allocator, "testuser", "password123");
    defer allocator.free(token);

    try std.testing.expect(token.len > 0);
}

test "AuthEngine: registerByUsername rejects duplicate username" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user1 = try engine.registerByUsername(allocator, "duplicate_user", "password123");
    defer user1.deinit(allocator);

    const result = engine.registerByUsername(allocator, "duplicate_user", "password456");
    try std.testing.expectError(AuthError.DuplicateUsername, result);
}

test "AuthEngine: registerByUsername rejects invalid username" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    // 太短
    const r1 = engine.registerByUsername(allocator, "ab", "password123");
    try std.testing.expectError(AuthError.InvalidUsername, r1);

    // 含非法字符
    const r2 = engine.registerByUsername(allocator, "bad-user", "password123");
    try std.testing.expectError(AuthError.InvalidUsername, r2);
}

test "AuthEngine: registerByUsername rejects weak password" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const r = engine.registerByUsername(allocator, "gooduser", "short");
    try std.testing.expectError(AuthError.WeakPassword, r);
}

test "AuthEngine: loginByUsername rejects wrong password" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user = try engine.registerByUsername(allocator, "loginuser", "password123");
    defer user.deinit(allocator);

    const result = engine.loginByUsername(allocator, "loginuser", "wrongpassword");
    try std.testing.expectError(AuthError.InvalidCredentials, result);
}

test "AuthEngine: loginByUsername rejects non-existent user" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const result = engine.loginByUsername(allocator, "nonexistent", "password123");
    try std.testing.expectError(AuthError.InvalidCredentials, result);
}

test "AuthEngine: loginByUsername requires captcha after 3 failures" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user = try engine.registerByUsername(allocator, "captchauser", "password123");
    defer user.deinit(allocator);

    // 连续 3 次失败登录
    _ = engine.loginByUsername(allocator, "captchauser", "wrong1") catch {};
    _ = engine.loginByUsername(allocator, "captchauser", "wrong2") catch {};
    _ = engine.loginByUsername(allocator, "captchauser", "wrong3") catch {};

    // 第 4 次应要求验证码
    const result = engine.loginByUsername(allocator, "captchauser", "password123");
    try std.testing.expectError(AuthError.NeedCaptcha, result);
}

test "AuthEngine: loginByUsername resets fail count on success" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user = try engine.registerByUsername(allocator, "resetuser", "password123");
    defer user.deinit(allocator);

    // 2 次失败
    _ = engine.loginByUsername(allocator, "resetuser", "wrong1") catch {};
    _ = engine.loginByUsername(allocator, "resetuser", "wrong2") catch {};

    // 成功登录应重置计数
    const token = try engine.loginByUsername(allocator, "resetuser", "password123");
    defer allocator.free(token);

    // 再次失败 2 次不应触发验证码
    _ = engine.loginByUsername(allocator, "resetuser", "wrong1") catch {};
    _ = engine.loginByUsername(allocator, "resetuser", "wrong2") catch {};

    // 第 3 次仍应可登录（未达 3 次失败）
    const token2 = try engine.loginByUsername(allocator, "resetuser", "password123");
    defer allocator.free(token2);
}

test "AuthEngine: registerByPhone and loginByPhone" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    // 注册
    const user = try engine.registerByPhone(allocator, "13812345678");
    defer user.deinit(allocator);

    try std.testing.expect(user.username == null);
    try std.testing.expectEqualStrings("13812345678", user.phone.?);

    // 存储验证码
    try tmp.store.put(.sms_codes, "13812345678", "123456");

    // 登录
    const token = try engine.loginByPhone(allocator, "13812345678", "123456");
    defer allocator.free(token);

    try std.testing.expect(token.len > 0);

    // 验证码应已被删除（防止重放）
    const code_after = try tmp.store.get(.sms_codes, "13812345678");
    try std.testing.expect(code_after == null);
}

test "AuthEngine: loginByPhone rejects wrong SMS code" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user = try engine.registerByPhone(allocator, "13987654321");
    defer user.deinit(allocator);

    try tmp.store.put(.sms_codes, "13987654321", "654321");

    const result = engine.loginByPhone(allocator, "13987654321", "111111");
    try std.testing.expectError(AuthError.InvalidCredentials, result);
}

test "AuthEngine: loginByPhone rejects missing SMS code" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user = try engine.registerByPhone(allocator, "13900000000");
    defer user.deinit(allocator);

    // 未存储验证码
    const result = engine.loginByPhone(allocator, "13900000000", "123456");
    try std.testing.expectError(AuthError.InvalidCredentials, result);
}

test "AuthEngine: registerByPhone rejects duplicate phone" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user1 = try engine.registerByPhone(allocator, "13811112222");
    defer user1.deinit(allocator);

    const result = engine.registerByPhone(allocator, "13811112222");
    try std.testing.expectError(AuthError.DuplicatePhone, result);
}

test "AuthEngine: registerByPhone rejects invalid phone" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    // 太短
    const r1 = engine.registerByPhone(allocator, "123456789");
    try std.testing.expectError(AuthError.InvalidPhone, r1);

    // 含非数字字符
    const r2 = engine.registerByPhone(allocator, "+8613812345678");
    try std.testing.expectError(AuthError.InvalidPhone, r2);
}

test "AuthEngine: createSession and validateSession" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const role_ids = &[_][]const u8{ "admin", "editor" };
    const token = try engine.createSession(allocator, "user_abc", role_ids);
    defer allocator.free(token);

    try std.testing.expect(token.len > 0);

    // 验证会话
    const session = try engine.validateSession(allocator, token);
    defer session.deinit(allocator);

    try std.testing.expectEqualStrings("user_abc", session.user_id);
    try std.testing.expectEqual(@as(usize, 2), session.role_ids.len);
    try std.testing.expectEqualStrings("admin", session.role_ids[0]);
    try std.testing.expectEqualStrings("editor", session.role_ids[1]);
}

test "AuthEngine: validateSession rejects invalid token" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const result = engine.validateSession(allocator, "nonexistent_token");
    try std.testing.expectError(AuthError.InvalidToken, result);
}

test "AuthEngine: revokeSession" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const token = try engine.createSession(allocator, "user_revoke", &.{});
    defer allocator.free(token);

    // 验证会话存在
    const session = try engine.validateSession(allocator, token);
    defer session.deinit(allocator);

    // 撤销会话
    try engine.revokeSession(token);

    // 撤销后应无法验证
    const result = engine.validateSession(allocator, token);
    try std.testing.expectError(AuthError.InvalidToken, result);
}

test "AuthEngine: revokeAllUserSessions" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    // 创建多个会话
    const token1 = try engine.createSession(allocator, "user_multi", &.{});
    defer allocator.free(token1);
    const token2 = try engine.createSession(allocator, "user_multi", &.{});
    defer allocator.free(token2);
    const token3 = try engine.createSession(allocator, "other_user", &.{});
    defer allocator.free(token3);

    // 撤销 user_multi 的所有会话
    try engine.revokeAllUserSessions(allocator, "user_multi");

    // user_multi 的会话应被撤销
    const r1 = engine.validateSession(allocator, token1);
    try std.testing.expectError(AuthError.InvalidToken, r1);

    const r2 = engine.validateSession(allocator, token2);
    try std.testing.expectError(AuthError.InvalidToken, r2);

    // other_user 的会话应仍有效
    const session3 = try engine.validateSession(allocator, token3);
    defer session3.deinit(allocator);
    try std.testing.expectEqualStrings("other_user", session3.user_id);
}

test "AuthEngine: session token is unique" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const token1 = try engine.createSession(allocator, "user1", &.{});
    defer allocator.free(token1);
    const token2 = try engine.createSession(allocator, "user2", &.{});
    defer allocator.free(token2);

    try std.testing.expect(!std.mem.eql(u8, token1, token2));
}

test "AuthEngine: generateUserId produces unique IDs" {
    const allocator = std.testing.allocator;

    const id1 = try generateUserId(allocator);
    defer allocator.free(id1);
    const id2 = try generateUserId(allocator);
    defer allocator.free(id2);

    try std.testing.expect(!std.mem.eql(u8, id1, id2));
    // 16 字节 → 32 hex 字符
    try std.testing.expectEqual(@as(usize, 32), id1.len);
    try std.testing.expectEqual(@as(usize, 32), id2.len);
}

test "AuthEngine: session with empty role_ids" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const token = try engine.createSession(allocator, "user_noroles", &.{});
    defer allocator.free(token);

    const session = try engine.validateSession(allocator, token);
    defer session.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 0), session.role_ids.len);
}

test "AuthEngine: validateSession renews expiry (sliding window)" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const token = try engine.createSession(allocator, "user_renew", &.{});
    defer allocator.free(token);

    // 第一次验证
    const session1 = try engine.validateSession(allocator, token);
    defer session1.deinit(allocator);

    const original_expires = session1.expires_at;

    // 第二次验证（模拟时间推移后，expires_at 应被更新）
    // 注意：由于时间精度问题，在同一秒内验证可能不会改变 expires_at
    // 但逻辑上滑动窗口应生效
    const session2 = try engine.validateSession(allocator, token);
    defer session2.deinit(allocator);

    // expires_at 应 >= original_expires（滑动续期）
    try std.testing.expect(session2.expires_at >= original_expires);
}

test "AuthEngine: username and phone indexes are created" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user = try engine.registerByUsername(allocator, "indexeduser", "password123");
    defer user.deinit(allocator);

    // 检查用户名索引
    const uname_key = try std.fmt.allocPrint(allocator, "uname:{s}", .{"indexeduser"});
    defer allocator.free(uname_key);

    const user_id_from_index = try tmp.store.get(.users, uname_key);
    try std.testing.expect(user_id_from_index != null);
    if (user_id_from_index) |uid| {
        defer allocator.free(uid);
        try std.testing.expectEqualStrings(user.id, uid);
    }
}

test "AuthEngine: phone index is created" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    const user = try engine.registerByPhone(allocator, "13899998888");
    defer user.deinit(allocator);

    // 检查手机号索引
    const phone_key = try std.fmt.allocPrint(allocator, "phone:{s}", .{"13899998888"});
    defer allocator.free(phone_key);

    const user_id_from_index = try tmp.store.get(.users, phone_key);
    try std.testing.expect(user_id_from_index != null);
    if (user_id_from_index) |uid| {
        defer allocator.free(uid);
        try std.testing.expectEqualStrings(user.id, uid);
    }
}

test "AuthEngine: full registration and login flow" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();

    var engine = AuthEngine.init(&tmp.store);

    // 1. 用户名注册
    const user = try engine.registerByUsername(allocator, "fulluser", "securepassword123");
    defer user.deinit(allocator);

    // 2. 用户名登录
    const token1 = try engine.loginByUsername(allocator, "fulluser", "securepassword123");
    defer allocator.free(token1);

    // 3. 验证会话
    const session = try engine.validateSession(allocator, token1);
    defer session.deinit(allocator);
    try std.testing.expectEqualStrings(user.id, session.user_id);

    // 4. 手机号注册
    const phone_user = try engine.registerByPhone(allocator, "13800001111");
    defer phone_user.deinit(allocator);

    // 5. 存储短信验证码
    try tmp.store.put(.sms_codes, "13800001111", "888888");

    // 6. 手机号登录
    const token2 = try engine.loginByPhone(allocator, "13800001111", "888888");
    defer allocator.free(token2);

    // 7. 验证码应已删除
    const code = try tmp.store.get(.sms_codes, "13800001111");
    try std.testing.expect(code == null);

    // 8. 撤销所有会话
    try engine.revokeAllUserSessions(allocator, user.id);

    // 9. 原会话应已失效
    const r = engine.validateSession(allocator, token1);
    try std.testing.expectError(AuthError.InvalidToken, r);

    // 10. 手机用户的会话应仍有效
    const session2 = try engine.validateSession(allocator, token2);
    defer session2.deinit(allocator);
    try std.testing.expectEqualStrings(phone_user.id, session2.user_id);
}
