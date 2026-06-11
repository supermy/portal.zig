//! nng 内部消息总线模块
//!
//! 基于 nng pub/sub 模式的进程内消息总线，用于 RBAC 权限管理服务内部通信。
//!
//! 功能：
//! - 发布/订阅模式：通过 topic 分发的异步消息传递
//! - 请求/回复模式：基于 nng pair0 的同步双工通道
//! - 自动重连：sub socket 断开后指数退避重连（最大 30 秒）
//! - 待发队列：发送失败时缓存消息（最大 1024 条，溢出丢弃最旧）
//!
//! 线路格式：
//! ─────────────────────────────────────────────
//! [4 字节 topic ID (u32 大端)] [JSON payload 字节]
//!
//! 消息所有权：
//! ─────────────────────────────────────────────
//! "send transfers ownership" — 发送后调用方不得再访问消息；
//! 接收方负责释放。

const std = @import("std");
const json_mod = @import("json_mod");

const log = std.log.scoped(.bus);

// ── nng C 绑定 ──────────────────────────────────────────────

const c = @cImport({
    @cInclude("nng/nng.h");
    @cInclude("nng/protocol/pubsub0/pub.h");
    @cInclude("nng/protocol/pubsub0/sub.h");
});

// ── 主题常量 ────────────────────────────────────────────────

/// 审计日志主题
pub const TOPIC_AUDIT_LOG: u32 = 0x01;
/// 缓存失效通知主题
pub const TOPIC_CACHE_INVALIDATE: u32 = 0x02;
/// 验证码清理主题
pub const TOPIC_CAPTCHA_CLEANUP: u32 = 0x03;
/// 短信发送主题
pub const TOPIC_SMS_SEND: u32 = 0x04;

// ── BusMessage ──────────────────────────────────────────────

/// 总线消息：topic + JSON payload
pub const BusMessage = struct {
    topic: u32,
    payload: json_mod.JsonValue,

    /// 将消息序列化为线路格式：4 字节大端 topic + JSON payload 字节
    /// 返回的切片由 allocator 拥有，调用方负责释放
    pub fn serialize(self: BusMessage, allocator: std.mem.Allocator) ![]const u8 {
        const json_bytes = try json_mod.serialize(allocator, self.payload);
        errdefer allocator.free(json_bytes);

        var buf = try std.ArrayList(u8).initCapacity(allocator, 4 + json_bytes.len);
        errdefer buf.deinit(allocator);

        // 写入 4 字节大端 topic ID
        const topic_be = std.mem.toBytes(std.mem.nativeToBig(u32, self.topic));
        buf.appendSliceAssumeCapacity(&topic_be);

        // 写入 JSON payload
        buf.appendSliceAssumeCapacity(json_bytes);
        allocator.free(json_bytes);

        return buf.toOwnedSlice(allocator);
    }

    /// 从线路格式反序列化消息
    pub fn deserialize(allocator: std.mem.Allocator, data: []const u8) !BusMessage {
        if (data.len < 4) return error.InvalidMessageFormat;

        const topic_be: [4]u8 = data[0..4].*;
        const topic = std.mem.bigToNative(u32, @as(u32, @bitCast(topic_be)));

        const json_bytes = data[4..];
        if (json_bytes.len == 0) {
            return BusMessage{
                .topic = topic,
                .payload = .null,
            };
        }

        const payload = try json_mod.parse(allocator, json_bytes);
        return BusMessage{
            .topic = topic,
            .payload = payload,
        };
    }

    /// 释放 payload 占用的内存
    pub fn deinit(self: BusMessage, allocator: std.mem.Allocator) void {
        self.payload.deinit(allocator);
    }
};

// ── 回调类型 ────────────────────────────────────────────────

/// 订阅回调函数签名
pub const SubscribeCallback = *const fn (ctx: *anyopaque, msg: BusMessage) void;

/// 回调注册条目
const CallbackEntry = struct {
    callback: SubscribeCallback,
    ctx: *anyopaque,
};

// ── 待发队列 ────────────────────────────────────────────────

const MAX_PENDING: usize = 1024;

/// 待发消息队列：发送失败时缓存，溢出丢弃最旧
const PendingQueue = struct {
    messages: std.ArrayList([]const u8),
    allocator: std.mem.Allocator,

    fn init(allocator: std.mem.Allocator) PendingQueue {
        return .{
            .messages = .empty,
            .allocator = allocator,
        };
    }

    fn deinit(self: *PendingQueue) void {
        for (self.messages.items) |msg| {
            self.allocator.free(msg);
        }
        self.messages.deinit(self.allocator);
    }

    /// 入队一条序列化后的消息，溢出时丢弃最旧并打印警告
    fn push(self: *PendingQueue, data: []const u8) !void {
        if (self.messages.items.len >= MAX_PENDING) {
            // 丢弃最旧的消息
            const oldest = self.messages.orderedRemove(0);
            self.allocator.free(oldest);
            log.warn("pending queue overflow, dropped oldest message", .{});
        }
        try self.messages.append(self.allocator, data);
    }

    /// 取出最早入队的消息（FIFO）
    fn pop(self: *PendingQueue) ?[]const u8 {
        if (self.messages.items.len == 0) return null;
        return self.messages.orderedRemove(0);
    }

    fn len(self: PendingQueue) usize {
        return self.messages.items.len;
    }
};

// ── Bus ─────────────────────────────────────────────────────

/// nng pub/sub 消息总线
pub const Bus = struct {
    allocator: std.mem.Allocator,
    pub_socket: c.nng_socket,
    sub_socket: c.nng_socket,
    pub_url: []const u8,
    sub_url: []const u8,

    // 回调注册表：topic → 回调列表
    callbacks: std.AutoHashMap(u32, std.ArrayList(CallbackEntry)),

    // 待发队列
    pending: PendingQueue,

    // 分发线程
    dispatch_thread: ?std.Thread,
    running: bool,

    // 重连状态
    connected: bool,
    reconnect_backoff_ms: u64,
    max_backoff_ms: u64 = 30_000,

    const Self = @This();

    /// 创建一个未连接的总线实例（nng 不可用时使用）
    pub fn initDisconnected(allocator: std.mem.Allocator) !Self {
        return Self{
            .allocator = allocator,
            .pub_socket = undefined,
            .sub_socket = undefined,
            .pub_url = try allocator.dupe(u8, ""),
            .sub_url = try allocator.dupe(u8, ""),
            .callbacks = std.AutoHashMap(u32, std.ArrayList(CallbackEntry)).init(allocator),
            .pending = PendingQueue.init(allocator),
            .dispatch_thread = null,
            .running = false,
            .connected = false,
            .reconnect_backoff_ms = 0,
        };
    }

    /// 初始化总线：创建 pub/sub socket 并监听/拨号
    pub fn init(allocator: std.mem.Allocator, pub_url: []const u8, sub_url: []const u8) !Self {
        var pub_socket: c.nng_socket = undefined;
        var sub_socket: c.nng_socket = undefined;

        const pub_rc = c.nng_pub0_open(&pub_socket);
        if (pub_rc != 0) {
            log.err("failed to open pub socket: {s}", .{c.nng_strerror(pub_rc)});
            return error.NngPubOpenFailed;
        }
        errdefer _ = c.nng_close(pub_socket);

        const sub_rc = c.nng_sub0_open(&sub_socket);
        if (sub_rc != 0) {
            log.err("failed to open sub socket: {s}", .{c.nng_strerror(sub_rc)});
            _ = c.nng_close(pub_socket);
            return error.NngSubOpenFailed;
        }
        errdefer _ = c.nng_close(sub_socket);

        // sub socket 订阅所有主题（空前缀 = 全部接收）
        const sub_opts_rc = c.nng_socket_set(sub_socket, c.NNG_OPT_SUB_SUBSCRIBE, "", 0);
        if (sub_opts_rc != 0) {
            log.err("failed to set sub subscribe option: {s}", .{c.nng_strerror(sub_opts_rc)});
            _ = c.nng_close(sub_socket);
            _ = c.nng_close(pub_socket);
            return error.NngSubOptionFailed;
        }

        // pub socket 监听
        const pub_url_z = try allocator.dupeZ(u8, pub_url);
        defer allocator.free(pub_url_z);

        const listen_rc = c.nng_listen(pub_socket, pub_url_z, null, 0);
        if (listen_rc != 0) {
            log.err("failed to listen on pub socket: {s}", .{c.nng_strerror(listen_rc)});
            _ = c.nng_close(sub_socket);
            _ = c.nng_close(pub_socket);
            return error.NngListenFailed;
        }

        // sub socket 拨号
        const sub_url_z = try allocator.dupeZ(u8, sub_url);
        defer allocator.free(sub_url_z);

        const dial_rc = c.nng_dial(sub_socket, sub_url_z, null, 0);
        const connected = dial_rc == 0;
        if (!connected) {
            log.warn("failed to dial sub socket: {s}, bus will run in disconnected mode", .{c.nng_strerror(dial_rc)});
        }

        // 保存 URL 副本供重连使用
        const pub_url_copy = try allocator.dupe(u8, pub_url);
        const sub_url_copy = try allocator.dupe(u8, sub_url);

        return Self{
            .allocator = allocator,
            .pub_socket = pub_socket,
            .sub_socket = sub_socket,
            .pub_url = pub_url_copy,
            .sub_url = sub_url_copy,
            .callbacks = std.AutoHashMap(u32, std.ArrayList(CallbackEntry)).init(allocator),
            .pending = PendingQueue.init(allocator),
            .dispatch_thread = null,
            .running = true,
            .connected = connected,
            .reconnect_backoff_ms = 100,
        };
    }

    /// 关闭所有 socket，清理资源
    pub fn deinit(self: *Self) void {
        self.running = false;

        // 等待分发线程退出
        if (self.dispatch_thread) |thread| {
            thread.join();
            self.dispatch_thread = null;
        }

        // 关闭 socket（仅在已连接时）
        if (self.connected) {
            _ = c.nng_close(self.sub_socket);
            _ = c.nng_close(self.pub_socket);
        }

        // 清理回调注册表
        var it = self.callbacks.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.callbacks.deinit();

        // 清理待发队列
        self.pending.deinit();

        // 释放 URL 副本
        self.allocator.free(self.pub_url);
        self.allocator.free(self.sub_url);
    }

    /// 发布消息到总线
    /// 消息发送后所有权转移，调用方不得再访问
    pub fn publish(self: *Self, msg: BusMessage) !void {
        const wire_data = try msg.serialize(self.allocator);
        errdefer self.allocator.free(wire_data);

        // 先尝试发送待发队列中的积压消息
        self.flushPending();

        // 构造 nng 消息
        var nng_msg: ?*c.nng_msg = null;
        const alloc_rc = c.nng_msg_alloc(&nng_msg, 0);
        if (alloc_rc != 0) {
            self.allocator.free(wire_data);
            log.err("failed to allocate nng message: {s}", .{c.nng_strerror(alloc_rc)});
            return error.NngMsgAllocFailed;
        }

        const append_rc = c.nng_msg_append(nng_msg, wire_data.ptr, wire_data.len);
        if (append_rc != 0) {
            c.nng_msg_free(nng_msg);
            self.allocator.free(wire_data);
            log.err("failed to append data to nng message: {s}", .{c.nng_strerror(append_rc)});
            return error.NngMsgAppendFailed;
        }

        // 序列化数据已复制到 nng 消息中，释放原始缓冲区
        self.allocator.free(wire_data);

        const send_rc = c.nng_sendmsg(self.pub_socket, nng_msg, 0);
        if (send_rc != 0) {
            // 发送失败，nng 已释放消息；将数据加入待发队列
            // 需要重新序列化（因为 wire_data 已释放）
            log.warn("publish send failed: {s}, queuing message", .{c.nng_strerror(send_rc)});
            const retry_data = try msg.serialize(self.allocator);
            try self.pending.push(retry_data);
            return;
        }
        // 发送成功，nng 拥有消息所有权
    }

    /// 尝试发送待发队列中的消息
    fn flushPending(self: *Self) void {
        while (self.pending.pop()) |wire_data| {
            var nng_msg: ?*c.nng_msg = null;
            const alloc_rc = c.nng_msg_alloc(&nng_msg, 0);
            if (alloc_rc != 0) {
                self.allocator.free(wire_data);
                log.warn("flush pending: msg alloc failed, dropping message", .{});
                continue;
            }

            const append_rc = c.nng_msg_append(nng_msg, wire_data.ptr, wire_data.len);
            self.allocator.free(wire_data);

            if (append_rc != 0) {
                c.nng_msg_free(nng_msg);
                log.warn("flush pending: msg append failed, dropping message", .{});
                continue;
            }

            const send_rc = c.nng_sendmsg(self.pub_socket, nng_msg, c.NNG_FLAG_NONBLOCK);
            if (send_rc != 0) {
                // 非阻塞发送失败，nng 已释放消息，停止刷新
                log.warn("flush pending: send failed, stopping flush", .{});
                break;
            }
        }
    }

    /// 订阅主题，注册回调函数
    /// callback 签名：fn (ctx: *anyopaque, msg: BusMessage) void
    /// 调用后自动启动分发线程（首次 subscribe 时）
    pub fn subscribe(self: *Self, topic: u32, callback: SubscribeCallback, ctx: *anyopaque) !void {
        const entry = CallbackEntry{
            .callback = callback,
            .ctx = ctx,
        };

        const gop = try self.callbacks.getOrPut(topic);
        if (!gop.found_existing) {
            gop.value_ptr.* = std.ArrayList(CallbackEntry).init(self.allocator);
        }
        try gop.value_ptr.append(self.allocator, entry);

        // 首次订阅时启动分发线程
        if (self.dispatch_thread == null) {
            self.dispatch_thread = try std.Thread.spawn(.{}, dispatchLoop, .{self});
        }
    }

    /// 分发线程主循环：从 sub socket 接收消息并分发给回调
    fn dispatchLoop(self: *Self) void {
        while (self.running) {
            var nng_msg: ?*c.nng_msg = null;
            const recv_rc = c.nng_recvmsg(self.sub_socket, &nng_msg, 0);

            if (recv_rc != 0) {
                if (!self.running) return;
                log.warn("dispatch recv failed: {s}, reconnecting...", .{c.nng_strerror(recv_rc)});
                self.reconnectSub();
                continue;
            }

            // 提取消息体
            const body = c.nng_msg_body(nng_msg);
            const body_len = c.nng_msg_len(nng_msg);
            const body_slice: []const u8 = @as([*]const u8, @ptrCast(body))[0..body_len];

            // 反序列化
            const bus_msg = self.deserializeMessage(body_slice) catch |err| {
                log.err("dispatch: failed to deserialize message: {}", .{err});
                c.nng_msg_free(nng_msg);
                continue;
            };

            // 查找并调用回调
            if (self.callbacks.get(bus_msg.topic)) |entries| {
                for (entries.items) |entry| {
                    entry.callback(entry.ctx, bus_msg);
                }
            } else {
                // 无注册回调，释放消息
                bus_msg.deinit(self.allocator);
            }

            c.nng_msg_free(nng_msg);
        }
    }

    /// 反序列化消息（内部辅助）
    fn deserializeMessage(self: *Self, data: []const u8) !BusMessage {
        return BusMessage.deserialize(self.allocator, data);
    }

    /// sub socket 重连，指数退避
    fn reconnectSub(self: *Self) void {
        // 关闭旧 socket
        _ = c.nng_close(self.sub_socket);

        var attempts: u32 = 0;
        while (self.running) {
            attempts += 1;
            log.info("reconnect attempt {} (backoff {}ms)", .{ attempts, self.reconnect_backoff_ms });

            std.time.sleep(self.reconnect_backoff_ms * std.time.ns_per_ms);

            if (!self.running) return;

            // 重新打开 sub socket
            var new_sub: c.nng_socket = undefined;
            const open_rc = c.nng_sub0_open(&new_sub);
            if (open_rc != 0) {
                log.err("reconnect: failed to open sub socket: {s}", .{c.nng_strerror(open_rc)});
                self.backoff();
                continue;
            }

            // 设置订阅所有主题
            const opts_rc = c.nng_socket_set(new_sub, c.NNG_OPT_SUB_SUBSCRIBE, "", 0);
            if (opts_rc != 0) {
                log.err("reconnect: failed to set sub option: {s}", .{c.nng_strerror(opts_rc)});
                _ = c.nng_close(new_sub);
                self.backoff();
                continue;
            }

            // 拨号
            const sub_url_z = self.allocator.dupeZ(u8, self.sub_url) catch {
                _ = c.nng_close(new_sub);
                self.backoff();
                continue;
            };
            defer self.allocator.free(sub_url_z);

            const dial_rc = c.nng_dial(new_sub, sub_url_z, null, 0);
            if (dial_rc != 0) {
                log.err("reconnect: dial failed: {s}", .{c.nng_strerror(dial_rc)});
                _ = c.nng_close(new_sub);
                self.backoff();
                continue;
            }

            self.sub_socket = new_sub;
            self.reconnect_backoff_ms = 100; // 重置退避
            log.info("reconnect succeeded", .{});
            return;
        }
    }

    /// 指数退避增长
    fn backoff(self: *Self) void {
        self.reconnect_backoff_ms = @min(self.reconnect_backoff_ms * 2, self.max_backoff_ms);
    }
};

// ── PairChannel ─────────────────────────────────────────────

/// 基于 nng pair0 的同步请求/回复通道
pub const PairChannel = struct {
    allocator: std.mem.Allocator,
    socket: c.nng_socket,
    url: []const u8,

    const Self = @This();

    /// 创建 pair socket 并拨号（客户端模式）或监听（服务端模式）
    /// is_server = true 时 listen，否则 dial
    pub fn init(allocator: std.mem.Allocator, url: []const u8, is_server: bool) !Self {
        var socket: c.nng_socket = undefined;
        const rc = c.nng_pair0_open(&socket);
        if (rc != 0) {
            log.err("failed to open pair socket: {s}", .{c.nng_strerror(rc)});
            return error.NngPairOpenFailed;
        }
        errdefer _ = c.nng_close(socket);

        const url_z = try allocator.dupeZ(u8, url);
        errdefer allocator.free(url_z);

        if (is_server) {
            const listen_rc = c.nng_listen(socket, url_z, null, 0);
            allocator.free(url_z);
            if (listen_rc != 0) {
                log.err("pair listen failed: {s}", .{c.nng_strerror(listen_rc)});
                _ = c.nng_close(socket);
                return error.NngListenFailed;
            }
        } else {
            const dial_rc = c.nng_dial(socket, url_z, null, 0);
            allocator.free(url_z);
            if (dial_rc != 0) {
                log.err("pair dial failed: {s}", .{c.nng_strerror(dial_rc)});
                _ = c.nng_close(socket);
                return error.NngDialFailed;
            }
        }

        const url_copy = try allocator.dupe(u8, url);

        return Self{
            .allocator = allocator,
            .socket = socket,
            .url = url_copy,
        };
    }

    /// 发送消息（阻塞）
    pub fn send(self: *Self, msg: BusMessage) !void {
        const wire_data = try msg.serialize(self.allocator);
        defer self.allocator.free(wire_data);

        var nng_msg: ?*c.nng_msg = null;
        const alloc_rc = c.nng_msg_alloc(&nng_msg, 0);
        if (alloc_rc != 0) {
            log.err("pair send: msg alloc failed: {s}", .{c.nng_strerror(alloc_rc)});
            return error.NngMsgAllocFailed;
        }

        const append_rc = c.nng_msg_append(nng_msg, wire_data.ptr, wire_data.len);
        if (append_rc != 0) {
            c.nng_msg_free(nng_msg);
            log.err("pair send: msg append failed: {s}", .{c.nng_strerror(append_rc)});
            return error.NngMsgAppendFailed;
        }

        const send_rc = c.nng_sendmsg(self.socket, nng_msg, 0);
        if (send_rc != 0) {
            log.err("pair send failed: {s}", .{c.nng_strerror(send_rc)});
            return error.NngSendFailed;
        }
    }

    /// 接收消息（阻塞）
    pub fn recv(self: *Self) !BusMessage {
        var nng_msg: ?*c.nng_msg = null;
        const recv_rc = c.nng_recvmsg(self.socket, &nng_msg, 0);
        if (recv_rc != 0) {
            log.err("pair recv failed: {s}", .{c.nng_strerror(recv_rc)});
            return error.NngRecvFailed;
        }

        const body = c.nng_msg_body(nng_msg);
        const body_len = c.nng_msg_len(nng_msg);
        const body_slice: []const u8 = @as([*]const u8, @ptrCast(body))[0..body_len];

        const bus_msg = try BusMessage.deserialize(self.allocator, body_slice);
        c.nng_msg_free(nng_msg);
        return bus_msg;
    }

    /// 关闭 socket
    pub fn close(self: *Self) void {
        _ = c.nng_close(self.socket);
        self.allocator.free(self.url);
    }
};

// ════════════════════════════════════════════════════════════
//  单元测试
// ════════════════════════════════════════════════════════════

test "topic constants" {
    try std.testing.expect(TOPIC_AUDIT_LOG == 0x01);
    try std.testing.expect(TOPIC_CACHE_INVALIDATE == 0x02);
    try std.testing.expect(TOPIC_CAPTCHA_CLEANUP == 0x03);
    try std.testing.expect(TOPIC_SMS_SEND == 0x04);
}

test "BusMessage serialize/deserialize round-trip" {
    const allocator = std.testing.allocator;

    // 构造消息
    var map: json_mod.JsonObject = .{};
    const key = try allocator.dupe(u8, "action");
    const val = try allocator.dupe(u8, "login");
    try map.put(allocator, key, .{ .string = val });
    const payload: json_mod.JsonValue = .{ .object = map };

    const msg = BusMessage{
        .topic = TOPIC_AUDIT_LOG,
        .payload = payload,
    };

    // 序列化
    const wire = try msg.serialize(allocator);
    defer allocator.free(wire);

    // 序列化后释放原始消息的 payload（key/val/map 均由 deinit 释放）
    msg.deinit(allocator);

    // 验证前 4 字节是大端 topic
    try std.testing.expect(wire.len >= 4);
    const topic_be: [4]u8 = wire[0..4].*;
    const parsed_topic = std.mem.bigToNative(u32, @as(u32, @bitCast(topic_be)));
    try std.testing.expect(parsed_topic == TOPIC_AUDIT_LOG);

    // 反序列化
    const msg2 = try BusMessage.deserialize(allocator, wire);
    defer msg2.deinit(allocator);

    try std.testing.expect(msg2.topic == TOPIC_AUDIT_LOG);
    try std.testing.expect(msg2.payload == .object);
    const action = msg2.payload.getObjectKey("action");
    try std.testing.expect(action != null);
    try std.testing.expectEqualStrings("login", action.?.string);
}

test "BusMessage serialize with null payload" {
    const allocator = std.testing.allocator;

    const msg = BusMessage{
        .topic = TOPIC_CACHE_INVALIDATE,
        .payload = .null,
    };

    const wire = try msg.serialize(allocator);
    defer allocator.free(wire);

    const msg2 = try BusMessage.deserialize(allocator, wire);
    defer msg2.deinit(allocator);

    try std.testing.expect(msg2.topic == TOPIC_CACHE_INVALIDATE);
    try std.testing.expect(msg2.payload == .null);
}

test "BusMessage serialize with integer payload" {
    const allocator = std.testing.allocator;

    const msg = BusMessage{
        .topic = TOPIC_CAPTCHA_CLEANUP,
        .payload = .{ .integer = 42 },
    };

    const wire = try msg.serialize(allocator);
    defer allocator.free(wire);

    const msg2 = try BusMessage.deserialize(allocator, wire);
    defer msg2.deinit(allocator);

    try std.testing.expect(msg2.topic == TOPIC_CAPTCHA_CLEANUP);
    try std.testing.expect(msg2.payload == .integer);
    try std.testing.expect(msg2.payload.integer == 42);
}

test "BusMessage deserialize rejects short data" {
    const allocator = std.testing.allocator;
    const result = BusMessage.deserialize(allocator, "\x00\x01\x02");
    try std.testing.expectError(error.InvalidMessageFormat, result);
}

test "BusMessage deserialize with empty JSON payload" {
    const allocator = std.testing.allocator;

    // 4 字节 topic + 空 payload
    const wire = &[_]u8{ 0x00, 0x00, 0x00, 0x01 };
    const msg = try BusMessage.deserialize(allocator, wire);
    defer msg.deinit(allocator);

    try std.testing.expect(msg.topic == 0x01);
    try std.testing.expect(msg.payload == .null);
}

test "PendingQueue push and pop" {
    const allocator = std.testing.allocator;
    var queue = PendingQueue.init(allocator);
    defer queue.deinit();

    try std.testing.expect(queue.len() == 0);
    try std.testing.expect(queue.pop() == null);

    const data1 = try allocator.dupe(u8, "msg1");
    try queue.push(data1);
    try std.testing.expect(queue.len() == 1);

    const data2 = try allocator.dupe(u8, "msg2");
    try queue.push(data2);
    try std.testing.expect(queue.len() == 2);

    const popped1 = queue.pop().?;
    defer allocator.free(popped1);
    try std.testing.expectEqualStrings("msg1", popped1);

    const popped2 = queue.pop().?;
    defer allocator.free(popped2);
    try std.testing.expectEqualStrings("msg2", popped2);

    try std.testing.expect(queue.len() == 0);
}

test "PendingQueue overflow drops oldest" {
    const allocator = std.testing.allocator;
    var queue = PendingQueue.init(allocator);
    defer queue.deinit();

    // 填满队列 + 1
    var i: usize = 0;
    while (i <= MAX_PENDING) : (i += 1) {
        var buf: [16]u8 = undefined;
        const label = std.fmt.bufPrint(&buf, "msg{}", .{i}) catch unreachable;
        const data = try allocator.dupe(u8, label);
        try queue.push(data);
    }

    // 队列长度应为 MAX_PENDING（最旧的被丢弃）
    try std.testing.expect(queue.len() == MAX_PENDING);

    // 第一个应该是 msg1（msg0 被丢弃）
    const first = queue.pop().?;
    defer allocator.free(first);
    try std.testing.expectEqualStrings("msg1", first);
}

test "BusMessage wire format: big-endian topic" {
    const allocator = std.testing.allocator;

    const msg = BusMessage{
        .topic = 0x01020304,
        .payload = .{ .integer = 0 },
    };

    const wire = try msg.serialize(allocator);
    defer allocator.free(wire);

    // 大端序：0x01 0x02 0x03 0x04
    try std.testing.expect(wire[0] == 0x01);
    try std.testing.expect(wire[1] == 0x02);
    try std.testing.expect(wire[2] == 0x03);
    try std.testing.expect(wire[3] == 0x04);
}

test "BusMessage with array payload round-trip" {
    const allocator = std.testing.allocator;

    var arr: std.ArrayList(json_mod.JsonValue) = .empty;
    try arr.append(allocator, .{ .integer = 1 });
    try arr.append(allocator, .{ .integer = 2 });
    try arr.append(allocator, .{ .integer = 3 });

    const msg = BusMessage{
        .topic = TOPIC_SMS_SEND,
        .payload = .{ .array = arr },
    };
    defer msg.deinit(allocator);

    const wire = try msg.serialize(allocator);
    defer allocator.free(wire);

    const msg2 = try BusMessage.deserialize(allocator, wire);
    defer msg2.deinit(allocator);

    try std.testing.expect(msg2.topic == TOPIC_SMS_SEND);
    try std.testing.expect(msg2.payload == .array);
    try std.testing.expect(msg2.payload.array.items.len == 3);
    try std.testing.expect(msg2.payload.array.items[0].integer == 1);
    try std.testing.expect(msg2.payload.array.items[1].integer == 2);
    try std.testing.expect(msg2.payload.array.items[2].integer == 3);
}

// ── 需要 nng 运行时的测试（编译通过但跳过运行时） ──────────

test "Bus init/deinit" {
    if (true) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    var bus = try Bus.init(allocator, "inproc://bus_pub", "inproc://bus_sub");
    defer bus.deinit();
}

test "Bus publish and subscribe" {
    if (true) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    var bus = try Bus.init(allocator, "inproc://bus_pub2", "inproc://bus_sub2");
    defer bus.deinit();

    var received = false;
    const TestCtx = struct {
        flag: *bool,
    };
    var ctx = TestCtx{ .flag = &received };

    const testCallback = struct {
        fn callback(ctx_ptr: *anyopaque, msg: BusMessage) void {
            const test_ctx: *TestCtx = @ptrCast(@alignCast(ctx_ptr));
            _ = msg;
            test_ctx.flag.* = true;
        }
    }.callback;

    try bus.subscribe(TOPIC_AUDIT_LOG, testCallback, &ctx);

    const msg = BusMessage{
        .topic = TOPIC_AUDIT_LOG,
        .payload = .{ .string = "test audit" },
    };
    try bus.publish(msg);

    // 等待消息传递
    std.time.sleep(100 * std.time.ns_per_ms);
    try std.testing.expect(received);
}

test "PairChannel init and close" {
    if (true) return error.SkipZigTest;

    const allocator = std.testing.allocator;

    var server = try PairChannel.init(allocator, "inproc://pair_test", true);
    defer server.close();

    var client = try PairChannel.init(allocator, "inproc://pair_test", false);
    defer client.close();
}

test "PairChannel send and recv" {
    if (true) return error.SkipZigTest;

    const allocator = std.testing.allocator;

    var server = try PairChannel.init(allocator, "inproc://pair_test2", true);
    defer server.close();

    var client = try PairChannel.init(allocator, "inproc://pair_test2", false);
    defer client.close();

    const send_msg = BusMessage{
        .topic = TOPIC_CACHE_INVALIDATE,
        .payload = .{ .string = "user:123" },
    };
    try client.send(send_msg);

    const recv_msg = try server.recv();
    defer recv_msg.deinit(allocator);

    try std.testing.expect(recv_msg.topic == TOPIC_CACHE_INVALIDATE);
    try std.testing.expectEqualStrings("user:123", recv_msg.payload.string);
}
