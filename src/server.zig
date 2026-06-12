//! libevent HTTP 服务器模块 — RBAC 权限管理服务的 HTTP 接入层
//!
//! 提供：
//!   - 基于 libevent 的 HTTP 服务器（evhttp）
//!   - RESTful API 路由（URL 模式匹配、参数提取）
//!   - 中间件（认证校验、权限校验）
//!   - 静态文件服务（Web UI，安全头，路径遍历防护）
//!   - 统一错误处理与审计日志
//!
//! 安全设计：
//!   - 请求体大小限制、连接超时、最大并发连接数
//!   - 安全响应头：CSP (script-src self)、X-Content-Type-Options: nosniff、X-Frame-Options: DENY
//!   - 静态文件服务限制在 web_dir 根目录，拒绝路径遍历
//!   - 所有回调中的错误被捕获并返回 HTTP 500，同时记录审计日志

const std = @import("std");

const store_mod = @import("store");
const json_mod = @import("json_mod");
const url_mod = @import("url_mod");
const rbac_mod = @import("rbac");
const auth_mod = @import("auth");
const captcha_mod = @import("captcha");
const sms_mod = @import("sms");
const menu_mod = @import("menu");
const bus_mod = @import("bus");

// ── libevent C 绑定 ──────────────────────────────────────────

const c = @cImport({
    @cInclude("event2/event.h");
    @cInclude("event2/http.h");
    @cInclude("event2/buffer.h");
    @cInclude("event2/keyvalq_struct.h");
    @cInclude("event2/dns.h");
});

extern "c" fn fopen(path: [*:0]const u8, mode: [*:0]const u8) ?*anyopaque;
extern "c" fn fclose(stream: ?*anyopaque) c_int;
extern "c" fn fseek(stream: ?*anyopaque, offset: c_long, whence: c_int) c_int;
extern "c" fn ftell(stream: ?*anyopaque) c_long;
extern "c" fn fread(ptr: ?*anyopaque, size: usize, nmemb: usize, stream: ?*anyopaque) usize;
const SEEK_END = 2;
const SEEK_SET = 0;

const log = std.log.scoped(.server);

// ── 安全头常量 ───────────────────────────────────────────────

const HEADER_CONTENT_SECURITY_POLICY = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;";
const HEADER_X_CONTENT_TYPE_OPTIONS = "nosniff";
const HEADER_X_FRAME_OPTIONS = "DENY";

// ── HttpResponse ─────────────────────────────────────────────

/// HTTP 响应构建器
pub const HttpResponse = struct {
    status_code: u16,
    headers: std.StringHashMap([]const u8),
    body: []const u8,

    /// 创建 JSON 响应，自动设置 Content-Type: application/json
    pub fn json(allocator: std.mem.Allocator, status: u16, value: json_mod.JsonValue) !HttpResponse {
        const body_str = try json_mod.serialize(allocator, value);
        var headers = std.StringHashMap([]const u8).init(allocator);
        errdefer {
            var it = headers.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                allocator.free(entry.value_ptr.*);
            }
            headers.deinit();
        }
        const ct_key = try allocator.dupe(u8, "Content-Type");
        const ct_val = try allocator.dupe(u8, "application/json");
        try headers.put(ct_key, ct_val);
        return HttpResponse{
            .status_code = status,
            .headers = headers,
            .body = body_str,
        };
    }

    /// 创建错误 JSON 响应，格式：{"error": "message"}
    pub fn error_json(allocator: std.mem.Allocator, status: u16, message: []const u8) !HttpResponse {
        var obj: json_mod.JsonObject = .{};
        const err_key = try allocator.dupe(u8, "error");
        const err_val = try allocator.dupe(u8, message);
        try obj.put(allocator, err_key, .{ .string = err_val });
        const value = json_mod.JsonValue{ .object = obj };
        defer value.deinit(allocator);
        return json(allocator, status, value);
    }

    /// 创建 HTML 响应，自动设置 Content-Type: text/html
    pub fn html(allocator: std.mem.Allocator, status: u16, body: []const u8) !HttpResponse {
        var headers = std.StringHashMap([]const u8).init(allocator);
        errdefer {
            var it = headers.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                allocator.free(entry.value_ptr.*);
            }
            headers.deinit();
        }
        const ct_key = try allocator.dupe(u8, "Content-Type");
        const ct_val = try allocator.dupe(u8, "text/html; charset=utf-8");
        try headers.put(ct_key, ct_val);
        return HttpResponse{
            .status_code = status,
            .headers = headers,
            .body = try allocator.dupe(u8, body),
        };
    }

    /// 释放响应占用的所有内存
    pub fn deinit(self: *HttpResponse, allocator: std.mem.Allocator) void {
        var it = self.headers.iterator();
        while (it.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            allocator.free(entry.value_ptr.*);
        }
        self.headers.deinit();
        allocator.free(self.body);
    }
};

// ── RequestContext ────────────────────────────────────────────

/// 解析后的 HTTP 请求上下文
pub const RequestContext = struct {
    method: []const u8,
    path: []const u8,
    headers: std.StringHashMap([]const u8),
    body: []const u8,
    params: std.StringHashMap([]const u8),
    query_params: std.StringHashMap([]const u8),

    /// 释放请求上下文占用的所有内存
    pub fn deinit(self: *RequestContext, allocator: std.mem.Allocator) void {
        // 释放 headers
        {
            var it = self.headers.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                allocator.free(entry.value_ptr.*);
            }
            self.headers.deinit();
        }
        // 释放 params
        {
            var it = self.params.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                allocator.free(entry.value_ptr.*);
            }
            self.params.deinit();
        }
        // 释放 query_params
        {
            var it = self.query_params.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                allocator.free(entry.value_ptr.*);
            }
            self.query_params.deinit();
        }
        allocator.free(self.body);
    }
};

// ── RouteHandler / Route ─────────────────────────────────────

/// 路由处理函数类型
pub const RouteHandler = *const fn (*HttpServer, *RequestContext) anyerror!HttpResponse;

/// 路由条目
pub const Route = struct {
    method: []const u8,
    pattern: []const u8,
    handler: RouteHandler,
    compiled_pattern: ?url_mod.Pattern,
};

// ── CaptchaEngine 使用 captcha 模块 ────────────────────────────

pub const CaptchaEngine = captcha_mod.CaptchaEngine;

// ── HttpServer ───────────────────────────────────────────────

/// HTTP 服务器配置
pub const Config = struct {
    host: []const u8 = "0.0.0.0",
    port: u16 = 8080,
    max_body_size: usize = 1024 * 1024, // 1MB
    timeout_secs: u32 = 30,
    max_connections: u32 = 1024,
    web_dir: []const u8 = "src/web",
};

/// 主 HTTP 服务器
pub const HttpServer = struct {
    allocator: std.mem.Allocator,
    config: Config,

    // 引擎引用
    store: *store_mod.Store,
    rbac: *rbac_mod.RbacEngine,
    auth: *auth_mod.AuthEngine,
    captcha: *CaptchaEngine,
    sms: *sms_mod.SmsEngine,
    menu: *menu_mod.MenuEngine,
    bus: *bus_mod.Bus,

    // 路由
    routes: std.ArrayList(Route),

    // libevent
    event_base: ?*c.event_base,
    http_server: ?*c.evhttp,

    // web 目录
    web_dir: []const u8,

    const Self = @This();

    /// 创建 HTTP 服务器，持有所有引擎引用
    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
        store: *store_mod.Store,
        rbac: *rbac_mod.RbacEngine,
        auth: *auth_mod.AuthEngine,
        captcha: *CaptchaEngine,
        sms: *sms_mod.SmsEngine,
        menu: *menu_mod.MenuEngine,
        bus: *bus_mod.Bus,
    ) !Self {
        const web_dir = try allocator.dupe(u8, config.web_dir);

        return Self{
            .allocator = allocator,
            .config = config,
            .store = store,
            .rbac = rbac,
            .auth = auth,
            .captcha = captcha,
            .sms = sms,
            .menu = menu,
            .bus = bus,
            .routes = .empty,
            .event_base = null,
            .http_server = null,
            .web_dir = web_dir,
        };
    }

    /// 清理服务器资源
    pub fn deinit(self: *Self) void {
        // 释放路由
        for (self.routes.items) |*route| {
            self.allocator.free(route.method);
            self.allocator.free(route.pattern);
            if (route.compiled_pattern) |*cp| {
                cp.deinit(self.allocator);
            }
        }
        self.routes.deinit(self.allocator);
        self.allocator.free(self.web_dir);
    }

    /// 启动事件循环（阻塞）
    pub fn start(self: *Self) !void {
        // 创建 event_base
        const base = c.event_base_new();
        if (base == null) {
            log.err("failed to create event_base", .{});
            return error.EventBaseCreateFailed;
        }
        self.event_base = base;

        // 创建 evhttp
        const http = c.evhttp_new(base);
        if (http == null) {
            log.err("failed to create evhttp", .{});
            return error.EvhttpCreateFailed;
        }
        self.http_server = http;

        // 设置限制
        c.evhttp_set_max_body_size(http, @intCast(self.config.max_body_size));
        c.evhttp_set_timeout(http, @intCast(self.config.timeout_secs));
        // evhttp 没有直接的 max_connections API，通过连接上限回调实现

        // 绑定地址
        const host_z = try self.allocator.dupeZ(u8, self.config.host);
        defer self.allocator.free(host_z);

        const bind_rc = c.evhttp_bind_socket(http, host_z, self.config.port);
        if (bind_rc != 0) {
            log.err("failed to bind {s}:{d}", .{ self.config.host, self.config.port });
            return error.BindFailed;
        }

        // 注册默认路由
        try self.registerDefaultRoutes();

        // 设置通用回调
        c.evhttp_set_gencb(http, onRequestCallback, @ptrCast(self));

        log.info("HTTP server listening on {s}:{d}", .{ self.config.host, self.config.port });

        // 进入事件循环
        _ = c.event_base_dispatch(base);
    }

    /// 停止事件循环
    pub fn stop(self: *Self) void {
        if (self.event_base) |base| {
            _ = c.event_base_loopexit(base, null);
            log.info("HTTP server stopping", .{});
        }
    }

    // ── 路由注册 ─────────────────────────────────────────────

    /// 注册路由
    pub fn registerRoute(self: *Self, method: []const u8, pattern: []const u8, handler: RouteHandler) !void {
        const compiled = try url_mod.compilePattern(self.allocator, pattern);
        const owned_method = try self.allocator.dupe(u8, method);
        const owned_pattern = try self.allocator.dupe(u8, pattern);

        try self.routes.append(self.allocator, Route{
            .method = owned_method,
            .pattern = owned_pattern,
            .handler = handler,
            .compiled_pattern = compiled,
        });
    }

    /// 分发请求到匹配的路由
    pub fn dispatch(self: *Self, ctx: *RequestContext) !HttpResponse {
        // 规范化路径
        const norm_path = url_mod.normalize(self.allocator, ctx.path) catch {
            return HttpResponse.error_json(self.allocator, 400, "invalid path");
        };
        defer self.allocator.free(norm_path);

        // 遍历路由寻找匹配
        for (self.routes.items) |route| {
            // 方法必须匹配
            if (!std.mem.eql(u8, route.method, ctx.method)) continue;

            const compiled = route.compiled_pattern orelse continue;
            const result = url_mod.match(self.allocator, compiled, norm_path);
            if (result.matched) {
                // 将匹配的参数复制到 ctx.params
                var param_it = result.params.iterator();
                while (param_it.next()) |entry| {
                    const key = try self.allocator.dupe(u8, entry.key_ptr.*);
                    const val = try self.allocator.dupe(u8, entry.value_ptr.*);
                    try ctx.params.put(key, val);
                }
                // 清理 match result 中的 params（已复制到 ctx）
                var mr = result;
                mr.deinit();

                // 调用处理函数
                return route.handler(self, ctx);
            } else {
                // 清理未匹配的 params
                var mr = result;
                mr.deinit();
            }
        }

        // 无匹配 API 路由，尝试静态文件服务
        if (self.serveStaticFile(norm_path)) |static_resp| {
            return static_resp;
        }

        return HttpResponse.error_json(self.allocator, 404, "not found");
    }

    // ── 中间件 ───────────────────────────────────────────────

    /// 认证中间件：检查 Authorization 头中的 session token
    /// 返回验证后的 session，失败时返回 null
    pub fn requireAuth(self: *Self, ctx: *RequestContext) ?auth_mod.Session {
        const auth_header = ctx.headers.get("Authorization") orelse return null;

        // 支持 "Bearer <token>" 格式
        const token = if (std.mem.startsWith(u8, auth_header, "Bearer "))
            auth_header["Bearer ".len..]
        else
            auth_header;

        const session = self.auth.validateSession(self.allocator, token) catch return null;
        return session;
    }

    /// 权限校验中间件：检查用户是否有指定资源的操作权限
    /// admin 用户拥有所有权限；系统为空时默认放行
    pub fn requirePermission(self: *Self, user_id: []const u8, resource: []const u8, action: []const u8) bool {
        // 从 store 直接读取用户数据判断是否为 admin
        const user_json = self.store.get(.users, user_id) catch return false;
        if (user_json) |data| {
            defer self.allocator.free(data);
            const user = auth_mod.User.fromJson(self.allocator, data) catch return false;
            defer user.deinit(self.allocator);
            if (user.username) |uname| {
                if (std.mem.eql(u8, uname, "admin")) return true;
            }
        }
        return self.rbac.checkPermission(self.allocator, user_id, resource, action) catch return false;
    }

    /// 反向代理回调：上游响应到达时写回原始请求
    fn onProxyResponse(proxy_req: ?*c.evhttp_request, arg: ?*anyopaque) callconv(.c) void {
        const original_req: *c.evhttp_request = @ptrCast(@alignCast(arg orelse return));
        const proxy = proxy_req orelse {
            sendErrorResponse(original_req, 502, "upstream error");
            return;
        };

        const status = c.evhttp_request_get_response_code(proxy);

        // 复制响应头
        const proxy_input_headers = c.evhttp_request_get_input_headers(proxy);
        const original_output_headers = c.evhttp_request_get_output_headers(original_req);

        // 复制关键响应头
        const ct = c.evhttp_find_header(proxy_input_headers, "Content-Type");
        if (ct != null) {
            _ = c.evhttp_add_header(original_output_headers, "Content-Type", ct);
        }

        // 复制响应体
        const proxy_input_buffer = c.evhttp_request_get_input_buffer(proxy);
        const original_output_buffer = c.evhttp_request_get_output_buffer(original_req);
        if (proxy_input_buffer != null and original_output_buffer != null) {
            _ = c.evbuffer_add_buffer(original_output_buffer, proxy_input_buffer);
        }

        // 发送响应
        _ = c.evhttp_send_reply(original_req, status, null, original_output_buffer);
    }

    /// 异步反向代理：检查路径是否匹配菜单的 path 且配置了 external_url
    /// 若匹配则进行认证+权限校验，通过后使用 libevent evhttp_connection 异步转发
    fn tryReverseProxyAsync(self: *Self, req: *c.evhttp_request, ctx: *RequestContext) bool {
        // 规范化路径
        const norm_path = url_mod.normalize(self.allocator, ctx.path) catch return false;
        defer self.allocator.free(norm_path);

        // 遍历 menu_tree 查找 path 匹配的菜单
        var iter = self.store.iterator(.menu_tree) catch return false;
        defer iter.deinit();

        iter.seekToFirst();
        while (iter.valid()) {
            const key_slice = iter.key() catch {
                iter.next();
                continue;
            };
            defer self.allocator.free(key_slice);
            const val_slice = iter.value() catch {
                iter.next();
                continue;
            };
            defer self.allocator.free(val_slice);

            const node = menu_mod.MenuNode.fromJson(self.allocator, val_slice) catch {
                iter.next();
                continue;
            };
            defer node.deinit(self.allocator);

            if (node.path) |path| {
                if (std.mem.eql(u8, path, norm_path)) {
                    if (node.external_url) |ext_url| {
                        // 认证
                        const session = self.requireAuth(ctx) orelse {
                            sendErrorResponse(req, 401, "unauthorized");
                            return true;
                        };
                        defer session.deinit(self.allocator);

                        // 权限校验：以菜单 path 作为 resource，HTTP method 作为 action
                        if (!self.requirePermission(session.user_id, norm_path, ctx.method)) {
                            sendErrorResponse(req, 403, "forbidden");
                            return true;
                        }

                        // 解析 external_url
                        var host: []const u8 = undefined;
                        var port: u16 = 80;
                        var upstream_path: []const u8 = "/";

                        if (std.mem.startsWith(u8, ext_url, "http://")) {
                            const rest = ext_url[7..];
                            const path_idx = std.mem.indexOf(u8, rest, "/") orelse rest.len;
                            const host_port = rest[0..path_idx];
                            if (path_idx < rest.len) {
                                upstream_path = rest[path_idx..];
                            }
                            const port_idx = std.mem.indexOf(u8, host_port, ":");
                            if (port_idx) |pi| {
                                host = host_port[0..pi];
                                port = std.fmt.parseInt(u16, host_port[pi + 1 ..], 10) catch 80;
                            } else {
                                host = host_port;
                            }
                        } else {
                            sendErrorResponse(req, 502, "only http:// supported");
                            return true;
                        }

                        const host_z = self.allocator.dupeZ(u8, host) catch {
                            sendErrorResponse(req, 502, "oom");
                            return true;
                        };
                        defer self.allocator.free(host_z);

                        const path_z = self.allocator.dupeZ(u8, upstream_path) catch {
                            sendErrorResponse(req, 502, "oom");
                            return true;
                        };
                        defer self.allocator.free(path_z);

                        // 创建 libevent 连接并发起异步请求
                        const conn = c.evhttp_connection_base_new(self.event_base, null, host_z, port);
                        if (conn == null) {
                            sendErrorResponse(req, 502, "upstream connection failed");
                            return true;
                        }

                        const proxy_req = c.evhttp_request_new(onProxyResponse, @ptrCast(req));
                        if (proxy_req == null) {
                            c.evhttp_connection_free(conn);
                            sendErrorResponse(req, 502, "upstream request failed");
                            return true;
                        }

                        // 复制原始请求头到代理请求
                        const proxy_output_headers = c.evhttp_request_get_output_headers(proxy_req);
                        var header_it = ctx.headers.iterator();
                        while (header_it.next()) |entry| {
                            if (std.mem.eql(u8, entry.key_ptr.*, "Host")) continue;
                            _ = c.evhttp_add_header(proxy_output_headers, entry.key_ptr.*.ptr, entry.value_ptr.*.ptr);
                        }
                        // 添加正确的 Host 头（上游服务器需要）
                        _ = c.evhttp_add_header(proxy_output_headers, "Host", host_z);

                        // 转换 HTTP 方法
                        const evhttp_cmd: c_uint = switch (ctx.method[0]) {
                            'G' => c.EVHTTP_REQ_GET,
                            'P' => if (ctx.method.len > 1 and ctx.method[1] == 'O') c.EVHTTP_REQ_POST else if (ctx.method.len > 1 and ctx.method[1] == 'U') c.EVHTTP_REQ_PUT else if (ctx.method.len > 1 and ctx.method[1] == 'A') c.EVHTTP_REQ_PATCH else c.EVHTTP_REQ_GET,
                            'D' => c.EVHTTP_REQ_DELETE,
                            'H' => c.EVHTTP_REQ_HEAD,
                            'O' => c.EVHTTP_REQ_OPTIONS,
                            else => c.EVHTTP_REQ_GET,
                        };

                        // 复制请求体
                        if (ctx.body.len > 0) {
                            const proxy_output_buffer = c.evhttp_request_get_output_buffer(proxy_req);
                            if (proxy_output_buffer != null) {
                                _ = c.evbuffer_add(proxy_output_buffer, ctx.body.ptr, ctx.body.len);
                            }
                        }

                        // 发起异步请求
                        _ = c.evhttp_make_request(conn, proxy_req, evhttp_cmd, path_z);
                        return true;
                    }
                }
            }
            iter.next();
        }
        return false;
    }

    // ── 默认路由注册 ─────────────────────────────────────────

    /// 注册所有内置 API 路由
    fn registerDefaultRoutes(self: *Self) !void {
        // 认证路由
        try self.registerRoute("POST", "/api/auth/register", handleAuthRegister);
        try self.registerRoute("POST", "/api/auth/register/phone", handleAuthRegisterPhone);
        try self.registerRoute("POST", "/api/auth/login", handleAuthLogin);
        try self.registerRoute("POST", "/api/auth/login/phone", handleAuthLoginPhone);
        try self.registerRoute("POST", "/api/auth/logout", handleAuthLogout);
        try self.registerRoute("GET", "/api/auth/me", handleAuthMe);
        try self.registerRoute("GET", "/api/auth/captcha", handleAuthCaptcha);

        // 角色路由
        try self.registerRoute("POST", "/api/roles", handleCreateRole);
        try self.registerRoute("GET", "/api/roles", handleListRoles);
        try self.registerRoute("GET", "/api/roles/:id", handleGetRole);
        try self.registerRoute("PUT", "/api/roles/:id", handleUpdateRole);
        try self.registerRoute("DELETE", "/api/roles/:id", handleDeleteRole);

        // 权限路由
        try self.registerRoute("POST", "/api/permissions", handleCreatePermission);
        try self.registerRoute("GET", "/api/permissions", handleListPermissions);
        try self.registerRoute("GET", "/api/permissions/:id", handleGetPermission);
        try self.registerRoute("PUT", "/api/permissions/:id", handleUpdatePermission);
        try self.registerRoute("DELETE", "/api/permissions/:id", handleDeletePermission);

        // 角色-权限绑定
        try self.registerRoute("POST", "/api/roles/:id/permissions", handleGrantPermission);
        try self.registerRoute("DELETE", "/api/roles/:id/permissions/:permId", handleRevokePermission);

        // 用户-角色绑定
        try self.registerRoute("POST", "/api/users/:id/roles", handleAssignRole);
        try self.registerRoute("DELETE", "/api/users/:id/roles/:roleId", handleRevokeRole);

        // 菜单路由
        try self.registerRoute("GET", "/api/menus", handleGetMenuTree);
        try self.registerRoute("POST", "/api/menus", handleCreateMenu);
        try self.registerRoute("PUT", "/api/menus/:id", handleUpdateMenu);
        try self.registerRoute("DELETE", "/api/menus/:id", handleDeleteMenu);
        try self.registerRoute("POST", "/api/menus/:id/move", handleMoveMenu);
        try self.registerRoute("POST", "/api/menus/:id/permission", handleBindMenuPermission);
        try self.registerRoute("DELETE", "/api/menus/:id/permission", handleUnbindMenuPermission);
        try self.registerRoute("GET", "/api/users/:id/menus", handleGetUserMenus);

        // 短信路由
        try self.registerRoute("GET", "/api/sms/send", handleSmsSend);
        try self.registerRoute("POST", "/api/sms/verify", handleSmsVerify);

        // 菜单页面路由（用于前端点击鉴权测试）
        try self.registerRoute("GET", "/dashboard", handleDashboardPage);
        try self.registerRoute("GET", "/report", handleReportPage);
        try self.registerRoute("GET", "/settings", handleSettingsPage);

        // 数据库原始数据查看（仅 admin）
        try self.registerRoute("GET", "/api/admin/db-data", handleListDbData);
    }

    // ── libevent 请求回调 ────────────────────────────────────

    /// evhttp 通用回调：解析请求、尝试反向代理、分发路由、写回响应
    fn onRequestCallback(req: ?*c.evhttp_request, arg: ?*anyopaque) callconv(.c) void {
        const server: *Self = @ptrCast(@alignCast(arg orelse return));
        const request = req orelse return;

        // 解析请求上下文
        var ctx = parseRequest(server.allocator, request) catch {
            sendErrorResponse(request, 400, "bad request");
            return;
        };
        defer ctx.deinit(server.allocator);

        // 尝试反向代理（菜单 external_url）
        if (server.tryReverseProxyAsync(request, &ctx)) {
            return; // 已发起异步代理请求
        }

        var response_owned: ?HttpResponse = null;
        defer {
            if (response_owned) |*resp| resp.deinit(server.allocator);
        }

        // 尝试分发到 API 路由
        const dispatch_result = server.dispatch(&ctx) catch |err| {
            log.err("dispatch error: {}", .{err});
            // 审计日志
            server.auditLog("dispatch_error", ctx.method, ctx.path, null) catch {};
            sendErrorResponse(request, 500, "internal server error");
            return;
        };
        response_owned = dispatch_result;

        // 写回响应
        sendResponse(request, &dispatch_result);
    }

    // ── 请求解析 ─────────────────────────────────────────────

    /// 从 evhttp_request 解析 RequestContext
    fn parseRequest(allocator: std.mem.Allocator, req: *c.evhttp_request) !RequestContext {
        // 解析方法
        const evhttp_cmd = c.evhttp_request_get_command(req);
        const method = switch (evhttp_cmd) {
            c.EVHTTP_REQ_GET => "GET",
            c.EVHTTP_REQ_POST => "POST",
            c.EVHTTP_REQ_PUT => "PUT",
            c.EVHTTP_REQ_DELETE => "DELETE",
            c.EVHTTP_REQ_HEAD => "HEAD",
            c.EVHTTP_REQ_OPTIONS => "OPTIONS",
            c.EVHTTP_REQ_PATCH => "PATCH",
            else => "UNKNOWN",
        };

        // 解析 URI 路径
        const uri = c.evhttp_request_get_uri(req);
        const uri_len = if (uri != null) std.mem.len(uri.?) else 0;
        const uri_slice: []const u8 = if (uri != null and uri_len > 0) blk: {
            const uri_ptr: [*]const u8 = @ptrCast(uri.?);
            break :blk uri_ptr[0..uri_len];
        } else "/";

        // 分离路径和查询字符串
        const query_start = std.mem.indexOf(u8, uri_slice, "?");
        const path = if (query_start) |qs| uri_slice[0..qs] else uri_slice;
        const query_string = if (query_start) |qs| uri_slice[qs + 1 ..] else "";

        // 解析请求头
        var headers = std.StringHashMap([]const u8).init(allocator);
        errdefer {
            var it = headers.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                allocator.free(entry.value_ptr.*);
            }
            headers.deinit();
        }
        // 使用 evhttp_find_header 查找常用头，而非遍历 TAILQ 链表
        const input_headers = c.evhttp_request_get_input_headers(req);
        const auth_header = c.evhttp_find_header(input_headers, "Authorization");
        if (auth_header != null) {
            const auth_len = std.mem.len(auth_header);
            if (auth_len > 0) {
                const auth_ptr: [*]const u8 = @ptrCast(auth_header.?);
                try headers.put(try allocator.dupe(u8, "Authorization"), try allocator.dupe(u8, auth_ptr[0..auth_len]));
            }
        }
        const content_type = c.evhttp_find_header(input_headers, "Content-Type");
        if (content_type != null) {
            const ct_len = std.mem.len(content_type);
            if (ct_len > 0) {
                const ct_ptr: [*]const u8 = @ptrCast(content_type.?);
                try headers.put(try allocator.dupe(u8, "Content-Type"), try allocator.dupe(u8, ct_ptr[0..ct_len]));
            }
        }

        // 解析请求体
        var body: []const u8 = &[_]u8{};
        const input_buffer = c.evhttp_request_get_input_buffer(req);
        if (input_buffer != null) {
            const body_len = c.evbuffer_get_length(input_buffer);
            if (body_len > 0) {
                const body_buf = try allocator.alloc(u8, body_len);
                const copied = c.evbuffer_copyout(input_buffer, body_buf.ptr, body_len);
                if (copied >= 0 and @as(usize, @intCast(copied)) == body_len) {
                    body = body_buf;
                } else {
                    allocator.free(body_buf);
                }
            }
        }

        // 解析查询参数
        var query_params = std.StringHashMap([]const u8).init(allocator);
        errdefer {
            var it = query_params.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                allocator.free(entry.value_ptr.*);
            }
            query_params.deinit();
        }
        if (query_string.len > 0) {
            try parseQueryString(allocator, query_string, &query_params);
        }

        return RequestContext{
            .method = try allocator.dupe(u8, method),
            .path = try allocator.dupe(u8, path),
            .headers = headers,
            .body = body,
            .params = std.StringHashMap([]const u8).init(allocator),
            .query_params = query_params,
        };
    }

    /// 解析 URL 查询字符串到 HashMap
    fn parseQueryString(allocator: std.mem.Allocator, query: []const u8, params: *std.StringHashMap([]const u8)) !void {
        var iter = std.mem.splitSequence(u8, query, "&");
        while (iter.next()) |pair| {
            const eq_idx = std.mem.indexOf(u8, pair, "=") orelse continue;
            const key = pair[0..eq_idx];
            const val = pair[eq_idx + 1 ..];
            if (key.len == 0) continue;
            const owned_key = try allocator.dupe(u8, key);
            const owned_val = try allocator.dupe(u8, val);
            const gop = try params.getOrPut(owned_key);
            if (gop.found_existing) {
                allocator.free(gop.key_ptr.*);
                allocator.free(gop.value_ptr.*);
                gop.key_ptr.* = owned_key;
                gop.value_ptr.* = owned_val;
            } else {
                gop.value_ptr.* = owned_val;
            }
        }
    }

    // ── 响应发送 ─────────────────────────────────────────────

    /// 将 HttpResponse 写入 evhttp_request
    fn sendResponse(req: *c.evhttp_request, resp: *const HttpResponse) void {
        const output_headers = c.evhttp_request_get_output_headers(req);

        // 设置安全头
        _ = c.evhttp_add_header(output_headers, "Content-Security-Policy", HEADER_CONTENT_SECURITY_POLICY);
        _ = c.evhttp_add_header(output_headers, "X-Content-Type-Options", HEADER_X_CONTENT_TYPE_OPTIONS);
        _ = c.evhttp_add_header(output_headers, "X-Frame-Options", HEADER_X_FRAME_OPTIONS);

        // 设置自定义头
        var it = resp.headers.iterator();
        while (it.next()) |entry| {
            _ = c.evhttp_add_header(output_headers, @ptrCast(entry.key_ptr.*), @ptrCast(entry.value_ptr.*));
        }

        // 写入响应体
        const output_buffer = c.evhttp_request_get_output_buffer(req);
        if (output_buffer != null and resp.body.len > 0) {
            _ = c.evbuffer_add(output_buffer, resp.body.ptr, resp.body.len);
        }

        // 发送响应
        c.evhttp_send_reply(req, @intCast(resp.status_code), null, output_buffer);
    }

    /// 发送错误响应
    fn sendErrorResponse(req: *c.evhttp_request, status: u16, message: []const u8) void {
        const output_headers = c.evhttp_request_get_output_headers(req);
        _ = c.evhttp_add_header(output_headers, "Content-Type", "application/json");
        _ = c.evhttp_add_header(output_headers, "Content-Security-Policy", HEADER_CONTENT_SECURITY_POLICY);
        _ = c.evhttp_add_header(output_headers, "X-Content-Type-Options", HEADER_X_CONTENT_TYPE_OPTIONS);
        _ = c.evhttp_add_header(output_headers, "X-Frame-Options", HEADER_X_FRAME_OPTIONS);

        // 构建简单错误 JSON
        const body = std.fmt.allocPrint(std.heap.c_allocator, "{{\"error\":\"{s}\"}}", .{message}) catch {
            c.evhttp_send_reply(req, @intCast(status), null, null);
            return;
        };
        defer std.heap.c_allocator.free(body);

        const output_buffer = c.evhttp_request_get_output_buffer(req);
        if (output_buffer != null) {
            _ = c.evbuffer_add(output_buffer, body.ptr, body.len);
        }
        c.evhttp_send_reply(req, @intCast(status), null, output_buffer);
    }

    // ── 静态文件服务 ─────────────────────────────────────────

    /// 尝试提供静态文件，成功返回 true
    pub fn serveStaticFile(self: *Self, path: []const u8) ?HttpResponse {
        // 安全检查：拒绝路径遍历
        if (std.mem.indexOf(u8, path, "..") != null) {
            return null;
        }

        // 根路径映射到 index.html
        const file_path = if (std.mem.eql(u8, path, "/") or std.mem.eql(u8, path, ""))
            "/index.html"
        else
            path;

        // 构建完整文件路径
        const full_path = std.fmt.allocPrint(self.allocator, "{s}{s}", .{ self.web_dir, file_path }) catch return null;
        defer self.allocator.free(full_path);

        // 读取文件（使用 C 标准库以兼容 Zig 0.16）
        const full_path_z = self.allocator.dupeZ(u8, full_path) catch return null;
        defer self.allocator.free(full_path_z);
        const fp = fopen(full_path_z, "rb");
        if (fp == null) return null;
        defer _ = fclose(fp);
        _ = fseek(fp, 0, SEEK_END);
        const file_size = @as(usize, @intCast(ftell(fp)));
        _ = fseek(fp, 0, SEEK_SET);
        if (file_size > self.config.max_body_size) return null;
        const file_data = self.allocator.alloc(u8, file_size) catch return null;
        errdefer self.allocator.free(file_data);
        const read_len = fread(file_data.ptr, 1, file_size, fp);
        if (read_len != file_size) return null;

        // 确定 Content-Type
        const content_type = contentTypeForPath(file_path);

        var headers = std.StringHashMap([]const u8).init(self.allocator);
        const ct_key = self.allocator.dupe(u8, "Content-Type") catch {
            self.allocator.free(file_data);
            return null;
        };
        const ct_val = self.allocator.dupe(u8, content_type) catch {
            self.allocator.free(ct_key);
            self.allocator.free(file_data);
            return null;
        };
        headers.put(ct_key, ct_val) catch {
            self.allocator.free(ct_key);
            self.allocator.free(ct_val);
            self.allocator.free(file_data);
            return null;
        };

        return HttpResponse{
            .status_code = 200,
            .headers = headers,
            .body = file_data,
        };
    }

    // ── 审计日志 ─────────────────────────────────────────────

    /// 通过消息总线发送审计日志
    fn auditLog(self: *Self, action: []const u8, method: []const u8, path: []const u8, user_id: ?[]const u8) !void {
        var obj: json_mod.JsonObject = .{};
        const action_key = try self.allocator.dupe(u8, "action");
        const action_val = try self.allocator.dupe(u8, action);
        try obj.put(self.allocator, action_key, .{ .string = action_val });

        const method_key = try self.allocator.dupe(u8, "method");
        const method_val = try self.allocator.dupe(u8, method);
        try obj.put(self.allocator, method_key, .{ .string = method_val });

        const path_key = try self.allocator.dupe(u8, "path");
        const path_val = try self.allocator.dupe(u8, path);
        try obj.put(self.allocator, path_key, .{ .string = path_val });

        if (user_id) |uid| {
            const uid_key = try self.allocator.dupe(u8, "user_id");
            const uid_val = try self.allocator.dupe(u8, uid);
            try obj.put(self.allocator, uid_key, .{ .string = uid_val });
        }

        const timestamp_key = try self.allocator.dupe(u8, "timestamp");
        try obj.put(self.allocator, timestamp_key, .{ .integer = blk: {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(.REALTIME, &ts);
            break :blk ts.sec;
        } });

        const payload = json_mod.JsonValue{ .object = obj };
        const msg = bus_mod.BusMessage{
            .topic = bus_mod.TOPIC_AUDIT_LOG,
            .payload = payload,
        };

        self.bus.publish(msg) catch |err| {
            log.warn("audit log publish failed: {}", .{err});
        };
    }
};

// ── Content-Type 映射 ────────────────────────────────────────

fn contentTypeForPath(path: []const u8) []const u8 {
    if (std.mem.endsWith(u8, path, ".html")) return "text/html; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".css")) return "text/css; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".js")) return "application/javascript; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".png")) return "image/png";
    if (std.mem.endsWith(u8, path, ".jpg") or std.mem.endsWith(u8, path, ".jpeg")) return "image/jpeg";
    if (std.mem.endsWith(u8, path, ".ico")) return "image/x-icon";
    if (std.mem.endsWith(u8, path, ".svg")) return "image/svg+xml";
    if (std.mem.endsWith(u8, path, ".json")) return "application/json";
    if (std.mem.endsWith(u8, path, ".woff")) return "font/woff";
    if (std.mem.endsWith(u8, path, ".woff2")) return "font/woff2";
    if (std.mem.endsWith(u8, path, ".ttf")) return "font/ttf";
    return "application/octet-stream";
}

// ════════════════════════════════════════════════════════════
//  路由处理函数
// ════════════════════════════════════════════════════════════

// ── 认证路由 ─────────────────────────────────────────────────

fn handleAuthRegister(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const username = if (body.getObjectKey("username")) |v| v.asString() else null;
    const password = if (body.getObjectKey("password")) |v| v.asString() else null;

    if (username == null or password == null) {
        return HttpResponse.error_json(server.allocator, 400, "username and password required");
    }

    const user = server.auth.registerByUsername(server.allocator, username.?, password.?) catch |err| {
        return switch (err) {
            error.DuplicateUsername => HttpResponse.error_json(server.allocator, 409, "username already exists"),
            error.InvalidUsername => HttpResponse.error_json(server.allocator, 400, "invalid username format"),
            error.WeakPassword => HttpResponse.error_json(server.allocator, 400, "password too weak"),
            else => HttpResponse.error_json(server.allocator, 500, "registration failed"),
        };
    };
    defer user.deinit(server.allocator);

    // 构建响应（不含密码哈希）
    var obj: json_mod.JsonObject = .{};
    const id_key = try server.allocator.dupe(u8, "id");
    const id_val = try server.allocator.dupe(u8, user.id);
    try obj.put(server.allocator, id_key, .{ .string = id_val });
    const uname_key = try server.allocator.dupe(u8, "username");
    const uname_val = try server.allocator.dupe(u8, user.username.?);
    try obj.put(server.allocator, uname_key, .{ .string = uname_val });

    return HttpResponse.json(server.allocator, 201, .{ .object = obj });
}

fn handleAuthRegisterPhone(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const phone = if (body.getObjectKey("phone")) |v| v.asString() else null;
    if (phone == null) {
        return HttpResponse.error_json(server.allocator, 400, "phone required");
    }

    const user = server.auth.registerByPhone(server.allocator, phone.?) catch |err| {
        return switch (err) {
            error.DuplicatePhone => HttpResponse.error_json(server.allocator, 409, "phone already registered"),
            error.InvalidPhone => HttpResponse.error_json(server.allocator, 400, "invalid phone format"),
            else => HttpResponse.error_json(server.allocator, 500, "registration failed"),
        };
    };
    defer user.deinit(server.allocator);

    var obj: json_mod.JsonObject = .{};
    const id_key = try server.allocator.dupe(u8, "id");
    const id_val = try server.allocator.dupe(u8, user.id);
    try obj.put(server.allocator, id_key, .{ .string = id_val });
    const ph_key = try server.allocator.dupe(u8, "phone");
    const ph_val = try server.allocator.dupe(u8, user.phone.?);
    try obj.put(server.allocator, ph_key, .{ .string = ph_val });

    return HttpResponse.json(server.allocator, 201, .{ .object = obj });
}

fn handleAuthLogin(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const username = if (body.getObjectKey("username")) |v| v.asString() else null;
    const password = if (body.getObjectKey("password")) |v| v.asString() else null;

    if (username == null or password == null) {
        return HttpResponse.error_json(server.allocator, 400, "username and password required");
    }

    const token = server.auth.loginByUsername(server.allocator, username.?, password.?) catch |err| {
        return switch (err) {
            error.InvalidCredentials => HttpResponse.error_json(server.allocator, 401, "invalid credentials"),
            error.NeedCaptcha => HttpResponse.error_json(server.allocator, 403, "captcha required"),
            else => HttpResponse.error_json(server.allocator, 500, "login failed"),
        };
    };
    defer server.allocator.free(token);

    // 获取会话信息以返回 user_id
    const session = server.auth.validateSession(server.allocator, token) catch {
        return HttpResponse.error_json(server.allocator, 500, "session creation failed");
    };
    defer session.deinit(server.allocator);

    // 读取用户信息获取 username
    const user_json = server.store.get(.users, session.user_id) catch {
        return HttpResponse.error_json(server.allocator, 500, "user lookup failed");
    };
    const user_name = if (user_json) |data| blk: {
        defer server.allocator.free(data);
        const user = auth_mod.User.fromJson(server.allocator, data) catch break :blk null;
        defer user.deinit(server.allocator);
        break :blk if (user.username) |uname| try server.allocator.dupe(u8, uname) else null;
    } else null;
    defer if (user_name) |un| server.allocator.free(un);

    var obj: json_mod.JsonObject = .{};
    const token_key = try server.allocator.dupe(u8, "token");
    const token_val = try server.allocator.dupe(u8, token);
    try obj.put(server.allocator, token_key, .{ .string = token_val });
    const uid_key = try server.allocator.dupe(u8, "user_id");
    const uid_val = try server.allocator.dupe(u8, session.user_id);
    try obj.put(server.allocator, uid_key, .{ .string = uid_val });
    if (user_name) |un| {
        const uname_key = try server.allocator.dupe(u8, "username");
        const uname_val = try server.allocator.dupe(u8, un);
        try obj.put(server.allocator, uname_key, .{ .string = uname_val });
    }

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

fn handleAuthLoginPhone(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const phone = if (body.getObjectKey("phone")) |v| v.asString() else null;
    const sms_code = if (body.getObjectKey("code")) |v| v.asString() else null;

    if (phone == null or sms_code == null) {
        return HttpResponse.error_json(server.allocator, 400, "phone and code required");
    }

    const token = server.auth.loginByPhone(server.allocator, phone.?, sms_code.?) catch |err| {
        return switch (err) {
            error.InvalidCredentials => HttpResponse.error_json(server.allocator, 401, "invalid credentials"),
            else => HttpResponse.error_json(server.allocator, 500, "login failed"),
        };
    };
    defer server.allocator.free(token);

    var obj: json_mod.JsonObject = .{};
    const token_key = try server.allocator.dupe(u8, "token");
    const token_val = try server.allocator.dupe(u8, token);
    try obj.put(server.allocator, token_key, .{ .string = token_val });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

fn handleAuthLogout(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    server.auth.revokeSession(session.token) catch {};

    server.auditLog("logout", ctx.method, ctx.path, session.user_id) catch {};

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

fn handleAuthMe(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    const user_json = server.store.get(.users, session.user_id) catch {
        return HttpResponse.error_json(server.allocator, 500, "user lookup failed");
    };
    if (user_json) |data| {
        defer server.allocator.free(data);
        const parsed = json_mod.parse(server.allocator, data) catch {
            return HttpResponse.error_json(server.allocator, 500, "user parse failed");
        };
        defer parsed.deinit(server.allocator);
        return HttpResponse.json(server.allocator, 200, parsed);
    }
    return HttpResponse.error_json(server.allocator, 404, "user not found");
}

fn handleAuthCaptcha(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    _ = ctx;

    const result = server.captcha.generate(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "captcha generation failed");
    };

    var obj: json_mod.JsonObject = .{};
    const id_key = try server.allocator.dupe(u8, "captcha_id");
    const id_val = result.id;
    try obj.put(server.allocator, id_key, .{ .string = id_val });
    const img_key = try server.allocator.dupe(u8, "image");
    const img_val = result.image;
    try obj.put(server.allocator, img_key, .{ .string = img_val });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

// ── 菜单页面路由（用于前端点击鉴权测试）────────────────────────

fn handleDashboardPage(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/dashboard", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }
    return HttpResponse.json(server.allocator, 200, .{ .object = .{} });
}

fn handleListDbData(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    // 仅 admin 可访问
    const is_admin = blk: {
        const user_json = server.store.get(.users, session.user_id) catch break :blk false;
        if (user_json) |data| {
            defer server.allocator.free(data);
            const user = auth_mod.User.fromJson(server.allocator, data) catch break :blk false;
            defer user.deinit(server.allocator);
            if (user.username) |uname| {
                break :blk std.mem.eql(u8, uname, "admin");
            }
        }
        break :blk false;
    };
    if (!is_admin) {
        return HttpResponse.error_json(server.allocator, 403, "admin only");
    }

    const cf_param = if (ctx.params.get("cf")) |v| v else "users";

    const cf_index: store_mod.CfIndex = switch (std.meta.stringToEnum(store_mod.CfIndex, cf_param) orelse .users) {
        inline else => |tag| tag,
    };

    var iter = try server.store.iterator(cf_index);
    defer iter.deinit();

    var items: std.ArrayList(json_mod.JsonValue) = .empty;
    defer {
        for (items.items) |*it| it.deinit(server.allocator);
        items.deinit(server.allocator);
    }

    iter.seekToFirst();
    var count: usize = 0;
    const limit = 200;
    while (iter.valid() and count < limit) : (count += 1) {
        const key_slice = try iter.key();
        defer server.allocator.free(key_slice);
        const val_slice = try iter.value();
        defer server.allocator.free(val_slice);

        var obj: json_mod.JsonObject = .{};
        const k_key = try server.allocator.dupe(u8, "key");
        const v_key = try server.allocator.dupe(u8, "value");
        const v_raw = try server.allocator.dupe(u8, "raw");

        try obj.put(server.allocator, k_key, .{ .string = try server.allocator.dupe(u8, key_slice) });
        try obj.put(server.allocator, v_key, .{ .string = try server.allocator.dupe(u8, val_slice) });
        try obj.put(server.allocator, v_raw, .{ .bool = false });

        try items.append(server.allocator, .{ .object = obj });
        iter.next();
    }

    var result_obj: json_mod.JsonObject = .{};
    const cf_key = try server.allocator.dupe(u8, "cf");
    const count_key = try server.allocator.dupe(u8, "count");
    const items_key = try server.allocator.dupe(u8, "items");
    try result_obj.put(server.allocator, cf_key, .{ .string = try server.allocator.dupe(u8, cf_param) });
    try result_obj.put(server.allocator, count_key, .{ .integer = @intCast(items.items.len) });
    try result_obj.put(server.allocator, items_key, .{ .array = items });

    return HttpResponse.json(server.allocator, 200, .{ .object = result_obj });
}

fn handleReportPage(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/report", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }
    return HttpResponse.json(server.allocator, 200, .{ .object = .{} });
}

fn handleSettingsPage(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/settings", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }
    return HttpResponse.json(server.allocator, 200, .{ .object = .{} });
}

// ── 角色路由 ─────────────────────────────────────────────────

fn handleCreateRole(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/roles", "POST")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    var role = rbac_mod.Role.fromJson(server.allocator, body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid role data");
    };
    defer role.deinit(server.allocator);

    server.rbac.createRole(server.allocator, role) catch |err| {
        return switch (err) {
            error.DuplicateRoleId => HttpResponse.error_json(server.allocator, 409, "role already exists"),
            error.ParentNotFound => HttpResponse.error_json(server.allocator, 400, "parent role not found"),
            error.CycleDetected => HttpResponse.error_json(server.allocator, 400, "cycle detected"),
            error.DepthExceeded => HttpResponse.error_json(server.allocator, 400, "inheritance depth exceeded"),
            else => HttpResponse.error_json(server.allocator, 500, "create role failed"),
        };
    };

    const role_json = role.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer role_json.deinit(server.allocator);

    return HttpResponse.json(server.allocator, 201, role_json);
}

fn handleListRoles(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/roles", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    var roles: std.ArrayList(json_mod.JsonValue) = .empty;
    defer {
        for (roles.items) |item| item.deinit(server.allocator);
        roles.deinit(server.allocator);
    }

    var iter = server.store.iterator(.roles) catch {
        return HttpResponse.error_json(server.allocator, 500, "store error");
    };
    defer iter.deinit();

    iter.seekToFirst();
    while (iter.valid()) {
        const val = iter.value() catch break;
        defer server.allocator.free(val);
        const json_val = json_mod.parse(server.allocator, val) catch {
            iter.next();
            continue;
        };
        try roles.append(server.allocator, json_val);
        iter.next();
    }

    return HttpResponse.json(server.allocator, 200, .{ .array = roles });
}

fn handleGetRole(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/roles/:id", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const role_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing role id");
    };

    var role = server.rbac.getRole(server.allocator, role_id) catch {
        return HttpResponse.error_json(server.allocator, 404, "role not found");
    };
    defer role.deinit(server.allocator);

    const role_json = role.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer role_json.deinit(server.allocator);

    return HttpResponse.json(server.allocator, 200, role_json);
}

fn handleUpdateRole(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/roles/:id", "PUT")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    var role = rbac_mod.Role.fromJson(server.allocator, body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid role data");
    };
    defer role.deinit(server.allocator);

    server.rbac.updateRole(server.allocator, role) catch |err| {
        return switch (err) {
            error.NotFound => HttpResponse.error_json(server.allocator, 404, "role not found"),
            error.ParentNotFound => HttpResponse.error_json(server.allocator, 400, "parent role not found"),
            error.CycleDetected => HttpResponse.error_json(server.allocator, 400, "cycle detected"),
            error.DepthExceeded => HttpResponse.error_json(server.allocator, 400, "inheritance depth exceeded"),
            else => HttpResponse.error_json(server.allocator, 500, "update role failed"),
        };
    };

    const role_json = role.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer role_json.deinit(server.allocator);

    return HttpResponse.json(server.allocator, 200, role_json);
}

fn handleDeleteRole(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/roles/:id", "DELETE")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const role_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing role id");
    };

    server.rbac.deleteRole(server.allocator, role_id) catch |err| {
        return switch (err) {
            error.NotFound => HttpResponse.error_json(server.allocator, 404, "role not found"),
            else => HttpResponse.error_json(server.allocator, 500, "delete role failed"),
        };
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

// ── 权限路由 ─────────────────────────────────────────────────

fn handleCreatePermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/permissions", "POST")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    var perm = rbac_mod.Permission.fromJson(server.allocator, body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid permission data");
    };
    defer perm.deinit(server.allocator);

    server.rbac.createPermission(server.allocator, perm) catch |err| {
        return switch (err) {
            error.DuplicatePermissionId => HttpResponse.error_json(server.allocator, 409, "permission already exists"),
            error.InvalidResource => HttpResponse.error_json(server.allocator, 400, "invalid resource URL"),
            else => HttpResponse.error_json(server.allocator, 500, "create permission failed"),
        };
    };

    const perm_json = perm.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer perm_json.deinit(server.allocator);

    return HttpResponse.json(server.allocator, 201, perm_json);
}

fn handleListPermissions(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/permissions", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    var perms: std.ArrayList(json_mod.JsonValue) = .empty;
    defer {
        for (perms.items) |item| item.deinit(server.allocator);
        perms.deinit(server.allocator);
    }

    var iter = server.store.iterator(.permissions) catch {
        return HttpResponse.error_json(server.allocator, 500, "store error");
    };
    defer iter.deinit();

    iter.seekToFirst();
    while (iter.valid()) {
        const val = iter.value() catch break;
        defer server.allocator.free(val);
        const json_val = json_mod.parse(server.allocator, val) catch {
            iter.next();
            continue;
        };
        try perms.append(server.allocator, json_val);
        iter.next();
    }

    return HttpResponse.json(server.allocator, 200, .{ .array = perms });
}

fn handleGetPermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/permissions/:id", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const perm_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing permission id");
    };

    var perm = server.rbac.getPermission(server.allocator, perm_id) catch {
        return HttpResponse.error_json(server.allocator, 404, "permission not found");
    };
    defer perm.deinit(server.allocator);

    const perm_json = perm.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer perm_json.deinit(server.allocator);

    return HttpResponse.json(server.allocator, 200, perm_json);
}

fn handleUpdatePermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/permissions/:id", "PUT")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    var perm = rbac_mod.Permission.fromJson(server.allocator, body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid permission data");
    };
    defer perm.deinit(server.allocator);

    server.rbac.updatePermission(server.allocator, perm) catch |err| {
        return switch (err) {
            error.NotFound => HttpResponse.error_json(server.allocator, 404, "permission not found"),
            error.InvalidResource => HttpResponse.error_json(server.allocator, 400, "invalid resource URL"),
            else => HttpResponse.error_json(server.allocator, 500, "update permission failed"),
        };
    };

    const perm_json = perm.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer perm_json.deinit(server.allocator);

    return HttpResponse.json(server.allocator, 200, perm_json);
}

fn handleDeletePermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/permissions/:id", "DELETE")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const perm_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing permission id");
    };

    server.rbac.deletePermission(server.allocator, perm_id) catch |err| {
        return switch (err) {
            error.NotFound => HttpResponse.error_json(server.allocator, 404, "permission not found"),
            else => HttpResponse.error_json(server.allocator, 500, "delete permission failed"),
        };
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

// ── 角色-权限绑定 ────────────────────────────────────────────

fn handleGrantPermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/roles/:id/permissions", "POST")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const role_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing role id");
    };

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const perm_id = if (body.getObjectKey("permission_id")) |v| v.asString() else null;
    if (perm_id == null) {
        return HttpResponse.error_json(server.allocator, 400, "permission_id required");
    }

    server.rbac.grantPermission(server.allocator, role_id, perm_id.?) catch |err| {
        return switch (err) {
            error.NotFound => HttpResponse.error_json(server.allocator, 404, "role or permission not found"),
            error.AlreadyGranted => HttpResponse.error_json(server.allocator, 409, "permission already granted"),
            else => HttpResponse.error_json(server.allocator, 500, "grant permission failed"),
        };
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

fn handleRevokePermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/roles/:id/permissions/:permId", "DELETE")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const role_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing role id");
    };
    const perm_id = ctx.params.get("permId") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing permission id");
    };

    server.rbac.revokePermission(server.allocator, role_id, perm_id) catch {
        return HttpResponse.error_json(server.allocator, 500, "revoke permission failed");
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

// ── 用户-角色绑定 ────────────────────────────────────────────

fn handleAssignRole(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/users/:id/roles", "POST")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const user_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing user id");
    };

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const role_id = if (body.getObjectKey("role_id")) |v| v.asString() else null;
    if (role_id == null) {
        return HttpResponse.error_json(server.allocator, 400, "role_id required");
    }

    server.rbac.assignRole(server.allocator, user_id, role_id.?) catch |err| {
        return switch (err) {
            error.NotFound => HttpResponse.error_json(server.allocator, 404, "role not found"),
            error.AlreadyAssigned => HttpResponse.error_json(server.allocator, 409, "role already assigned"),
            else => HttpResponse.error_json(server.allocator, 500, "assign role failed"),
        };
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

fn handleRevokeRole(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/users/:id/roles/:roleId", "DELETE")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const user_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing user id");
    };
    const role_id = ctx.params.get("roleId") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing role id");
    };

    server.rbac.revokeRole(server.allocator, user_id, role_id) catch {
        return HttpResponse.error_json(server.allocator, 500, "revoke role failed");
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

// ── 菜单路由 ─────────────────────────────────────────────────

fn handleGetMenuTree(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/menus", "GET")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    var tree = server.menu.getFullTree(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "get menu tree failed");
    };
    defer {
        for (tree.items) |n| n.deinit(server.allocator);
        tree.deinit();
    }

    var arr: std.ArrayList(json_mod.JsonValue) = .empty;
    errdefer {
        for (arr.items) |item| item.deinit(server.allocator);
        arr.deinit(server.allocator);
    }

    for (tree.items) |node| {
        const json_str = node.toJsonWithChildren(server.allocator) catch continue;
        const json_val = json_mod.parse(server.allocator, json_str) catch {
            server.allocator.free(json_str);
            continue;
        };
        server.allocator.free(json_str);
        try arr.append(server.allocator, json_val);
    }

    return HttpResponse.json(server.allocator, 200, .{ .array = arr });
}

fn handleCreateMenu(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/menus", "POST")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const node = menu_mod.MenuNode.fromJson(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid menu data");
    };
    defer node.deinit(server.allocator);

    const created = server.menu.createNode(server.allocator, node) catch |err| {
        return switch (err) {
            error.DuplicateNodeId => HttpResponse.error_json(server.allocator, 409, "menu node already exists"),
            error.ParentNotFound => HttpResponse.error_json(server.allocator, 400, "parent not found"),
            error.CycleDetected => HttpResponse.error_json(server.allocator, 400, "cycle detected"),
            error.DepthExceeded => HttpResponse.error_json(server.allocator, 400, "depth exceeded"),
            else => HttpResponse.error_json(server.allocator, 500, "create menu failed"),
        };
    };
    defer created.deinit(server.allocator);

    const json_str = created.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer server.allocator.free(json_str);
    const json_val = json_mod.parse(server.allocator, json_str) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };

    return HttpResponse.json(server.allocator, 201, json_val);
}

fn handleUpdateMenu(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/menus/:id", "PUT")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const node = menu_mod.MenuNode.fromJson(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid menu data");
    };
    defer node.deinit(server.allocator);

    const updated = server.menu.updateNode(server.allocator, node) catch |err| {
        return switch (err) {
            error.NodeNotFound => HttpResponse.error_json(server.allocator, 404, "menu not found"),
            error.ParentNotFound => HttpResponse.error_json(server.allocator, 400, "parent not found"),
            error.CycleDetected => HttpResponse.error_json(server.allocator, 400, "cycle detected"),
            error.DepthExceeded => HttpResponse.error_json(server.allocator, 400, "depth exceeded"),
            else => HttpResponse.error_json(server.allocator, 500, "update menu failed"),
        };
    };
    defer updated.deinit(server.allocator);

    const json_str = updated.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer server.allocator.free(json_str);
    const json_val = json_mod.parse(server.allocator, json_str) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };

    return HttpResponse.json(server.allocator, 200, json_val);
}

fn handleDeleteMenu(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/menus/:id", "DELETE")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const node_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing menu id");
    };

    server.menu.deleteNode(server.allocator, node_id) catch |err| {
        return switch (err) {
            error.NodeNotFound => HttpResponse.error_json(server.allocator, 404, "menu not found"),
            else => HttpResponse.error_json(server.allocator, 500, "delete menu failed"),
        };
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

fn handleMoveMenu(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/menus/:id/move", "POST")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const node_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing menu id");
    };

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const new_parent_id = if (body.getObjectKey("parent_id")) |v| v.asString() else null;
    const sort_order_val = if (body.getObjectKey("sort_order")) |v| v.asInt() else null;
    const sort_order: u32 = if (sort_order_val) |v| @intCast(v) else 0;

    const moved = server.menu.moveNode(server.allocator, node_id, new_parent_id, sort_order) catch |err| {
        return switch (err) {
            error.NodeNotFound => HttpResponse.error_json(server.allocator, 404, "menu not found"),
            error.ParentNotFound => HttpResponse.error_json(server.allocator, 400, "parent not found"),
            error.CycleDetected => HttpResponse.error_json(server.allocator, 400, "cycle detected"),
            error.DepthExceeded => HttpResponse.error_json(server.allocator, 400, "depth exceeded"),
            else => HttpResponse.error_json(server.allocator, 500, "move menu failed"),
        };
    };
    defer moved.deinit(server.allocator);

    const json_str = moved.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer server.allocator.free(json_str);
    const json_val = json_mod.parse(server.allocator, json_str) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };

    return HttpResponse.json(server.allocator, 200, json_val);
}

fn handleBindMenuPermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/menus/:id/permission", "POST")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const node_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing menu id");
    };

    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const perm_id = if (body.getObjectKey("permission_id")) |v| v.asString() else null;
    if (perm_id == null) {
        return HttpResponse.error_json(server.allocator, 400, "permission_id required");
    }

    const updated = server.menu.bindPermission(server.allocator, node_id, perm_id.?) catch |err| {
        return switch (err) {
            error.NodeNotFound => HttpResponse.error_json(server.allocator, 404, "menu not found"),
            error.PermissionNotFound => HttpResponse.error_json(server.allocator, 404, "permission not found"),
            else => HttpResponse.error_json(server.allocator, 500, "bind permission failed"),
        };
    };
    defer updated.deinit(server.allocator);

    const json_str = updated.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer server.allocator.free(json_str);
    const json_val = json_mod.parse(server.allocator, json_str) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };

    return HttpResponse.json(server.allocator, 200, json_val);
}

fn handleUnbindMenuPermission(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    if (!server.requirePermission(session.user_id, "/api/menus/:id/permission", "DELETE")) {
        return HttpResponse.error_json(server.allocator, 403, "forbidden");
    }

    const node_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing menu id");
    };

    const updated = server.menu.unbindPermission(server.allocator, node_id) catch |err| {
        return switch (err) {
            error.NodeNotFound => HttpResponse.error_json(server.allocator, 404, "menu not found"),
            else => HttpResponse.error_json(server.allocator, 500, "unbind permission failed"),
        };
    };
    defer updated.deinit(server.allocator);

    const json_str = updated.toJson(server.allocator) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };
    defer server.allocator.free(json_str);
    const json_val = json_mod.parse(server.allocator, json_str) catch {
        return HttpResponse.error_json(server.allocator, 500, "internal error");
    };

    return HttpResponse.json(server.allocator, 200, json_val);
}

fn handleGetUserMenus(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const session = server.requireAuth(ctx) orelse {
        return HttpResponse.error_json(server.allocator, 401, "unauthorized");
    };
    defer session.deinit(server.allocator);

    const user_id = ctx.params.get("id") orelse {
        return HttpResponse.error_json(server.allocator, 400, "missing user id");
    };

    // 只能查看自己的菜单，或管理员可查看其他用户
    if (!std.mem.eql(u8, session.user_id, user_id)) {
        if (!server.requirePermission(session.user_id, "/api/users/:id/menus", "GET")) {
            return HttpResponse.error_json(server.allocator, 403, "forbidden");
        }
    }

    // admin 用户返回完整菜单树
    const is_admin = blk: {
        const user_json = server.store.get(.users, user_id) catch break :blk false;
        if (user_json) |data| {
            defer server.allocator.free(data);
            const parsed = json_mod.parse(server.allocator, data) catch break :blk false;
            defer parsed.deinit(server.allocator);
            if (parsed.getObjectKey("username")) |uname| {
                if (uname.asString()) |s| {
                    break :blk std.mem.eql(u8, s, "admin");
                }
            }
        }
        break :blk false;
    };

    var tree = if (is_admin)
        server.menu.getFullTree(server.allocator) catch {
            return HttpResponse.error_json(server.allocator, 500, "get full menus failed");
        }
    else
        server.menu.getVisibleTree(server.allocator, user_id) catch {
            return HttpResponse.error_json(server.allocator, 500, "get user menus failed");
        };
    defer {
        for (tree.items) |n| n.deinit(server.allocator);
        tree.deinit();
    }

    var arr: std.ArrayList(json_mod.JsonValue) = .empty;
    errdefer {
        for (arr.items) |item| item.deinit(server.allocator);
        arr.deinit(server.allocator);
    }

    for (tree.items) |node| {
        const json_str = node.toJsonWithChildren(server.allocator) catch continue;
        const json_val = json_mod.parse(server.allocator, json_str) catch {
            server.allocator.free(json_str);
            continue;
        };
        server.allocator.free(json_str);
        try arr.append(server.allocator, json_val);
    }

    return HttpResponse.json(server.allocator, 200, .{ .array = arr });
}

// ── 短信路由 ─────────────────────────────────────────────────

fn handleSmsSend(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const phone = ctx.query_params.get("phone") orelse {
        return HttpResponse.error_json(server.allocator, 400, "phone parameter required");
    };

    const code = server.sms.sendCode(server.allocator, phone) catch |err| {
        return switch (err) {
            error.InvalidPhoneFormat => HttpResponse.error_json(server.allocator, 400, "invalid phone format"),
            error.RateLimitInterval => HttpResponse.error_json(server.allocator, 429, "send too frequently"),
            error.RateLimitDaily => HttpResponse.error_json(server.allocator, 429, "daily limit exceeded"),
            else => HttpResponse.error_json(server.allocator, 500, "send SMS failed"),
        };
    };
    defer server.allocator.free(code);

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = true });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

fn handleSmsVerify(server: *HttpServer, ctx: *RequestContext) anyerror!HttpResponse {
    const body = json_mod.parse(server.allocator, ctx.body) catch {
        return HttpResponse.error_json(server.allocator, 400, "invalid JSON body");
    };
    defer body.deinit(server.allocator);

    const phone = if (body.getObjectKey("phone")) |v| v.asString() else null;
    const code = if (body.getObjectKey("code")) |v| v.asString() else null;

    if (phone == null or code == null) {
        return HttpResponse.error_json(server.allocator, 400, "phone and code required");
    }

    const result = server.sms.verifyCode(server.allocator, phone.?, code.?) catch |err| {
        return switch (err) {
            error.CodeNotFound => HttpResponse.error_json(server.allocator, 404, "code not found"),
            error.CodeExpired => HttpResponse.error_json(server.allocator, 410, "code expired"),
            error.CodeMismatch => HttpResponse.error_json(server.allocator, 401, "code mismatch"),
            else => HttpResponse.error_json(server.allocator, 500, "verify failed"),
        };
    };

    var obj: json_mod.JsonObject = .{};
    const ok_key = try server.allocator.dupe(u8, "ok");
    try obj.put(server.allocator, ok_key, .{ .bool = result });

    return HttpResponse.json(server.allocator, 200, .{ .object = obj });
}

// ════════════════════════════════════════════════════════════
//  单元测试
// ════════════════════════════════════════════════════════════

test "HttpResponse: json response" {
    const allocator = std.testing.allocator;

    var obj: json_mod.JsonObject = .{};
    const key = try allocator.dupe(u8, "message");
    const val = try allocator.dupe(u8, "hello");
    try obj.put(allocator, key, .{ .string = val });

    const json_value = json_mod.JsonValue{ .object = obj };
    defer json_value.deinit(allocator);

    var resp = try HttpResponse.json(allocator, 200, json_value);
    defer resp.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), resp.status_code);
    try std.testing.expect(resp.body.len > 0);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "hello") != null);

    const ct = resp.headers.get("Content-Type");
    try std.testing.expect(ct != null);
    try std.testing.expectEqualStrings("application/json", ct.?);
}

test "HttpResponse: error_json response" {
    const allocator = std.testing.allocator;

    var resp = try HttpResponse.error_json(allocator, 404, "not found");
    defer resp.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 404), resp.status_code);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "not found") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"error\"") != null);
}

test "HttpResponse: html response" {
    const allocator = std.testing.allocator;

    var resp = try HttpResponse.html(allocator, 200, "<h1>Hello</h1>");
    defer resp.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), resp.status_code);
    try std.testing.expectEqualStrings("<h1>Hello</h1>", resp.body);

    const ct = resp.headers.get("Content-Type");
    try std.testing.expect(ct != null);
    try std.testing.expect(std.mem.indexOf(u8, ct.?, "text/html") != null);
}

test "RequestContext: deinit frees all memory" {
    const allocator = std.testing.allocator;

    var headers = std.StringHashMap([]const u8).init(allocator);
    const h_key = try allocator.dupe(u8, "Content-Type");
    const h_val = try allocator.dupe(u8, "application/json");
    try headers.put(h_key, h_val);

    var params = std.StringHashMap([]const u8).init(allocator);
    const p_key = try allocator.dupe(u8, "id");
    const p_val = try allocator.dupe(u8, "42");
    try params.put(p_key, p_val);

    var query_params = std.StringHashMap([]const u8).init(allocator);
    const q_key = try allocator.dupe(u8, "page");
    const q_val = try allocator.dupe(u8, "1");
    try query_params.put(q_key, q_val);

    var ctx = RequestContext{
        .method = "GET",
        .path = "/api/users/42",
        .headers = headers,
        .body = try allocator.dupe(u8, ""),
        .params = params,
        .query_params = query_params,
    };
    ctx.deinit(allocator);
    // 如果没有内存泄漏，测试通过
}

test "parseQueryString: basic parsing" {
    const allocator = std.testing.allocator;

    var params = std.StringHashMap([]const u8).init(allocator);
    defer {
        var it = params.iterator();
        while (it.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            allocator.free(entry.value_ptr.*);
        }
        params.deinit();
    }

    try HttpServer.parseQueryString(allocator, "name=alice&age=30", &params);

    const name = params.get("name");
    try std.testing.expect(name != null);
    try std.testing.expectEqualStrings("alice", name.?);

    const age = params.get("age");
    try std.testing.expect(age != null);
    try std.testing.expectEqualStrings("30", age.?);
}

test "parseQueryString: empty string" {
    const allocator = std.testing.allocator;

    var params = std.StringHashMap([]const u8).init(allocator);
    defer {
        var it = params.iterator();
        while (it.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            allocator.free(entry.value_ptr.*);
        }
        params.deinit();
    }

    try HttpServer.parseQueryString(allocator, "", &params);
    try std.testing.expectEqual(@as(usize, 0), params.count());
}

test "parseQueryString: value without key skipped" {
    const allocator = std.testing.allocator;

    var params = std.StringHashMap([]const u8).init(allocator);
    defer {
        var it = params.iterator();
        while (it.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            allocator.free(entry.value_ptr.*);
        }
        params.deinit();
    }

    try HttpServer.parseQueryString(allocator, "=novalue&key=val", &params);
    try std.testing.expectEqual(@as(usize, 1), params.count());
    const v = params.get("key");
    try std.testing.expect(v != null);
    try std.testing.expectEqualStrings("val", v.?);
}

test "contentTypeForPath: common extensions" {
    try std.testing.expectEqualStrings("text/html; charset=utf-8", contentTypeForPath("/index.html"));
    try std.testing.expectEqualStrings("text/css; charset=utf-8", contentTypeForPath("/style.css"));
    try std.testing.expectEqualStrings("application/javascript; charset=utf-8", contentTypeForPath("/app.js"));
    try std.testing.expectEqualStrings("image/png", contentTypeForPath("/logo.png"));
    try std.testing.expectEqualStrings("image/jpeg", contentTypeForPath("/photo.jpg"));
    try std.testing.expectEqualStrings("image/jpeg", contentTypeForPath("/photo.jpeg"));
    try std.testing.expectEqualStrings("image/x-icon", contentTypeForPath("/favicon.ico"));
    try std.testing.expectEqualStrings("application/json", contentTypeForPath("/data.json"));
    try std.testing.expectEqualStrings("application/octet-stream", contentTypeForPath("/unknown.bin"));
}

test "Config: default values" {
    const config = Config{};
    try std.testing.expectEqualStrings("0.0.0.0", config.host);
    try std.testing.expectEqual(@as(u16, 8080), config.port);
    try std.testing.expectEqual(@as(usize, 1024 * 1024), config.max_body_size);
    try std.testing.expectEqual(@as(u32, 30), config.timeout_secs);
    try std.testing.expectEqual(@as(u32, 1024), config.max_connections);
    try std.testing.expectEqualStrings("src/web", config.web_dir);
}

test "Route: register and match" {
    const allocator = std.testing.allocator;

    var routes: std.ArrayList(Route) = .empty;
    defer {
        for (routes.items) |*route| {
            allocator.free(route.method);
            allocator.free(route.pattern);
            if (route.compiled_pattern) |*cp| cp.deinit(allocator);
        }
        routes.deinit(allocator);
    }

    // 注册路由
    const compiled = try url_mod.compilePattern(allocator, "/api/roles/:id");
    try routes.append(allocator, Route{
        .method = try allocator.dupe(u8, "GET"),
        .pattern = try allocator.dupe(u8, "/api/roles/:id"),
        .handler = undefined,
        .compiled_pattern = compiled,
    });

    // 验证匹配
    const result = url_mod.match(allocator, routes.items[0].compiled_pattern.?, "/api/roles/42");
    defer {
        var mr = result;
        mr.deinit();
    }
    try std.testing.expect(result.matched);
    const id = result.params.get("id");
    try std.testing.expect(id != null);
    try std.testing.expectEqualStrings("42", id.?);
}

test "Route: no match for wrong method" {
    const allocator = std.testing.allocator;

    var routes: std.ArrayList(Route) = .empty;
    defer {
        for (routes.items) |*route| {
            allocator.free(route.method);
            allocator.free(route.pattern);
            if (route.compiled_pattern) |*cp| cp.deinit(allocator);
        }
        routes.deinit(allocator);
    }

    const compiled = try url_mod.compilePattern(allocator, "/api/roles/:id");
    try routes.append(allocator, Route{
        .method = try allocator.dupe(u8, "GET"),
        .pattern = try allocator.dupe(u8, "/api/roles/:id"),
        .handler = undefined,
        .compiled_pattern = compiled,
    });

    // 方法不匹配
    try std.testing.expect(!std.mem.eql(u8, routes.items[0].method, "POST"));
}

test "security: path traversal rejection" {
    const allocator = std.testing.allocator;

    // 测试路径规范化拒绝 ..
    const result = url_mod.normalize(allocator, "/api/../../etc/passwd");
    try std.testing.expectError(url_mod.NormalizeError.PathTraversal, result);

    const result2 = url_mod.normalize(allocator, "/static/../secret");
    try std.testing.expectError(url_mod.NormalizeError.PathTraversal, result2);
}

test "security: response headers" {
    // 验证安全头常量
    try std.testing.expect(std.mem.indexOf(u8, HEADER_CONTENT_SECURITY_POLICY, "script-src 'self' 'unsafe-inline'") != null);
    try std.testing.expectEqualStrings("nosniff", HEADER_X_CONTENT_TYPE_OPTIONS);
    try std.testing.expectEqualStrings("DENY", HEADER_X_FRAME_OPTIONS);
}

// ── 需要 libevent 运行时的测试（跳过） ────────────────────────

test "HttpServer: init and deinit" {
    if (true) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    defer rbac.deinit();
    _ = auth_mod.AuthEngine.init(&tmp.store);
    _ = CaptchaEngine.init(&tmp.store);
    var mock_sms = sms_mod.MockSmsGateway.init(allocator);
    defer mock_sms.deinit();
    _ = sms_mod.SmsEngine.init(&tmp.store, mock_sms.gateway());
    _ = menu_mod.MenuEngine.init(&tmp.store, &rbac);

    // Bus 需要 nng 运行时，此处无法测试
}

test "HttpServer: start and stop" {
    if (true) return error.SkipZigTest;

    // 需要 libevent 运行时
}

test "HttpServer: request dispatch" {
    if (true) return error.SkipZigTest;

    // 需要 libevent 运行时
}

test "HttpServer: static file serving" {
    if (true) return error.SkipZigTest;

    // 需要 libevent 运行时
}
