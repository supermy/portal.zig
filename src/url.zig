//! REST URL 路径匹配模块
//!
//! 为 RBAC 权限管理服务提供 URL 模式编译、路径匹配和路由注册功能。
//!
//! 匹配优先级顺序（从高到低）：
//!   精确字面量 > 命名参数 > 单段通配符 > 多段通配符
//!
//! 安全说明：
//!   URL 规范化必须拒绝 `../` 路径遍历攻击，这是 RBAC 权限校验的安全基础。
//!   如果允许路径遍历，攻击者可能绕过基于 URL 前缀的权限检查。

const std = @import("std");

pub const NormalizeError = error{
    PathTraversal,
    DotComponent,
};

/// 规范化 URL 路径：
///   - 移除重复斜杠（`//` → `/`）
///   - 拒绝路径遍历（`..` 组件）— 返回错误
///   - 拒绝 `.` 组件
///   - 确保路径以 `/` 开头
///   - 移除尾部斜杠（根路径 `/` 除外）
pub fn normalize(allocator: std.mem.Allocator, path: []const u8) NormalizeError![]const u8 {
    if (path.len == 0) return allocator.dupe(u8, "/") catch unreachable;

    // 先合并重复斜杠
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);

    var i: usize = 0;
    while (i < path.len) : (i += 1) {
        const ch = path[i];
        if (ch == '/') {
            buf.append(allocator, '/') catch unreachable;
            // 跳过后续连续斜杠
            while (i + 1 < path.len and path[i + 1] == '/') {
                i += 1;
            }
        } else {
            buf.append(allocator, ch) catch unreachable;
        }
    }

    var result = buf.items;

    // 确保以 / 开头
    if (result.len == 0 or result[0] != '/') {
        var with_prefix: std.ArrayList(u8) = .empty;
        with_prefix.append(allocator, '/') catch unreachable;
        with_prefix.appendSlice(allocator, result) catch unreachable;
        return with_prefix.toOwnedSlice(allocator) catch unreachable;
    }

    // 逐段检查：拒绝 `..` 和 `.`
    var seg_iter = std.mem.splitSequence(u8, result, "/");
    while (seg_iter.next()) |seg| {
        if (seg.len == 0) continue; // 忽略空段（来自前导/尾随/连续斜杠）
        if (std.mem.eql(u8, seg, "..")) return NormalizeError.PathTraversal;
        if (std.mem.eql(u8, seg, ".")) return NormalizeError.DotComponent;
    }

    // 移除尾部斜杠（根路径除外）
    if (result.len > 1 and result[result.len - 1] == '/') {
        result = result[0 .. result.len - 1];
    }

    return allocator.dupe(u8, result) catch unreachable;
}

/// 模式中的段类型
pub const Segment = union(enum) {
    /// 精确字面量匹配，如 "users"、"posts"
    literal: []const u8,
    /// 命名参数，如 `:id` → param("id")
    param: []const u8,
    /// 单段通配符 `*`，匹配一个路径段（不捕获）
    wildcard,
    /// 多段通配符 `**`，匹配剩余所有路径段
    double_wildcard,
};

/// 编译后的 URL 模式
pub const Pattern = struct {
    pattern: []const u8,
    segments: []const Segment,

    pub fn deinit(self: *Pattern, allocator: std.mem.Allocator) void {
        for (self.segments) |seg| {
            switch (seg) {
                .literal => |text| allocator.free(@constCast(text)),
                .param => |name| allocator.free(@constCast(name)),
                else => {},
            }
        }
        allocator.free(self.segments);
        allocator.free(@constCast(self.pattern));
    }
};

pub const CompileError = error{
    DoubleWildcardNotLast,
    EmptyPattern,
};

/// 将模式字符串编译为 Pattern 结构
///
/// 模式语法：
///   - `:name` → 命名参数
///   - `*`     → 单段通配符
///   - `**`    → 多段通配符（只能出现在最后一段）
///   - 其他    → 精确字面量
pub fn compilePattern(allocator: std.mem.Allocator, pattern_str: []const u8) CompileError!Pattern {
    if (pattern_str.len == 0) return CompileError.EmptyPattern;

    var seg_list: std.ArrayList(Segment) = .empty;
    errdefer {
        // 编译失败时释放已分配的段内存
        for (seg_list.items) |seg| {
            switch (seg) {
                .literal => |text| allocator.free(@constCast(text)),
                .param => |name| allocator.free(@constCast(name)),
                else => {},
            }
        }
        seg_list.deinit(allocator);
    }

    var iter = std.mem.splitSequence(u8, pattern_str, "/");
    var seg_idx: usize = 0;
    while (iter.next()) |raw_seg| {
        if (raw_seg.len == 0) continue; // 跳过空前缀和连续斜杠
        seg_idx += 1;

        const seg: Segment = if (std.mem.eql(u8, raw_seg, "**"))
            .double_wildcard
        else if (std.mem.eql(u8, raw_seg, "*"))
            .wildcard
        else if (raw_seg[0] == ':' and raw_seg.len > 1)
            .{ .param = allocator.dupe(u8, raw_seg[1..]) catch unreachable }
        else
            .{ .literal = allocator.dupe(u8, raw_seg) catch unreachable };

        // `**` 只能出现在最后一段
        if (seg == .double_wildcard) {
            // 检查后续是否还有非空段
            var remaining = iter;
            while (remaining.next()) |next_seg| {
                if (next_seg.len > 0) return CompileError.DoubleWildcardNotLast;
            }
        }

        seg_list.append(allocator, seg) catch unreachable;
    }

    const owned_pattern = allocator.dupe(u8, pattern_str) catch unreachable;
    return Pattern{
        .pattern = owned_pattern,
        .segments = seg_list.toOwnedSlice(allocator) catch unreachable,
    };
}

/// 路径匹配结果
pub const MatchResult = struct {
    matched: bool,
    params: std.StringHashMap([]const u8),

    pub fn deinit(self: *MatchResult) void {
        var it = self.params.iterator();
        while (it.next()) |entry| {
            self.params.allocator.free(@constCast(entry.key_ptr.*));
            self.params.allocator.free(@constCast(entry.value_ptr.*));
        }
        self.params.deinit();
    }
};

/// 将规范化路径与编译后的模式进行匹配
///
/// 匹配算法：
///   a. 将路径拆分为段
///   b. 逐段比较模式段与路径段
///   c. literal: 精确字符串比较
///   d. param:   消耗一个路径段，存入 params
///   e. wildcard: 消耗一个路径段（不捕获）
///   f. double_wildcard: 消耗剩余所有路径段
pub fn match(allocator: std.mem.Allocator, pattern: Pattern, path: []const u8) MatchResult {
    var params = std.StringHashMap([]const u8).init(allocator);

    // 拆分路径段
    var path_segs: std.ArrayList([]const u8) = .empty;
    defer path_segs.deinit(allocator);

    var iter = std.mem.splitSequence(u8, path, "/");
    while (iter.next()) |seg| {
        if (seg.len > 0) path_segs.append(allocator, seg) catch unreachable;
    }

    const psegs = path_segs.items;
    const ssegs = pattern.segments;

    var pi: usize = 0; // 路径段索引
    var si: usize = 0; // 模式段索引

    while (si < ssegs.len) : (si += 1) {
        const sseg = ssegs[si];

        switch (sseg) {
            .literal => |text| {
                if (pi >= psegs.len) return .{ .matched = false, .params = params };
                if (!std.mem.eql(u8, text, psegs[pi])) return .{ .matched = false, .params = params };
                pi += 1;
            },
            .param => |name| {
                if (pi >= psegs.len) return .{ .matched = false, .params = params };
                const key = allocator.dupe(u8, name) catch unreachable;
                const val = allocator.dupe(u8, psegs[pi]) catch unreachable;
                params.put(key, val) catch unreachable;
                pi += 1;
            },
            .wildcard => {
                if (pi >= psegs.len) return .{ .matched = false, .params = params };
                pi += 1;
            },
            .double_wildcard => {
                // 消耗剩余所有路径段，始终匹配成功
                pi = psegs.len;
            },
        }
    }

    // 路径段必须全部被消耗（除非有 double_wildcard 已提前处理）
    if (pi != psegs.len) return .{ .matched = false, .params = params };

    return .{ .matched = true, .params = params };
}

/// 计算模式匹配优先级分数
///
/// 优先级规则（从高到低）：
///   全字面量模式 > 含参数模式 > 含通配符模式 > 含多段通配符模式
///
/// 评分细则：
///   - 全字面量：1000 + 段数（最具体，优先匹配）
///   - 含参数：  100 * 字面量数 + 10 * 参数数
///   - 含通配符：10 * 字面量数
///   - 含多段通配符：1 * 字面量数（最不具体，最后匹配）
pub fn matchPriority(pattern: Pattern) u32 {
    var num_literal: u32 = 0;
    var num_param: u32 = 0;
    var has_wildcard = false;
    var has_double_wildcard = false;

    for (pattern.segments) |seg| {
        switch (seg) {
            .literal => num_literal += 1,
            .param => num_param += 1,
            .wildcard => has_wildcard = true,
            .double_wildcard => has_double_wildcard = true,
        }
    }

    if (has_double_wildcard) {
        return num_literal;
    }
    if (has_wildcard) {
        return num_literal * 10;
    }
    if (num_param > 0) {
        return num_literal * 100 + num_param * 10;
    }
    // 全字面量模式
    return 1000 + num_literal;
}

/// 路由条目，用于 PatternRegistry 内部存储
const Route = struct {
    method: []const u8,
    pattern: Pattern,
    priority: u32,
};

/// 匹配到的路由结果
pub const RouteMatch = struct {
    method: []const u8,
    pattern: []const u8,
    params: std.StringHashMap([]const u8),

    pub fn deinit(self: *RouteMatch) void {
        var it = self.params.iterator();
        while (it.next()) |entry| {
            self.params.allocator.free(@constCast(entry.key_ptr.*));
            self.params.allocator.free(@constCast(entry.value_ptr.*));
        }
        self.params.deinit();
    }
};

/// 模式注册表，管理多个路由模式并按优先级匹配
pub const PatternRegistry = struct {
    allocator: std.mem.Allocator,
    routes: std.ArrayList(Route),

    pub fn init(allocator: std.mem.Allocator) PatternRegistry {
        return .{
            .allocator = allocator,
            .routes = .empty,
        };
    }

    pub fn deinit(self: *PatternRegistry) void {
        for (self.routes.items) |*route| {
            self.allocator.free(@constCast(route.method));
            route.pattern.deinit(self.allocator);
        }
        self.routes.deinit(self.allocator);
    }

    /// 编译并注册一个路由模式
    pub fn register(self: *PatternRegistry, method: []const u8, pattern_str: []const u8) !void {
        const compiled = try compilePattern(self.allocator, pattern_str);
        const priority = matchPriority(compiled);
        const owned_method = self.allocator.dupe(u8, method) catch unreachable;

        const route = Route{
            .method = owned_method,
            .pattern = compiled,
            .priority = priority,
        };

        // 按优先级降序插入，保持有序
        var insert_idx: usize = self.routes.items.len;
        for (self.routes.items, 0..) |existing, i| {
            if (priority > existing.priority) {
                insert_idx = i;
                break;
            }
        }
        try self.routes.insert(self.allocator, insert_idx, route);
    }

    /// 查找最佳匹配的路由
    ///
    /// 路由已按优先级降序排列，因此第一个匹配即为最具体的路由。
    pub fn matchRoute(self: *PatternRegistry, method: []const u8, path: []const u8) ?RouteMatch {
        // 先规范化路径
        const norm_path = normalize(self.allocator, path) catch return null;
        defer self.allocator.free(norm_path);

        for (self.routes.items) |route| {
            // HTTP 方法必须匹配
            if (!std.mem.eql(u8, route.method, method)) continue;

            const result = match(self.allocator, route.pattern, norm_path);
            if (result.matched) {
                return RouteMatch{
                    .method = route.method,
                    .pattern = route.pattern.pattern,
                    .params = result.params,
                };
            } else {
                // 清理未匹配时的 params
                var mr = result;
                mr.deinit();
            }
        }
        return null;
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "normalize: 有效路径" {
    const allocator = std.testing.allocator;

    const p1 = try normalize(allocator, "/users/123/posts");
    defer allocator.free(p1);
    try std.testing.expectEqualStrings("/users/123/posts", p1);

    const p2 = try normalize(allocator, "/");
    defer allocator.free(p2);
    try std.testing.expectEqualStrings("/", p2);

    const p3 = try normalize(allocator, "/a");
    defer allocator.free(p3);
    try std.testing.expectEqualStrings("/a", p3);
}

test "normalize: 移除重复斜杠" {
    const allocator = std.testing.allocator;

    const p1 = try normalize(allocator, "//users//123//posts");
    defer allocator.free(p1);
    try std.testing.expectEqualStrings("/users/123/posts", p1);

    const p2 = try normalize(allocator, "///a///b///");
    defer allocator.free(p2);
    try std.testing.expectEqualStrings("/a/b", p2);
}

test "normalize: 拒绝路径遍历" {
    const allocator = std.testing.allocator;

    const result1 = normalize(allocator, "/users/../admin");
    try std.testing.expectError(NormalizeError.PathTraversal, result1);

    const result2 = normalize(allocator, "/../etc/passwd");
    try std.testing.expectError(NormalizeError.PathTraversal, result2);

    const result3 = normalize(allocator, "/a/b/../../c");
    try std.testing.expectError(NormalizeError.PathTraversal, result3);
}

test "normalize: 拒绝点组件" {
    const allocator = std.testing.allocator;

    const result1 = normalize(allocator, "/users/./posts");
    try std.testing.expectError(NormalizeError.DotComponent, result1);

    const result2 = normalize(allocator, "/./admin");
    try std.testing.expectError(NormalizeError.DotComponent, result2);
}

test "normalize: 移除尾部斜杠" {
    const allocator = std.testing.allocator;

    const p1 = try normalize(allocator, "/users/123/");
    defer allocator.free(p1);
    try std.testing.expectEqualStrings("/users/123", p1);

    // 根路径保留
    const p2 = try normalize(allocator, "/");
    defer allocator.free(p2);
    try std.testing.expectEqualStrings("/", p2);
}

test "normalize: 确保以斜杠开头" {
    const allocator = std.testing.allocator;

    const p1 = try normalize(allocator, "users/123");
    defer allocator.free(p1);
    try std.testing.expectEqualStrings("/users/123", p1);

    const p2 = try normalize(allocator, "");
    defer allocator.free(p2);
    try std.testing.expectEqualStrings("/", p2);
}

test "compilePattern: 字面量段" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/posts");
    defer p.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), p.segments.len);
    try std.testing.expect(p.segments[0] == .literal);
    try std.testing.expectEqualStrings("users", p.segments[0].literal);
    try std.testing.expect(p.segments[1] == .literal);
    try std.testing.expectEqualStrings("posts", p.segments[1].literal);
}

test "compilePattern: 命名参数段" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/:id/posts/:postId");
    defer p.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 4), p.segments.len);
    try std.testing.expect(p.segments[0] == .literal);
    try std.testing.expectEqualStrings("users", p.segments[0].literal);
    try std.testing.expect(p.segments[1] == .param);
    try std.testing.expectEqualStrings("id", p.segments[1].param);
    try std.testing.expect(p.segments[2] == .literal);
    try std.testing.expectEqualStrings("posts", p.segments[2].literal);
    try std.testing.expect(p.segments[3] == .param);
    try std.testing.expectEqualStrings("postId", p.segments[3].param);
}

test "compilePattern: 通配符段" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/*/posts");
    defer p.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 3), p.segments.len);
    try std.testing.expect(p.segments[0] == .literal);
    try std.testing.expect(p.segments[1] == .wildcard);
    try std.testing.expect(p.segments[2] == .literal);
}

test "compilePattern: 多段通配符" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/**");
    defer p.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), p.segments.len);
    try std.testing.expect(p.segments[0] == .literal);
    try std.testing.expect(p.segments[1] == .double_wildcard);
}

test "compilePattern: 拒绝非末尾的多段通配符" {
    const allocator = std.testing.allocator;

    const result = compilePattern(allocator, "/users/**/posts");
    try std.testing.expectError(CompileError.DoubleWildcardNotLast, result);
}

test "compilePattern: 拒绝空模式" {
    const allocator = std.testing.allocator;

    const result = compilePattern(allocator, "");
    try std.testing.expectError(CompileError.EmptyPattern, result);
}

test "match: 精确匹配" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/posts");
    defer p.deinit(allocator);

    var result = match(allocator, p, "/users/posts");
    defer result.deinit();
    try std.testing.expect(result.matched);
}

test "match: 精确不匹配" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/posts");
    defer p.deinit(allocator);

    var result = match(allocator, p, "/users/comments");
    defer result.deinit();
    try std.testing.expect(!result.matched);
}

test "match: 参数提取" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/:id/posts/:postId");
    defer p.deinit(allocator);

    var result = match(allocator, p, "/users/42/posts/99");
    defer result.deinit();
    try std.testing.expect(result.matched);

    const id = result.params.get("id").?;
    try std.testing.expectEqualStrings("42", id);

    const postId = result.params.get("postId").?;
    try std.testing.expectEqualStrings("99", postId);
}

test "match: 单段通配符" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/*/posts");
    defer p.deinit(allocator);

    var r1 = match(allocator, p, "/users/42/posts");
    defer r1.deinit();
    try std.testing.expect(r1.matched);

    var r2 = match(allocator, p, "/users/abc/posts");
    defer r2.deinit();
    try std.testing.expect(r2.matched);
}

test "match: 多段通配符" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/**");
    defer p.deinit(allocator);

    var r1 = match(allocator, p, "/users/42/posts/99");
    defer r1.deinit();
    try std.testing.expect(r1.matched);

    var r2 = match(allocator, p, "/users");
    defer r2.deinit();
    try std.testing.expect(r2.matched);

    var r3 = match(allocator, p, "/users/a/b/c/d");
    defer r3.deinit();
    try std.testing.expect(r3.matched);
}

test "match: 路径段数不匹配" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/:id");
    defer p.deinit(allocator);

    // 路径段过多
    var r1 = match(allocator, p, "/users/42/posts");
    defer r1.deinit();
    try std.testing.expect(!r1.matched);

    // 路径段过少
    var r2 = match(allocator, p, "/users");
    defer r2.deinit();
    try std.testing.expect(!r2.matched);
}

test "match: 根路径" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/");
    defer p.deinit(allocator);

    var result = match(allocator, p, "/");
    defer result.deinit();
    try std.testing.expect(result.matched);
}

test "matchPriority: 全字面量优先级最高" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/posts");
    defer p.deinit(allocator);

    const score = matchPriority(p);
    // 全字面量: 1000 + 2 = 1002
    try std.testing.expectEqual(@as(u32, 1002), score);
}

test "matchPriority: 含参数模式" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/:id/posts");
    defer p.deinit(allocator);

    const score = matchPriority(p);
    // 100 * 2(字面量) + 10 * 1(参数) = 210
    try std.testing.expectEqual(@as(u32, 210), score);
}

test "matchPriority: 含单段通配符" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/*/posts");
    defer p.deinit(allocator);

    const score = matchPriority(p);
    // 10 * 2(字面量) = 20
    try std.testing.expectEqual(@as(u32, 20), score);
}

test "matchPriority: 含多段通配符" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/**");
    defer p.deinit(allocator);

    const score = matchPriority(p);
    // 1 * 1(字面量) = 1
    try std.testing.expectEqual(@as(u32, 1), score);
}

test "matchPriority: 优先级顺序 精确 > 参数 > 通配符 > 多段通配符" {
    const allocator = std.testing.allocator;

    var p_literal = try compilePattern(allocator, "/users/posts");
    defer p_literal.deinit(allocator);
    var p_param = try compilePattern(allocator, "/users/:id");
    defer p_param.deinit(allocator);
    var p_wildcard = try compilePattern(allocator, "/users/*");
    defer p_wildcard.deinit(allocator);
    var p_double = try compilePattern(allocator, "/users/**");
    defer p_double.deinit(allocator);

    const s_literal = matchPriority(p_literal);
    const s_param = matchPriority(p_param);
    const s_wildcard = matchPriority(p_wildcard);
    const s_double = matchPriority(p_double);

    try std.testing.expect(s_literal > s_param);
    try std.testing.expect(s_param > s_wildcard);
    try std.testing.expect(s_wildcard > s_double);
}

test "PatternRegistry: 注册与匹配" {
    const allocator = std.testing.allocator;

    var registry = PatternRegistry.init(allocator);
    defer registry.deinit();

    try registry.register("GET", "/users/:id");

    var result = registry.matchRoute("GET", "/users/42");
    try std.testing.expect(result != null);
    defer if (result) |*r| r.deinit();

    try std.testing.expectEqualStrings("GET", result.?.method);
    try std.testing.expectEqualStrings("/users/:id", result.?.pattern);
    const id = result.?.params.get("id").?;
    try std.testing.expectEqualStrings("42", id);
}

test "PatternRegistry: 方法区分" {
    const allocator = std.testing.allocator;

    var registry = PatternRegistry.init(allocator);
    defer registry.deinit();

    try registry.register("GET", "/users/:id");
    try registry.register("POST", "/users");

    var r1 = registry.matchRoute("GET", "/users");
    defer if (r1) |*r| r.deinit();
    // GET /users 不匹配 /users/:id（段数不同），也不匹配 POST /users
    try std.testing.expect(r1 == null);

    var r2 = registry.matchRoute("POST", "/users");
    defer if (r2) |*r| r.deinit();
    try std.testing.expect(r2 != null);
    try std.testing.expectEqualStrings("POST", r2.?.method);
}

test "PatternRegistry: 最佳匹配选择" {
    const allocator = std.testing.allocator;

    var registry = PatternRegistry.init(allocator);
    defer registry.deinit();

    // 按优先级从低到高注册，验证匹配时选择最具体的
    try registry.register("GET", "/users/**");
    try registry.register("GET", "/users/:id");
    try registry.register("GET", "/users/me");

    // /users/me 应匹配精确字面量模式 /users/me
    var r1 = registry.matchRoute("GET", "/users/me");
    defer if (r1) |*r| r.deinit();
    try std.testing.expect(r1 != null);
    try std.testing.expectEqualStrings("/users/me", r1.?.pattern);

    // /users/42 应匹配参数模式 /users/:id
    var r2 = registry.matchRoute("GET", "/users/42");
    defer if (r2) |*r| r.deinit();
    try std.testing.expect(r2 != null);
    try std.testing.expectEqualStrings("/users/:id", r2.?.pattern);
    const id = r2.?.params.get("id").?;
    try std.testing.expectEqualStrings("42", id);

    // /users/42/posts 应匹配多段通配符 /users/**
    var r3 = registry.matchRoute("GET", "/users/42/posts");
    defer if (r3) |*r| r.deinit();
    try std.testing.expect(r3 != null);
    try std.testing.expectEqualStrings("/users/**", r3.?.pattern);
}

test "PatternRegistry: 无匹配返回 null" {
    const allocator = std.testing.allocator;

    var registry = PatternRegistry.init(allocator);
    defer registry.deinit();

    try registry.register("GET", "/users/:id");

    const result = registry.matchRoute("POST", "/users/42");
    try std.testing.expect(result == null);
}

test "PatternRegistry: 规范化路径后匹配" {
    const allocator = std.testing.allocator;

    var registry = PatternRegistry.init(allocator);
    defer registry.deinit();

    try registry.register("GET", "/users/:id/posts");

    // 带重复斜杠的路径应被规范化后匹配
    var result = registry.matchRoute("GET", "//users//42//posts");
    defer if (result) |*r| r.deinit();
    try std.testing.expect(result != null);
    const id = result.?.params.get("id").?;
    try std.testing.expectEqualStrings("42", id);
}

test "边缘情况: 单段路径" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users");
    defer p.deinit(allocator);

    var r1 = match(allocator, p, "/users");
    defer r1.deinit();
    try std.testing.expect(r1.matched);

    var r2 = match(allocator, p, "/posts");
    defer r2.deinit();
    try std.testing.expect(!r2.matched);
}

test "边缘情况: 仅参数模式" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/:id");
    defer p.deinit(allocator);

    var result = match(allocator, p, "/42");
    defer result.deinit();
    try std.testing.expect(result.matched);
    const id = result.params.get("id").?;
    try std.testing.expectEqualStrings("42", id);
}

test "边缘情况: 尾部斜杠规范化后匹配" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/:id");
    defer p.deinit(allocator);

    const norm = try normalize(allocator, "/users/42/");
    defer allocator.free(norm);
    try std.testing.expectEqualStrings("/users/42", norm);

    var result = match(allocator, p, norm);
    defer result.deinit();
    try std.testing.expect(result.matched);
}

test "边缘情况: 多段通配符匹配零段" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/users/**");
    defer p.deinit(allocator);

    // ** 可以匹配零个段
    var result = match(allocator, p, "/users");
    defer result.deinit();
    try std.testing.expect(result.matched);
}

test "边缘情况: 多段通配符匹配多段" {
    const allocator = std.testing.allocator;

    var p = try compilePattern(allocator, "/api/**");
    defer p.deinit(allocator);

    var result = match(allocator, p, "/api/v1/users/42/posts");
    defer result.deinit();
    try std.testing.expect(result.matched);
}

test "安全: 路径遍历攻击被拒绝" {
    const allocator = std.testing.allocator;

    // 常见路径遍历攻击模式
    const attack_paths = &[_][]const u8{
        "/../../../etc/passwd",
        "/admin/../secret",
        "/a/b/../../c",
        "/../admin",
    };

    for (attack_paths) |path| {
        const result = normalize(allocator, path);
        try std.testing.expectError(NormalizeError.PathTraversal, result);
    }
}
