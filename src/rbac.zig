//! RBAC（基于角色的访问控制）引擎模块
//!
//! 提供完整的角色、权限、用户-角色绑定、角色-权限绑定管理，
//! 以及基于继承的权限解析与授权校验。
//!
//! 核心设计：
//!   - 角色继承：子角色继承所有父角色的权限（向下流动），多重继承 = 并集
//!   - 深度限制：继承链最大 8 层，防止过深继承导致性能退化与逻辑复杂
//!   - 环路检测：DFS 检测角色继承图中的环路，拒绝创建环路关系
//!   - 权限缓存：按用户维度缓存权限校验结果，惰性填充，变更时失效
//!
//! 数据存储约定：
//!   - CF_ROLES: key = role_id, value = Role JSON
//!   - CF_PERMISSIONS: key = permission_id, value = Permission JSON
//!   - CF_POLICIES:
//!       key = "ur:{user_id}:{role_id}"   → 用户-角色绑定
//!       key = "rp:{role_id}:{permission_id}" → 角色-权限绑定

const std = @import("std");

const store_mod = @import("store");
const json_mod = @import("json_mod");
const url_mod = @import("url_mod");

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

pub const RbacError = error{
    DuplicateRoleId,
    DuplicatePermissionId,
    NotFound,
    ParentNotFound,
    CycleDetected,
    DepthExceeded,
    InvalidResource,
    AlreadyAssigned,
    AlreadyGranted,
    OutOfMemory,
    StoreError,
};

/// 最大继承深度
/// 8 层足以覆盖绝大多数企业级权限模型（如：超管→部门→组→子组→用户），
/// 同时避免过深继承导致的递归性能退化与逻辑难以理解。
const MAX_INHERITANCE_DEPTH: usize = 8;

// ---------------------------------------------------------------------------
// Role — 角色定义
// ---------------------------------------------------------------------------

pub const Role = struct {
    id: []const u8,
    name: []const u8,
    description: []const u8,
    parent_ids: [][]const u8,

    pub fn toJson(self: Role, allocator: std.mem.Allocator) !json_mod.JsonValue {
        var obj: json_mod.JsonObject = .{};

        const id_key = try allocator.dupe(u8, "id");
        const id_val = try allocator.dupe(u8, self.id);
        try obj.put(allocator, id_key, .{ .string = id_val });

        const name_key = try allocator.dupe(u8, "name");
        const name_val = try allocator.dupe(u8, self.name);
        try obj.put(allocator, name_key, .{ .string = name_val });

        const desc_key = try allocator.dupe(u8, "description");
        const desc_val = try allocator.dupe(u8, self.description);
        try obj.put(allocator, desc_key, .{ .string = desc_val });

        const parents_key = try allocator.dupe(u8, "parent_ids");
        var arr: std.ArrayList(json_mod.JsonValue) = .empty;
        for (self.parent_ids) |pid| {
            const copied = try allocator.dupe(u8, pid);
            try arr.append(allocator, .{ .string = copied });
        }
        try obj.put(allocator, parents_key, .{ .array = arr });

        return .{ .object = obj };
    }

    pub fn fromJson(allocator: std.mem.Allocator, value: json_mod.JsonValue) !Role {
        if (value != .object) return RbacError.NotFound;

        const id_str = value.getObjectKey("id") orelse return RbacError.NotFound;
        if (id_str.asString() == null) return RbacError.NotFound;

        const name_str = value.getObjectKey("name") orelse return RbacError.NotFound;
        if (name_str.asString() == null) return RbacError.NotFound;

        const desc_str = value.getObjectKey("description") orelse return RbacError.NotFound;
        if (desc_str.asString() == null) return RbacError.NotFound;

        const parents_val = value.getObjectKey("parent_ids") orelse return RbacError.NotFound;
        if (parents_val != .array) return RbacError.NotFound;

        var parent_list: std.ArrayList([]const u8) = .empty;
        for (parents_val.array.items) |item| {
            if (item.asString()) |s| {
                try parent_list.append(allocator, try allocator.dupe(u8, s));
            }
        }

        return Role{
            .id = try allocator.dupe(u8, id_str.string),
            .name = try allocator.dupe(u8, name_str.string),
            .description = try allocator.dupe(u8, desc_str.string),
            .parent_ids = try parent_list.toOwnedSlice(allocator),
        };
    }

    pub fn deinit(self: *Role, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.name);
        allocator.free(self.description);
        for (self.parent_ids) |pid| {
            allocator.free(pid);
        }
        allocator.free(self.parent_ids);
    }
};

// ---------------------------------------------------------------------------
// Permission — 权限定义
// ---------------------------------------------------------------------------

pub const Permission = struct {
    id: []const u8,
    name: []const u8,
    resource: []const u8,
    action: []const u8,

    pub fn toJson(self: Permission, allocator: std.mem.Allocator) !json_mod.JsonValue {
        var obj: json_mod.JsonObject = .{};

        const id_key = try allocator.dupe(u8, "id");
        const id_val = try allocator.dupe(u8, self.id);
        try obj.put(allocator, id_key, .{ .string = id_val });

        const name_key = try allocator.dupe(u8, "name");
        const name_val = try allocator.dupe(u8, self.name);
        try obj.put(allocator, name_key, .{ .string = name_val });

        const res_key = try allocator.dupe(u8, "resource");
        const res_val = try allocator.dupe(u8, self.resource);
        try obj.put(allocator, res_key, .{ .string = res_val });

        const act_key = try allocator.dupe(u8, "action");
        const act_val = try allocator.dupe(u8, self.action);
        try obj.put(allocator, act_key, .{ .string = act_val });

        return .{ .object = obj };
    }

    pub fn fromJson(allocator: std.mem.Allocator, value: json_mod.JsonValue) !Permission {
        if (value != .object) return RbacError.NotFound;

        const id_str = value.getObjectKey("id") orelse return RbacError.NotFound;
        if (id_str.asString() == null) return RbacError.NotFound;

        const name_str = value.getObjectKey("name") orelse return RbacError.NotFound;
        if (name_str.asString() == null) return RbacError.NotFound;

        const res_str = value.getObjectKey("resource") orelse return RbacError.NotFound;
        if (res_str.asString() == null) return RbacError.NotFound;

        const act_str = value.getObjectKey("action") orelse return RbacError.NotFound;
        if (act_str.asString() == null) return RbacError.NotFound;

        return Permission{
            .id = try allocator.dupe(u8, id_str.string),
            .name = try allocator.dupe(u8, name_str.string),
            .resource = try allocator.dupe(u8, res_str.string),
            .action = try allocator.dupe(u8, act_str.string),
        };
    }

    pub fn deinit(self: *Permission, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.name);
        allocator.free(self.resource);
        allocator.free(self.action);
    }
};

// ---------------------------------------------------------------------------
// PermissionCache — 权限校验缓存
// ---------------------------------------------------------------------------

/// 权限缓存：user_id → (resource|action → bool)
/// 惰性填充：首次 checkPermission 时计算并缓存，
/// 角色/权限变更时通过 invalidateUser / invalidateAll 失效。
pub const PermissionCache = struct {
    const InnerMap = std.StringHashMap(bool);
    const OuterMap = std.StringHashMap(InnerMap);

    cache: OuterMap,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) PermissionCache {
        return .{
            .cache = OuterMap.init(allocator),
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *PermissionCache) void {
        var it = self.cache.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            var inner = entry.value_ptr.*;
            var inner_it = inner.iterator();
            while (inner_it.next()) |inner_entry| {
                self.allocator.free(inner_entry.key_ptr.*);
            }
            inner.deinit();
        }
        self.cache.deinit();
    }

    pub fn get(self: PermissionCache, user_id: []const u8, resource: []const u8, action: []const u8) ?bool {
        const outer = self.cache.get(user_id) orelse return null;
        const cache_key = std.fmt.allocPrint(self.allocator, "{s}|{s}", .{ resource, action }) catch return null;
        defer self.allocator.free(cache_key);
        return outer.get(cache_key);
    }

    pub fn put(self: *PermissionCache, user_id: []const u8, resource: []const u8, action: []const u8, allowed: bool) !void {
        const gop = try self.cache.getOrPut(user_id);
        if (!gop.found_existing) {
            gop.key_ptr.* = try self.allocator.dupe(u8, user_id);
            gop.value_ptr.* = InnerMap.init(self.allocator);
        }
        const cache_key = try std.fmt.allocPrint(self.allocator, "{s}|{s}", .{ resource, action });
        const inner_gop = try gop.value_ptr.*.getOrPut(cache_key);
        if (!inner_gop.found_existing) {
            inner_gop.key_ptr.* = cache_key;
        } else {
            self.allocator.free(cache_key);
        }
        inner_gop.value_ptr.* = allowed;
    }

    pub fn invalidateUser(self: *PermissionCache, user_id: []const u8) void {
        if (self.cache.fetchRemove(user_id)) |kv| {
            self.allocator.free(kv.key);
            var inner = kv.value;
            var it = inner.iterator();
            while (it.next()) |entry| {
                self.allocator.free(entry.key_ptr.*);
            }
            inner.deinit();
        }
    }

    pub fn invalidateAll(self: *PermissionCache) void {
        var it = self.cache.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            var inner = entry.value_ptr.*;
            var inner_it = inner.iterator();
            while (inner_it.next()) |inner_entry| {
                self.allocator.free(inner_entry.key_ptr.*);
            }
            inner.deinit();
        }
        self.cache.clearRetainingCapacity();
    }
};

// ---------------------------------------------------------------------------
// RbacEngine — RBAC 核心引擎
// ---------------------------------------------------------------------------

pub const RbacEngine = struct {
    store: *store_mod.Store,
    cache: PermissionCache,

    pub fn init(s: *store_mod.Store) RbacEngine {
        return .{
            .store = s,
            .cache = PermissionCache.init(s.allocator),
        };
    }

    pub fn deinit(self: *RbacEngine) void {
        self.cache.deinit();
    }

    // ── 角色 CRUD ──────────────────────────────────────────

    /// 创建角色。验证：无重复ID、父角色存在、无环路、深度≤8
    pub fn createRole(self: *RbacEngine, allocator: std.mem.Allocator, role: Role) RbacError!void {
        const existing = self.store.get(.roles, role.id) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
            return RbacError.DuplicateRoleId;
        }

        for (role.parent_ids) |pid| {
            const parent_data = self.store.get(.roles, pid) catch return RbacError.StoreError;
            if (parent_data) |v| {
                allocator.free(v);
            } else {
                return RbacError.ParentNotFound;
            }
        }

        if (role.parent_ids.len > 0) {
            if (try self.detectCycle(allocator, role.id, role.parent_ids)) {
                return RbacError.CycleDetected;
            }
        }

        if (role.parent_ids.len > 0) {
            var max_parent_depth: usize = 0;
            for (role.parent_ids) |pid| {
                const depth = try self.getInheritanceDepth(allocator, pid);
                if (depth > max_parent_depth) max_parent_depth = depth;
            }
            if (max_parent_depth + 1 > MAX_INHERITANCE_DEPTH) {
                return RbacError.DepthExceeded;
            }
        }

        const json_val = try role.toJson(allocator);
        defer json_val.deinit(allocator);
        const json_str = try json_mod.serialize(allocator, json_val);
        defer allocator.free(json_str);

        self.store.put(.roles, role.id, json_str) catch return RbacError.StoreError;
    }

    pub fn getRole(self: *RbacEngine, allocator: std.mem.Allocator, id: []const u8) RbacError!Role {
        const data = self.store.get(.roles, id) catch return RbacError.StoreError;
        if (data) |v| {
            defer allocator.free(v);
            const json_val = json_mod.parse(allocator, v) catch return RbacError.NotFound;
            defer json_val.deinit(allocator);
            return Role.fromJson(allocator, json_val);
        }
        return RbacError.NotFound;
    }

    /// 更新角色。重新验证父角色、环路与深度
    pub fn updateRole(self: *RbacEngine, allocator: std.mem.Allocator, role: Role) RbacError!void {
        const existing = self.store.get(.roles, role.id) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
        } else {
            return RbacError.NotFound;
        }

        for (role.parent_ids) |pid| {
            const parent_data = self.store.get(.roles, pid) catch return RbacError.StoreError;
            if (parent_data) |v| {
                allocator.free(v);
            } else {
                return RbacError.ParentNotFound;
            }
        }

        if (role.parent_ids.len > 0) {
            if (try self.detectCycle(allocator, role.id, role.parent_ids)) {
                return RbacError.CycleDetected;
            }
        }

        if (role.parent_ids.len > 0) {
            var max_parent_depth: usize = 0;
            for (role.parent_ids) |pid| {
                const depth = try self.getInheritanceDepth(allocator, pid);
                if (depth > max_parent_depth) max_parent_depth = depth;
            }
            if (max_parent_depth + 1 > MAX_INHERITANCE_DEPTH) {
                return RbacError.DepthExceeded;
            }
        }

        const json_val = try role.toJson(allocator);
        defer json_val.deinit(allocator);
        const json_str = try json_mod.serialize(allocator, json_val);
        defer allocator.free(json_str);

        self.store.put(.roles, role.id, json_str) catch return RbacError.StoreError;
    }

    /// 删除角色 + 所有 rp: 绑定 + 所有 ur: 绑定 + 从子角色 parent_ids 中移除
    pub fn deleteRole(self: *RbacEngine, allocator: std.mem.Allocator, id: []const u8) RbacError!void {
        const existing = self.store.get(.roles, id) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
        } else {
            return RbacError.NotFound;
        }

        var batch = self.store.writeBatch();
        defer batch.deinit();

        batch.delete(.roles, id);

        // 删除 rp:{id}:* 和 ur:*:{id} 绑定
        {
            var iter = self.store.iterator(.policies) catch return RbacError.StoreError;
            defer iter.deinit();

            iter.seekToFirst();
            while (iter.valid()) {
                const key = iter.key() catch break;
                defer allocator.free(key);
                const val = iter.value() catch break;
                defer allocator.free(val);

                if (startsWith(key, "rp:") and extractSecondSegment(key, "rp:") != null) {
                    if (std.mem.eql(u8, extractSecondSegment(key, "rp:").?, id)) {
                        batch.delete(.policies, key);
                    }
                }
                if (startsWith(key, "ur:") and extractThirdSegment(key, "ur:") != null) {
                    if (std.mem.eql(u8, extractThirdSegment(key, "ur:").?, id)) {
                        batch.delete(.policies, key);
                    }
                }

                iter.next();
            }
        }

        // 从子角色的 parent_ids 中移除该角色ID
        {
            var iter = self.store.iterator(.roles) catch return RbacError.StoreError;
            defer iter.deinit();

            iter.seekToFirst();
            while (iter.valid()) {
                const key = iter.key() catch break;
                defer allocator.free(key);
                const val = iter.value() catch break;

                const json_val = json_mod.parse(allocator, val) catch {
                    allocator.free(val);
                    iter.next();
                    continue;
                };
                defer json_val.deinit(allocator);
                allocator.free(val);

                var child_role = Role.fromJson(allocator, json_val) catch {
                    iter.next();
                    continue;
                };

                var found = false;
                for (child_role.parent_ids) |pid| {
                    if (std.mem.eql(u8, pid, id)) {
                        found = true;
                        break;
                    }
                }

                if (found) {
                    var new_parents: std.ArrayList([]const u8) = .empty;
                    for (child_role.parent_ids) |pid| {
                        if (!std.mem.eql(u8, pid, id)) {
                            try new_parents.append(allocator, try allocator.dupe(u8, pid));
                        }
                    }
                    for (child_role.parent_ids) |pid| {
                        allocator.free(pid);
                    }
                    allocator.free(child_role.parent_ids);
                    child_role.parent_ids = try new_parents.toOwnedSlice(allocator);

                    const new_json = child_role.toJson(allocator) catch {
                        child_role.deinit(allocator);
                        iter.next();
                        continue;
                    };
                    defer new_json.deinit(allocator);
                    const new_str = json_mod.serialize(allocator, new_json) catch {
                        child_role.deinit(allocator);
                        iter.next();
                        continue;
                    };
                    defer allocator.free(new_str);
                    batch.put(.roles, child_role.id, new_str);
                    child_role.deinit(allocator);
                } else {
                    child_role.deinit(allocator);
                }

                iter.next();
            }
        }

        batch.commit() catch return RbacError.StoreError;
        self.cache.invalidateAll();
    }

    // ── 权限 CRUD ──────────────────────────────────────────

    /// 创建权限。验证：无重复ID、resource URL 可规范化
    pub fn createPermission(self: *RbacEngine, allocator: std.mem.Allocator, perm: Permission) RbacError!void {
        const existing = self.store.get(.permissions, perm.id) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
            return RbacError.DuplicatePermissionId;
        }

        const normalized = url_mod.normalize(allocator, perm.resource) catch return RbacError.InvalidResource;
        allocator.free(normalized);

        const json_val = try perm.toJson(allocator);
        defer json_val.deinit(allocator);
        const json_str = try json_mod.serialize(allocator, json_val);
        defer allocator.free(json_str);

        self.store.put(.permissions, perm.id, json_str) catch return RbacError.StoreError;
    }

    pub fn getPermission(self: *RbacEngine, allocator: std.mem.Allocator, id: []const u8) RbacError!Permission {
        const data = self.store.get(.permissions, id) catch return RbacError.StoreError;
        if (data) |v| {
            defer allocator.free(v);
            const json_val = json_mod.parse(allocator, v) catch return RbacError.NotFound;
            defer json_val.deinit(allocator);
            return Permission.fromJson(allocator, json_val);
        }
        return RbacError.NotFound;
    }

    pub fn updatePermission(self: *RbacEngine, allocator: std.mem.Allocator, perm: Permission) RbacError!void {
        const existing = self.store.get(.permissions, perm.id) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
        } else {
            return RbacError.NotFound;
        }

        const normalized = url_mod.normalize(allocator, perm.resource) catch return RbacError.InvalidResource;
        allocator.free(normalized);

        const json_val = try perm.toJson(allocator);
        defer json_val.deinit(allocator);
        const json_str = try json_mod.serialize(allocator, json_val);
        defer allocator.free(json_str);

        self.store.put(.permissions, perm.id, json_str) catch return RbacError.StoreError;
        self.cache.invalidateAll();
    }

    /// 检查系统中是否存在任何权限
    pub fn hasAnyPermission(self: *RbacEngine, allocator: std.mem.Allocator) RbacError!bool {
        _ = allocator;
        var iter = self.store.iterator(.permissions) catch return RbacError.StoreError;
        defer iter.deinit();
        iter.seekToFirst();
        return iter.valid();
    }

    /// 删除权限 + 所有 rp:*:{id} 绑定
    pub fn deletePermission(self: *RbacEngine, allocator: std.mem.Allocator, id: []const u8) RbacError!void {
        const existing = self.store.get(.permissions, id) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
        } else {
            return RbacError.NotFound;
        }

        var batch = self.store.writeBatch();
        defer batch.deinit();

        batch.delete(.permissions, id);

        {
            var iter = self.store.iterator(.policies) catch return RbacError.StoreError;
            defer iter.deinit();

            iter.seekToFirst();
            while (iter.valid()) {
                const key = iter.key() catch break;
                defer allocator.free(key);
                const val = iter.value() catch break;
                defer allocator.free(val);

                if (startsWith(key, "rp:") and extractThirdSegment(key, "rp:") != null) {
                    if (std.mem.eql(u8, extractThirdSegment(key, "rp:").?, id)) {
                        batch.delete(.policies, key);
                    }
                }

                iter.next();
            }
        }

        batch.commit() catch return RbacError.StoreError;
        self.cache.invalidateAll();
    }

    // ── 用户-角色绑定 ──────────────────────────────────────

    pub fn assignRole(self: *RbacEngine, allocator: std.mem.Allocator, user_id: []const u8, role_id: []const u8) RbacError!void {
        const role_data = self.store.get(.roles, role_id) catch return RbacError.StoreError;
        if (role_data) |v| {
            allocator.free(v);
        } else {
            return RbacError.NotFound;
        }

        const policy_key = try std.fmt.allocPrint(allocator, "ur:{s}:{s}", .{ user_id, role_id });
        defer allocator.free(policy_key);

        const existing = self.store.get(.policies, policy_key) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
            return RbacError.AlreadyAssigned;
        }

        self.store.put(.policies, policy_key, "1") catch return RbacError.StoreError;
        self.cache.invalidateUser(user_id);
    }

    pub fn revokeRole(self: *RbacEngine, allocator: std.mem.Allocator, user_id: []const u8, role_id: []const u8) RbacError!void {
        const policy_key = try std.fmt.allocPrint(allocator, "ur:{s}:{s}", .{ user_id, role_id });
        defer allocator.free(policy_key);

        self.store.delete(.policies, policy_key) catch return RbacError.StoreError;
        self.cache.invalidateUser(user_id);
    }

    /// 获取用户所有角色（含继承），BFS 遍历，visited 防重复
    pub fn getUserRoles(self: *RbacEngine, allocator: std.mem.Allocator, user_id: []const u8) RbacError!std.ArrayList(Role) {
        var roles: std.ArrayList(Role) = .empty;
        errdefer {
            for (roles.items) |*r| r.deinit(allocator);
            roles.deinit(allocator);
        }

        var direct_role_ids: std.ArrayList([]const u8) = .empty;
        defer {
            for (direct_role_ids.items) |rid| allocator.free(rid);
            direct_role_ids.deinit(allocator);
        }

        {
            var iter = self.store.iterator(.policies) catch return RbacError.StoreError;
            defer iter.deinit();

            const prefix = try std.fmt.allocPrint(allocator, "ur:{s}:", .{user_id});
            defer allocator.free(prefix);

            iter.seek(prefix);
            while (iter.valid()) {
                const key = iter.key() catch break;
                defer allocator.free(key);

                if (!startsWith(key, prefix)) break;

                const role_id_start = prefix.len;
                if (role_id_start < key.len) {
                    const rid = try allocator.dupe(u8, key[role_id_start..]);
                    try direct_role_ids.append(allocator, rid);
                }

                const val = iter.value() catch break;
                allocator.free(val);

                iter.next();
            }
        }

        var visited = std.StringHashMap(void).init(allocator);
        defer {
            var it = visited.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
            }
            visited.deinit();
        }

        var queue: std.ArrayList([]const u8) = .empty;
        defer {
            for (queue.items) |qid| allocator.free(qid);
            queue.deinit(allocator);
        }

        for (direct_role_ids.items) |rid| {
            const owned = try allocator.dupe(u8, rid);
            try queue.append(allocator, owned);
        }

        var queue_idx: usize = 0;
        while (queue_idx < queue.items.len) {
            const current_id = queue.items[queue_idx];
            queue_idx += 1;

            if (visited.contains(current_id)) continue;
            const owned_key = try allocator.dupe(u8, current_id);
            try visited.put(owned_key, {});

            const role = self.getRole(allocator, current_id) catch continue;
            try roles.append(allocator, role);

            for (role.parent_ids) |pid| {
                if (!visited.contains(pid)) {
                    const owned_pid = try allocator.dupe(u8, pid);
                    try queue.append(allocator, owned_pid);
                }
            }
        }

        return roles;
    }

    // ── 角色-权限绑定 ──────────────────────────────────────

    pub fn grantPermission(self: *RbacEngine, allocator: std.mem.Allocator, role_id: []const u8, permission_id: []const u8) RbacError!void {
        const role_data = self.store.get(.roles, role_id) catch return RbacError.StoreError;
        if (role_data) |v| {
            allocator.free(v);
        } else {
            return RbacError.NotFound;
        }

        const perm_data = self.store.get(.permissions, permission_id) catch return RbacError.StoreError;
        if (perm_data) |v| {
            allocator.free(v);
        } else {
            return RbacError.NotFound;
        }

        const policy_key = try std.fmt.allocPrint(allocator, "rp:{s}:{s}", .{ role_id, permission_id });
        defer allocator.free(policy_key);

        const existing = self.store.get(.policies, policy_key) catch return RbacError.StoreError;
        if (existing) |v| {
            allocator.free(v);
            return RbacError.AlreadyGranted;
        }

        self.store.put(.policies, policy_key, "1") catch return RbacError.StoreError;
        self.cache.invalidateAll();
    }

    pub fn revokePermission(self: *RbacEngine, allocator: std.mem.Allocator, role_id: []const u8, permission_id: []const u8) RbacError!void {
        const policy_key = try std.fmt.allocPrint(allocator, "rp:{s}:{s}", .{ role_id, permission_id });
        defer allocator.free(policy_key);

        self.store.delete(.policies, policy_key) catch return RbacError.StoreError;
        self.cache.invalidateAll();
    }

    /// 获取角色直接权限（不含继承）
    pub fn getRolePermissions(self: *RbacEngine, allocator: std.mem.Allocator, role_id: []const u8) RbacError!std.ArrayList(Permission) {
        var perms: std.ArrayList(Permission) = .empty;
        errdefer {
            for (perms.items) |*p| p.deinit(allocator);
            perms.deinit(allocator);
        }

        var iter = self.store.iterator(.policies) catch return RbacError.StoreError;
        defer iter.deinit();

        const prefix = try std.fmt.allocPrint(allocator, "rp:{s}:", .{role_id});
        defer allocator.free(prefix);

        iter.seek(prefix);
        while (iter.valid()) {
            const key = iter.key() catch break;
            defer allocator.free(key);

            if (!startsWith(key, prefix)) break;

            const perm_id_start = prefix.len;
            if (perm_id_start < key.len) {
                const perm_id = key[perm_id_start..];
                const perm = self.getPermission(allocator, perm_id) catch {
                    const val = iter.value() catch break;
                    allocator.free(val);
                    iter.next();
                    continue;
                };
                try perms.append(allocator, perm);
            }

            const val = iter.value() catch break;
            allocator.free(val);

            iter.next();
        }

        return perms;
    }

    /// 获取角色所有权限（含继承），递归收集，visited 防环路
    pub fn getRoleAllPermissions(self: *RbacEngine, allocator: std.mem.Allocator, role_id: []const u8) RbacError!std.ArrayList(Permission) {
        var perms: std.ArrayList(Permission) = .empty;
        errdefer {
            for (perms.items) |*p| p.deinit(allocator);
            perms.deinit(allocator);
        }

        var seen = std.StringHashMap(void).init(allocator);
        defer {
            var it = seen.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
            }
            seen.deinit();
        }

        try self.collectRolePermissions(allocator, role_id, &perms, &seen);
        return perms;
    }

    /// 递归收集角色权限（含继承），visited 集合保证环路安全
    fn collectRolePermissions(
        self: *RbacEngine,
        allocator: std.mem.Allocator,
        current_role_id: []const u8,
        perms: *std.ArrayList(Permission),
        seen: *std.StringHashMap(void),
    ) RbacError!void {
        if (seen.contains(current_role_id)) return;
        const owned_key = try allocator.dupe(u8, current_role_id);
        try seen.put(owned_key, {});

        var direct_perms = try self.getRolePermissions(allocator, current_role_id);
        defer {
            for (direct_perms.items) |*p| p.deinit(allocator);
            direct_perms.deinit(allocator);
        }

        for (direct_perms.items) |perm| {
            if (!seen.contains(perm.id)) {
                const perm_key = try allocator.dupe(u8, perm.id);
                try seen.put(perm_key, {});
                const copy = Permission{
                    .id = try allocator.dupe(u8, perm.id),
                    .name = try allocator.dupe(u8, perm.name),
                    .resource = try allocator.dupe(u8, perm.resource),
                    .action = try allocator.dupe(u8, perm.action),
                };
                try perms.append(allocator, copy);
            }
        }

        var role = self.getRole(allocator, current_role_id) catch return;
        defer role.deinit(allocator);

        for (role.parent_ids) |pid| {
            try self.collectRolePermissions(allocator, pid, perms, seen);
        }
    }

    // ── 授权校验 ──────────────────────────────────────────

    /// 检查用户是否有权限访问指定资源
    /// 1. 查缓存 2. 获取所有角色（含继承）3. 获取所有权限（含继承）
    /// 4. URL 模式匹配 5. action 匹配（精确或 "*"）6. 缓存结果
    pub fn checkPermission(self: *RbacEngine, allocator: std.mem.Allocator, user_id: []const u8, resource_path: []const u8, action: []const u8) RbacError!bool {
        if (self.cache.get(user_id, resource_path, action)) |cached| {
            return cached;
        }

        const norm_path = url_mod.normalize(allocator, resource_path) catch return RbacError.InvalidResource;
        defer allocator.free(norm_path);

        var user_roles = try self.getUserRoles(allocator, user_id);
        defer {
            for (user_roles.items) |*r| r.deinit(allocator);
            user_roles.deinit(allocator);
        }

        var all_perm_ids = std.StringHashMap(void).init(allocator);
        defer {
            var it = all_perm_ids.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
            }
            all_perm_ids.deinit();
        }

        for (user_roles.items) |role| {
            var role_perms = try self.getRoleAllPermissions(allocator, role.id);
            defer {
                for (role_perms.items) |*p| p.deinit(allocator);
                role_perms.deinit(allocator);
            }

            for (role_perms.items) |perm| {
                if (all_perm_ids.contains(perm.id)) continue;
                const perm_key = try allocator.dupe(u8, perm.id);
                try all_perm_ids.put(perm_key, {});

                var pattern = url_mod.compilePattern(allocator, perm.resource) catch continue;
                defer pattern.deinit(allocator);

                const match_result = url_mod.match(allocator, pattern, norm_path);
                defer {
                    var mr = match_result;
                    mr.deinit();
                }

                if (!match_result.matched) continue;

                if (std.mem.eql(u8, perm.action, "*") or std.mem.eql(u8, perm.action, action)) {
                    self.cache.put(user_id, resource_path, action, true) catch {};
                    return true;
                }
            }
        }

        self.cache.put(user_id, resource_path, action, false) catch {};
        return false;
    }

    /// 获取用户所有权限 ID 列表（含继承），供 menu.zig 裁剪可见菜单使用
    pub fn getUserPermissionIds(self: *RbacEngine, allocator: std.mem.Allocator, user_id: []const u8) RbacError!std.ArrayList([]const u8) {
        var user_roles = try self.getUserRoles(allocator, user_id);
        defer {
            for (user_roles.items) |*r| r.deinit(allocator);
            user_roles.deinit(allocator);
        }

        var perm_id_set = std.StringHashMap(void).init(allocator);
        defer {
            var it = perm_id_set.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
            }
            perm_id_set.deinit();
        }

        for (user_roles.items) |role| {
            var role_perms = try self.getRoleAllPermissions(allocator, role.id);
            defer {
                for (role_perms.items) |*p| p.deinit(allocator);
                role_perms.deinit(allocator);
            }
            for (role_perms.items) |perm| {
                if (perm_id_set.contains(perm.id)) continue;
                const duped = try allocator.dupe(u8, perm.id);
                try perm_id_set.put(duped, {});
            }
        }

        var result: std.ArrayList([]const u8) = .empty;
        var it = perm_id_set.iterator();
        while (it.next()) |entry| {
            const duped = try allocator.dupe(u8, entry.key_ptr.*);
            try result.append(allocator, duped);
        }
        return result;
    }

    // ── 环路检测与深度计算 ─────────────────────────────────

    /// DFS 环路检测：从 new_parent_ids 出发向上遍历，
    /// 如果能到达 role_id，则添加这些父角色会形成环路。
    pub fn detectCycle(self: *RbacEngine, allocator: std.mem.Allocator, role_id: []const u8, new_parent_ids: [][]const u8) RbacError!bool {
        var visited = std.StringHashMap(void).init(allocator);
        defer {
            var it = visited.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
            }
            visited.deinit();
        }

        for (new_parent_ids) |pid| {
            if (try self.dfsCheckCycle(allocator, pid, role_id, &visited)) {
                return true;
            }
        }
        return false;
    }

    fn dfsCheckCycle(
        self: *RbacEngine,
        allocator: std.mem.Allocator,
        current_id: []const u8,
        target_id: []const u8,
        visited: *std.StringHashMap(void),
    ) RbacError!bool {
        if (std.mem.eql(u8, current_id, target_id)) return true;
        if (visited.contains(current_id)) return false;
        const owned_key = try allocator.dupe(u8, current_id);
        try visited.put(owned_key, {});

        var role = self.getRole(allocator, current_id) catch return false;
        defer role.deinit(allocator);

        for (role.parent_ids) |pid| {
            if (try self.dfsCheckCycle(allocator, pid, target_id, visited)) {
                return true;
            }
        }
        return false;
    }

    /// 计算角色继承深度（向上最大层数）。无父角色=1。
    pub fn getInheritanceDepth(self: *RbacEngine, allocator: std.mem.Allocator, role_id: []const u8) RbacError!usize {
        var visited = std.StringHashMap(void).init(allocator);
        defer {
            var it = visited.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
            }
            visited.deinit();
        }
        return self.calcDepth(allocator, role_id, &visited);
    }

    fn calcDepth(
        self: *RbacEngine,
        allocator: std.mem.Allocator,
        role_id: []const u8,
        visited: *std.StringHashMap(void),
    ) RbacError!usize {
        if (visited.contains(role_id)) return 1;
        const owned_key = try allocator.dupe(u8, role_id);
        try visited.put(owned_key, {});

        var role = self.getRole(allocator, role_id) catch return 1;
        defer role.deinit(allocator);

        if (role.parent_ids.len == 0) return 1;

        var max_depth: usize = 0;
        for (role.parent_ids) |pid| {
            const d = try self.calcDepth(allocator, pid, visited);
            if (d > max_depth) max_depth = d;
        }
        return max_depth + 1;
    }
};

// ---------------------------------------------------------------------------
// 辅助函数
// ---------------------------------------------------------------------------

fn startsWith(slice: []const u8, prefix: []const u8) bool {
    if (slice.len < prefix.len) return false;
    return std.mem.eql(u8, slice[0..prefix.len], prefix);
}

/// 从 "prefix:seg1:seg2" 提取 seg1
fn extractSecondSegment(key: []const u8, prefix: []const u8) ?[]const u8 {
    if (!startsWith(key, prefix)) return null;
    const after = key[prefix.len..];
    var i: usize = 0;
    while (i < after.len and after[i] != ':') : (i += 1) {}
    if (i >= after.len) return null;
    return after[0..i];
}

/// 从 "prefix:seg1:seg2" 提取 seg2
fn extractThirdSegment(key: []const u8, prefix: []const u8) ?[]const u8 {
    if (!startsWith(key, prefix)) return null;
    const after = key[prefix.len..];
    var i: usize = 0;
    while (i < after.len and after[i] != ':') : (i += 1) {}
    if (i >= after.len) return null;
    const rest = after[i + 1 ..];
    if (rest.len == 0) return null;
    return rest;
}

// ════════════════════════════════════════════════════════════
//  单元测试
// ════════════════════════════════════════════════════════════

test "Role: toJson / fromJson round-trip" {
    const allocator = std.testing.allocator;
    const parent_ids = &[_][]const u8{ "parent1", "parent2" };
    const role = Role{
        .id = "role1",
        .name = "管理员",
        .description = "系统管理员角色",
        .parent_ids = @constCast(parent_ids),
    };

    const json_val = try role.toJson(allocator);
    defer json_val.deinit(allocator);
    const json_str = try json_mod.serialize(allocator, json_val);
    defer allocator.free(json_str);

    const parsed = try json_mod.parse(allocator, json_str);
    defer parsed.deinit(allocator);
    var restored = try Role.fromJson(allocator, parsed);
    defer restored.deinit(allocator);

    try std.testing.expectEqualStrings("role1", restored.id);
    try std.testing.expectEqualStrings("管理员", restored.name);
    try std.testing.expectEqualStrings("系统管理员角色", restored.description);
    try std.testing.expectEqual(@as(usize, 2), restored.parent_ids.len);
    try std.testing.expectEqualStrings("parent1", restored.parent_ids[0]);
    try std.testing.expectEqualStrings("parent2", restored.parent_ids[1]);
}

test "Permission: toJson / fromJson round-trip" {
    const allocator = std.testing.allocator;
    const perm = Permission{
        .id = "perm1",
        .name = "读取用户",
        .resource = "/users/:id",
        .action = "GET",
    };

    const json_val = try perm.toJson(allocator);
    defer json_val.deinit(allocator);
    const json_str = try json_mod.serialize(allocator, json_val);
    defer allocator.free(json_str);

    const parsed = try json_mod.parse(allocator, json_str);
    defer parsed.deinit(allocator);
    var restored = try Permission.fromJson(allocator, parsed);
    defer restored.deinit(allocator);

    try std.testing.expectEqualStrings("perm1", restored.id);
    try std.testing.expectEqualStrings("读取用户", restored.name);
    try std.testing.expectEqualStrings("/users/:id", restored.resource);
    try std.testing.expectEqualStrings("GET", restored.action);
}

test "RbacEngine: createRole and getRole" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const parent_ids = &[_][]const u8{};
    const role = Role{
        .id = "admin",
        .name = "管理员",
        .description = "系统管理员",
        .parent_ids = @constCast(parent_ids),
    };
    try engine.createRole(allocator, role);

    var retrieved = try engine.getRole(allocator, "admin");
    defer retrieved.deinit(allocator);
    try std.testing.expectEqualStrings("admin", retrieved.id);
    try std.testing.expectEqualStrings("管理员", retrieved.name);
}

test "RbacEngine: createRole duplicate ID fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });
    const result = engine.createRole(allocator, .{ .id = "admin", .name = "B", .description = "", .parent_ids = @constCast(empty) });
    try std.testing.expectError(RbacError.DuplicateRoleId, result);
}

test "RbacEngine: createRole non-existent parent fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const parents = &[_][]const u8{"nonexistent"};
    const result = engine.createRole(allocator, .{ .id = "child", .name = "C", .description = "", .parent_ids = @constCast(parents) });
    try std.testing.expectError(RbacError.ParentNotFound, result);
}

test "RbacEngine: createRole with inheritance" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "base", .name = "基础", .description = "", .parent_ids = @constCast(empty) });

    const parents = &[_][]const u8{"base"};
    try engine.createRole(allocator, .{ .id = "admin", .name = "管理员", .description = "", .parent_ids = @constCast(parents) });

    var r = try engine.getRole(allocator, "admin");
    defer r.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), r.parent_ids.len);
    try std.testing.expectEqualStrings("base", r.parent_ids[0]);
}

test "RbacEngine: cycle detection" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "A", .name = "A", .description = "", .parent_ids = @constCast(empty) });

    const b_parents = &[_][]const u8{"A"};
    try engine.createRole(allocator, .{ .id = "B", .name = "B", .description = "", .parent_ids = @constCast(b_parents) });

    // A 继承 B → 环路
    const a_parents = &[_][]const u8{"B"};
    const result = engine.updateRole(allocator, .{ .id = "A", .name = "A", .description = "", .parent_ids = @constCast(a_parents) });
    try std.testing.expectError(RbacError.CycleDetected, result);
}

test "RbacEngine: inheritance depth limit" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "level0", .name = "L0", .description = "", .parent_ids = @constCast(empty) });

    var i: usize = 1;
    while (i < MAX_INHERITANCE_DEPTH) : (i += 1) {
        const prev = try std.fmt.allocPrint(allocator, "level{d}", .{i - 1});
        defer allocator.free(prev);
        const cur = try std.fmt.allocPrint(allocator, "level{d}", .{i});
        defer allocator.free(cur);
        const parents = &[_][]const u8{prev};
        try engine.createRole(allocator, .{ .id = cur, .name = cur, .description = "", .parent_ids = @constCast(parents) });
    }

    // 第 9 层应失败
    const prev = try std.fmt.allocPrint(allocator, "level{d}", .{MAX_INHERITANCE_DEPTH - 1});
    defer allocator.free(prev);
    const too_deep = try std.fmt.allocPrint(allocator, "level{d}", .{MAX_INHERITANCE_DEPTH});
    defer allocator.free(too_deep);
    const parents = &[_][]const u8{prev};
    const result = engine.createRole(allocator, .{ .id = too_deep, .name = too_deep, .description = "", .parent_ids = @constCast(parents) });
    try std.testing.expectError(RbacError.DepthExceeded, result);
}

test "RbacEngine: updateRole" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "管理员", .description = "旧", .parent_ids = @constCast(empty) });
    try engine.updateRole(allocator, .{ .id = "admin", .name = "超级管理员", .description = "新", .parent_ids = @constCast(empty) });

    var r = try engine.getRole(allocator, "admin");
    defer r.deinit(allocator);
    try std.testing.expectEqualStrings("超级管理员", r.name);
    try std.testing.expectEqualStrings("新", r.description);
}

test "RbacEngine: deleteRole removes bindings and cleans parent_ids" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "parent", .name = "P", .description = "", .parent_ids = @constCast(empty) });

    const child_parents = &[_][]const u8{"parent"};
    try engine.createRole(allocator, .{ .id = "child", .name = "C", .description = "", .parent_ids = @constCast(child_parents) });

    try engine.createPermission(allocator, .{ .id = "read", .name = "R", .resource = "/users", .action = "GET" });
    try engine.grantPermission(allocator, "parent", "read");
    try engine.assignRole(allocator, "user1", "parent");

    try engine.deleteRole(allocator, "parent");

    try std.testing.expectError(RbacError.NotFound, engine.getRole(allocator, "parent"));

    var child = try engine.getRole(allocator, "child");
    defer child.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), child.parent_ids.len);
}

test "RbacEngine: createPermission and getPermission" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    try engine.createPermission(allocator, .{ .id = "read_users", .name = "读取用户", .resource = "/users/:id", .action = "GET" });

    var p = try engine.getPermission(allocator, "read_users");
    defer p.deinit(allocator);
    try std.testing.expectEqualStrings("read_users", p.id);
    try std.testing.expectEqualStrings("/users/:id", p.resource);
}

test "RbacEngine: createPermission duplicate ID fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    try engine.createPermission(allocator, .{ .id = "p1", .name = "P1", .resource = "/a", .action = "GET" });
    const result = engine.createPermission(allocator, .{ .id = "p1", .name = "P2", .resource = "/b", .action = "POST" });
    try std.testing.expectError(RbacError.DuplicatePermissionId, result);
}

test "RbacEngine: createPermission invalid resource fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const result = engine.createPermission(allocator, .{ .id = "bad", .name = "B", .resource = "/users/../admin", .action = "GET" });
    try std.testing.expectError(RbacError.InvalidResource, result);
}

test "RbacEngine: updatePermission" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    try engine.createPermission(allocator, .{ .id = "p1", .name = "旧", .resource = "/users", .action = "GET" });
    try engine.updatePermission(allocator, .{ .id = "p1", .name = "新", .resource = "/users/:id", .action = "GET" });

    var p = try engine.getPermission(allocator, "p1");
    defer p.deinit(allocator);
    try std.testing.expectEqualStrings("新", p.name);
}

test "RbacEngine: deletePermission removes bindings" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "read", .name = "R", .resource = "/users", .action = "GET" });
    try engine.grantPermission(allocator, "admin", "read");

    try engine.deletePermission(allocator, "read");
    try std.testing.expectError(RbacError.NotFound, engine.getPermission(allocator, "read"));

    var perms = try engine.getRolePermissions(allocator, "admin");
    defer {
        for (perms.items) |*p| p.deinit(allocator);
        perms.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 0), perms.items.len);
}

test "RbacEngine: assignRole and revokeRole" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });

    try engine.assignRole(allocator, "user1", "admin");
    try std.testing.expectError(RbacError.AlreadyAssigned, engine.assignRole(allocator, "user1", "admin"));

    var roles = try engine.getUserRoles(allocator, "user1");
    defer {
        for (roles.items) |*r| r.deinit(allocator);
        roles.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 1), roles.items.len);

    try engine.revokeRole(allocator, "user1", "admin");
    var roles2 = try engine.getUserRoles(allocator, "user1");
    defer {
        for (roles2.items) |*r| r.deinit(allocator);
        roles2.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 0), roles2.items.len);
}

test "RbacEngine: getUserRoles includes inherited" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "gp", .name = "GP", .description = "", .parent_ids = @constCast(empty) });

    const p_parents = &[_][]const u8{"gp"};
    try engine.createRole(allocator, .{ .id = "parent", .name = "P", .description = "", .parent_ids = @constCast(p_parents) });

    const c_parents = &[_][]const u8{"parent"};
    try engine.createRole(allocator, .{ .id = "child", .name = "C", .description = "", .parent_ids = @constCast(c_parents) });

    try engine.assignRole(allocator, "user1", "child");

    var roles = try engine.getUserRoles(allocator, "user1");
    defer {
        for (roles.items) |*r| r.deinit(allocator);
        roles.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 3), roles.items.len);
}

test "RbacEngine: grantPermission and revokePermission" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "read", .name = "R", .resource = "/users", .action = "GET" });

    try engine.grantPermission(allocator, "admin", "read");
    try std.testing.expectError(RbacError.AlreadyGranted, engine.grantPermission(allocator, "admin", "read"));

    var perms = try engine.getRolePermissions(allocator, "admin");
    defer {
        for (perms.items) |*p| p.deinit(allocator);
        perms.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 1), perms.items.len);

    try engine.revokePermission(allocator, "admin", "read");
    var perms2 = try engine.getRolePermissions(allocator, "admin");
    defer {
        for (perms2.items) |*p| p.deinit(allocator);
        perms2.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 0), perms2.items.len);
}

test "RbacEngine: getRoleAllPermissions includes inherited" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "base", .name = "B", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "read", .name = "R", .resource = "/data", .action = "GET" });
    try engine.grantPermission(allocator, "base", "read");

    const b_parents = &[_][]const u8{"base"};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(b_parents) });
    try engine.createPermission(allocator, .{ .id = "write", .name = "W", .resource = "/data", .action = "POST" });
    try engine.grantPermission(allocator, "admin", "write");

    var all = try engine.getRoleAllPermissions(allocator, "admin");
    defer {
        for (all.items) |*p| p.deinit(allocator);
        all.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 2), all.items.len);
}

test "RbacEngine: checkPermission basic" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "read_users", .name = "R", .resource = "/users/:id", .action = "GET" });
    try engine.grantPermission(allocator, "admin", "read_users");
    try engine.assignRole(allocator, "user1", "admin");

    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/users/42", "GET"));
    try std.testing.expect(!try engine.checkPermission(allocator, "user1", "/users/42", "DELETE"));
    try std.testing.expect(!try engine.checkPermission(allocator, "user1", "/posts/42", "GET"));
}

test "RbacEngine: checkPermission wildcard action" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "all_users", .name = "A", .resource = "/users/:id", .action = "*" });
    try engine.grantPermission(allocator, "admin", "all_users");
    try engine.assignRole(allocator, "user1", "admin");

    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/users/42", "GET"));
    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/users/42", "POST"));
    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/users/42", "DELETE"));
}

test "RbacEngine: checkPermission inherited permissions" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "viewer", .name = "V", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "read_data", .name = "R", .resource = "/data", .action = "GET" });
    try engine.grantPermission(allocator, "viewer", "read_data");

    const v_parents = &[_][]const u8{"viewer"};
    try engine.createRole(allocator, .{ .id = "editor", .name = "E", .description = "", .parent_ids = @constCast(v_parents) });
    try engine.createPermission(allocator, .{ .id = "write_data", .name = "W", .resource = "/data", .action = "POST" });
    try engine.grantPermission(allocator, "editor", "write_data");

    try engine.assignRole(allocator, "user1", "editor");

    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/data", "GET"));
    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/data", "POST"));
    try std.testing.expect(!try engine.checkPermission(allocator, "user1", "/data", "DELETE"));
}

test "RbacEngine: checkPermission user without roles" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    try std.testing.expect(!try engine.checkPermission(allocator, "unknown", "/users", "GET"));
}

test "RbacEngine: checkPermission double wildcard resource" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "super", .name = "S", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "all_api", .name = "A", .resource = "/api/**", .action = "*" });
    try engine.grantPermission(allocator, "super", "all_api");
    try engine.assignRole(allocator, "user1", "super");

    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/api/users/42/posts", "GET"));
    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/api/settings", "PUT"));
}

test "RbacEngine: getRole/Permission non-existent returns NotFound" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    try std.testing.expectError(RbacError.NotFound, engine.getRole(allocator, "nope"));
    try std.testing.expectError(RbacError.NotFound, engine.getPermission(allocator, "nope"));
}

test "RbacEngine: assignRole non-existent role fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    try std.testing.expectError(RbacError.NotFound, engine.assignRole(allocator, "user1", "nope"));
}

test "RbacEngine: grantPermission non-existent role/perm fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });

    try std.testing.expectError(RbacError.NotFound, engine.grantPermission(allocator, "nope", "p1"));
    try std.testing.expectError(RbacError.NotFound, engine.grantPermission(allocator, "admin", "nope"));
}

test "RbacEngine: multiple roles for one user" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "reader", .name = "R", .description = "", .parent_ids = @constCast(empty) });
    try engine.createRole(allocator, .{ .id = "writer", .name = "W", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "read", .name = "R", .resource = "/data", .action = "GET" });
    try engine.createPermission(allocator, .{ .id = "write", .name = "W", .resource = "/data", .action = "POST" });
    try engine.grantPermission(allocator, "reader", "read");
    try engine.grantPermission(allocator, "writer", "write");
    try engine.assignRole(allocator, "user1", "reader");
    try engine.assignRole(allocator, "user1", "writer");

    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/data", "GET"));
    try std.testing.expect(try engine.checkPermission(allocator, "user1", "/data", "POST"));
}

test "PermissionCache: basic operations" {
    const allocator = std.testing.allocator;
    var cache = PermissionCache.init(allocator);
    defer cache.deinit();

    try cache.put("user1", "/users", "GET", true);
    try std.testing.expect(cache.get("user1", "/users", "GET") == true);
    try std.testing.expect(cache.get("user1", "/users", "POST") == null);
    try std.testing.expect(cache.get("user2", "/users", "GET") == null);
}

test "PermissionCache: invalidateUser" {
    const allocator = std.testing.allocator;
    var cache = PermissionCache.init(allocator);
    defer cache.deinit();

    try cache.put("user1", "/users", "GET", true);
    try cache.put("user2", "/users", "GET", false);
    cache.invalidateUser("user1");

    try std.testing.expect(cache.get("user1", "/users", "GET") == null);
    try std.testing.expect(cache.get("user2", "/users", "GET") == false);
}

test "PermissionCache: invalidateAll" {
    const allocator = std.testing.allocator;
    var cache = PermissionCache.init(allocator);
    defer cache.deinit();

    try cache.put("user1", "/users", "GET", true);
    try cache.put("user2", "/data", "POST", false);
    cache.invalidateAll();

    try std.testing.expect(cache.get("user1", "/users", "GET") == null);
    try std.testing.expect(cache.get("user2", "/data", "POST") == null);
}

test "RbacEngine: checkPermission uses cache" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "admin", .name = "A", .description = "", .parent_ids = @constCast(empty) });
    try engine.createPermission(allocator, .{ .id = "read", .name = "R", .resource = "/users", .action = "GET" });
    try engine.grantPermission(allocator, "admin", "read");
    try engine.assignRole(allocator, "user1", "admin");

    _ = try engine.checkPermission(allocator, "user1", "/users", "GET");
    try std.testing.expect(engine.cache.get("user1", "/users", "GET") == true);
}

test "RbacEngine: diamond inheritance no duplicates" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "gp", .name = "GP", .description = "", .parent_ids = @constCast(empty) });

    const p1_parents = &[_][]const u8{"gp"};
    try engine.createRole(allocator, .{ .id = "p1", .name = "P1", .description = "", .parent_ids = @constCast(p1_parents) });

    const p2_parents = &[_][]const u8{"gp"};
    try engine.createRole(allocator, .{ .id = "p2", .name = "P2", .description = "", .parent_ids = @constCast(p2_parents) });

    const c_parents = &[_][]const u8{ "p1", "p2" };
    try engine.createRole(allocator, .{ .id = "child", .name = "C", .description = "", .parent_ids = @constCast(c_parents) });

    try engine.assignRole(allocator, "user1", "child");

    var roles = try engine.getUserRoles(allocator, "user1");
    defer {
        for (roles.items) |*r| r.deinit(allocator);
        roles.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 4), roles.items.len);
}

test "RbacEngine: getInheritanceDepth" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "root", .name = "R", .description = "", .parent_ids = @constCast(empty) });
    try std.testing.expectEqual(@as(usize, 1), try engine.getInheritanceDepth(allocator, "root"));

    const l1_parents = &[_][]const u8{"root"};
    try engine.createRole(allocator, .{ .id = "level1", .name = "L1", .description = "", .parent_ids = @constCast(l1_parents) });
    try std.testing.expectEqual(@as(usize, 2), try engine.getInheritanceDepth(allocator, "level1"));
}

test "RbacEngine: deleteRole/Permission non-existent fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    try std.testing.expectError(RbacError.NotFound, engine.deleteRole(allocator, "nope"));
    try std.testing.expectError(RbacError.NotFound, engine.deletePermission(allocator, "nope"));
}

test "RbacEngine: updateRole/Permission non-existent fails" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try std.testing.expectError(RbacError.NotFound, engine.updateRole(allocator, .{ .id = "nope", .name = "N", .description = "", .parent_ids = @constCast(empty) }));
    try std.testing.expectError(RbacError.NotFound, engine.updatePermission(allocator, .{ .id = "nope", .name = "N", .resource = "/a", .action = "GET" }));
}

test "RbacEngine: updateRole depth limit" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    try engine.createRole(allocator, .{ .id = "ur_level0", .name = "L0", .description = "", .parent_ids = @constCast(empty) });

    var i: usize = 1;
    while (i < MAX_INHERITANCE_DEPTH) : (i += 1) {
        const prev = try std.fmt.allocPrint(allocator, "ur_level{d}", .{i - 1});
        defer allocator.free(prev);
        const cur = try std.fmt.allocPrint(allocator, "ur_level{d}", .{i});
        defer allocator.free(cur);
        const parents = &[_][]const u8{prev};
        try engine.createRole(allocator, .{ .id = cur, .name = cur, .description = "", .parent_ids = @constCast(parents) });
    }

    // 创建一个不在链中的独立角色，将其 parent 改为 ur_level7（深度 8），
    // 该角色将变成深度 9，应失败（不会形成环路）
    try engine.createRole(allocator, .{ .id = "ur_orphan", .name = "O", .description = "", .parent_ids = @constCast(empty) });
    const l7_parents = &[_][]const u8{"ur_level7"};
    const result = engine.updateRole(allocator, .{ .id = "ur_orphan", .name = "O", .description = "", .parent_ids = @constCast(l7_parents) });
    try std.testing.expectError(RbacError.DepthExceeded, result);
}

test "RbacEngine: multi-parent depth limit takes max" {
    const allocator = std.testing.allocator;
    var tmp = try store_mod.TempInstance.init(allocator);
    defer tmp.deinit();

    var engine = RbacEngine.init(&tmp.store);
    defer engine.deinit();

    const empty = &[_][]const u8{};
    // 创建两条链：A→B→C→D (深度 4) 和 X→Y→Z (深度 3)
    try engine.createRole(allocator, .{ .id = "mA", .name = "A", .description = "", .parent_ids = @constCast(empty) });
    try engine.createRole(allocator, .{ .id = "mB", .name = "B", .description = "", .parent_ids = @constCast(&[_][]const u8{"mA"}) });
    try engine.createRole(allocator, .{ .id = "mC", .name = "C", .description = "", .parent_ids = @constCast(&[_][]const u8{"mB"}) });
    try engine.createRole(allocator, .{ .id = "mD", .name = "D", .description = "", .parent_ids = @constCast(&[_][]const u8{"mC"}) });

    try engine.createRole(allocator, .{ .id = "mX", .name = "X", .description = "", .parent_ids = @constCast(empty) });
    try engine.createRole(allocator, .{ .id = "mY", .name = "Y", .description = "", .parent_ids = @constCast(&[_][]const u8{"mX"}) });
    try engine.createRole(allocator, .{ .id = "mZ", .name = "Z", .description = "", .parent_ids = @constCast(&[_][]const u8{"mY"}) });

    // 创建子角色同时继承 D(深度 4) 和 Z(深度 3)，自身深度 = max(4,3) + 1 = 5，应成功
    try engine.createRole(allocator, .{ .id = "mChild", .name = "Child", .description = "", .parent_ids = @constCast(&[_][]const u8{"mD", "mZ"}) });

    // 验证深度
    try std.testing.expectEqual(@as(usize, 5), try engine.getInheritanceDepth(allocator, "mChild"));
}
