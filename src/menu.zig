//! 菜单树管理模块 — RBAC 权限管理服务的菜单层级编辑与权限绑定
//!
//! 提供：
//!   - MenuNode CRUD（创建/读取/更新/删除，含递归删除子树）
//!   - 树操作（获取子节点、构建完整树、移动节点）
//!   - 权限绑定（绑定/解绑 permission_id，原子单字段更新）
//!   - 可见树裁剪（基于用户权限自底向上剪枝）
//!   - 循环检测与深度限制（最大 8 层）
//!
//! 设计要点：
//!   - 菜单节点存储在 CF_MENU_TREE，key = node_id，value = JSON 序列化
//!   - 树结构通过 parent_id 字段维护，无需额外索引
//!   - 循环检测：移动/创建节点时沿 parent_id 向上遍历，若回到自身则拒绝
//!   - 深度限制：从根节点到任意叶节点不超过 8 层
//!   - 自底向上裁剪：叶节点无匹配权限则移除，空父节点递归移除
//!   - 权限绑定为原子操作（单字段更新），不涉及 WriteBatch

const std = @import("std");
const store_mod = @import("store");
const json_mod = @import("json_mod");
const rbac_mod = @import("rbac");

/// Zig 0.16 将 std.ArrayList 改为 unmanaged 版本，
/// 保留 managed 版本以兼容现有代码。
fn ManagedList(comptime T: type) type {
    return std.array_list.AlignedManaged(T, null);
}

pub const MenuError = error{
    NodeNotFound,
    DuplicateNodeId,
    ParentNotFound,
    CycleDetected,
    DepthExceeded,
    PermissionNotFound,
    NodeDisabled,
    InvalidNodeId,
    InvalidNodeData,
    OutOfMemory,
    StoreError,
};

const MAX_MENU_DEPTH: u32 = 8;

pub const MenuNode = struct {
    id: []const u8,
    parent_id: ?[]const u8,
    name: []const u8,
    path: ?[]const u8,
    icon: ?[]const u8,
    sort_order: u32,
    enabled: bool,
    permission_id: ?[]const u8,
    external_url: ?[]const u8,
    children: ManagedList(MenuNode),

    pub fn toJson(self: MenuNode, allocator: std.mem.Allocator) ![]const u8 {
        var root_map: json_mod.JsonObject = .{};
        try root_map.put(allocator, try allocator.dupe(u8, "id"), .{ .string = try allocator.dupe(u8, self.id) });
        if (self.parent_id) |pid| {
            try root_map.put(allocator, try allocator.dupe(u8, "parent_id"), .{ .string = try allocator.dupe(u8, pid) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "parent_id"), .null);
        }
        try root_map.put(allocator, try allocator.dupe(u8, "name"), .{ .string = try allocator.dupe(u8, self.name) });
        if (self.path) |p| {
            try root_map.put(allocator, try allocator.dupe(u8, "path"), .{ .string = try allocator.dupe(u8, p) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "path"), .null);
        }
        if (self.icon) |ic| {
            try root_map.put(allocator, try allocator.dupe(u8, "icon"), .{ .string = try allocator.dupe(u8, ic) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "icon"), .null);
        }
        try root_map.put(allocator, try allocator.dupe(u8, "sort_order"), .{ .integer = @as(i64, @intCast(self.sort_order)) });
        try root_map.put(allocator, try allocator.dupe(u8, "enabled"), .{ .bool = self.enabled });
        if (self.permission_id) |perm_id| {
            try root_map.put(allocator, try allocator.dupe(u8, "permission_id"), .{ .string = try allocator.dupe(u8, perm_id) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "permission_id"), .null);
        }
        if (self.external_url) |url| {
            try root_map.put(allocator, try allocator.dupe(u8, "external_url"), .{ .string = try allocator.dupe(u8, url) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "external_url"), .null);
        }
        const root: json_mod.JsonValue = .{ .object = root_map };
        defer root.deinit(allocator);
        return json_mod.serialize(allocator, root);
    }

    pub fn toJsonWithChildren(self: MenuNode, allocator: std.mem.Allocator) ![]const u8 {
        var root_map: json_mod.JsonObject = .{};
        try root_map.put(allocator, try allocator.dupe(u8, "id"), .{ .string = try allocator.dupe(u8, self.id) });
        if (self.parent_id) |pid| {
            try root_map.put(allocator, try allocator.dupe(u8, "parent_id"), .{ .string = try allocator.dupe(u8, pid) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "parent_id"), .null);
        }
        try root_map.put(allocator, try allocator.dupe(u8, "name"), .{ .string = try allocator.dupe(u8, self.name) });
        if (self.path) |p| {
            try root_map.put(allocator, try allocator.dupe(u8, "path"), .{ .string = try allocator.dupe(u8, p) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "path"), .null);
        }
        if (self.icon) |ic| {
            try root_map.put(allocator, try allocator.dupe(u8, "icon"), .{ .string = try allocator.dupe(u8, ic) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "icon"), .null);
        }
        try root_map.put(allocator, try allocator.dupe(u8, "sort_order"), .{ .integer = @as(i64, @intCast(self.sort_order)) });
        try root_map.put(allocator, try allocator.dupe(u8, "enabled"), .{ .bool = self.enabled });
        if (self.permission_id) |perm_id| {
            try root_map.put(allocator, try allocator.dupe(u8, "permission_id"), .{ .string = try allocator.dupe(u8, perm_id) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "permission_id"), .null);
        }
        if (self.external_url) |url| {
            try root_map.put(allocator, try allocator.dupe(u8, "external_url"), .{ .string = try allocator.dupe(u8, url) });
        } else {
            try root_map.put(allocator, try allocator.dupe(u8, "external_url"), .null);
        }
        var children_arr: std.ArrayList(json_mod.JsonValue) = .empty;
        for (self.children.items) |child| {
            const child_json = child.toJsonWithChildren(allocator) catch return MenuError.OutOfMemory;
            const child_val = json_mod.parse(allocator, child_json) catch {
                allocator.free(child_json);
                return MenuError.OutOfMemory;
            };
            allocator.free(child_json);
            try children_arr.append(allocator, child_val);
        }
        try root_map.put(allocator, try allocator.dupe(u8, "children"), .{ .array = children_arr });
        const root: json_mod.JsonValue = .{ .object = root_map };
        defer root.deinit(allocator);
        return json_mod.serialize(allocator, root);
    }

    pub fn fromJson(allocator: std.mem.Allocator, data: []const u8) !MenuNode {
        const root = json_mod.parse(allocator, data) catch return MenuError.InvalidNodeData;
        defer root.deinit(allocator);
        if (root != .object) return MenuError.InvalidNodeData;

        const id_val = root.getObjectKey("id") orelse return MenuError.InvalidNodeData;
        const id = id_val.asString() orelse return MenuError.InvalidNodeData;

        const parent_id_val = root.getObjectKey("parent_id");
        const parent_id: ?[]const u8 = if (parent_id_val) |pv| blk: {
            if (pv == .null) break :blk null;
            break :blk pv.asString();
        } else null;

        const name_val = root.getObjectKey("name") orelse return MenuError.InvalidNodeData;
        const name = name_val.asString() orelse return MenuError.InvalidNodeData;

        const path_val = root.getObjectKey("path");
        const path: ?[]const u8 = if (path_val) |pv| blk: {
            if (pv == .null) break :blk null;
            break :blk pv.asString();
        } else null;

        const icon_val = root.getObjectKey("icon");
        const icon: ?[]const u8 = if (icon_val) |iv| blk: {
            if (iv == .null) break :blk null;
            break :blk iv.asString();
        } else null;

        const sort_order_val = root.getObjectKey("sort_order") orelse return MenuError.InvalidNodeData;
        const sort_order_int = sort_order_val.asInt() orelse return MenuError.InvalidNodeData;
        if (sort_order_int < 0) return MenuError.InvalidNodeData;
        const sort_order: u32 = @intCast(sort_order_int);

        const enabled_val = root.getObjectKey("enabled") orelse return MenuError.InvalidNodeData;
        const enabled = enabled_val.asBool() orelse return MenuError.InvalidNodeData;

        const permission_id_val = root.getObjectKey("permission_id");
        const permission_id: ?[]const u8 = if (permission_id_val) |pv| blk: {
            if (pv == .null) break :blk null;
            break :blk pv.asString();
        } else null;

        const external_url_val = root.getObjectKey("external_url");
        const external_url: ?[]const u8 = if (external_url_val) |pv| blk: {
            if (pv == .null) break :blk null;
            break :blk pv.asString();
        } else null;

        return MenuNode{
            .id = try allocator.dupe(u8, id),
            .parent_id = if (parent_id) |p| try allocator.dupe(u8, p) else null,
            .name = try allocator.dupe(u8, name),
            .path = if (path) |p| try allocator.dupe(u8, p) else null,
            .icon = if (icon) |i| try allocator.dupe(u8, i) else null,
            .sort_order = sort_order,
            .enabled = enabled,
            .permission_id = if (permission_id) |p| try allocator.dupe(u8, p) else null,
            .external_url = if (external_url) |p| try allocator.dupe(u8, p) else null,
            .children = ManagedList(MenuNode).init(allocator),
        };
    }

    pub fn deinit(self: MenuNode, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        if (self.parent_id) |p| allocator.free(p);
        allocator.free(self.name);
        if (self.path) |p| allocator.free(p);
        if (self.icon) |i| allocator.free(i);
        if (self.permission_id) |p| allocator.free(p);
        if (self.external_url) |p| allocator.free(p);
        for (self.children.items) |child| {
            child.deinit(allocator);
        }
        self.children.deinit();
    }
};

pub const MenuTree = struct {
    nodes: ManagedList(MenuNode),
    root_ids: ManagedList([]const u8),

    pub fn init(allocator: std.mem.Allocator) MenuTree {
        return .{
            .nodes = ManagedList(MenuNode).init(allocator),
            .root_ids = ManagedList([]const u8).init(allocator),
        };
    }

    pub fn deinit(self: *MenuTree, allocator: std.mem.Allocator) void {
        for (self.nodes.items) |node| {
            allocator.free(node.id);
            if (node.parent_id) |p| allocator.free(p);
            allocator.free(node.name);
            if (node.path) |p| allocator.free(p);
            if (node.icon) |i| allocator.free(i);
            if (node.permission_id) |pid| allocator.free(pid);
            if (node.external_url) |url| allocator.free(url);
            node.children.deinit();
        }
        self.nodes.deinit();
        self.root_ids.deinit();
    }
};

pub const MenuEngine = struct {
    store: *store_mod.Store,
    rbac: *rbac_mod.RbacEngine,

    pub fn init(store: *store_mod.Store, rbac: *rbac_mod.RbacEngine) MenuEngine {
        return .{ .store = store, .rbac = rbac };
    }

    pub fn createNode(self: MenuEngine, allocator: std.mem.Allocator, node: MenuNode) MenuError!MenuNode {
        if (node.parent_id) |pid| {
            const parent_data = self.store.get(.menu_tree, pid) catch return MenuError.StoreError;
            if (parent_data) |d| {
                allocator.free(d);
            } else {
                return MenuError.ParentNotFound;
            }
            if (self.detectMenuCycle(allocator, node.id, pid)) {
                return MenuError.CycleDetected;
            }
            const parent_depth = self.getNodeDepthInternal(allocator, pid) catch 0;
            if (parent_depth + 1 > MAX_MENU_DEPTH) {
                return MenuError.DepthExceeded;
            }
        }
        const existing = self.store.get(.menu_tree, node.id) catch return MenuError.StoreError;
        if (existing) |d| {
            allocator.free(d);
            return MenuError.DuplicateNodeId;
        }
        const json_data = node.toJson(allocator) catch return MenuError.OutOfMemory;
        errdefer allocator.free(json_data);
        self.store.put(.menu_tree, node.id, json_data) catch {
            allocator.free(json_data);
            return MenuError.StoreError;
        };
        allocator.free(json_data);
        return try cloneNode(allocator, node);
    }

    pub fn getNode(self: MenuEngine, allocator: std.mem.Allocator, id: []const u8) MenuError!MenuNode {
        const data = self.store.get(.menu_tree, id) catch return MenuError.StoreError;
        if (data) |d| {
            defer allocator.free(d);
            return MenuNode.fromJson(allocator, d);
        }
        return MenuError.NodeNotFound;
    }

    pub fn updateNode(self: MenuEngine, allocator: std.mem.Allocator, node: MenuNode) MenuError!MenuNode {
        const existing_data = self.store.get(.menu_tree, node.id) catch return MenuError.StoreError;
        if (existing_data) |d| {
            allocator.free(d);
        } else {
            return MenuError.NodeNotFound;
        }
        if (node.parent_id) |pid| {
            if (std.mem.eql(u8, pid, node.id)) return MenuError.CycleDetected;
            const parent_data = self.store.get(.menu_tree, pid) catch return MenuError.StoreError;
            if (parent_data) |d| {
                allocator.free(d);
            } else {
                return MenuError.ParentNotFound;
            }
            if (self.detectMenuCycle(allocator, node.id, pid)) return MenuError.CycleDetected;
            const parent_depth = self.getNodeDepthInternal(allocator, pid) catch 0;
            const subtree_depth = self.getSubtreeDepth(allocator, node.id) catch 1;
            if (parent_depth + 1 + subtree_depth > MAX_MENU_DEPTH) return MenuError.DepthExceeded;
        }
        const json_data = node.toJson(allocator) catch return MenuError.OutOfMemory;
        errdefer allocator.free(json_data);
        self.store.put(.menu_tree, node.id, json_data) catch {
            allocator.free(json_data);
            return MenuError.StoreError;
        };
        allocator.free(json_data);
        return try cloneNode(allocator, node);
    }

    pub fn deleteNode(self: MenuEngine, allocator: std.mem.Allocator, id: []const u8) MenuError!void {
        const existing = self.store.get(.menu_tree, id) catch return MenuError.StoreError;
        if (existing) |d| {
            allocator.free(d);
        } else {
            return MenuError.NodeNotFound;
        }
        var descendant_ids = ManagedList([]const u8).init(allocator);
        defer {
            for (descendant_ids.items) |did| allocator.free(did);
            descendant_ids.deinit();
        }
        try self.collectDescendants(allocator, id, &descendant_ids);
        var batch = self.store.writeBatch();
        defer batch.deinit();
        batch.delete(.menu_tree, id);
        for (descendant_ids.items) |did| {
            batch.delete(.menu_tree, did);
        }
        batch.commit() catch return MenuError.StoreError;
    }

    pub fn getChildren(self: MenuEngine, allocator: std.mem.Allocator, parent_id: []const u8) MenuError!ManagedList(MenuNode) {
        var children = ManagedList(MenuNode).init(allocator);
        errdefer {
            for (children.items) |c| c.deinit(allocator);
            children.deinit();
        }
        var iter = self.store.iterator(.menu_tree) catch return MenuError.StoreError;
        defer iter.deinit();
        iter.seekToFirst();
        while (iter.valid()) {
            const val = iter.value() catch {
                iter.next();
                continue;
            };
            defer allocator.free(val);
            const node = MenuNode.fromJson(allocator, val) catch {
                iter.next();
                continue;
            };
            if (node.parent_id) |pid| {
                if (std.mem.eql(u8, pid, parent_id)) {
                    try children.append(node);
                } else {
                    node.deinit(allocator);
                }
            } else {
                node.deinit(allocator);
            }
            iter.next();
        }
        std.sort.insertion(MenuNode, children.items, {}, compareMenuNodesBySortOrder);
        return children;
    }

    pub fn getFullTree(self: MenuEngine, allocator: std.mem.Allocator) MenuError!ManagedList(MenuNode) {
        var all_nodes = ManagedList(MenuNode).init(allocator);
        errdefer {
            for (all_nodes.items) |n| n.deinit(allocator);
            all_nodes.deinit();
        }
        var iter = self.store.iterator(.menu_tree) catch return MenuError.StoreError;
        defer iter.deinit();
        iter.seekToFirst();
        while (iter.valid()) {
            const val = iter.value() catch {
                iter.next();
                continue;
            };
            defer allocator.free(val);
            const node = MenuNode.fromJson(allocator, val) catch {
                iter.next();
                continue;
            };
            try all_nodes.append(node);
            iter.next();
        }

        // 为每个节点填充 children
        for (all_nodes.items) |*node| {
            var children = ManagedList(MenuNode).init(allocator);
            for (all_nodes.items) |candidate| {
                if (candidate.parent_id) |pid| {
                    if (std.mem.eql(u8, pid, node.id)) {
                        try children.append(try cloneNode(allocator, candidate));
                    }
                }
            }
            std.sort.insertion(MenuNode, children.items, {}, compareMenuNodesBySortOrder);
            try buildTreeRecursive(allocator, all_nodes.items, &children);
            node.children = children;
        }

        var roots = ManagedList(MenuNode).init(allocator);
        errdefer {
            for (roots.items) |r| r.deinit(allocator);
            roots.deinit();
        }
        for (all_nodes.items) |node| {
            if (node.parent_id == null) {
                try roots.append(try cloneNodeWithChildren(allocator, node));
            }
        }
        std.sort.insertion(MenuNode, roots.items, {}, compareMenuNodesBySortOrder);

        // 释放 all_nodes（children 已 clone 到 roots，但 all_nodes 的 children
        // 是独立分配的 clone，需要递归释放）
        for (all_nodes.items) |n| {
            n.deinit(allocator);
        }
        all_nodes.deinit();
        return roots;
    }

    pub fn moveNode(self: MenuEngine, allocator: std.mem.Allocator, node_id: []const u8, new_parent_id: ?[]const u8, new_sort_order: u32) MenuError!MenuNode {
        var node = try self.getNode(allocator, node_id);
        errdefer node.deinit(allocator);
        if (node.parent_id) |old_pid| {
            allocator.free(old_pid);
            node.parent_id = null;
        }

        if (new_parent_id) |pid| {
            if (std.mem.eql(u8, pid, node_id)) return MenuError.CycleDetected;
            const parent_data = self.store.get(.menu_tree, pid) catch return MenuError.StoreError;
            if (parent_data) |d| {
                allocator.free(d);
            } else {
                return MenuError.ParentNotFound;
            }
            if (self.detectMenuCycle(allocator, node_id, pid)) return MenuError.CycleDetected;
            const parent_depth = self.getNodeDepthInternal(allocator, pid) catch 0;
            const subtree_depth = self.getSubtreeDepth(allocator, node_id) catch 1;
            if (parent_depth + 1 + subtree_depth > MAX_MENU_DEPTH) return MenuError.DepthExceeded;
        }

        const updated_node = MenuNode{
            .id = node.id,
            .parent_id = if (new_parent_id) |pid| try allocator.dupe(u8, pid) else null,
            .name = node.name,
            .path = node.path,
            .icon = node.icon,
            .sort_order = new_sort_order,
            .enabled = node.enabled,
            .permission_id = node.permission_id,
            .external_url = node.external_url,
            .children = ManagedList(MenuNode).init(allocator),
        };
        node.children.deinit();

        const json_data = updated_node.toJson(allocator) catch return MenuError.OutOfMemory;
        errdefer allocator.free(json_data);
        self.store.put(.menu_tree, updated_node.id, json_data) catch {
            allocator.free(json_data);
            return MenuError.StoreError;
        };
        allocator.free(json_data);
        return updated_node;
    }

    pub fn bindPermission(self: MenuEngine, allocator: std.mem.Allocator, node_id: []const u8, permission_id: []const u8) MenuError!MenuNode {
        const perm_data = self.store.get(.permissions, permission_id) catch return MenuError.StoreError;
        if (perm_data) |d| {
            allocator.free(d);
        } else {
            return MenuError.PermissionNotFound;
        }
        var node = try self.getNode(allocator, node_id);
        errdefer node.deinit(allocator);
        if (node.permission_id) |old_pid| {
            allocator.free(old_pid);
            node.permission_id = null;
        }

        const updated_node = MenuNode{
            .id = node.id,
            .parent_id = node.parent_id,
            .name = node.name,
            .path = node.path,
            .icon = node.icon,
            .sort_order = node.sort_order,
            .enabled = node.enabled,
            .permission_id = try allocator.dupe(u8, permission_id),
            .external_url = node.external_url,
            .children = ManagedList(MenuNode).init(allocator),
        };
        node.children.deinit();

        const json_data = updated_node.toJson(allocator) catch return MenuError.OutOfMemory;
        errdefer allocator.free(json_data);
        self.store.put(.menu_tree, updated_node.id, json_data) catch {
            allocator.free(json_data);
            return MenuError.StoreError;
        };
        allocator.free(json_data);
        return updated_node;
    }

    pub fn unbindPermission(self: MenuEngine, allocator: std.mem.Allocator, node_id: []const u8) MenuError!MenuNode {
        var node = try self.getNode(allocator, node_id);
        errdefer node.deinit(allocator);
        if (node.permission_id) |old_pid| {
            allocator.free(old_pid);
            node.permission_id = null;
        }

        const updated_node = MenuNode{
            .id = node.id,
            .parent_id = node.parent_id,
            .name = node.name,
            .path = node.path,
            .icon = node.icon,
            .sort_order = node.sort_order,
            .enabled = node.enabled,
            .permission_id = null,
            .external_url = node.external_url,
            .children = ManagedList(MenuNode).init(allocator),
        };
        node.children.deinit();

        const json_data = updated_node.toJson(allocator) catch return MenuError.OutOfMemory;
        errdefer allocator.free(json_data);
        self.store.put(.menu_tree, updated_node.id, json_data) catch {
            allocator.free(json_data);
            return MenuError.StoreError;
        };
        allocator.free(json_data);
        return updated_node;
    }

    pub fn getVisibleTree(self: MenuEngine, allocator: std.mem.Allocator, user_id: []const u8) MenuError!ManagedList(MenuNode) {
        var user_perms = self.rbac.getUserPermissionIds(allocator, user_id) catch {
            return ManagedList(MenuNode).init(allocator);
        };
        defer {
            for (user_perms.items) |pid| allocator.free(pid);
            user_perms.deinit(allocator);
        }
        var perm_set = std.StringHashMap(void).init(allocator);
        defer perm_set.deinit();
        for (user_perms.items) |pid| {
            perm_set.put(pid, {}) catch {};
        }
        var full_tree = try self.getFullTree(allocator);
        errdefer {
            for (full_tree.items) |n| n.deinit(allocator);
            full_tree.deinit();
        }
        try pruneTree(allocator, &full_tree, &perm_set);
        return full_tree;
    }

    pub fn detectMenuCycle(self: MenuEngine, allocator: std.mem.Allocator, node_id: []const u8, new_parent_id: []const u8) bool {
        var current_id = new_parent_id;
        var visited = std.StringHashMap(void).init(allocator);
        defer visited.deinit();
        // Track duped parent_id strings so we can free them at the end.
        // Without this, current_id would point into a MenuNode that gets
        // freed each iteration, causing use-after-free.
        var allocated_ids = ManagedList([]const u8).init(allocator);
        defer {
            for (allocated_ids.items) |id| allocator.free(id);
            allocated_ids.deinit();
        }
        while (true) {
            if (std.mem.eql(u8, current_id, node_id)) return true;
            const gop = visited.getOrPut(current_id) catch return true;
            if (gop.found_existing) return true;
            const data = self.store.get(.menu_tree, current_id) catch return true;
            if (data) |d| {
                const node = MenuNode.fromJson(allocator, d) catch {
                    allocator.free(d);
                    return true;
                };
                allocator.free(d);
                if (node.parent_id) |pid| {
                    const next_id = allocator.dupe(u8, pid) catch {
                        node.deinit(allocator);
                        return true;
                    };
                    node.deinit(allocator);
                    current_id = next_id;
                    allocated_ids.append(next_id) catch return true;
                } else {
                    node.deinit(allocator);
                    return false;
                }
            } else {
                return false;
            }
        }
    }

    pub fn getNodeDepth(self: MenuEngine, allocator: std.mem.Allocator, node_id: []const u8) MenuError!u32 {
        return self.getNodeDepthInternal(allocator, node_id);
    }

    fn getNodeDepthInternal(self: MenuEngine, allocator: std.mem.Allocator, node_id: []const u8) MenuError!u32 {
        var depth: u32 = 1;
        var current_id = node_id;
        var visited = std.StringHashMap(void).init(allocator);
        defer visited.deinit();
        // Track duped parent_id strings so we can free them at the end.
        // Without this, current_id would point into a MenuNode that gets
        // freed each iteration, causing use-after-free.
        var allocated_ids = ManagedList([]const u8).init(allocator);
        defer {
            for (allocated_ids.items) |id| allocator.free(id);
            allocated_ids.deinit();
        }
        while (true) {
            const gop = visited.getOrPut(current_id) catch return MenuError.OutOfMemory;
            if (gop.found_existing) return MenuError.CycleDetected;
            const data = self.store.get(.menu_tree, current_id) catch return MenuError.StoreError;
            if (data) |d| {
                const node = MenuNode.fromJson(allocator, d) catch {
                    allocator.free(d);
                    return MenuError.InvalidNodeData;
                };
                allocator.free(d);
                if (node.parent_id) |pid| {
                    depth += 1;
                    const next_id = allocator.dupe(u8, pid) catch {
                        node.deinit(allocator);
                        return MenuError.OutOfMemory;
                    };
                    node.deinit(allocator);
                    current_id = next_id;
                    allocated_ids.append(next_id) catch return MenuError.OutOfMemory;
                } else {
                    node.deinit(allocator);
                    return depth;
                }
            } else {
                return MenuError.NodeNotFound;
            }
        }
    }

    fn getSubtreeDepth(self: MenuEngine, allocator: std.mem.Allocator, node_id: []const u8) MenuError!u32 {
        var max_depth: u32 = 0;
        var children = try self.getChildren(allocator, node_id);
        defer {
            for (children.items) |c| c.deinit(allocator);
            children.deinit();
        }
        if (children.items.len == 0) return 0;
        for (children.items) |child| {
            const child_depth = try self.getSubtreeDepth(allocator, child.id);
            if (child_depth + 1 > max_depth) max_depth = child_depth + 1;
        }
        return max_depth;
    }

    fn collectDescendants(self: MenuEngine, allocator: std.mem.Allocator, parent_id: []const u8, result: *ManagedList([]const u8)) MenuError!void {
        var children = self.getChildren(allocator, parent_id) catch return;
        defer {
            for (children.items) |c| c.deinit(allocator);
            children.deinit();
        }
        for (children.items) |child| {
            const id_copy = try allocator.dupe(u8, child.id);
            try result.append(id_copy);
            try self.collectDescendants(allocator, child.id, result);
        }
    }
};

fn cloneNode(allocator: std.mem.Allocator, node: MenuNode) !MenuNode {
    return MenuNode{
        .id = try allocator.dupe(u8, node.id),
        .parent_id = if (node.parent_id) |p| try allocator.dupe(u8, p) else null,
        .name = try allocator.dupe(u8, node.name),
        .path = if (node.path) |p| try allocator.dupe(u8, p) else null,
        .icon = if (node.icon) |i| try allocator.dupe(u8, i) else null,
        .sort_order = node.sort_order,
        .enabled = node.enabled,
        .permission_id = if (node.permission_id) |p| try allocator.dupe(u8, p) else null,
        .external_url = if (node.external_url) |p| try allocator.dupe(u8, p) else null,
        .children = ManagedList(MenuNode).init(allocator),
    };
}

fn cloneNodeWithChildren(allocator: std.mem.Allocator, node: MenuNode) !MenuNode {
    var cloned = try cloneNode(allocator, node);
    for (node.children.items) |child| {
        const cloned_child = try cloneNodeWithChildren(allocator, child);
        try cloned.children.append(cloned_child);
    }
    return cloned;
}

fn buildTreeRecursive(allocator: std.mem.Allocator, all_nodes: []MenuNode, children: *ManagedList(MenuNode)) !void {
    for (children.items) |*child| {
        var grand_children = ManagedList(MenuNode).init(allocator);
        for (all_nodes) |candidate| {
            if (candidate.parent_id) |pid| {
                if (std.mem.eql(u8, pid, child.id)) {
                    try grand_children.append(try cloneNode(allocator, candidate));
                }
            }
        }
        std.sort.insertion(MenuNode, grand_children.items, {}, compareMenuNodesBySortOrder);
        try buildTreeRecursive(allocator, all_nodes, &grand_children);
        child.children = grand_children;
    }
}

fn compareMenuNodesBySortOrder(_: void, a: MenuNode, b: MenuNode) bool {
    return a.sort_order < b.sort_order;
}

fn pruneTree(allocator: std.mem.Allocator, nodes: *ManagedList(MenuNode), perm_set: *std.StringHashMap(void)) !void {
    var i: usize = 0;
    while (i < nodes.items.len) {
        try pruneTree(allocator, &nodes.items[i].children, perm_set);
        const node = nodes.items[i];
        const has_matching_perm = if (node.permission_id) |pid| perm_set.contains(pid) else false;
        const has_children = node.children.items.len > 0;
        if (!has_matching_perm and !has_children) {
            nodes.items[i].deinit(allocator);
            _ = nodes.orderedRemove(i);
        } else {
            i += 1;
        }
    }
}

test "MenuNode: toJson and fromJson round-trip" {
    const allocator = std.testing.allocator;
    const node = MenuNode{
        .id = "menu_root",
        .parent_id = null,
        .name = "根菜单",
        .path = "/",
        .icon = "home",
        .sort_order = 1,
        .enabled = true,
        .permission_id = "perm:view_home",
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const json_data = try node.toJson(allocator);
    defer allocator.free(json_data);
    const parsed = try MenuNode.fromJson(allocator, json_data);
    defer parsed.deinit(allocator);
    try std.testing.expectEqualStrings("menu_root", parsed.id);
    try std.testing.expect(parsed.parent_id == null);
    try std.testing.expectEqualStrings("根菜单", parsed.name);
    try std.testing.expect(parsed.path != null);
    try std.testing.expectEqualStrings("/", parsed.path.?);
    try std.testing.expect(parsed.icon != null);
    try std.testing.expectEqualStrings("home", parsed.icon.?);
    try std.testing.expectEqual(@as(u32, 1), parsed.sort_order);
    try std.testing.expect(parsed.enabled == true);
    try std.testing.expect(parsed.permission_id != null);
    try std.testing.expectEqualStrings("perm:view_home", parsed.permission_id.?);
}

test "MenuNode: toJson with null optional fields" {
    const allocator = std.testing.allocator;
    const node = MenuNode{
        .id = "menu_child",
        .parent_id = "menu_root",
        .name = "子菜单",
        .path = null,
        .icon = null,
        .sort_order = 10,
        .enabled = false,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const json_data = try node.toJson(allocator);
    defer allocator.free(json_data);
    const parsed = try MenuNode.fromJson(allocator, json_data);
    defer parsed.deinit(allocator);
    try std.testing.expectEqualStrings("menu_child", parsed.id);
    try std.testing.expect(parsed.parent_id != null);
    try std.testing.expectEqualStrings("menu_root", parsed.parent_id.?);
    try std.testing.expect(parsed.path == null);
    try std.testing.expect(parsed.icon == null);
    try std.testing.expect(parsed.enabled == false);
    try std.testing.expect(parsed.permission_id == null);
}

test "MenuEngine: createNode and getNode" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const node = MenuNode{
        .id = "root1",
        .parent_id = null,
        .name = "根节点",
        .path = "/root",
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const created = try engine.createNode(allocator, node);
    defer created.deinit(allocator);
    try std.testing.expectEqualStrings("root1", created.id);
    const retrieved = try engine.getNode(allocator, "root1");
    defer retrieved.deinit(allocator);
    try std.testing.expectEqualStrings("根节点", retrieved.name);
    try std.testing.expect(retrieved.parent_id == null);
}

test "MenuEngine: createNode with parent" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const parent = MenuNode{
        .id = "parent1",
        .parent_id = null,
        .name = "父节点",
        .path = "/parent",
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const created_parent = try engine.createNode(allocator, parent);
    defer created_parent.deinit(allocator);
    const child = MenuNode{
        .id = "child1",
        .parent_id = "parent1",
        .name = "子节点",
        .path = "/parent/child",
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const created_child = try engine.createNode(allocator, child);
    defer created_child.deinit(allocator);
    try std.testing.expectEqualStrings("child1", created_child.id);
    try std.testing.expect(created_child.parent_id != null);
    try std.testing.expectEqualStrings("parent1", created_child.parent_id.?);
}

test "MenuEngine: createNode rejects non-existent parent" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const child = MenuNode{
        .id = "orphan",
        .parent_id = "nonexistent",
        .name = "孤儿节点",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const result = engine.createNode(allocator, child);
    try std.testing.expectError(MenuError.ParentNotFound, result);
}

test "MenuEngine: createNode rejects duplicate id" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const node1 = MenuNode{
        .id = "dup_id",
        .parent_id = null,
        .name = "第一个",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const created1 = try engine.createNode(allocator, node1);
    defer created1.deinit(allocator);
    const node2 = MenuNode{
        .id = "dup_id",
        .parent_id = null,
        .name = "第二个",
        .path = null,
        .icon = null,
        .sort_order = 2,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const result = engine.createNode(allocator, node2);
    try std.testing.expectError(MenuError.DuplicateNodeId, result);
}

test "MenuEngine: updateNode" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const node = MenuNode{
        .id = "update_me",
        .parent_id = null,
        .name = "原始名称",
        .path = "/old",
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const created = try engine.createNode(allocator, node);
    defer created.deinit(allocator);
    const updated_node = MenuNode{
        .id = "update_me",
        .parent_id = null,
        .name = "新名称",
        .path = "/new",
        .icon = "star",
        .sort_order = 5,
        .enabled = false,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const updated = try engine.updateNode(allocator, updated_node);
    defer updated.deinit(allocator);
    try std.testing.expectEqualStrings("新名称", updated.name);
    try std.testing.expectEqualStrings("/new", updated.path.?);
    try std.testing.expect(updated.enabled == false);
    try std.testing.expectEqual(@as(u32, 5), updated.sort_order);
    const retrieved = try engine.getNode(allocator, "update_me");
    defer retrieved.deinit(allocator);
    try std.testing.expectEqualStrings("新名称", retrieved.name);
}

test "MenuEngine: deleteNode with descendants" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const root = MenuNode{
        .id = "del_root",
        .parent_id = null,
        .name = "根",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c1 = try engine.createNode(allocator, root);
    defer c1.deinit(allocator);
    const child = MenuNode{
        .id = "del_child",
        .parent_id = "del_root",
        .name = "子",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c2 = try engine.createNode(allocator, child);
    defer c2.deinit(allocator);
    const gc = MenuNode{
        .id = "del_gc",
        .parent_id = "del_child",
        .name = "孙",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c3 = try engine.createNode(allocator, gc);
    defer c3.deinit(allocator);
    try engine.deleteNode(allocator, "del_root");
    try std.testing.expectError(MenuError.NodeNotFound, engine.getNode(allocator, "del_root"));
    try std.testing.expectError(MenuError.NodeNotFound, engine.getNode(allocator, "del_child"));
    try std.testing.expectError(MenuError.NodeNotFound, engine.getNode(allocator, "del_gc"));
}

test "MenuEngine: getChildren sorted by sort_order" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const parent = MenuNode{
        .id = "sort_parent",
        .parent_id = null,
        .name = "父",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const cp = try engine.createNode(allocator, parent);
    defer cp.deinit(allocator);
    const names = [_][]const u8{ "第三", "第一", "第二" };
    const sort_orders = [_]u32{ 30, 10, 20 };
    const child_ids = [_][]const u8{ "sort_c3", "sort_c1", "sort_c2" };
    for (0..3) |i| {
        const child = MenuNode{
            .id = child_ids[i],
            .parent_id = "sort_parent",
            .name = names[i],
            .path = null,
            .icon = null,
            .sort_order = sort_orders[i],
            .enabled = true,
            .permission_id = null,
            .external_url = null,
            .children = ManagedList(MenuNode).init(allocator),
        };
        const created = try engine.createNode(allocator, child);
        created.deinit(allocator);
    }
    var children = try engine.getChildren(allocator, "sort_parent");
    defer {
        for (children.items) |c| c.deinit(allocator);
        children.deinit();
    }
    try std.testing.expectEqual(@as(usize, 3), children.items.len);
    try std.testing.expectEqualStrings("第一", children.items[0].name);
    try std.testing.expectEqualStrings("第二", children.items[1].name);
    try std.testing.expectEqualStrings("第三", children.items[2].name);
}

test "MenuEngine: cycle detection" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const node_a = MenuNode{
        .id = "cycle_a",
        .parent_id = null,
        .name = "A",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const ca = try engine.createNode(allocator, node_a);
    defer ca.deinit(allocator);
    const node_b = MenuNode{
        .id = "cycle_b",
        .parent_id = "cycle_a",
        .name = "B",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const cb = try engine.createNode(allocator, node_b);
    defer cb.deinit(allocator);
    try std.testing.expect(engine.detectMenuCycle(allocator, "cycle_a", "cycle_b"));
    try std.testing.expect(!engine.detectMenuCycle(allocator, "cycle_b", "cycle_a"));
}

test "MenuEngine: depth limit enforcement" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    var current_parent: ?[]const u8 = null;
    var i: u32 = 0;
    while (i < 8) : (i += 1) {
        const id = try std.fmt.allocPrint(allocator, "depth_{d}", .{i});
        defer allocator.free(id);
        const node = MenuNode{
            .id = id,
            .parent_id = current_parent,
            .name = "层级节点",
            .path = null,
            .icon = null,
            .sort_order = 1,
            .enabled = true,
            .permission_id = null,
            .external_url = null,
            .children = ManagedList(MenuNode).init(allocator),
        };
        const created = try engine.createNode(allocator, node);
        defer created.deinit(allocator);
        if (current_parent) |p| allocator.free(p);
        current_parent = try allocator.dupe(u8, id);
    }
    // 复制 parent_id 避免双重释放：current_parent 和 too_deep 各自管理自己的内存
    const too_deep = MenuNode{
        .id = "depth_8",
        .parent_id = try allocator.dupe(u8, current_parent.?),
        .name = "太深",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    defer {
        if (too_deep.parent_id) |p| allocator.free(p);
    }
    // current_parent 所有权已转移给 too_deep，设为 null 防止重复释放
    if (current_parent) |p| allocator.free(p);
    current_parent = null;
    const result = engine.createNode(allocator, too_deep);
    try std.testing.expectError(MenuError.DepthExceeded, result);
}

test "MenuEngine: getNodeDepth" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const root = MenuNode{
        .id = "d_root",
        .parent_id = null,
        .name = "根",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_root = try engine.createNode(allocator, root);
    defer c_root.deinit(allocator);
    const mid = MenuNode{
        .id = "d_mid",
        .parent_id = "d_root",
        .name = "中",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_mid = try engine.createNode(allocator, mid);
    defer c_mid.deinit(allocator);
    const leaf = MenuNode{
        .id = "d_leaf",
        .parent_id = "d_mid",
        .name = "叶",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_leaf = try engine.createNode(allocator, leaf);
    defer c_leaf.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), try engine.getNodeDepth(allocator, "d_root"));
    try std.testing.expectEqual(@as(u32, 2), try engine.getNodeDepth(allocator, "d_mid"));
    try std.testing.expectEqual(@as(u32, 3), try engine.getNodeDepth(allocator, "d_leaf"));
}

test "MenuEngine: moveNode" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const root_a = MenuNode{
        .id = "mv_a",
        .parent_id = null,
        .name = "根A",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_root_a = try engine.createNode(allocator, root_a);
    defer c_root_a.deinit(allocator);
    const root_b = MenuNode{
        .id = "mv_b",
        .parent_id = null,
        .name = "根B",
        .path = null,
        .icon = null,
        .sort_order = 2,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_root_b = try engine.createNode(allocator, root_b);
    defer c_root_b.deinit(allocator);
    const child = MenuNode{
        .id = "mv_child",
        .parent_id = "mv_a",
        .name = "子节点",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_child = try engine.createNode(allocator, child);
    defer c_child.deinit(allocator);
    const moved = try engine.moveNode(allocator, "mv_child", "mv_b", 5);
    defer moved.deinit(allocator);
    try std.testing.expectEqualStrings("mv_b", moved.parent_id.?);
    try std.testing.expectEqual(@as(u32, 5), moved.sort_order);
    const retrieved = try engine.getNode(allocator, "mv_child");
    defer retrieved.deinit(allocator);
    try std.testing.expectEqualStrings("mv_b", retrieved.parent_id.?);
}

test "MenuEngine: moveNode rejects cycle" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const parent = MenuNode{
        .id = "mc_parent",
        .parent_id = null,
        .name = "父",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_parent = try engine.createNode(allocator, parent);
    defer c_parent.deinit(allocator);
    const child = MenuNode{
        .id = "mc_child",
        .parent_id = "mc_parent",
        .name = "子",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_child = try engine.createNode(allocator, child);
    defer c_child.deinit(allocator);
    const result = engine.moveNode(allocator, "mc_parent", "mc_child", 1);
    try std.testing.expectError(MenuError.CycleDetected, result);
}

test "MenuEngine: bindPermission and unbindPermission" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    try tmp.store.put(.permissions, "perm_test", "{\"id\":\"perm_test\"}");
    const node = MenuNode{
        .id = "bind_node",
        .parent_id = null,
        .name = "绑定测试",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_node = try engine.createNode(allocator, node);
    defer c_node.deinit(allocator);
    const bound = try engine.bindPermission(allocator, "bind_node", "perm_test");
    defer bound.deinit(allocator);
    try std.testing.expect(bound.permission_id != null);
    try std.testing.expectEqualStrings("perm_test", bound.permission_id.?);
    const retrieved = try engine.getNode(allocator, "bind_node");
    defer retrieved.deinit(allocator);
    try std.testing.expectEqualStrings("perm_test", retrieved.permission_id.?);
    const unbound = try engine.unbindPermission(allocator, "bind_node");
    defer unbound.deinit(allocator);
    try std.testing.expect(unbound.permission_id == null);
    const retrieved2 = try engine.getNode(allocator, "bind_node");
    defer retrieved2.deinit(allocator);
    try std.testing.expect(retrieved2.permission_id == null);
}

test "MenuEngine: bindPermission rejects non-existent permission" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const node = MenuNode{
        .id = "bind_noperm",
        .parent_id = null,
        .name = "无权限",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_node2 = try engine.createNode(allocator, node);
    defer c_node2.deinit(allocator);
    const result = engine.bindPermission(allocator, "bind_noperm", "nonexistent_perm");
    try std.testing.expectError(MenuError.PermissionNotFound, result);
}

test "MenuEngine: getFullTree builds nested structure" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const test_nodes = [_]struct { id: []const u8, parent_id: ?[]const u8, name: []const u8, sort_order: u32 }{
        .{ .id = "ft_root1", .parent_id = null, .name = "根1", .sort_order = 1 },
        .{ .id = "ft_root2", .parent_id = null, .name = "根2", .sort_order = 2 },
        .{ .id = "ft_child1", .parent_id = "ft_root1", .name = "子1", .sort_order = 1 },
        .{ .id = "ft_child2", .parent_id = "ft_root1", .name = "子2", .sort_order = 2 },
        .{ .id = "ft_gc1", .parent_id = "ft_child1", .name = "孙1", .sort_order = 1 },
    };
    for (&test_nodes) |tn| {
        const node = MenuNode{
            .id = tn.id,
            .parent_id = tn.parent_id,
            .name = tn.name,
            .path = null,
            .icon = null,
            .sort_order = tn.sort_order,
            .enabled = true,
            .permission_id = null,
            .external_url = null,
            .children = ManagedList(MenuNode).init(allocator),
        };
        const created = try engine.createNode(allocator, node);
        created.deinit(allocator);
    }
    var tree = try engine.getFullTree(allocator);
    defer {
        for (tree.items) |n| n.deinit(allocator);
        tree.deinit();
    }
    try std.testing.expectEqual(@as(usize, 2), tree.items.len);
    try std.testing.expectEqualStrings("ft_root1", tree.items[0].id);
    try std.testing.expectEqualStrings("ft_root2", tree.items[1].id);
    try std.testing.expectEqual(@as(usize, 2), tree.items[0].children.items.len);
    try std.testing.expectEqualStrings("ft_child1", tree.items[0].children.items[0].id);
    try std.testing.expectEqualStrings("ft_child2", tree.items[0].children.items[1].id);
    try std.testing.expectEqual(@as(usize, 1), tree.items[0].children.items[0].children.items.len);
    try std.testing.expectEqualStrings("ft_gc1", tree.items[0].children.items[0].children.items[0].id);
}

test "MenuNode: toJsonWithChildren" {
    const allocator = std.testing.allocator;
    var child_list = ManagedList(MenuNode).init(allocator);
    try child_list.append(MenuNode{
        .id = "child1",
        .parent_id = "parent1",
        .name = "子节点",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    });
    const parent = MenuNode{
        .id = "parent1",
        .parent_id = null,
        .name = "父节点",
        .path = "/parent",
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = child_list,
    };
    defer parent.children.deinit();
    const json_data = try parent.toJsonWithChildren(allocator);
    defer allocator.free(json_data);
    try std.testing.expect(std.mem.indexOf(u8, json_data, "\"children\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_data, "\"child1\"") != null);
}

test "MenuEngine: deleteNode not found" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    try std.testing.expectError(MenuError.NodeNotFound, engine.deleteNode(allocator, "nonexistent"));
}

test "MenuEngine: updateNode not found" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const node = MenuNode{
        .id = "ghost",
        .parent_id = null,
        .name = "幽灵",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    try std.testing.expectError(MenuError.NodeNotFound, engine.updateNode(allocator, node));
}

test "MenuEngine: updateNode rejects self-parent" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);
    const node = MenuNode{
        .id = "self_par",
        .parent_id = null,
        .name = "自身父",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const created = try engine.createNode(allocator, node);
    defer created.deinit(allocator);
    const bad = MenuNode{
        .id = "self_par",
        .parent_id = "self_par",
        .name = "自身父",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    try std.testing.expectError(MenuError.CycleDetected, engine.updateNode(allocator, bad));
}

test "MenuTree: init and deinit" {
    const allocator = std.testing.allocator;
    var tree = MenuTree.init(allocator);
    defer tree.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), tree.nodes.items.len);
    try std.testing.expectEqual(@as(usize, 0), tree.root_ids.items.len);
}

test "pruneTree: removes leaf without permission" {
    const allocator = std.testing.allocator;
    var perm_set = std.StringHashMap(void).init(allocator);
    defer perm_set.deinit();
    try perm_set.put("perm_a", {});
    var children = ManagedList(MenuNode).init(allocator);
    try children.append(MenuNode{
        .id = try allocator.dupe(u8, "prune_a"),
        .parent_id = try allocator.dupe(u8, "prune_root"),
        .name = try allocator.dupe(u8, "有权限"),
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = try allocator.dupe(u8, "perm_a"),
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    });
    try children.append(MenuNode{
        .id = try allocator.dupe(u8, "prune_b"),
        .parent_id = try allocator.dupe(u8, "prune_root"),
        .name = try allocator.dupe(u8, "无权限"),
        .path = null,
        .icon = null,
        .sort_order = 2,
        .enabled = true,
        .permission_id = try allocator.dupe(u8, "perm_c"),
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    });
    var nodes = ManagedList(MenuNode).init(allocator);
    try nodes.append(MenuNode{
        .id = try allocator.dupe(u8, "prune_root"),
        .parent_id = null,
        .name = try allocator.dupe(u8, "根"),
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = children,
    });
    defer {
        for (nodes.items) |n| n.deinit(allocator);
        nodes.deinit();
    }
    try pruneTree(allocator, &nodes, &perm_set);
    try std.testing.expectEqual(@as(usize, 1), nodes.items.len);
    try std.testing.expectEqual(@as(usize, 1), nodes.items[0].children.items.len);
    try std.testing.expectEqualStrings("prune_a", nodes.items[0].children.items[0].id);
}

test "pruneTree: removes empty parent" {
    const allocator = std.testing.allocator;
    var perm_set = std.StringHashMap(void).init(allocator);
    defer perm_set.deinit();
    var children = ManagedList(MenuNode).init(allocator);
    try children.append(MenuNode{
        .id = try allocator.dupe(u8, "prune_leaf"),
        .parent_id = try allocator.dupe(u8, "prune_empty"),
        .name = try allocator.dupe(u8, "无权限叶"),
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = try allocator.dupe(u8, "perm_x"),
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    });
    var nodes = ManagedList(MenuNode).init(allocator);
    try nodes.append(MenuNode{
        .id = try allocator.dupe(u8, "prune_empty"),
        .parent_id = null,
        .name = try allocator.dupe(u8, "空根"),
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = children,
    });
    defer {
        for (nodes.items) |n| n.deinit(allocator);
        nodes.deinit();
    }
    try pruneTree(allocator, &nodes, &perm_set);
    try std.testing.expectEqual(@as(usize, 0), nodes.items.len);
}

test "MenuEngine: moveNode depth limit" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);

    // 创建深度 1-8 的链：mv_0 → mv_1 → ... → mv_7
    var prev_id: ?[]const u8 = null;
    defer {
        if (prev_id) |p| allocator.free(p);
    }
    var i: u32 = 0;
    while (i < 8) : (i += 1) {
        const id = try std.fmt.allocPrint(allocator, "mv_{d}", .{i});
        defer allocator.free(id);
        const node = MenuNode{
            .id = id,
            .parent_id = if (prev_id) |p| try allocator.dupe(u8, p) else null,
            .name = "节点",
            .path = null,
            .icon = null,
            .sort_order = 1,
            .enabled = true,
            .permission_id = null,
            .external_url = null,
            .children = ManagedList(MenuNode).init(allocator),
        };
        const created = try engine.createNode(allocator, node);
        defer created.deinit(allocator);
        // Free node.parent_id after createNode has used it
        if (node.parent_id) |p| allocator.free(p);
        if (prev_id) |p| allocator.free(p);
        prev_id = try allocator.dupe(u8, id);
    }
    // 创建一个独立叶节点（不在链中，避免循环）
    const leaf = MenuNode{
        .id = "mv_leaf",
        .parent_id = null,
        .name = "叶",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_leaf = try engine.createNode(allocator, leaf);
    defer c_leaf.deinit(allocator);
    // 将 mv_leaf 移动到 mv_7 下：mv_7(深度8) + mv_leaf(深度1) → 深度 9，应失败
    const result = engine.moveNode(allocator, "mv_leaf", "mv_7", 1);
    try std.testing.expectError(MenuError.DepthExceeded, result);
}

test "MenuEngine: updateNode depth limit" {
    const allocator = std.testing.allocator;
    var tmp = store_mod.TempInstance.init(allocator) catch return;
    defer tmp.deinit();
    var rbac = rbac_mod.RbacEngine.init(&tmp.store);
    var engine = MenuEngine.init(&tmp.store, &rbac);

    // 创建深度 1-8 的链：up_0 → up_1 → ... → up_7
    var prev_id: ?[]const u8 = null;
    defer {
        if (prev_id) |p| allocator.free(p);
    }
    var i: u32 = 0;
    while (i < 8) : (i += 1) {
        const id = try std.fmt.allocPrint(allocator, "up_{d}", .{i});
        defer allocator.free(id);
        const node = MenuNode{
            .id = id,
            .parent_id = if (prev_id) |p| try allocator.dupe(u8, p) else null,
            .name = "节点",
            .path = null,
            .icon = null,
            .sort_order = 1,
            .enabled = true,
            .permission_id = null,
            .external_url = null,
            .children = ManagedList(MenuNode).init(allocator),
        };
        const created = try engine.createNode(allocator, node);
        defer created.deinit(allocator);
        // Free node.parent_id after createNode has used it
        if (node.parent_id) |p| allocator.free(p);
        if (prev_id) |p| allocator.free(p);
        prev_id = try allocator.dupe(u8, id);
    }
    // 创建一个独立叶节点（不在链中，避免循环）
    const leaf = MenuNode{
        .id = "up_leaf",
        .parent_id = null,
        .name = "叶",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    const c_leaf = try engine.createNode(allocator, leaf);
    defer c_leaf.deinit(allocator);
    // 将 up_leaf 的 parent 改为 up_7：up_7(深度8) → up_leaf → 深度 9，应失败
    const updated = MenuNode{
        .id = "up_leaf",
        .parent_id = try allocator.dupe(u8, "up_7"),
        .name = "叶",
        .path = null,
        .icon = null,
        .sort_order = 1,
        .enabled = true,
        .permission_id = null,
        .external_url = null,
        .children = ManagedList(MenuNode).init(allocator),
    };
    defer {
        if (updated.parent_id) |p| allocator.free(p);
    }
    const result = engine.updateNode(allocator, updated);
    try std.testing.expectError(MenuError.DepthExceeded, result);
}
