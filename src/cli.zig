//! RBAC 权限管理服务 — 命令行工具
//!
//! 提供数据导入/导出、角色继承检查、存储诊断、用户管理等功能。
//!
//! 子命令：
//!   import   --type=policy|menu --file=PATH   从 JSON 文件导入数据
//!   export   --type=policy|menu --file=PATH   导出数据到 JSON 文件
//!   check    --type=roles                       检查角色继承环路与深度违规
//!   diagnose                                   显示存储统计信息
//!   user     list                               列出所有用户
//!   user     create --username=NAME --password=PASS  创建用户
//!   user     delete --id=ID                     删除用户
//!   user     roles --id=ID                      列出用户角色
//!   user     assign-role --id=ID --role=ROLE_ID 分配角色
//!   user     revoke-role --id=ID --role=ROLE_ID 撤销角色

const std = @import("std");

const store_mod = @import("store");
const json_mod = @import("json_mod");
const url_mod = @import("url_mod");
const rbac_mod = @import("rbac");
const auth_mod = @import("auth");
const menu_mod = @import("menu");
const bus_mod = @import("bus");

const log = std.log.scoped(.cli);

// ---------------------------------------------------------------------------
// 退出码
// ---------------------------------------------------------------------------

const EXIT_OK: u8 = 0;
const EXIT_ERR: u8 = 1;

// ---------------------------------------------------------------------------
// 主入口
// ---------------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;

    const args = std.process.Args.toSlice(init.minimal.args, init.arena.allocator()) catch {
        std.debug.print("错误：无法分配命令行参数\n", .{});
        std.process.exit(EXIT_ERR);
    };

    if (args.len < 2) {
        printUsage();
        std.process.exit(EXIT_ERR);
    }

    const subcommand = args[1];

    // 检查 --help
    if (std.mem.eql(u8, subcommand, "--help") or std.mem.eql(u8, subcommand, "-h")) {
        printUsage();
        std.process.exit(EXIT_OK);
    }

    // Convert args[2..] to []const []const u8 for runSubcommand
    const rest = args[2..];
    const result = runSubcommand(allocator, init.io, subcommand, rest);

    if (result) |_| {
        std.process.exit(EXIT_OK);
    } else |err| {
        std.debug.print("错误：{}\n", .{err});
        std.process.exit(EXIT_ERR);
    }
}

// ---------------------------------------------------------------------------
// 子命令分发
// ---------------------------------------------------------------------------

fn runSubcommand(allocator: std.mem.Allocator, io: std.Io, subcommand: []const u8, rest: []const [:0]const u8) !void {
    if (std.mem.eql(u8, subcommand, "import")) {
        return cmdImport(allocator, io, rest);
    } else if (std.mem.eql(u8, subcommand, "export")) {
        return cmdExport(allocator, io, rest);
    } else if (std.mem.eql(u8, subcommand, "check")) {
        return cmdCheck(allocator, io, rest);
    } else if (std.mem.eql(u8, subcommand, "diagnose")) {
        return cmdDiagnose(allocator, io);
    } else if (std.mem.eql(u8, subcommand, "user")) {
        return cmdUser(allocator, io, rest);
    } else {
        std.debug.print("错误：未知子命令 '{s}'\n", .{subcommand});
        printUsage();
        return error.UnknownSubcommand;
    }
}

// ---------------------------------------------------------------------------
// import 子命令
// ---------------------------------------------------------------------------

fn cmdImport(allocator: std.mem.Allocator, io: std.Io, args: []const [:0]const u8) !void {
    var import_type: ?[]const u8 = null;
    var file_path: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--type=")) {
            import_type = arg["--type=".len..];
        } else if (startsWith(arg, "--file=")) {
            file_path = arg["--file=".len..];
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            std.debug.print(
                \\用法：perm_menu_cli import --type=policy|menu --file=PATH
                \\
                \\从 JSON 文件导入数据到 RocksDB。
                \\
                \\  --type=policy   导入角色、权限与策略绑定
                \\  --type=menu     导入菜单树
                \\  --file=PATH     JSON 文件路径
                \\
            , .{});
            return;
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const t = import_type orelse {
        std.debug.print("错误：缺少 --type 参数\n", .{});
        return error.MissingArgument;
    };
    const f = file_path orelse {
        std.debug.print("错误：缺少 --file 参数\n", .{});
        return error.MissingArgument;
    };

    if (!std.mem.eql(u8, t, "policy") and !std.mem.eql(u8, t, "menu")) {
        std.debug.print("错误：--type 必须为 'policy' 或 'menu'，得到 '{s}'\n", .{t});
        return error.InvalidArgument;
    }

    // 读取 JSON 文件
    const json_data = readFile(io, allocator, f) catch |err| {
        std.debug.print("错误：无法读取文件 '{s}'：{}\n", .{ f, err });
        return err;
    };
    defer allocator.free(json_data);

    // 打开数据库
    var store = try openDefaultStore(allocator, io);
    defer store.close();

    if (std.mem.eql(u8, t, "policy")) {
        try importPolicy(allocator, &store, json_data);
    } else {
        try importMenu(allocator, &store, json_data);
    }

    std.debug.print("导入完成：{s} ← {s}\n", .{ t, f });
}

fn importPolicy(allocator: std.mem.Allocator, store: *store_mod.Store, json_data: []const u8) !void {
    const root = json_mod.parse(allocator, json_data) catch {
        std.debug.print("错误：JSON 解析失败\n", .{});
        return error.JsonParseError;
    };
    defer root.deinit(allocator);

    var rbac_engine = rbac_mod.RbacEngine.init(store);
    defer rbac_engine.deinit();

    if (root != .object) {
        std.debug.print("错误：JSON 根元素必须是对象\n", .{});
        return error.JsonParseError;
    }

    // 导入角色
    if (root.getObjectKey("roles")) |roles_val| {
        if (roles_val == .array) {
            for (roles_val.array.items) |item| {
                var role = rbac_mod.Role.fromJson(allocator, item) catch {
                    std.debug.print("警告：跳过无效角色定义\n", .{});
                    continue;
                };
                rbac_engine.createRole(allocator, role) catch |err| {
                    std.debug.print("警告：创建角色 '{s}' 失败：{}\n", .{ role.id, err });
                };
                role.deinit(allocator);
            }
        }
    }

    // 导入权限
    if (root.getObjectKey("permissions")) |perms_val| {
        if (perms_val == .array) {
            for (perms_val.array.items) |item| {
                var perm = rbac_mod.Permission.fromJson(allocator, item) catch {
                    std.debug.print("警告：跳过无效权限定义\n", .{});
                    continue;
                };
                rbac_engine.createPermission(allocator, perm) catch |err| {
                    std.debug.print("警告：创建权限 '{s}' 失败：{}\n", .{ perm.id, err });
                };
                perm.deinit(allocator);
            }
        }
    }

    // 导入策略绑定（用户-角色、角色-权限）
    if (root.getObjectKey("policies")) |policies_val| {
        if (policies_val == .array) {
            for (policies_val.array.items) |item| {
                if (item != .object) continue;

                if (item.getObjectKey("type")) |type_val| {
                    if (type_val.asString()) |type_str| {
                        if (std.mem.eql(u8, type_str, "user_role")) {
                            const user_id = getItemString(item, "user_id");
                            const role_id = getItemString(item, "role_id");
                            if (user_id != null and role_id != null) {
                                rbac_engine.assignRole(allocator, user_id.?, role_id.?) catch |err| {
                                    std.debug.print("警告：绑定用户角色失败：{}\n", .{err});
                                };
                            }
                        } else if (std.mem.eql(u8, type_str, "role_permission")) {
                            const role_id = getItemString(item, "role_id");
                            const perm_id = getItemString(item, "permission_id");
                            if (role_id != null and perm_id != null) {
                                rbac_engine.grantPermission(allocator, role_id.?, perm_id.?) catch |err| {
                                    std.debug.print("警告：授权角色权限失败：{}\n", .{err});
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

fn importMenu(allocator: std.mem.Allocator, store: *store_mod.Store, json_data: []const u8) !void {
    const root = json_mod.parse(allocator, json_data) catch {
        std.debug.print("错误：JSON 解析失败\n", .{});
        return error.JsonParseError;
    };
    defer root.deinit(allocator);

    var rbac_engine = rbac_mod.RbacEngine.init(store);
    defer rbac_engine.deinit();
    var menu_engine = menu_mod.MenuEngine.init(store, &rbac_engine);

    // 支持数组或单个对象
    const items = if (root == .array) root.array.items else &[_]json_mod.JsonValue{root};

    for (items) |item| {
        var node = menu_mod.MenuNode.fromJson(allocator, try nodeToJsonStr(allocator, item)) catch {
            std.debug.print("警告：跳过无效菜单节点\n", .{});
            continue;
        };
        _ = menu_engine.createNode(allocator, node) catch |err| {
            std.debug.print("警告：创建菜单节点 '{s}' 失败：{}\n", .{ node.id, err });
        };
        node.deinit(allocator);

        // 递归导入子节点
        if (item.getObjectKey("children")) |children_val| {
            if (children_val == .array) {
                try importMenuChildren(allocator, &menu_engine, node.id, children_val.array.items);
            }
        }
    }
}

fn importMenuChildren(allocator: std.mem.Allocator, engine: *menu_mod.MenuEngine, parent_id: []const u8, children: []json_mod.JsonValue) !void {
    for (children) |child_item| {
        const json_str = try nodeToJsonStr(allocator, child_item);
        defer allocator.free(json_str);

        var node = menu_mod.MenuNode.fromJson(allocator, json_str) catch {
            std.debug.print("警告：跳过无效子菜单节点\n", .{});
            continue;
        };

        // 覆盖 parent_id
        if (node.parent_id) |old_pid| allocator.free(old_pid);
        node.parent_id = try allocator.dupe(u8, parent_id);

        _ = engine.createNode(allocator, node) catch |err| {
            std.debug.print("警告：创建子菜单节点 '{s}' 失败：{}\n", .{ node.id, err });
        };

        // 递归处理子节点的子节点
        if (child_item.getObjectKey("children")) |grandchildren_val| {
            if (grandchildren_val == .array) {
                try importMenuChildren(allocator, engine, node.id, grandchildren_val.array.items);
            }
        }

        node.deinit(allocator);
    }
}

fn nodeToJsonStr(allocator: std.mem.Allocator, value: json_mod.JsonValue) ![]const u8 {
    return json_mod.serialize(allocator, value);
}

// ---------------------------------------------------------------------------
// export 子命令
// ---------------------------------------------------------------------------

fn cmdExport(allocator: std.mem.Allocator, io: std.Io, args: []const [:0]const u8) !void {
    var export_type: ?[]const u8 = null;
    var file_path: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--type=")) {
            export_type = arg["--type=".len..];
        } else if (startsWith(arg, "--file=")) {
            file_path = arg["--file=".len..];
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            std.debug.print(
                \\用法：perm_menu_cli export --type=policy|menu --file=PATH
                \\
                \\从 RocksDB 导出数据到 JSON 文件。
                \\
                \\  --type=policy   导出角色、权限与策略绑定
                \\  --type=menu     导出菜单树
                \\  --file=PATH     输出 JSON 文件路径
                \\
            , .{});
            return;
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const t = export_type orelse {
        std.debug.print("错误：缺少 --type 参数\n", .{});
        return error.MissingArgument;
    };
    const f = file_path orelse {
        std.debug.print("错误：缺少 --file 参数\n", .{});
        return error.MissingArgument;
    };

    if (!std.mem.eql(u8, t, "policy") and !std.mem.eql(u8, t, "menu")) {
        std.debug.print("错误：--type 必须为 'policy' 或 'menu'，得到 '{s}'\n", .{t});
        return error.InvalidArgument;
    }

    var store = try openDefaultStore(allocator, io);
    defer store.close();

    var json_output: []const u8 = undefined;

    if (std.mem.eql(u8, t, "policy")) {
        json_output = try exportPolicy(allocator, &store);
    } else {
        json_output = try exportMenu(allocator, &store);
    }
    defer allocator.free(json_output);

    // 写入文件
    writeFile(io, allocator, f, json_output) catch |err| {
        std.debug.print("错误：无法写入文件 '{s}'：{}\n", .{ f, err });
        return err;
    };

    std.debug.print("导出完成：{s} → {s}\n", .{ t, f });
}

fn exportPolicy(allocator: std.mem.Allocator, store: *store_mod.Store) ![]const u8 {
    var rbac_engine = rbac_mod.RbacEngine.init(store);
    defer rbac_engine.deinit();

    var root_map: json_mod.JsonObject = .{};

    // 导出角色
    var roles_arr: std.ArrayList(json_mod.JsonValue) = .empty;
    {
        var iter = store.iterator(.roles) catch return error.StoreError;
        defer iter.deinit();
        iter.seekToFirst();
        while (iter.valid()) {
            const val = iter.value() catch break;
            defer allocator.free(val);
            const parsed = json_mod.parse(allocator, val) catch {
                iter.next();
                continue;
            };
            roles_arr.append(allocator, parsed) catch {
                parsed.deinit(allocator);
                iter.next();
                continue;
            };
            iter.next();
        }
    }
    try root_map.put(allocator, try allocator.dupe(u8, "roles"), .{ .array = roles_arr });

    // 导出权限
    var perms_arr: std.ArrayList(json_mod.JsonValue) = .empty;
    {
        var iter = store.iterator(.permissions) catch return error.StoreError;
        defer iter.deinit();
        iter.seekToFirst();
        while (iter.valid()) {
            const val = iter.value() catch break;
            defer allocator.free(val);
            const parsed = json_mod.parse(allocator, val) catch {
                iter.next();
                continue;
            };
            perms_arr.append(allocator, parsed) catch {
                parsed.deinit(allocator);
                iter.next();
                continue;
            };
            iter.next();
        }
    }
    try root_map.put(allocator, try allocator.dupe(u8, "permissions"), .{ .array = perms_arr });

    // 导出策略绑定
    var policies_arr: std.ArrayList(json_mod.JsonValue) = .empty;
    {
        var iter = store.iterator(.policies) catch return error.StoreError;
        defer iter.deinit();
        iter.seekToFirst();
        while (iter.valid()) {
            const key = iter.key() catch break;
            defer allocator.free(key);
            const val = iter.value() catch break;
            defer allocator.free(val);

            var policy_obj: json_mod.JsonObject = .{};

            if (startsWith(key, "ur:")) {
                // 用户-角色绑定：ur:{user_id}:{role_id}
                try policy_obj.put(allocator, try allocator.dupe(u8, "type"), .{ .string = try allocator.dupe(u8, "user_role") });
                var segments = splitSegments(key[3..]);
                if (segments.items.len >= 2) {
                    try policy_obj.put(allocator, try allocator.dupe(u8, "user_id"), .{ .string = try allocator.dupe(u8, segments.items[0]) });
                    try policy_obj.put(allocator, try allocator.dupe(u8, "role_id"), .{ .string = try allocator.dupe(u8, segments.items[1]) });
                }
                for (segments.items) |seg| std.heap.page_allocator.free(seg);
                segments.deinit(std.heap.page_allocator);
            } else if (startsWith(key, "rp:")) {
                // 角色-权限绑定：rp:{role_id}:{permission_id}
                try policy_obj.put(allocator, try allocator.dupe(u8, "type"), .{ .string = try allocator.dupe(u8, "role_permission") });
                var segments = splitSegments(key[3..]);
                if (segments.items.len >= 2) {
                    try policy_obj.put(allocator, try allocator.dupe(u8, "role_id"), .{ .string = try allocator.dupe(u8, segments.items[0]) });
                    try policy_obj.put(allocator, try allocator.dupe(u8, "permission_id"), .{ .string = try allocator.dupe(u8, segments.items[1]) });
                }
                for (segments.items) |seg| std.heap.page_allocator.free(seg);
                segments.deinit(std.heap.page_allocator);
            } else {
                iter.next();
                continue;
            }

            try policies_arr.append(allocator, .{ .object = policy_obj });
            iter.next();
        }
    }
    try root_map.put(allocator, try allocator.dupe(u8, "policies"), .{ .array = policies_arr });

    const root: json_mod.JsonValue = .{ .object = root_map };
    defer root.deinit(allocator);
    return json_mod.serialize(allocator, root);
}

fn exportMenu(allocator: std.mem.Allocator, store: *store_mod.Store) ![]const u8 {
    var rbac_engine = rbac_mod.RbacEngine.init(store);
    defer rbac_engine.deinit();
    var menu_engine = menu_mod.MenuEngine.init(store, &rbac_engine);

    var tree = menu_engine.getFullTree(allocator) catch return error.StoreError;
    defer {
        for (tree.items) |node| node.deinit(allocator);
        tree.deinit();
    }

    var arr: std.ArrayList(json_mod.JsonValue) = .empty;
    for (tree.items) |node| {
        const json_str = node.toJsonWithChildren(allocator) catch continue;
        const parsed = json_mod.parse(allocator, json_str) catch {
            allocator.free(json_str);
            continue;
        };
        allocator.free(json_str);
        arr.append(allocator, parsed) catch {
            parsed.deinit(allocator);
            continue;
        };
    }

    const root: json_mod.JsonValue = .{ .array = arr };
    defer root.deinit(allocator);
    return json_mod.serialize(allocator, root);
}

// ---------------------------------------------------------------------------
// check 子命令
// ---------------------------------------------------------------------------

fn cmdCheck(allocator: std.mem.Allocator, io: std.Io, args: []const [:0]const u8) !void {
    var check_type: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--type=")) {
            check_type = arg["--type=".len..];
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            std.debug.print(
                \\用法：perm_menu_cli check --type=roles
                \\
                \\检查角色继承关系。
                \\
                \\  --type=roles   检查角色继承环路与深度违规
                \\
            , .{});
            return;
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const t = check_type orelse {
        std.debug.print("错误：缺少 --type 参数\n", .{});
        return error.MissingArgument;
    };

    if (!std.mem.eql(u8, t, "roles")) {
        std.debug.print("错误：--type 必须为 'roles'，得到 '{s}'\n", .{t});
        return error.InvalidArgument;
    }

    var store = try openDefaultStore(allocator, io);
    defer store.close();

    var rbac_engine = rbac_mod.RbacEngine.init(&store);
    defer rbac_engine.deinit();

    var has_errors = false;
    var total_roles: usize = 0;

    // 遍历所有角色，检查环路和深度
    var iter = store.iterator(.roles) catch return error.StoreError;
    defer iter.deinit();
    iter.seekToFirst();
    while (iter.valid()) {
        const key = iter.key() catch break;
        defer allocator.free(key);
        const val = iter.value() catch break;
        defer allocator.free(val);

        total_roles += 1;

        const json_val = json_mod.parse(allocator, val) catch {
            std.debug.print("警告：角色数据解析失败，key='{s}'\n", .{key});
            iter.next();
            continue;
        };
        defer json_val.deinit(allocator);

        var role = rbac_mod.Role.fromJson(allocator, json_val) catch {
            iter.next();
            continue;
        };
        defer role.deinit(allocator);

        // 检查环路
        if (role.parent_ids.len > 0) {
            const has_cycle = rbac_engine.detectCycle(allocator, role.id, role.parent_ids) catch false;
            if (has_cycle) {
                std.debug.print("错误：角色 '{s}' 存在继承环路\n", .{role.id});
                has_errors = true;
            }
        }

        // 检查深度
        const depth = rbac_engine.getInheritanceDepth(allocator, role.id) catch 0;
        if (depth > 8) {
            std.debug.print("错误：角色 '{s}' 继承深度 {} 超过限制 8\n", .{ role.id, depth });
            has_errors = true;
        }

        iter.next();
    }

    std.debug.print("检查完成：共 {d} 个角色\n", .{total_roles});
    if (!has_errors) {
        std.debug.print("未发现环路或深度违规\n", .{});
    }

    if (has_errors) return error.CheckFailed;
}

// ---------------------------------------------------------------------------
// diagnose 子命令
// ---------------------------------------------------------------------------

fn cmdDiagnose(allocator: std.mem.Allocator, io: std.Io) !void {
    var store = try openDefaultStore(allocator, io);
    defer store.close();

    const cf_names = &[_]struct { []const u8, store_mod.CfIndex }{
        .{ "users", .users },
        .{ "roles", .roles },
        .{ "permissions", .permissions },
        .{ "policies", .policies },
        .{ "menu_tree", .menu_tree },
        .{ "sms_codes", .sms_codes },
        .{ "captcha_codes", .captcha_codes },
        .{ "sessions", .sessions },
        .{ "config", .config },
        .{ "audit_log", .audit_log },
    };

    var total_keys: usize = 0;

    std.debug.print("存储统计信息：\n", .{});
    std.debug.print("{s:<20} {s:<10}\n", .{ "列族", "键数量" });
    std.debug.print("{s:<20} {s:<10}\n", .{ "----", "------" });

    for (cf_names) |entry| {
        const name = entry.@"0";
        const cf = entry.@"1";
        var count: usize = 0;

        var iter = store.iterator(cf) catch {
            std.debug.print("{s:<20} (无法访问)\n", .{name});
            continue;
        };
        defer iter.deinit();

        iter.seekToFirst();
        while (iter.valid()) {
            const key = iter.key() catch break;
            defer allocator.free(key);
            count += 1;
            iter.next();
        }

        std.debug.print("{s:<20} {d:<10}\n", .{ name, count });
        total_keys += count;
    }

    std.debug.print("{s:<20} {s:<10}\n", .{ "----", "------" });
    std.debug.print("{s:<20} {d:<10}\n", .{ "总计", total_keys });
}

// ---------------------------------------------------------------------------
// user 子命令
// ---------------------------------------------------------------------------

fn cmdUser(allocator: std.mem.Allocator, io: std.Io, args: []const [:0]const u8) !void {
    if (args.len == 0) {
        std.debug.print("错误：缺少 user 子命令\n", .{});
        printUserUsage();
        return error.MissingArgument;
    }

    const action = args[0];

    if (std.mem.eql(u8, action, "--help") or std.mem.eql(u8, action, "-h")) {
        printUserUsage();
        return;
    }

    var store = try openDefaultStore(allocator, io);
    defer store.close();

    var auth_engine = auth_mod.AuthEngine.init(&store);
    var rbac_engine = rbac_mod.RbacEngine.init(&store);
    defer rbac_engine.deinit();

    if (std.mem.eql(u8, action, "list")) {
        return cmdUserList(allocator, &store);
    } else if (std.mem.eql(u8, action, "create")) {
        return cmdUserCreate(allocator, &auth_engine, args[1..]);
    } else if (std.mem.eql(u8, action, "delete")) {
        return cmdUserDelete(allocator, &store, args[1..]);
    } else if (std.mem.eql(u8, action, "roles")) {
        return cmdUserRoles(allocator, &rbac_engine, args[1..]);
    } else if (std.mem.eql(u8, action, "assign-role")) {
        return cmdUserAssignRole(allocator, &rbac_engine, args[1..]);
    } else if (std.mem.eql(u8, action, "revoke-role")) {
        return cmdUserRevokeRole(allocator, &rbac_engine, args[1..]);
    } else {
        std.debug.print("错误：未知 user 子命令 '{s}'\n", .{action});
        printUserUsage();
        return error.UnknownSubcommand;
    }
}

fn cmdUserList(allocator: std.mem.Allocator, store: *store_mod.Store) !void {
    var iter = store.iterator(.users) catch return error.StoreError;
    defer iter.deinit();

    std.debug.print("{s:<40} {s:<20} {s:<20}\n", .{ "ID", "用户名", "手机号" });
    std.debug.print("{s:<40} {s:<20} {s:<20}\n", .{ "--", "----", "------" });

    iter.seekToFirst();
    while (iter.valid()) {
        const key = iter.key() catch break;
        defer allocator.free(key);
        const val = iter.value() catch break;
        defer allocator.free(val);

        // 跳过索引键（uname: 和 phone: 前缀）
        if (startsWith(key, "uname:") or startsWith(key, "phone:")) {
            iter.next();
            continue;
        }

        var user = auth_mod.User.fromJson(allocator, val) catch {
            iter.next();
            continue;
        };
        defer user.deinit(allocator);

        const username = if (user.username) |u| u else "-";
        const phone = if (user.phone) |p| p else "-";

        std.debug.print("{s:<40} {s:<20} {s:<20}\n", .{ user.id, username, phone });
        iter.next();
    }
}

fn cmdUserCreate(allocator: std.mem.Allocator, auth_engine: *auth_mod.AuthEngine, args: []const [:0]const u8) !void {
    var username: ?[]const u8 = null;
    var password: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--username=")) {
            username = arg["--username=".len..];
        } else if (startsWith(arg, "--password=")) {
            password = arg["--password=".len..];
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const uname = username orelse {
        std.debug.print("错误：缺少 --username 参数\n", .{});
        return error.MissingArgument;
    };
    const pass = password orelse {
        std.debug.print("错误：缺少 --password 参数\n", .{});
        return error.MissingArgument;
    };

    var user = auth_engine.registerByUsername(allocator, uname, pass) catch |err| {
        std.debug.print("错误：创建用户失败：{}\n", .{err});
        return err;
    };
    defer user.deinit(allocator);

    std.debug.print("用户已创建：\n", .{});
    std.debug.print("  ID：       {s}\n", .{user.id});
    std.debug.print("  用户名：   {s}\n", .{user.username orelse "-"});
}

fn cmdUserDelete(allocator: std.mem.Allocator, store: *store_mod.Store, args: []const [:0]const u8) !void {
    var user_id: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--id=")) {
            user_id = arg["--id=".len..];
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const id = user_id orelse {
        std.debug.print("错误：缺少 --id 参数\n", .{});
        return error.MissingArgument;
    };

    // 检查用户是否存在
    const existing = store.get(.users, id) catch return error.StoreError;
    if (existing) |data| {
        allocator.free(data);
    } else {
        std.debug.print("错误：用户 '{s}' 不存在\n", .{id});
        return error.UserNotFound;
    }

    // 读取用户数据以清理索引
    const user_data = store.get(.users, id) catch return error.StoreError;
    if (user_data) |data| {
        var user = auth_mod.User.fromJson(allocator, data) catch {
            allocator.free(data);
            return error.JsonParseError;
        };
        defer user.deinit(allocator);
        allocator.free(data);

        // 删除用户名索引
        if (user.username) |uname| {
            const uname_key = std.fmt.allocPrint(allocator, "uname:{s}", .{uname}) catch return error.OutOfMemory;
            defer allocator.free(uname_key);
            store.delete(.users, uname_key) catch {};
        }

        // 删除手机号索引
        if (user.phone) |phone| {
            const phone_key = std.fmt.allocPrint(allocator, "phone:{s}", .{phone}) catch return error.OutOfMemory;
            defer allocator.free(phone_key);
            store.delete(.users, phone_key) catch {};
        }
    }

    // 删除用户数据
    store.delete(.users, id) catch return error.StoreError;

    // 删除该用户的所有策略绑定
    {
        var iter = store.iterator(.policies) catch return error.StoreError;
        defer iter.deinit();
        iter.seekToFirst();

        var keys_to_delete: std.ArrayList([]u8) = .empty;
        defer {
            for (keys_to_delete.items) |k| allocator.free(k);
            keys_to_delete.deinit(allocator);
        }

        while (iter.valid()) {
            const key = iter.key() catch break;
            defer allocator.free(key);

            if (startsWith(key, "ur:")) {
                // 检查是否是该用户的绑定：ur:{user_id}:{role_id}
                const after_prefix = key[3..];
                const colon_idx = std.mem.indexOf(u8, after_prefix, ":") orelse {
                    iter.next();
                    continue;
                };
                const uid_in_key = after_prefix[0..colon_idx];
                if (std.mem.eql(u8, uid_in_key, id)) {
                    const key_copy = allocator.dupe(u8, key) catch break;
                    keys_to_delete.append(allocator, key_copy) catch {
                        allocator.free(key_copy);
                        break;
                    };
                }
            }

            iter.next();
        }

        for (keys_to_delete.items) |k| {
            store.delete(.policies, k) catch {};
        }
    }

    std.debug.print("用户 '{s}' 已删除\n", .{id});
}

fn cmdUserRoles(allocator: std.mem.Allocator, rbac_engine: *rbac_mod.RbacEngine, args: []const [:0]const u8) !void {
    var user_id: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--id=")) {
            user_id = arg["--id=".len..];
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const id = user_id orelse {
        std.debug.print("错误：缺少 --id 参数\n", .{});
        return error.MissingArgument;
    };

    var roles = rbac_engine.getUserRoles(allocator, id) catch |err| {
        std.debug.print("错误：获取用户角色失败：{}\n", .{err});
        return err;
    };
    defer {
        for (roles.items) |*r| r.deinit(allocator);
        roles.deinit(allocator);
    }

    if (roles.items.len == 0) {
        std.debug.print("用户 '{s}' 无角色\n", .{id});
        return;
    }

    std.debug.print("用户 '{s}' 的角色：\n", .{id});
    std.debug.print("{s:<20} {s:<20} {s:<40}\n", .{ "角色ID", "角色名", "描述" });
    std.debug.print("{s:<20} {s:<20} {s:<40}\n", .{ "------", "------", "--" });

    for (roles.items) |role| {
        std.debug.print("{s:<20} {s:<20} {s:<40}\n", .{ role.id, role.name, role.description });
    }
}

fn cmdUserAssignRole(allocator: std.mem.Allocator, rbac_engine: *rbac_mod.RbacEngine, args: []const [:0]const u8) !void {
    var user_id: ?[]const u8 = null;
    var role_id: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--id=")) {
            user_id = arg["--id=".len..];
        } else if (startsWith(arg, "--role=")) {
            role_id = arg["--role=".len..];
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const uid = user_id orelse {
        std.debug.print("错误：缺少 --id 参数\n", .{});
        return error.MissingArgument;
    };
    const rid = role_id orelse {
        std.debug.print("错误：缺少 --role 参数\n", .{});
        return error.MissingArgument;
    };

    rbac_engine.assignRole(allocator, uid, rid) catch |err| {
        std.debug.print("错误：分配角色失败：{}\n", .{err});
        return err;
    };

    std.debug.print("已将角色 '{s}' 分配给用户 '{s}'\n", .{ rid, uid });
}

fn cmdUserRevokeRole(allocator: std.mem.Allocator, rbac_engine: *rbac_mod.RbacEngine, args: []const [:0]const u8) !void {
    var user_id: ?[]const u8 = null;
    var role_id: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (startsWith(arg, "--id=")) {
            user_id = arg["--id=".len..];
        } else if (startsWith(arg, "--role=")) {
            role_id = arg["--role=".len..];
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            return error.InvalidArgument;
        }
    }

    const uid = user_id orelse {
        std.debug.print("错误：缺少 --id 参数\n", .{});
        return error.MissingArgument;
    };
    const rid = role_id orelse {
        std.debug.print("错误：缺少 --role 参数\n", .{});
        return error.MissingArgument;
    };

    rbac_engine.revokeRole(allocator, uid, rid) catch |err| {
        std.debug.print("错误：撤销角色失败：{}\n", .{err});
        return err;
    };

    std.debug.print("已撤销用户 '{s}' 的角色 '{s}'\n", .{ uid, rid });
}

// ---------------------------------------------------------------------------
// 辅助函数
// ---------------------------------------------------------------------------

fn openDefaultStore(allocator: std.mem.Allocator, io: std.Io) !store_mod.Store {
    const db_path = DEFAULT_DB_PATH;
    // 确保目录存在
    std.Io.Dir.createDirAbsolute(io, db_path, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => {
            std.debug.print("错误：无法创建数据目录 '{s}'：{}\n", .{ db_path, err });
            return err;
        },
    };
    const db_path_z = allocator.dupeZ(u8, db_path) catch return error.OutOfMemory;
    defer allocator.free(db_path_z);
    return store_mod.Store.open(allocator, db_path_z);
}

fn readFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    const file = try std.Io.Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);

    const stat = try file.stat(io);
    if (stat.size > 100 * 1024 * 1024) {
        std.debug.print("错误：文件过大（超过 100MB）\n", .{});
        return error.FileTooLarge;
    }

    const contents = try allocator.alloc(u8, stat.size);
    const bytes_read = try file.readPositionalAll(io, contents, 0);
    if (bytes_read != stat.size) {
        allocator.free(contents);
        return error.ShortRead;
    }
    return contents;
}

fn writeFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8, data: []const u8) !void {
    _ = allocator;
    const file = try std.Io.Dir.createFileAbsolute(io, path, .{});
    defer file.close(io);
    try file.writePositionalAll(io, data, 0);
}

fn startsWith(slice: []const u8, prefix: []const u8) bool {
    if (slice.len < prefix.len) return false;
    return std.mem.eql(u8, slice[0..prefix.len], prefix);
}

fn splitSegments(input: []const u8) std.ArrayList([]const u8) {
    // 在栈上使用固定 allocator 不太方便，这里用简单方式
    // 注意：调用方负责释放
    var result: std.ArrayList([]const u8) = .empty;
    var start: usize = 0;
    for (input, 0..) |ch, i| {
        if (ch == ':') {
            const segment = input[start..i];
            if (segment.len > 0) {
                result.append(std.heap.page_allocator, std.heap.page_allocator.dupe(u8, segment) catch unreachable) catch unreachable;
            }
            start = i + 1;
        }
    }
    if (start < input.len) {
        const segment = input[start..];
        result.append(std.heap.page_allocator, std.heap.page_allocator.dupe(u8, segment) catch unreachable) catch unreachable;
    }
    return result;
}

fn getItemString(item: json_mod.JsonValue, key: []const u8) ?[]const u8 {
    const val = item.getObjectKey(key) orelse return null;
    return val.asString();
}

fn printUsage() void {
    std.debug.print(
        \\RBAC 权限管理服务 — 命令行工具
        \\
        \\用法：perm_menu_cli <子命令> [选项]
        \\
        \\子命令：
        \\  import    --type=policy|menu --file=PATH   从 JSON 文件导入数据
        \\  export    --type=policy|menu --file=PATH   导出数据到 JSON 文件
        \\  check     --type=roles                       检查角色继承环路与深度
        \\  diagnose                                     显示存储统计信息
        \\  user      list                               列出所有用户
        \\  user      create --username=NAME --password=PASS  创建用户
        \\  user      delete --id=ID                     删除用户
        \\  user      roles --id=ID                      列出用户角色
        \\  user      assign-role --id=ID --role=ROLE_ID 分配角色
        \\  user      revoke-role --id=ID --role=ROLE_ID 撤销角色
        \\
        \\选项：
        \\  --help, -h    显示帮助信息
        \\
    , .{});
}

fn printUserUsage() void {
    std.debug.print(
        \\用法：perm_menu_cli user <子命令> [选项]
        \\
        \\子命令：
        \\  list                                           列出所有用户
        \\  create --username=NAME --password=PASS          创建用户
        \\  delete --id=ID                                 删除用户
        \\  roles --id=ID                                  列出用户角色
        \\  assign-role --id=ID --role=ROLE_ID             分配角色
        \\  revoke-role --id=ID --role=ROLE_ID             撤销角色
        \\
    , .{});
}

const DEFAULT_DB_PATH: []const u8 = "./data";
