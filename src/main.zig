//! RBAC 权限管理服务 — 服务器入口点
//!
//! 启动 HTTP 服务器，初始化所有引擎（RBAC、认证、验证码、短信、菜单、消息总线），
//! 注册信号处理器实现优雅关闭。
//!
//! 用法：
//!   perm_menu_server [--host HOST] [--port PORT] [--db-path PATH] [--web-dir DIR] [--help]
//!
//! 默认值：
//!   --host     0.0.0.0
//!   --port     8080
//!   --db-path  ./data
//!   --web-dir  src/web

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
const server_mod = @import("server");

const log = std.log.scoped(.main);

// ---------------------------------------------------------------------------
// 默认配置
// ---------------------------------------------------------------------------

const DEFAULT_HOST: []const u8 = "0.0.0.0";
const DEFAULT_PORT: u16 = 8080;
const DEFAULT_DB_PATH: []const u8 = "./data";
const DEFAULT_WEB_DIR: []const u8 = "src/web";

// ---------------------------------------------------------------------------
// 全局关闭信号
// ---------------------------------------------------------------------------

var shutdown_requested = std.atomic.Value(bool).init(false);

fn sigintHandler(sig: std.posix.SIG) callconv(.c) void {
    _ = sig;
    shutdown_requested.store(true, .release);
    log.info("收到 SIGINT 信号，正在关闭...", .{});
}

fn sigtermHandler(sig: std.posix.SIG) callconv(.c) void {
    _ = sig;
    shutdown_requested.store(true, .release);
    log.info("收到 SIGTERM 信号，正在关闭...", .{});
}

// ---------------------------------------------------------------------------
// 命令行参数解析
// ---------------------------------------------------------------------------

const ServerConfig = struct {
    host: []const u8,
    port: u16,
    db_path: []const u8,
    web_dir: []const u8,
};

fn parseArgs(allocator: std.mem.Allocator, args: []const [:0]const u8) !ServerConfig {
    var config = ServerConfig{
        .host = DEFAULT_HOST,
        .port = DEFAULT_PORT,
        .db_path = DEFAULT_DB_PATH,
        .web_dir = DEFAULT_WEB_DIR,
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];

        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            printUsage();
            std.process.exit(0);
        } else if (std.mem.eql(u8, arg, "--host")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("错误：--host 需要参数\n", .{});
                std.process.exit(1);
            }
            config.host = args[i];
        } else if (std.mem.eql(u8, arg, "--port")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("错误：--port 需要参数\n", .{});
                std.process.exit(1);
            }
            config.port = std.fmt.parseInt(u16, args[i], 10) catch {
                std.debug.print("错误：无效端口号 '{s}'\n", .{args[i]});
                std.process.exit(1);
            };
        } else if (std.mem.eql(u8, arg, "--db-path")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("错误：--db-path 需要参数\n", .{});
                std.process.exit(1);
            }
            config.db_path = args[i];
        } else if (std.mem.eql(u8, arg, "--web-dir")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("错误：--web-dir 需要参数\n", .{});
                std.process.exit(1);
            }
            config.web_dir = args[i];
        } else {
            std.debug.print("错误：未知参数 '{s}'\n", .{arg});
            printUsage();
            std.process.exit(1);
        }
    }

    _ = allocator;
    return config;
}

fn printUsage() void {
    std.debug.print(
        \\RBAC 权限管理服务
        \\
        \\用法：perm_menu_server [选项]
        \\
        \\选项：
        \\  --host HOST       监听地址（默认：0.0.0.0）
        \\  --port PORT       监听端口（默认：8080）
        \\  --db-path PATH    RocksDB 数据目录（默认：./data）
        \\  --web-dir DIR     静态文件目录（默认：src/web）
        \\  --help, -h        显示帮助信息
        \\
    , .{});
}

// ---------------------------------------------------------------------------
// 主函数
// ---------------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;

    // 解析命令行参数
    const args = std.process.Args.toSlice(init.minimal.args, init.arena.allocator()) catch |err| {
        std.debug.print("参数分配失败：{}\n", .{err});
        std.process.exit(1);
    };

    const config = parseArgs(allocator, args[1..]) catch |err| {
        std.debug.print("参数解析失败：{}\n", .{err});
        std.process.exit(1);
    };

    log.info("启动 RBAC 权限管理服务", .{});
    log.info("  监听地址：{s}:{d}", .{ config.host, config.port });
    log.info("  数据目录：{s}", .{config.db_path});
    log.info("  静态文件：{s}", .{config.web_dir});

    // 确保 db-path 目录存在（若相对路径则转为绝对路径）
    const abs_db_path = if (std.fs.path.isAbsolute(config.db_path))
        config.db_path
    else blk: {
        const cwd = std.process.currentPathAlloc(init.io, allocator) catch |err| {
            log.err("获取当前目录失败：{}", .{err});
            std.process.exit(1);
        };
        defer allocator.free(cwd);
        const joined = std.fs.path.join(allocator, &[_][]const u8{ cwd, config.db_path }) catch |err| {
            log.err("路径拼接失败：{}", .{err});
            std.process.exit(1);
        };
        break :blk joined;
    };
    defer if (!std.fs.path.isAbsolute(config.db_path)) allocator.free(abs_db_path);

    std.Io.Dir.createDirAbsolute(init.io, abs_db_path, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => {
            log.err("无法创建数据目录 '{s}'：{}", .{ abs_db_path, err });
            std.process.exit(1);
        },
    };

    // 打开 RocksDB
    const db_path_z = allocator.dupeZ(u8, config.db_path) catch {
        log.err("内存分配失败", .{});
        std.process.exit(1);
    };
    defer allocator.free(db_path_z);

    var store = store_mod.Store.open(allocator, db_path_z) catch |err| {
        log.err("无法打开数据库 '{s}'：{}", .{ config.db_path, err });
        std.process.exit(1);
    };
    defer store.close();

    log.info("数据库已打开：{s}", .{config.db_path});

    // 初始化各引擎
    var rbac_engine = rbac_mod.RbacEngine.init(&store);
    defer rbac_engine.deinit();

    var auth_engine = auth_mod.AuthEngine.init(&store);

    var captcha_engine = captcha_mod.CaptchaEngine.init(&store);
    defer captcha_engine.deinit();

    // SMS 引擎使用 Mock 网关（生产环境应替换为真实网关）
    var sms_mock = sms_mod.MockSmsGateway.init(allocator);
    defer sms_mock.deinit();
    var sms_engine = sms_mod.SmsEngine.init(&store, sms_mock.gateway());

    var menu_engine = menu_mod.MenuEngine.init(&store, &rbac_engine);

    // 初始化消息总线
    const pub_url = "inproc://perm_menu_pub";
    const sub_url = "inproc://perm_menu_sub";

    var bus: bus_mod.Bus = bus_mod.Bus.init(allocator, pub_url, sub_url) catch |err| blk: {
        log.warn("消息总线初始化失败（{}），使用 disconnected 模式继续运行", .{err});
        break :blk bus_mod.Bus.initDisconnected(allocator) catch |e2| {
            log.err("无法创建 disconnected bus：{}", .{e2});
            std.process.exit(1);
        };
    };
    defer bus.deinit();

    log.info("所有引擎初始化完成", .{});

    // 初始化 HTTP 服务器
    var http_server = server_mod.HttpServer.init(allocator, .{
        .host = config.host,
        .port = config.port,
        .web_dir = config.web_dir,
    }, &store, &rbac_engine, &auth_engine, &captcha_engine, &sms_engine, &menu_engine, &bus) catch |err| {
        log.err("无法初始化 HTTP 服务器：{}", .{err});
        std.process.exit(1);
    };
    defer http_server.deinit();

    // 注册信号处理器
    const sigint_action = std.posix.Sigaction{
        .handler = .{ .handler = sigintHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &sigint_action, null);

    const sigterm_action = std.posix.Sigaction{
        .handler = .{ .handler = sigtermHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.TERM, &sigterm_action, null);

    log.info("服务器启动于 {s}:{d}", .{ config.host, config.port });

    // 启动服务器事件循环
    http_server.start() catch |err| {
        log.err("服务器启动失败：{}", .{err});
        std.process.exit(1);
    };

    // 等待关闭信号
    while (!shutdown_requested.load(.acquire)) {
        {
            const req = std.mem.asBytes(&std.posix.timespec{ .sec = 0, .nsec = 100 * 1000 * 1000 });
            _ = std.c.nanosleep(@ptrCast(req), null);
        }
    }

    // 优雅关闭
    log.info("正在关闭服务器...", .{});
    http_server.stop();
    log.info("服务器已停止", .{});

    log.info("RBAC 权限管理服务已关闭", .{});
}
