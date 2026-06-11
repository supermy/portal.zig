const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // --- 模块定义 ---
    const mod_store = b.addModule("store", .{
        .root_source_file = b.path("src/store.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod_store.addIncludePath(.{ .cwd_relative = "/usr/local/Cellar/rocksdb/10.10.1/include" });
    const mod_json = b.addModule("json", .{
        .root_source_file = b.path("src/json.zig"),
        .target = target,
        .optimize = optimize,
    });
    const mod_url = b.addModule("url", .{
        .root_source_file = b.path("src/url.zig"),
        .target = target,
        .optimize = optimize,
    });
    const mod_rbac = b.addModule("rbac", .{
        .root_source_file = b.path("src/rbac.zig"),
        .target = target,
        .optimize = optimize,
    });
    const mod_auth = b.addModule("auth", .{
        .root_source_file = b.path("src/auth.zig"),
        .target = target,
        .optimize = optimize,
    });
    const mod_captcha = b.addModule("captcha", .{
        .root_source_file = b.path("src/captcha.zig"),
        .target = target,
        .optimize = optimize,
    });
    const mod_sms = b.addModule("sms", .{
        .root_source_file = b.path("src/sms.zig"),
        .target = target,
        .optimize = optimize,
    });
    const mod_menu = b.addModule("menu", .{
        .root_source_file = b.path("src/menu.zig"),
        .target = target,
        .optimize = optimize,
    });
    const mod_bus = b.addModule("bus", .{
        .root_source_file = b.path("src/bus.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod_bus.addIncludePath(.{ .cwd_relative = "/usr/local/Cellar/nng/1.11/include" });
    const mod_server = b.addModule("server", .{
        .root_source_file = b.path("src/server.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod_server.addIncludePath(.{ .cwd_relative = "/usr/local/Cellar/libevent/2.1.12_1/include" });

    // --- 模块间依赖 ---
    // rbac 依赖 store, json, url
    mod_rbac.addImport("store", mod_store);
    mod_rbac.addImport("json_mod", mod_json);
    mod_rbac.addImport("url_mod", mod_url);

    // auth 依赖 store, json
    mod_auth.addImport("store", mod_store);
    mod_auth.addImport("json_mod", mod_json);

    // captcha 依赖 store
    mod_captcha.addImport("store", mod_store);

    // sms 依赖 store, json
    mod_sms.addImport("store", mod_store);
    mod_sms.addImport("json_mod", mod_json);

    // menu 依赖 store, json, rbac
    mod_menu.addImport("store", mod_store);
    mod_menu.addImport("json_mod", mod_json);
    mod_menu.addImport("rbac", mod_rbac);

    // bus 依赖 json
    mod_bus.addImport("json_mod", mod_json);

    // server 依赖所有模块
    mod_server.addImport("store", mod_store);
    mod_server.addImport("json_mod", mod_json);
    mod_server.addImport("url_mod", mod_url);
    mod_server.addImport("rbac", mod_rbac);
    mod_server.addImport("auth", mod_auth);
    mod_server.addImport("captcha", mod_captcha);
    mod_server.addImport("sms", mod_sms);
    mod_server.addImport("menu", mod_menu);
    mod_server.addImport("bus", mod_bus);

    // --- 主可执行文件：服务器 ---
    const server_root_mod = std.Build.Module.create(b, .{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    server_root_mod.addImport("store", mod_store);
    server_root_mod.addImport("json_mod", mod_json);
    server_root_mod.addImport("url_mod", mod_url);
    server_root_mod.addImport("rbac", mod_rbac);
    server_root_mod.addImport("auth", mod_auth);
    server_root_mod.addImport("captcha", mod_captcha);
    server_root_mod.addImport("sms", mod_sms);
    server_root_mod.addImport("menu", mod_menu);
    server_root_mod.addImport("bus", mod_bus);
    server_root_mod.addImport("server", mod_server);
    server_root_mod.addLibraryPath(.{ .cwd_relative = "/usr/local/Cellar/nng/1.11/lib" });
    server_root_mod.linkSystemLibrary("rocksdb", .{});
    server_root_mod.linkSystemLibrary("event", .{});
    server_root_mod.linkSystemLibrary("nng", .{});

    const server_exe = b.addExecutable(.{
        .name = "perm_menu_server",
        .root_module = server_root_mod,
    });
    b.installArtifact(server_exe);

    // --- CLI 可执行文件 ---
    const cli_root_mod = std.Build.Module.create(b, .{
        .root_source_file = b.path("src/cli.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    cli_root_mod.addImport("store", mod_store);
    cli_root_mod.addImport("json_mod", mod_json);
    cli_root_mod.addImport("url_mod", mod_url);
    cli_root_mod.addImport("rbac", mod_rbac);
    cli_root_mod.addImport("auth", mod_auth);
    cli_root_mod.addImport("menu", mod_menu);
    cli_root_mod.addImport("bus", mod_bus);
    cli_root_mod.addLibraryPath(.{ .cwd_relative = "/usr/local/Cellar/nng/1.11/lib" });
    cli_root_mod.linkSystemLibrary("rocksdb", .{});
    cli_root_mod.linkSystemLibrary("event", .{});
    cli_root_mod.linkSystemLibrary("nng", .{});

    const cli_exe = b.addExecutable(.{
        .name = "perm_menu_cli",
        .root_module = cli_root_mod,
    });
    b.installArtifact(cli_exe);

    // --- 单元测试 ---
    const test_step = b.step("test", "Run all tests");

    const test_sources = &[_][]const u8{
        "src/store.zig",
        "src/json.zig",
        "src/url.zig",
        "src/rbac.zig",
        "src/auth.zig",
        "src/captcha.zig",
        "src/sms.zig",
        "src/menu.zig",
        "src/bus.zig",
        "src/server.zig",
    };

    for (test_sources) |src| {
        const test_root_mod = std.Build.Module.create(b, .{
            .root_source_file = b.path(src),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        test_root_mod.addImport("store", mod_store);
        test_root_mod.addImport("json_mod", mod_json);
        test_root_mod.addImport("url_mod", mod_url);
        test_root_mod.addImport("rbac", mod_rbac);
        test_root_mod.addImport("auth", mod_auth);
        test_root_mod.addImport("captcha", mod_captcha);
        test_root_mod.addImport("sms", mod_sms);
        test_root_mod.addImport("menu", mod_menu);
        test_root_mod.addImport("bus", mod_bus);
        test_root_mod.addImport("server", mod_server);
        test_root_mod.addLibraryPath(.{ .cwd_relative = "/usr/local/Cellar/nng/1.11/lib" });
        test_root_mod.linkSystemLibrary("rocksdb", .{});
        test_root_mod.linkSystemLibrary("event", .{});
        test_root_mod.linkSystemLibrary("nng", .{});

        const t = b.addTest(.{
            .root_module = test_root_mod,
        });
        test_step.dependOn(&b.addRunArtifact(t).step);
    }

    // --- 集成测试 ---
    const integration_root_mod = std.Build.Module.create(b, .{
        .root_source_file = b.path("tests/integration.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    integration_root_mod.addImport("store", mod_store);
    integration_root_mod.addImport("json_mod", mod_json);
    integration_root_mod.addImport("url_mod", mod_url);
    integration_root_mod.addImport("rbac", mod_rbac);
    integration_root_mod.addImport("auth", mod_auth);
    integration_root_mod.addImport("captcha", mod_captcha);
    integration_root_mod.addImport("sms", mod_sms);
    integration_root_mod.addImport("menu", mod_menu);
    integration_root_mod.addImport("bus", mod_bus);
    integration_root_mod.addImport("server", mod_server);
    integration_root_mod.addIncludePath(.{ .cwd_relative = "/usr/local/Cellar/rocksdb/10.10.1/include" });
    integration_root_mod.addLibraryPath(.{ .cwd_relative = "/usr/local/Cellar/nng/1.11/lib" });
    integration_root_mod.linkSystemLibrary("rocksdb", .{});
    integration_root_mod.linkSystemLibrary("event", .{});
    integration_root_mod.linkSystemLibrary("nng", .{});

    const integration_test = b.addTest(.{
        .root_module = integration_root_mod,
    });

    const integration_step = b.step("test-integration", "Run integration tests");
    integration_step.dependOn(&b.addRunArtifact(integration_test).step);
}
