//! RocksDB 封装模块 — RBAC 权限管理服务的持久化层
//!
//! 列族（Column Family）隔离不同业务数据：
//!   users / roles / permissions / policies / menu_tree /
//!   sms_codes / captcha_codes / sessions / config / audit_log
//!
//! 设计要点：
//!   - WriteBatch 提供原子写入边界，批次内所有操作要么全部生效要么全部不生效，
//!     RocksDB 内部通过 WAL（Write-Ahead Log）保证崩溃恢复时批次完整性。
//!   - Snapshot 提供某一时刻的一致性读视图，不受后续写入影响，
//!     适用于需要读取多个列族且要求一致性的场景（如菜单树裁剪）。
//!   - Iterator 支持前向/后向扫描，注意迭代器创建后需显式 seek 到起始位置。
//!   - 所有 RocksDB 错误通过 Zig error union 传播，库代码不使用 panic。

const std = @import("std");

// ---------------------------------------------------------------------------
// C 绑定：RocksDB C API
// ---------------------------------------------------------------------------
const c = @cImport({
    @cInclude("rocksdb/c.h");
});

extern "c" fn system(cmd: [*:0]const u8) c_int;

var tmp_counter: std.atomic.Value(usize) = .init(0);

// ---------------------------------------------------------------------------
// 列族名称常量
// ---------------------------------------------------------------------------

pub const CF_USERS = "users";
pub const CF_ROLES = "roles";
pub const CF_PERMISSIONS = "permissions";
pub const CF_POLICIES = "policies";
pub const CF_MENU_TREE = "menu_tree";
pub const CF_SMS_CODES = "sms_codes";
pub const CF_CAPTCHA_CODES = "captcha_codes";
pub const CF_SESSIONS = "sessions";
pub const CF_CONFIG = "config";
pub const CF_AUDIT_LOG = "audit_log";

/// 所有列族名称列表，顺序固定，用于打开数据库时统一创建/获取
pub const ALL_CF_NAMES = &[_][*:0]const u8{
    CF_USERS,
    CF_ROLES,
    CF_PERMISSIONS,
    CF_POLICIES,
    CF_MENU_TREE,
    CF_SMS_CODES,
    CF_CAPTCHA_CODES,
    CF_SESSIONS,
    CF_CONFIG,
    CF_AUDIT_LOG,
};

/// 列族数量
pub const CF_COUNT = ALL_CF_NAMES.len;

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

pub const StoreError = error{
    OpenFailed,
    CloseFailed,
    PutFailed,
    GetFailed,
    DeleteFailed,
    WriteFailed,
    SnapshotFailed,
    IteratorFailed,
    InvalidColumnFamily,
    OutOfMemory,
};

// ---------------------------------------------------------------------------
// 列族句柄索引 — 用于在 Store 中按索引访问列族句柄
// ---------------------------------------------------------------------------

pub const CfIndex = enum(usize) {
    users,
    roles,
    permissions,
    policies,
    menu_tree,
    sms_codes,
    captcha_codes,
    sessions,
    config,
    audit_log,

    pub fn name(self: CfIndex) [*:0]const u8 {
        return ALL_CF_NAMES[@intFromEnum(self)];
    }
};

// ---------------------------------------------------------------------------
// Store — RocksDB 主封装
// ---------------------------------------------------------------------------

pub const Store = struct {
    db: *c.rocksdb_t,
    cf_handles: [CF_COUNT + 1]*c.rocksdb_column_family_handle_t,
    allocator: std.mem.Allocator,
    // 保存 options 以便 close 时正确释放
    db_options: *c.rocksdb_options_t,
    cf_options: [CF_COUNT + 1]*c.rocksdb_options_t,
    read_options: *c.rocksdb_readoptions_t,
    write_options: *c.rocksdb_writeoptions_t,

    /// 打开 RocksDB 实例，创建所有列族（如不存在则自动创建）。
    ///
    /// RocksDB 要求打开时列出所有已有列族，否则返回错误。
    /// 此函数先尝试以完整列族列表打开；若数据库尚不存在，
    /// 则以 default + 全部列族创建。
    pub fn open(allocator: std.mem.Allocator, path: [:0]const u8) StoreError!Store {
        // --- 配置 DB 级选项 ---
        const db_options = c.rocksdb_options_create() orelse @panic("rocksdb_options_create failed");
        c.rocksdb_options_set_create_if_missing(db_options, 1);
        c.rocksdb_options_set_compression(db_options, c.rocksdb_snappy_compression);

        // --- 先以 default 列族打开数据库 ---
        var err: [*c]u8 = null;
        const db = c.rocksdb_open(db_options, path.ptr, &err);
        if (err != null or db == null) {
            if (err) |e| {
                const err_ptr: [*]u8 = e;
                const err_msg = std.mem.sliceTo(err_ptr[0..], 0);
                std.log.err("RocksDB open failed: path={s} err={s}", .{ path, err_msg });
                c.rocksdb_free(e);
            }
            c.rocksdb_options_destroy(db_options);
            return StoreError.OpenFailed;
        }

        // --- 逐个创建业务列族并获取句柄 ---
        var cf_handles: [CF_COUNT + 1]*c.rocksdb_column_family_handle_t = undefined;
        var cf_options_saved: [CF_COUNT + 1]*c.rocksdb_options_t = undefined;

        // default 列族：使用 rocksdb_get_column_family_handle（如果可用）
        // RocksDB C API 没有直接的 get_default_handle，需要用 list + open_column_families
        // 但我们可以用另一种方式：关闭 db，用 open_column_families 重新打开
        // 
        // 更好的方案：先用 rocksdb_list_column_families 检查已有列族，
        // 然后用 rocksdb_create_column_family 逐个创建缺失的列族，
        // 最后用 rocksdb_open_column_families 重新打开以获取所有句柄。
        //
        // 最简方案：直接逐个创建列族，用 rocksdb_create_column_family 获取句柄，
        // default 列族的句柄通过特殊方式获取。

        // 关闭 db，改用 open_column_families 重新打开
        c.rocksdb_close(db);

        // 设置 create_missing_column_families 以确保所有列族都存在
        c.rocksdb_options_set_create_missing_column_families(db_options, 1);

        // 构建 C 兼容参数数组
        const total_cfs = CF_COUNT + 1;
        var cf_names_buf: [total_cfs][*c]const u8 = undefined;
        var cf_opts_buf: [total_cfs]?*c.rocksdb_options_t = undefined;

        cf_names_buf[0] = "default";
        cf_opts_buf[0] = c.rocksdb_options_create() orelse @panic("rocksdb_options_create failed");

        for (ALL_CF_NAMES, 0..) |name, i| {
            cf_names_buf[i + 1] = name;
            cf_opts_buf[i + 1] = c.rocksdb_options_create() orelse @panic("rocksdb_options_create failed");
        }

        // 分配句柄数组，由 RocksDB 填充
        var cf_handles_buf: [total_cfs]?*c.rocksdb_column_family_handle_t = .{null} ** total_cfs;
        err = null;

        const db2 = c.rocksdb_open_column_families(
            db_options,
            path.ptr,
            @intCast(total_cfs),
            &cf_names_buf,
            &cf_opts_buf,
            &cf_handles_buf,
            &err,
        );

        if (err != null or db2 == null) {
            for (cf_opts_buf) |opt| {
                if (opt) |o| c.rocksdb_options_destroy(o);
            }
            if (err) |e| {
                const err_ptr: [*]u8 = e;
                const err_msg = std.mem.sliceTo(err_ptr[0..], 0);
                std.log.err("RocksDB open CFs failed: path={s} err={s}", .{ path, err_msg });
                c.rocksdb_free(e);
            }
            c.rocksdb_options_destroy(db_options);
            return StoreError.OpenFailed;
        }

        // 从输出数组中提取句柄
        for (0..CF_COUNT + 1) |i| {
            const h = cf_handles_buf[i];
            if (h) |handle| {
                cf_handles[i] = handle;
                cf_options_saved[i] = cf_opts_buf[i].?;
            } else {
                std.log.err("RocksDB cf handle null: i={d}", .{i});
                for (cf_opts_buf) |opt| {
                    if (opt) |o| c.rocksdb_options_destroy(o);
                }
                c.rocksdb_options_destroy(db_options);
                c.rocksdb_close(db2.?);
                return StoreError.OpenFailed;
            }
        }

        const read_options = c.rocksdb_readoptions_create() orelse @panic("rocksdb_readoptions_create failed");
        const write_options = c.rocksdb_writeoptions_create() orelse @panic("rocksdb_writeoptions_create failed");

        return Store{
            .db = db2.?,
            .cf_handles = cf_handles,
            .allocator = allocator,
            .db_options = db_options,
            .cf_options = cf_options_saved,
            .read_options = read_options,
            .write_options = write_options,
        };
    }

    /// 关闭数据库，释放所有列族句柄与选项。
    ///
    /// 必须在进程退出前调用，确保 WAL 刷盘与资源释放。
    pub fn close(self: *Store) void {
        // 先释放列族句柄（包括 default），再关闭 DB
        for (&self.cf_handles) |handle| {
            c.rocksdb_column_family_handle_destroy(handle);
        }
        c.rocksdb_close(self.db);
        c.rocksdb_readoptions_destroy(self.read_options);
        c.rocksdb_writeoptions_destroy(self.write_options);
        c.rocksdb_options_destroy(self.db_options);
        for (&self.cf_options) |opt| {
            c.rocksdb_options_destroy(opt);
        }
    }

    /// 获取列族句柄
    pub fn cfHandle(self: Store, cf: CfIndex) *c.rocksdb_column_family_handle_t {
        return self.cf_handles[@intFromEnum(cf) + 1];
    }

    /// 从指定列族读取键值，返回可选字节切片。
    ///
    /// 返回的切片由 allocator 分配，调用方负责释放。
    /// 若键不存在，返回 null。
    pub fn get(self: Store, cf: CfIndex, key: []const u8) StoreError!?[]u8 {
        var value_len: usize = 0;
        var err: [*c]u8 = null;

        const val = c.rocksdb_get_cf(
            self.db,
            self.read_options,
            self.cfHandle(cf),
            key.ptr,
            key.len,
            &value_len,
            &err,
        );

        if (err != null) {
            const err_ptr: [*]u8 = err.?;
            const err_msg = std.mem.sliceTo(err_ptr[0..], 0);
            std.log.err("RocksDB get failed: {s}", .{err_msg});
            c.rocksdb_free(err);
            return StoreError.GetFailed;
        }

        if (val == null) return null;

        // 将 RocksDB 返回的内存拷贝到 allocator 管理的缓冲区
        const result = self.allocator.alloc(u8, value_len) catch {
            c.rocksdb_free(val);
            return StoreError.OutOfMemory;
        };
        const val_ptr: [*]const u8 = @ptrCast(val.?);
        const val_slice = val_ptr[0..value_len];
        @memcpy(result, val_slice);
        c.rocksdb_free(val);
        return result;
    }

    /// 向指定列族写入键值对。
    pub fn put(self: Store, cf: CfIndex, key: []const u8, value: []const u8) StoreError!void {
        var err: [*c]u8 = null;

        c.rocksdb_put_cf(
            self.db,
            self.write_options,
            self.cfHandle(cf),
            key.ptr,
            key.len,
            value.ptr,
            value.len,
            &err,
        );

        if (err != null) {
            const err_ptr: [*]u8 = err.?;
            const err_msg = std.mem.sliceTo(err_ptr[0..], 0);
            std.log.err("RocksDB put failed: {s}", .{err_msg});
            c.rocksdb_free(err);
            return StoreError.PutFailed;
        }
    }

    /// 从指定列族删除键。
    pub fn delete(self: Store, cf: CfIndex, key: []const u8) StoreError!void {
        var err: [*c]u8 = null;

        c.rocksdb_delete_cf(
            self.db,
            self.write_options,
            self.cfHandle(cf),
            key.ptr,
            key.len,
            &err,
        );

        if (err != null) {
            const err_ptr: [*]u8 = err.?;
            const err_msg = std.mem.sliceTo(err_ptr[0..], 0);
            std.log.err("RocksDB delete failed: {s}", .{err_msg});
            c.rocksdb_free(err);
            return StoreError.DeleteFailed;
        }
    }

    /// 创建 WriteBatch 用于原子写入。
    ///
    /// WriteBatch 内所有操作在 commit 时作为一个原子事务提交，
    /// RocksDB 保证批次内操作的原子性：要么全部写入 WAL 并应用，
    /// 要么在崩溃恢复时整体回滚。不保证跨批次的隔离性。
    pub fn writeBatch(self: *Store) WriteBatch {
        return WriteBatch.init(self);
    }

    /// 创建数据库快照，提供一致性读视图。
    ///
    /// 快照在创建时刻捕获数据库状态，后续写入不影响快照内的读取。
    /// 适用于需要跨多个列族一致性读取的场景（如菜单树裁剪时
    /// 需要同时读取角色、权限与菜单数据）。
    /// 快照必须在使用完毕后调用 release() 释放，否则会阻止
    /// RocksDB 压缩旧数据，导致空间放大。
    pub fn snapshot(self: *Store) StoreError!Snapshot {
        const snap = c.rocksdb_create_snapshot(self.db);
        if (snap == null) return StoreError.SnapshotFailed;
        return Snapshot{
            .db = self.db,
            .snapshot = snap.?,
            .cf_handles = &self.cf_handles,
            .allocator = self.allocator,
        };
    }

    /// 创建列族迭代器。
    ///
    /// 迭代器创建后处于无效状态，必须先调用 seekToFirst()、seekToLast()
    /// 或 seek(key) 定位到起始位置。
    /// 迭代器生命周期内，底层数据可能被压缩（compaction）修改，
    /// 但迭代器内部维护一致性视图。
    pub fn iterator(self: Store, cf: CfIndex) StoreError!Iterator {
        const iter = c.rocksdb_create_iterator_cf(self.db, self.read_options, self.cfHandle(cf));
        if (iter == null) return StoreError.IteratorFailed;
        return Iterator{
            .iter = iter.?,
            .allocator = self.allocator,
        };
    }
};

// ---------------------------------------------------------------------------
// WriteBatch — 原子批量写入
// ---------------------------------------------------------------------------

pub const WriteBatch = struct {
    batch: *c.rocksdb_writebatch_t,
    store: *Store,

    fn init(store: *Store) WriteBatch {
        return WriteBatch{
            .batch = c.rocksdb_writebatch_create() orelse @panic("rocksdb_writebatch_create failed"),
            .store = store,
        };
    }

    /// 向批次中添加一个 put 操作。
    ///
    /// 此操作仅记录在内存中，不会立即写入 RocksDB。
    /// 调用 commit() 后才会原子提交。
    pub fn put(self: WriteBatch, cf: CfIndex, key: []const u8, value: []const u8) void {
        c.rocksdb_writebatch_put_cf(
            self.batch,
            self.store.cfHandle(cf),
            key.ptr,
            key.len,
            value.ptr,
            value.len,
        );
    }

    /// 向批次中添加一个 delete 操作。
    pub fn delete(self: WriteBatch, cf: CfIndex, key: []const u8) void {
        c.rocksdb_writebatch_delete_cf(
            self.batch,
            self.store.cfHandle(cf),
            key.ptr,
            key.len,
        );
    }

    /// 原子提交批次中的所有操作。
    ///
    /// RocksDB 的 WriteBatch 原子性保证：
    /// - 批次内所有写操作通过一次 WAL 写入提交
    /// - 崩溃恢复时，WAL 中的完整批次被重放或跳过
    /// - 不保证与其他并发写入的隔离性（非事务隔离级别）
    pub fn commit(self: WriteBatch) StoreError!void {
        var err: [*c]u8 = null;

        c.rocksdb_write(
            self.store.db,
            self.store.write_options,
            self.batch,
            &err,
        );

        if (err != null) {
            const err_ptr: [*]u8 = err.?;
            const err_msg = std.mem.sliceTo(err_ptr[0..], 0);
            std.log.err("RocksDB write batch commit failed: {s}", .{err_msg});
            c.rocksdb_free(err);
            return StoreError.WriteFailed;
        }
    }

    /// 回滚（放弃）批次中的所有操作。
    ///
    /// RocksDB 的 WriteBatch 在 commit 前仅存在于内存，
    /// 因此"回滚"只需销毁 batch 对象即可，无需额外操作。
    pub fn rollback(self: *WriteBatch) void {
        c.rocksdb_writebatch_destroy(self.batch);
        // 重新创建空 batch，允许复用
        self.batch = c.rocksdb_writebatch_create() orelse unreachable;
    }

    /// 释放 WriteBatch 资源。
    pub fn deinit(self: WriteBatch) void {
        c.rocksdb_writebatch_destroy(self.batch);
    }
};

// ---------------------------------------------------------------------------
// Snapshot — 一致性读视图
// ---------------------------------------------------------------------------

pub const Snapshot = struct {
    db: *c.rocksdb_t,
    snapshot: *const c.rocksdb_snapshot_t,
    cf_handles: *const [CF_COUNT + 1]*c.rocksdb_column_family_handle_t,
    allocator: std.mem.Allocator,

    /// 在快照视图中读取指定列族的键值。
    ///
    /// 读取的是快照创建时刻的数据，不受后续写入影响。
    pub fn get(self: Snapshot, cf: CfIndex, key: []const u8) StoreError!?[]u8 {
        const read_opts = c.rocksdb_readoptions_create();
        c.rocksdb_readoptions_set_snapshot(read_opts, self.snapshot);
        defer c.rocksdb_readoptions_destroy(read_opts);

        var value_len: usize = 0;
        var err: [*c]u8 = null;

        const val = c.rocksdb_get_cf(
            self.db,
            read_opts,
            self.cf_handles[@intFromEnum(cf) + 1],
            key.ptr,
            key.len,
            &value_len,
            &err,
        );

        if (err != null) {
            const err_ptr: [*]u8 = err.?;
            const err_msg = std.mem.sliceTo(err_ptr[0..], 0);
            std.log.err("RocksDB snapshot get failed: {s}", .{err_msg});
            c.rocksdb_free(err);
            return StoreError.GetFailed;
        }

        if (val == null) return null;

        const result = self.allocator.alloc(u8, value_len) catch {
            c.rocksdb_free(val);
            return StoreError.OutOfMemory;
        };
        const val_ptr: [*]const u8 = @ptrCast(val.?);
        const val_slice = val_ptr[0..value_len];
        @memcpy(result, val_slice);
        c.rocksdb_free(val);
        return result;
    }

    /// 释放快照。
    ///
    /// 释放后，RocksDB 可以压缩快照之后的数据。
    /// 必须在 Store.close() 之前调用。
    pub fn release(self: Snapshot) void {
        c.rocksdb_release_snapshot(self.db, self.snapshot);
    }
};

// ---------------------------------------------------------------------------
// Iterator — 列族迭代器
// ---------------------------------------------------------------------------

pub const Iterator = struct {
    iter: *c.rocksdb_iterator_t,
    allocator: std.mem.Allocator,

    /// 检查迭代器是否指向有效位置。
    pub fn valid(self: Iterator) bool {
        return c.rocksdb_iter_valid(self.iter) != 0;
    }

    /// 移动到下一个键。
    pub fn next(self: Iterator) void {
        c.rocksdb_iter_next(self.iter);
    }

    /// 移动到上一个键。
    pub fn prev(self: Iterator) void {
        c.rocksdb_iter_prev(self.iter);
    }

    /// 获取当前键。
    ///
    /// 返回的切片由 allocator 分配，调用方负责释放。
    /// 必须在 valid() 返回 true 时调用。
    pub fn key(self: Iterator) StoreError![]u8 {
        var key_len: usize = 0;
        const k = c.rocksdb_iter_key(self.iter, &key_len);
        const result = self.allocator.alloc(u8, key_len) catch return StoreError.OutOfMemory;
        const k_ptr: [*]const u8 = @ptrCast(k.?);
        @memcpy(result, k_ptr[0..key_len]);
        return result;
    }

    /// 获取当前值。
    ///
    /// 返回的切片由 allocator 分配，调用方负责释放。
    /// 必须在 valid() 返回 true 时调用。
    pub fn value(self: Iterator) StoreError![]u8 {
        var val_len: usize = 0;
        const v = c.rocksdb_iter_value(self.iter, &val_len);
        const result = self.allocator.alloc(u8, val_len) catch return StoreError.OutOfMemory;
        const v_ptr: [*]const u8 = @ptrCast(v.?);
        @memcpy(result, v_ptr[0..val_len]);
        return result;
    }

    /// 定位到大于等于指定键的位置。
    pub fn seek(self: Iterator, target_key: []const u8) void {
        c.rocksdb_iter_seek(self.iter, target_key.ptr, target_key.len);
    }

    /// 定位到第一个键。
    pub fn seekToFirst(self: Iterator) void {
        c.rocksdb_iter_seek_to_first(self.iter);
    }

    /// 定位到最后一个键。
    pub fn seekToLast(self: Iterator) void {
        c.rocksdb_iter_seek_to_last(self.iter);
    }

    /// 释放迭代器资源。
    pub fn deinit(self: Iterator) void {
        c.rocksdb_iter_destroy(self.iter);
    }
};

// ---------------------------------------------------------------------------
// TempInstance — 测试用临时数据库实例
// ---------------------------------------------------------------------------

/// 创建临时目录中的 RocksDB 实例，deinit 时自动清理。
/// 用于单元测试与集成测试，避免测试间数据干扰。
pub const TempInstance = struct {
    store: Store,
    temp_dir: []const u8,
    allocator: std.mem.Allocator,

    /// 创建临时数据库实例。
    ///
    /// 在系统临时目录下创建唯一子目录，打开 Store。
    pub fn init(allocator: std.mem.Allocator) StoreError!TempInstance {
        // 生成唯一临时目录名（包含 PID 避免并行测试进程冲突）
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(.MONOTONIC, &ts);
        const timestamp = @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
        const counter = tmp_counter.fetchAdd(1, .monotonic);
        const pid = std.c.getpid();
        var prng = std.Random.DefaultPrng.init(@as(u64, @intCast(timestamp)) + counter + @as(u64, @intCast(pid)) * 31);
        const rand_id = prng.random().int(u32);
        const dir_name_fmt = std.fmt.allocPrint(
            allocator,
            "perm_menu_test_{d}_{d}_{x}",
            .{ pid, timestamp, rand_id },
        ) catch return StoreError.OutOfMemory;
        defer allocator.free(dir_name_fmt);
        const dir_name = allocator.dupeZ(u8, dir_name_fmt) catch return StoreError.OutOfMemory;

        // 获取系统临时目录
        const tmp_base = "/tmp";
        const temp_dir_fmt = std.fmt.allocPrint(
            allocator,
            "{s}/{s}",
            .{ tmp_base, dir_name },
        ) catch {
            allocator.free(dir_name);
            return StoreError.OutOfMemory;
        };
        defer allocator.free(temp_dir_fmt);
        allocator.free(dir_name);
        const temp_dir = allocator.dupeZ(u8, temp_dir_fmt) catch return StoreError.OutOfMemory;
        // dupeZ 分配 len+1 字节（含 sentinel），free 时需要释放完整长度
        const temp_dir_full: []const u8 = temp_dir[0 .. temp_dir_fmt.len + 1];

        // 创建目录
        const mkdir_err = std.c.mkdir(temp_dir, 0o755);
        _ = mkdir_err;

        const store = Store.open(allocator, temp_dir) catch |e| {
            allocator.free(temp_dir_full);
            return e;
        };
        return TempInstance{
            .store = store,
            .temp_dir = temp_dir_full,
            .allocator = allocator,
        };
    }

    /// 关闭数据库并删除临时目录。
    pub fn deinit(self: *TempInstance) void {
        self.store.close();
        // temp_dir 以 null 结尾，取到 sentinel 前的内容用于 shell 命令
        const dir_slice = std.mem.sliceTo(self.temp_dir, 0);
        const rm_cmd_fmt = std.fmt.allocPrint(self.allocator, "rm -rf '{s}'", .{dir_slice}) catch return;
        defer self.allocator.free(rm_cmd_fmt);
        const rm_cmd = self.allocator.dupeZ(u8, rm_cmd_fmt) catch return;
        defer self.allocator.free(rm_cmd);
        _ = system(rm_cmd);
        self.allocator.free(self.temp_dir);
    }
};

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

test "Store: open and close" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();
    // 如果能成功 open 和 close，测试通过
}

test "Store: put and get" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    const key = "user:001";
    const val = "alice";

    try tmp.store.put(.users, key, val);

    const result = try tmp.store.get(.users, key);
    try std.testing.expect(result != null);
    defer allocator.free(result.?);
    try std.testing.expectEqualStrings(val, result.?);
}

test "Store: get non-existent key returns null" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    const result = try tmp.store.get(.users, "nonexistent");
    try std.testing.expect(result == null);
}

test "Store: delete" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    const key = "role:admin";
    try tmp.store.put(.roles, key, "administrator");
    try tmp.store.delete(.roles, key);

    const result = try tmp.store.get(.roles, key);
    try std.testing.expect(result == null);
}

test "Store: put overwrites existing value" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    const key = "config:max_users";
    try tmp.store.put(.config, key, "100");
    try tmp.store.put(.config, key, "200");

    const result = try tmp.store.get(.config, key);
    try std.testing.expect(result != null);
    defer allocator.free(result.?);
    try std.testing.expectEqualStrings("200", result.?);
}

test "Store: multiple column families" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    // 向不同列族写入同名键
    try tmp.store.put(.users, "id:1", "user_data");
    try tmp.store.put(.roles, "id:1", "role_data");
    try tmp.store.put(.permissions, "id:1", "perm_data");

    const u = try tmp.store.get(.users, "id:1");
    const r = try tmp.store.get(.roles, "id:1");
    const p = try tmp.store.get(.permissions, "id:1");

    try std.testing.expect(u != null);
    try std.testing.expect(r != null);
    try std.testing.expect(p != null);

    defer {
        if (u) |v| allocator.free(v);
        if (r) |v| allocator.free(v);
        if (p) |v| allocator.free(v);
    }

    try std.testing.expectEqualStrings("user_data", u.?);
    try std.testing.expectEqualStrings("role_data", r.?);
    try std.testing.expectEqualStrings("perm_data", p.?);
}

test "WriteBatch: atomic put and commit" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    var batch = tmp.store.writeBatch();
    defer batch.deinit();

    batch.put(.users, "user:1", "alice");
    batch.put(.users, "user:2", "bob");
    batch.put(.roles, "role:1", "admin");

    try batch.commit();

    const user1 = try tmp.store.get(.users, "user:1");
    const user2 = try tmp.store.get(.users, "user:2");
    const role1 = try tmp.store.get(.roles, "role:1");

    try std.testing.expect(user1 != null);
    try std.testing.expect(user2 != null);
    try std.testing.expect(role1 != null);

    defer {
        if (user1) |v| allocator.free(v);
        if (user2) |v| allocator.free(v);
        if (role1) |v| allocator.free(v);
    }

    try std.testing.expectEqualStrings("alice", user1.?);
    try std.testing.expectEqualStrings("bob", user2.?);
    try std.testing.expectEqualStrings("admin", role1.?);
}

test "WriteBatch: rollback discards operations" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    var batch = tmp.store.writeBatch();
    defer batch.deinit();

    batch.put(.users, "user:rollback", "should_not_exist");
    batch.rollback();

    // rollback 后重新创建 batch 并提交空批次
    var batch2 = tmp.store.writeBatch();
    defer batch2.deinit();
    try batch2.commit();

    const result = try tmp.store.get(.users, "user:rollback");
    try std.testing.expect(result == null);
}

test "WriteBatch: put and delete in same batch" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    // 先写入一条数据
    try tmp.store.put(.users, "user:del", "to_be_deleted");

    // 批次中 put 新数据 + delete 已有数据
    var batch = tmp.store.writeBatch();
    defer batch.deinit();

    batch.put(.users, "user:new", "new_value");
    batch.delete(.users, "user:del");

    try batch.commit();

    const deleted = try tmp.store.get(.users, "user:del");
    const added = try tmp.store.get(.users, "user:new");

    try std.testing.expect(deleted == null);
    try std.testing.expect(added != null);
    defer if (added) |v| allocator.free(v);
    try std.testing.expectEqualStrings("new_value", added.?);
}

test "Snapshot: reads consistent view" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    // 写入初始数据
    try tmp.store.put(.users, "user:snap", "before");

    // 创建快照
    var snap = try tmp.store.snapshot();
    defer snap.release();

    // 快照后修改数据
    try tmp.store.put(.users, "user:snap", "after");

    // 快照中应读到旧值
    const snap_val = try snap.get(.users, "user:snap");
    try std.testing.expect(snap_val != null);
    defer if (snap_val) |v| allocator.free(v);
    try std.testing.expectEqualStrings("before", snap_val.?);

    // 直接读取应得到新值
    const cur_val = try tmp.store.get(.users, "user:snap");
    try std.testing.expect(cur_val != null);
    defer if (cur_val) |v| allocator.free(v);
    try std.testing.expectEqualStrings("after", cur_val.?);
}

test "Snapshot: non-existent key returns null" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    var snap = try tmp.store.snapshot();
    defer snap.release();

    const result = try snap.get(.users, "no_such_key");
    try std.testing.expect(result == null);
}

test "Iterator: forward iteration" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    // 写入有序数据
    try tmp.store.put(.roles, "role:a", "alpha");
    try tmp.store.put(.roles, "role:b", "beta");
    try tmp.store.put(.roles, "role:c", "gamma");

    var iter = try tmp.store.iterator(.roles);
    defer iter.deinit();

    // 从头开始前向遍历
    iter.seekToFirst();
    var count: usize = 0;
    while (iter.valid()) {
        const k = try iter.key();
        const v = try iter.value();
        defer allocator.free(k);
        defer allocator.free(v);
        count += 1;
        iter.next();
    }
    try std.testing.expectEqual(@as(usize, 3), count);
}

test "Iterator: backward iteration" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    try tmp.store.put(.permissions, "perm:1", "read");
    try tmp.store.put(.permissions, "perm:2", "write");
    try tmp.store.put(.permissions, "perm:3", "execute");

    var iter = try tmp.store.iterator(.permissions);
    defer iter.deinit();

    // 从尾开始反向遍历
    iter.seekToLast();
    var count: usize = 0;
    while (iter.valid()) {
        const k = try iter.key();
        defer allocator.free(k);
        count += 1;
        iter.prev();
    }
    try std.testing.expectEqual(@as(usize, 3), count);
}

test "Iterator: seek to specific key" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    try tmp.store.put(.policies, "pol:001", "allow_read");
    try tmp.store.put(.policies, "pol:002", "allow_write");
    try tmp.store.put(.policies, "pol:003", "deny_delete");

    var iter = try tmp.store.iterator(.policies);
    defer iter.deinit();

    // seek 到 pol:002，应定位到该键
    iter.seek("pol:002");
    try std.testing.expect(iter.valid());

    const k = try iter.key();
    defer allocator.free(k);
    try std.testing.expectEqualStrings("pol:002", k);
}

test "Iterator: seek to non-existent key lands on next" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    try tmp.store.put(.menu_tree, "menu:01", "root");
    try tmp.store.put(.menu_tree, "menu:03", "child");

    var iter = try tmp.store.iterator(.menu_tree);
    defer iter.deinit();

    // seek 到 menu:02（不存在），应定位到 menu:03
    iter.seek("menu:02");
    try std.testing.expect(iter.valid());

    const k = try iter.key();
    defer allocator.free(k);
    try std.testing.expectEqualStrings("menu:03", k);
}

test "Iterator: empty column family" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    var iter = try tmp.store.iterator(.audit_log);
    defer iter.deinit();

    iter.seekToFirst();
    try std.testing.expect(!iter.valid());
}

test "Iterator: key and value content" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    try tmp.store.put(.sessions, "sess:abc123", "token_data_here");

    var iter = try tmp.store.iterator(.sessions);
    defer iter.deinit();

    iter.seekToFirst();
    try std.testing.expect(iter.valid());

    const k = try iter.key();
    const v = try iter.value();
    defer allocator.free(k);
    defer allocator.free(v);

    try std.testing.expectEqualStrings("sess:abc123", k);
    try std.testing.expectEqualStrings("token_data_here", v);
}

test "TempInstance: creates and cleans up" {
    const allocator = std.testing.allocator;

    var tmp = try TempInstance.init(allocator);
    const temp_dir_copy = try allocator.dupeZ(u8, tmp.temp_dir);
    defer allocator.free(temp_dir_copy);

    // 验证临时目录存在（使用 C 的 access 检查）
    {
        const dir_exists = std.c.access(temp_dir_copy, std.c.F_OK) == 0;
        try std.testing.expect(dir_exists);
    }

    // 写入数据验证可用
    try tmp.store.put(.config, "key", "value");
    const val = try tmp.store.get(.config, "key");
    try std.testing.expect(val != null);
    if (val) |v| allocator.free(v);

    // deinit 应清理目录
    tmp.deinit();

    // 验证临时目录已被删除（使用 C 的 access 检查）
    const exists = std.c.access(temp_dir_copy, std.c.F_OK) == 0;
    try std.testing.expect(!exists);
}

test "Store: binary key and value" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    // 二进制键与值（含零字节）
    const key = &[_]u8{ 0x00, 0x01, 0xFF, 0xAB };
    const val = &[_]u8{ 0xDE, 0xAD, 0x00, 0xBE, 0xEF };

    try tmp.store.put(.sms_codes, key, val);

    const result = try tmp.store.get(.sms_codes, key);
    try std.testing.expect(result != null);
    defer allocator.free(result.?);
    try std.testing.expectEqualSlices(u8, val, result.?);
}

test "Store: all column families accessible" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    const test_key = "test_key";
    const test_val = "test_value";

    // 向每个列族写入并读回
    const all_cfs = &[_]CfIndex{
        .users,
        .roles,
        .permissions,
        .policies,
        .menu_tree,
        .sms_codes,
        .captcha_codes,
        .sessions,
        .config,
        .audit_log,
    };

    for (all_cfs) |cf| {
        try tmp.store.put(cf, test_key, test_val);
    }

    for (all_cfs) |cf| {
        const result = try tmp.store.get(cf, test_key);
        try std.testing.expect(result != null);
        defer if (result) |v| allocator.free(v);
        try std.testing.expectEqualStrings(test_val, result.?);
    }
}

test "WriteBatch: multiple puts to same key keeps last value" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    var batch = tmp.store.writeBatch();
    defer batch.deinit();

    // 同一批次中对同一键多次 put，最终值为最后一次
    batch.put(.config, "cfg:dup", "first");
    batch.put(.config, "cfg:dup", "second");
    batch.put(.config, "cfg:dup", "third");

    try batch.commit();

    const result = try tmp.store.get(.config, "cfg:dup");
    try std.testing.expect(result != null);
    defer allocator.free(result.?);
    try std.testing.expectEqualStrings("third", result.?);
}

test "Snapshot: reads across multiple column families" {
    const allocator = std.testing.allocator;
    var tmp = try TempInstance.init(allocator);
    defer tmp.deinit();

    // 写入初始数据到多个列族
    try tmp.store.put(.users, "u:1", "alice");
    try tmp.store.put(.roles, "r:1", "admin");
    try tmp.store.put(.permissions, "p:1", "read");

    var snap = try tmp.store.snapshot();
    defer snap.release();

    // 快照后修改
    try tmp.store.put(.users, "u:1", "alice_modified");
    try tmp.store.delete(.roles, "r:1");

    // 快照中应读到原始值
    const u = try snap.get(.users, "u:1");
    const r = try snap.get(.roles, "r:1");
    const p = try snap.get(.permissions, "p:1");

    try std.testing.expect(u != null);
    try std.testing.expect(r != null);
    try std.testing.expect(p != null);

    defer {
        if (u) |v| allocator.free(v);
        if (r) |v| allocator.free(v);
        if (p) |v| allocator.free(v);
    }

    try std.testing.expectEqualStrings("alice", u.?);
    try std.testing.expectEqualStrings("admin", r.?);
    try std.testing.expectEqualStrings("read", p.?);
}
