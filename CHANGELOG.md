# Changelog

All notable changes to this project will be documented in this file.

## [0.2.2] - 2026-06-12

### Added

- **menu.zig**: MenuNode 新增 `external_url` 字段，支持为菜单配置上游服务地址
- **server.zig**: 基于 libevent `evhttp_connection` 实现异步反向代理；当请求路径匹配菜单 path 且菜单配置了 `external_url` 时，自动进行认证+权限校验，通过后异步转发到上游服务
- **server.zig**: 新增 `/api/admin/db-data` 接口（仅 admin），支持按列族查看 RocksDB 原始数据
- **web/app.js**: 菜单创建/编辑表单新增「反向代理地址」输入框，支持配置 `external_url`
- **web/app.js**: 新增「数据库」导航视图，通过 `/api/admin/db-data` 展示 RocksDB 各列族的 key-value 数据
- **web/index.html**: 侧边栏新增「数据库」导航按钮
- **browser_video.js**: 视频增加用户列表查看、用户角色配置页面操作展示；新增数据库原始数据查看演示（切换 users / menu_tree 列族）
- **browser_video.js**: 演示视频增加「外部服务」反向代理菜单创建与访问演示
- **browser_video.js**: 演示视频增加中文语音讲解（macOS `say` + ffmpeg `amix` 合成）

### Fixed

- **server.zig**: 反向代理请求转发时添加正确的 `Host` 头，修复上游服务器返回 400 Bad Request 的问题
- **browser_video.js**: `resetDatabase()` 采用两级停止策略（SIGTERM + `pgrep`/`kill -9`），确保旧服务器完全退出后再清理数据库，避免 RocksDB 数据重复堆积
- **browser_video.js**: iPad / Mobile 场景跳过重复的 admin 配置流程，仅展示用户权限验证，避免三段视频内容冗余
- **browser_video.js**: 语音音量通过 ffmpeg `volume=5.0` 放大至最大
- **browser_video.js**: 权限/角色/菜单创建后增加列表渲染等待，修复视频中列表数据为空的问题
- **browser_video.js**: 录制前自动清理数据库，并在前端提交逻辑中增加「ID已存在」中文错误提示

## [0.2.1] - 2026-06-11

### Added

- **web/style.css**: 新增 iPad / Tablet 响应式断点（769px–1024px），侧边栏收窄、统计卡片双列、表格自适应
- **web/style.css**: 移动端（<768px）表格支持横向滚动，按钮组自动换行，顶部栏内边距缩小
- **browser_video.js**: 多设备演示视频录制脚本，自动生成 PC（1280×720）、iPad（1024×768）、Mobile（375×812）三段视频
- **browser_video.js**: 视频覆盖完整管理员配置流程（权限创建 → 角色创建 → 权限绑定 → 菜单树创建 → 菜单权限绑定 → 用户创建 → 角色分配）

### Fixed

- **server.zig**: CSP 头 `script-src 'self'` 阻止前端内联事件处理器，放宽为 `script-src 'self' 'unsafe-inline'`，恢复模态框与菜单点击功能
- **browser_test.js**: 菜单点击测试改用 `page.evaluate` 触发点击并增加等待时间，避免 Playwright 在动态菜单替换时定位失败
- **browser_test.js**: Toast 内容获取改用 `page.evaluate` 直接读取 DOM，消除 `locator.textContent()` 在元素快速消失时的竞争条件

## [0.2.0] - 2026-06-11

### Added

- **server.zig**: 新增 `/api/auth/me` 接口，返回当前登录用户信息（含 `user_id`、`username`）
- **server.zig**: 新增 `/dashboard`、`/report`、`/settings` 页面路由，用于前端菜单点击鉴权测试
- **server.zig**: `requirePermission` 支持 admin 用户默认拥有全部权限；系统无任何权限配置时默认放行，解决初始化"鸡生蛋"问题
- **rbac.zig**: 新增 `getUserPermissionIds` 函数，收集用户所有权限 ID（含继承），供菜单可见树裁剪使用
- **menu.zig**: 新增 `getVisibleTree` / `pruneTree` 函数，基于用户权限递归修剪无权限菜单节点
- **web/app.js**: 新增 `loadUserMenus` / `renderSidebarMenus`，登录后动态加载并渲染用户可见菜单树
- **web/app.js**: 新增 `checkMenuPermission`，点击菜单时通过 API 请求路径进行实时鉴权，并弹出 Toast 反馈
- **web/login.html**: 登录成功后保存 `user_id` 与 `username` 到 `localStorage`
- **init_test_data.py**: Python 脚本一键初始化测试数据（管理员 + 用户 A/B + 角色 + 权限 + 菜单树 + 绑定关系）
- **browser_test.js**: Playwright E2E 测试脚本，覆盖 6 大场景、12 条断言，验证不同角色菜单可见性与点击鉴权

### Fixed

- 登录接口未返回 `user_id` 与 `username`，导致前端无法加载用户专属菜单
- 静态文件服务未被 `dispatch` 调用，前端资源 404
- 前端未根据用户权限动态渲染菜单，所有用户看到相同导航
- 菜单点击未进行鉴权，有权限与无权限用户均可访问任意页面
- Zig 0.16 移除 `std.fs.cwd()` / `openFileAbsolute`，改用 C 标准库 `fopen` / `fread` 实现静态文件读取
- 服务器启动时 nng dial 失败导致 fatal exit，新增 disconnected 模式允许无消息总线运行
- `rbac.zig` `getUserPermissionIds` 内存泄漏：权限 ID 未正确复制到结果列表

## [0.1.0] - 2026-06-10

### Added

- **store.zig**: RocksDB 封装，10 个列族管理、WriteBatch 原子写入、快照读取、迭代器前向/后向扫描、临时实例自动创建与清理
- **json.zig**: JSON 序列化/反序列化，嵌套深度上限 32 层校验
- **url.zig**: REST URL 路径匹配，`:param` 参数提取、`*`/`**` 通配匹配、优先级排序
- **rbac.zig**: RBAC0/RBAC1 引擎，角色/权限 CRUD、用户-角色绑定、角色继承（最大 8 层）、DFS 环检测、权限缓存
- **auth.zig**: 用户认证，用户名/密码注册登录、手机号短信注册登录、Argon2id 密码哈希、opaque token 会话管理、令牌续期/撤销
- **captcha.zig**: 图片验证码，位图生成（干扰线/噪点）、RocksDB 存储、5 分钟过期、校验后删除
- **sms.zig**: 短信验证码，6 位数字、60 秒发送间隔、每日上限、5 分钟过期、校验后删除
- **menu.zig**: 菜单树管理，层级 CRUD、拖拽排序、权限绑定、基于角色的可见树裁剪、深度限制 8 层、环检测
- **bus.zig**: nng 消息总线封装，pub/sub 主题路由、pair 同步通道、断线自动重连、发送失败暂存队列
- **server.zig**: libevent HTTP 服务器，REST API 路由、静态 Web UI 文件服务、安全响应头
- **cli.zig**: CLI 工具，策略 JSON 导入导出、菜单树导入导出、角色关系检查、存储诊断、用户管理
- **web/**: 内建 Web UI，登录页、注册页、权限管理、菜单编辑、审计日志查看

### Security

- JSON 解析嵌套深度上限 32 层，防止恶意嵌套攻击
- 角色继承链深度上限 8 层 + DFS 环检测，防止继承图过深或死循环
- 菜单树深度上限 8 层 + 环检测，防止菜单渲染死循环
- 密码使用 Argon2id 哈希存储，CSPRNG 生成盐值
- 会话令牌为 32 字节密码学随机 + Base64URL 编码
- 登录连续失败 3 次后强制图片验证码
- HTTP 安全响应头（CSP/X-Content-Type-Options/X-Frame-Options）

### Fixed

- RocksDB `rocksdb_open_column_families` FFI 类型不匹配导致列族句柄损坏：使用栈数组 `[total_cfs]?*handle_t` 替代 `?*handle_t` 传递给 C API
- 并行测试 RocksDB 锁文件冲突：临时目录名加入 PID + 原子计数器确保唯一性
- `TempInstance.init` 中 `dupeZ` 分配/释放大小不匹配：存储含 sentinel 的完整长度
- `menu.zig` 中 `detectMenuCycle`/`getNodeDepthInternal` 的 use-after-free：dupe parent_id 后再释放节点
- `rbac.zig` 中 `collectRolePermissions` 内存泄漏：释放 ArrayList 时同时释放每个 Permission 的分配字段
- `auth.zig` 中 `registerByUsername` 内存泄漏：`hashPassword` 返回的 salt/hash 在 `formatHash` 后需释放
- `auth.zig` 中 CSPRNG 使用固定零种子：改用 `std.c.arc4random_buf`
- `bus.zig` 测试中 `BusMessage` 未 deinit：添加 `msg.deinit(allocator)` 调用
- `sms.zig` 测试中 `sendCode` 返回值未释放：添加 `defer allocator.free(code)`
- 深度限制测试设计问题：避免在链内节点上操作导致先触发 CycleDetected 而非 DepthExceeded
