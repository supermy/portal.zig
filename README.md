# perm_menu_db

基于 Zig 与 RocksDB 的轻量级 RBAC 权限管理服务。

## 特性

- **RBAC0/RBAC1 权限模型**：角色继承（最大 8 层）、多继承取并集、DFS 环检测
- **REST URL 权限校验**：支持 `:param` 路径参数、`*` 单段与 `**` 多段通配匹配
- **菜单树管理**：层级 CRUD、拖拽排序、权限绑定、基于角色的可见树裁剪（最大 8 层）
- **认证体系**：用户名/密码注册登录、手机号短信注册登录、图片验证码、opaque token 会话管理
- **JSON 深度限制**：解析嵌套上限 32 层，防止恶意嵌套攻击
- **RocksDB 持久化**：10 个列族隔离（用户/角色/权限/策略/菜单树/短信验证码/图片验证码/会话/配置/审计日志）
- **nng 内部消息总线**：pub/sub 异步解耦（审计日志/缓存失效/验证码清理/短信发送）
- **libevent HTTP 服务器**：REST API + 静态 Web UI + 安全响应头
- **CLI 工具**：策略导入导出、菜单树管理、角色检查、用户管理
- **浏览器端鉴权**：动态菜单根据用户权限渲染，点击菜单时实时鉴权并给出 Toast 反馈
- **响应式 UI**：适配 PC / iPad / Mobile 三种视口，侧边栏自动折叠、表格横向滚动、按钮组换行
- **反向代理**：菜单可配置 `external_url`，请求路径匹配时自动进行认证+权限校验，通过后通过 libevent 异步转发到上游服务
- **RocksDB 数据查看**：内置「数据库」页面，admin 可实时查看各列族原始 key-value 数据
- **Playwright E2E 测试**：覆盖多角色菜单可见性差异、菜单点击鉴权、API 无权限拒绝等场景
- **多设备演示视频**：自动生成 PC / iPad / Mobile 三端的完整配置与验证流程视频

## 依赖

- Zig 0.16.0
- RocksDB 10.x（C API）
- libevent 2.1+
- nng 1.11+

macOS 安装依赖：

```bash
brew install zig rocksdb libevent nng
```

## 构建

```bash
# 编译
zig build

# 运行测试
zig build test

# 集成测试
zig build test-integration
```

## 运行

```bash
# 启动服务器（默认 localhost:8080）
zig-out/bin/perm_menu_server

# 指定参数
zig-out/bin/perm_menu_server --host 0.0.0.0 --port 3000 --db-path ./data --web-dir src/web

# CLI 工具
zig-out/bin/perm_menu_cli --help
```

## 项目结构

```
src/
├── store.zig      # RocksDB 封装（列族/WriteBatch/快照/迭代器）
├── json.zig       # JSON 序列化/反序列化（深度限制 32 层）
├── url.zig        # REST URL 路径匹配（参数/通配/优先级）
├── rbac.zig       # RBAC 引擎（角色继承/权限校验/缓存）
├── auth.zig       # 用户认证（注册/登录/会话/密码哈希）
├── captcha.zig    # 图片验证码（位图生成/干扰/校验）
├── sms.zig        # 短信验证码（频率限制/校验/过期）
├── menu.zig       # 菜单树（CRUD/排序/裁剪/深度限制 8 层）
├── bus.zig        # nng 消息总线（pub/sub/pair/重连）
├── server.zig     # libevent HTTP 服务器（路由/安全头）
├── cli.zig        # CLI 工具（导入导出/诊断/用户管理）
├── main.zig       # 入口
└── web/           # Web UI（登录/注册/权限/菜单/审计）
tests/
└── integration.zig # 集成测试
```

## 安全设计

- JSON 解析嵌套深度上限 32 层
- 角色继承链深度上限 8 层，写入时 DFS 环检测
- 菜单树深度上限 8 层
- 密码使用 Argon2id 哈希存储
- 令牌为 32 字节密码学随机 + Base64URL 编码
- 登录连续失败 3 次后强制图片验证码
- 短信验证码 60 秒间隔 + 每日上限 + 5 分钟过期
- HTTP 安全响应头（CSP/X-Content-Type-Options/X-Frame-Options）

## 测试

```bash
# 完整测试套件（278 个测试）
zig build test

# 查看详细结果
zig build test --summary all
```

### 浏览器端 E2E 测试（Playwright）

```bash
# 1. 安装 Node.js 依赖
npm install

# 2. 启动服务器
zig-out/bin/perm_menu_server --port 38080

# 3. 初始化测试数据（管理员 / 普通用户 a / 普通用户 b + 菜单树 + 权限绑定）
python3 init_test_data.py

# 4. 运行 Playwright 浏览器测试
node browser_test.js
```

E2E 测试覆盖场景：
- 管理员登录后可见全部菜单（仪表盘 / 报表中心 / 系统设置）
- 普通用户 A（仅仪表盘权限）登录后仅可见仪表盘
- 普通用户 B（仪表盘 + 报表权限）登录后可见仪表盘与报表中心
- 有权限用户点击菜单，Toast 提示“访问成功”
- 无权限用户直接请求 API，返回 HTTP 403

### 多设备演示视频录制

```bash
# 1. 确保服务器在运行
zig-out/bin/perm_menu_server --port 38080

# 2. 运行视频录制（自动清理数据、配置、验证，生成 PC / iPad / Mobile 三段视频）
node browser_video.js

# 3. 查看输出
ls -lh videos/demo_*.webm
```

视频内容覆盖：
- 管理员登录与权限/角色/菜单/用户的完整创建流程
- 角色-权限绑定、菜单-权限绑定、用户-角色分配
- 不同设备视口下的界面自适应效果
- 普通用户 A/B 登录后的菜单可见性差异与点击鉴权

### 演示视频

PC 端演示：

[videos/demo_pc.webm](file:///Users/moyong/project/ai/perm_menu_db.zig/videos/demo_pc.webm)

iPad 端演示：

[videos/demo_ipad.webm](file:///Users/moyong/project/ai/perm_menu_db.zig/videos/demo_ipad.webm)

Mobile 端演示：

[videos/demo_mobile.webm](file:///Users/moyong/project/ai/perm_menu_db.zig/videos/demo_mobile.webm)

测试覆盖率：
- 核心路径（rbac/auth/menu/url/json）：100%
- 基础设施层（store/bus/server）：≥80%
- 辅助模块（captcha/sms/cli）：≥60%
- 浏览器端 E2E（菜单渲染 / 点击鉴权 / API 拒绝）：100%
