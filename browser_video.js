const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const { execSync, spawn } = require('child_process');

const BASE = 'http://127.0.0.1:38080';
const VIDEO_DIR = path.join(__dirname, 'videos');
const DATA_DIR = path.join(__dirname, 'data');
const SERVER_BIN = path.join(__dirname, 'zig-out', 'bin', 'perm_menu_server');

function ensureDir(dir) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function makeUnique(base) {
  return base + '_' + Date.now().toString(36);
}

function resetDatabase() {
  console.log('[Video] Stopping server...');
  try { execSync('pkill -f "perm_menu_server --port 38080"'); } catch (e) {}
  try { execSync('sleep 1'); } catch (e) {}

  console.log('[Video] Clearing database...');
  if (fs.existsSync(DATA_DIR)) {
    fs.rmSync(DATA_DIR, { recursive: true, force: true });
  }

  console.log('[Video] Starting server...');
  const child = spawn(SERVER_BIN, ['--port', '38080'], {
    detached: true,
    stdio: 'ignore',
    cwd: __dirname
  });
  child.unref();

  // 给服务器启动时间
  execSync('sleep 2');
}

async function waitForToast(page, keyword, timeout = 5000) {
  await page.waitForFunction((kw) => {
    const t = document.querySelector('.toast');
    return t && t.textContent.includes(kw);
  }, keyword, { timeout });
  await page.waitForTimeout(800);
}

async function showOverlay(page, text, ms = 2000) {
  await page.evaluate((txt) => {
    const el = document.createElement('div');
    el.id = '__demo_overlay__';
    el.style.cssText = 'position:fixed;top:20px;left:50%;transform:translateX(-50%);background:rgba(0,0,0,0.85);color:#fff;padding:14px 28px;border-radius:8px;font-size:18px;z-index:99999;pointer-events:none;font-family:sans-serif;';
    el.textContent = txt;
    document.body.appendChild(el);
  }, text);
  await page.waitForTimeout(ms);
  await page.evaluate(() => {
    const el = document.getElementById('__demo_overlay__');
    if (el) el.remove();
  });
}

async function login(page, username, password) {
  await page.goto(`${BASE}/login.html`);
  await page.waitForTimeout(500);
  const response = await page.evaluate(async ({ username, password }) => {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    return res.json();
  }, { username, password });

  await page.evaluate((data) => {
    localStorage.setItem('session_token', data.token);
    localStorage.setItem('user_id', data.user_id);
    localStorage.setItem('username', data.username);
  }, response);
  await page.goto(`${BASE}/index.html`);
  await page.waitForSelector('.sidebar-nav', { timeout: 10000 });
  // 等待用户菜单加载（动态菜单替换需要额外时间）
  await page.waitForFunction(() => {
    return document.querySelectorAll('.sidebar-nav .nav-item').length > 1;
  }, { timeout: 10000 });
  await page.waitForTimeout(800);
}

async function recordScene(browser, deviceName, viewport, setupFn) {
  const dir = path.join(VIDEO_DIR, deviceName);
  ensureDir(dir);

  const context = await browser.newContext({
    recordVideo: { dir, size: { width: viewport.width, height: viewport.height } },
    viewport
  });
  const page = await context.newPage();

  await setupFn(page, deviceName);

  await context.close();

  const files = fs.readdirSync(dir).filter(f => f.endsWith('.webm'));
  if (files.length > 0) {
    const latest = files.sort((a, b) =>
      fs.statSync(path.join(dir, b)).mtimeMs - fs.statSync(path.join(dir, a)).mtimeMs
    )[0];
    const finalPath = path.join(VIDEO_DIR, `demo_${deviceName}.webm`);
    fs.renameSync(path.join(dir, latest), finalPath);
    console.log(`[Video] ${deviceName}: ${finalPath}`);
  }
}

async function adminSetupScene(page, deviceName) {
  const U = makeUnique('v');
  await showOverlay(page, `${deviceName.toUpperCase()} 设备 - 管理员配置流程`, 2500);

  // === Register admin ===
  await page.goto(`${BASE}/login.html`);
  await page.waitForTimeout(800);
  await showOverlay(page, '1. 管理员注册并登录', 2000);

  await page.evaluate(async () => {
    try {
      await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'admin123' })
      });
    } catch (e) {}
  });
  await login(page, 'admin', 'admin123');
  await showOverlay(page, '管理员登录成功', 1500);

  // === Create Permissions ===
  await page.evaluate(() => App.navigate('permissions'));
  await page.waitForTimeout(1200);
  await showOverlay(page, '2. 创建权限', 2000);

  await page.evaluate(() => App.showCreatePermission());
  await page.waitForTimeout(600);
  await page.fill('#permId', 'perm_dash_' + U);
  await page.fill('#permName', '查看仪表盘');
  await page.fill('#permResource', '/dashboard');
  await page.fill('#permAction', 'GET');
  await page.waitForTimeout(500);
  await page.evaluate(() => App.submitCreatePermission());
  await waitForToast(page, '成功');
  await page.waitForFunction(() => {
    const tbody = document.getElementById('permsBody');
    return tbody && tbody.querySelectorAll('tr').length > 0 && !tbody.querySelector('.table-empty');
  });
  await showOverlay(page, '权限：查看仪表盘 创建成功', 1500);

  await page.evaluate(() => App.showCreatePermission());
  await page.waitForTimeout(600);
  await page.fill('#permId', 'perm_rep_' + U);
  await page.fill('#permName', '查看报表');
  await page.fill('#permResource', '/report');
  await page.fill('#permAction', 'GET');
  await page.waitForTimeout(500);
  await page.evaluate(() => App.submitCreatePermission());
  await waitForToast(page, '成功');
  await page.waitForFunction(() => {
    const tbody = document.getElementById('permsBody');
    return tbody && tbody.querySelectorAll('tr').length >= 2 && !tbody.querySelector('.table-empty');
  });
  await showOverlay(page, '权限：查看报表 创建成功', 1500);

  // === Create Roles ===
  await page.evaluate(() => App.navigate('roles'));
  await page.waitForTimeout(1200);
  await showOverlay(page, '3. 创建角色', 2000);

  await page.evaluate(() => App.showCreateRole());
  await page.waitForTimeout(600);
  await page.fill('#roleId', 'role_a_' + U);
  await page.fill('#roleName', '角色A');
  await page.fill('#roleDesc', '仅仪表盘权限');
  await page.waitForTimeout(500);
  await page.evaluate(() => App.submitCreateRole());
  await waitForToast(page, '成功');
  await page.waitForFunction(() => {
    const tbody = document.getElementById('rolesBody');
    return tbody && tbody.querySelectorAll('tr').length > 0 && !tbody.querySelector('.table-empty');
  });
  await showOverlay(page, '角色A 创建成功', 1500);

  await page.evaluate(() => App.showCreateRole());
  await page.waitForTimeout(600);
  await page.fill('#roleId', 'role_b_' + U);
  await page.fill('#roleName', '角色B');
  await page.fill('#roleDesc', '仪表盘+报表权限');
  await page.waitForTimeout(500);
  await page.evaluate(() => App.submitCreateRole());
  await waitForToast(page, '成功');
  await page.waitForFunction(() => {
    const tbody = document.getElementById('rolesBody');
    return tbody && tbody.querySelectorAll('tr').length >= 2 && !tbody.querySelector('.table-empty');
  });
  await showOverlay(page, '角色B 创建成功', 1500);

  // === Assign permissions to roles ===
  await showOverlay(page, '4. 给角色分配权限', 2000);
  await page.evaluate((rid) => App.showRolePermissions(rid), 'role_a_' + U);
  await page.waitForTimeout(600);
  await page.evaluate(() => {
    const cb = document.querySelector('#rolePermList input[value^="perm_dash_"]');
    if (cb) cb.checked = true;
  });
  await page.waitForTimeout(400);
  await page.evaluate((rid) => App.submitRolePermissions(rid), 'role_a_' + U);
  await waitForToast(page, '成功');
  await showOverlay(page, '角色A ← 仪表盘权限', 1500);

  await page.evaluate((rid) => App.showRolePermissions(rid), 'role_b_' + U);
  await page.waitForTimeout(600);
  await page.evaluate(() => {
    var cb1 = document.querySelector('#rolePermList input[value^="perm_dash_"]');
    if (cb1) cb1.checked = true;
    var cb2 = document.querySelector('#rolePermList input[value^="perm_rep_"]');
    if (cb2) cb2.checked = true;
  });
  await page.waitForTimeout(400);
  await page.evaluate((rid) => App.submitRolePermissions(rid), 'role_b_' + U);
  await waitForToast(page, '成功');
  await showOverlay(page, '角色B ← 仪表盘+报表权限', 1500);

  // === Create Menu Tree ===
  await page.evaluate(() => App.navigate('menus'));
  await page.waitForTimeout(1200);
  await showOverlay(page, '5. 创建菜单树', 2000);

  await page.evaluate(() => App.showCreateMenu());
  await page.waitForTimeout(600);
  await page.fill('#menuId', 'menu_root_' + U);
  await page.fill('#menuName', '根菜单');
  await page.fill('#menuIcon', 'home');
  await page.waitForTimeout(500);
  await page.evaluate(() => App.submitCreateMenu());
  await waitForToast(page, '成功');
  await showOverlay(page, '根菜单 创建成功', 1200);

  await page.evaluate((pid) => App.showCreateMenu(pid), 'menu_root_' + U);
  await page.waitForTimeout(600);
  await page.fill('#menuId', 'menu_dash_' + U);
  await page.fill('#menuName', '仪表盘');
  await page.fill('#menuPath', '/dashboard');
  await page.fill('#menuIcon', 'dashboard');
  await page.waitForTimeout(500);
  await page.evaluate(() => App.submitCreateMenu());
  await waitForToast(page, '成功');
  await showOverlay(page, '仪表盘菜单 创建成功', 1200);

  await page.evaluate((pid) => App.showCreateMenu(pid), 'menu_root_' + U);
  await page.waitForTimeout(600);
  await page.fill('#menuId', 'menu_rep_' + U);
  await page.fill('#menuName', '报表中心');
  await page.fill('#menuPath', '/report');
  await page.fill('#menuIcon', 'chart');
  await page.waitForTimeout(500);
  await page.evaluate(() => App.submitCreateMenu());
  await waitForToast(page, '成功');
  await showOverlay(page, '报表中心菜单 创建成功', 1200);

  // === Bind permissions to menus ===
  await showOverlay(page, '6. 菜单绑定权限', 2000);
  await page.evaluate((mid) => App.showMenuPermissions(mid), 'menu_dash_' + U);
  await page.waitForTimeout(600);
  await page.evaluate(() => {
    const cb = document.querySelector('#menuPermList input[value^="perm_dash_"]');
    if (cb) cb.checked = true;
  });
  await page.waitForTimeout(400);
  await page.evaluate((mid) => App.submitMenuPermissions(mid), 'menu_dash_' + U);
  await waitForToast(page, '成功');
  await showOverlay(page, '仪表盘菜单 ← 仪表盘权限', 1200);

  await page.evaluate((mid) => App.showMenuPermissions(mid), 'menu_rep_' + U);
  await page.waitForTimeout(600);
  await page.evaluate(() => {
    const cb = document.querySelector('#menuPermList input[value^="perm_rep_"]');
    if (cb) cb.checked = true;
  });
  await page.waitForTimeout(400);
  await page.evaluate((mid) => App.submitMenuPermissions(mid), 'menu_rep_' + U);
  await waitForToast(page, '成功');
  await showOverlay(page, '报表菜单 ← 报表权限', 1200);

  // === Create normal users ===
  await page.evaluate(() => App.navigate('users'));
  await page.waitForTimeout(1200);
  await showOverlay(page, '7. 创建普通用户', 2000);

  const userAInfo = await page.evaluate(async (suffix) => {
    const r1 = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'usera_' + suffix, password: 'usera123' })
    });
    const r2 = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'usera_' + suffix, password: 'usera123' })
    });
    return r2.json();
  }, U);

  const userBInfo = await page.evaluate(async (suffix) => {
    const r1 = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'userb_' + suffix, password: 'userb123' })
    });
    const r2 = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'userb_' + suffix, password: 'userb123' })
    });
    return r2.json();
  }, U);

  await showOverlay(page, '用户A / 用户B 创建成功', 1500);

  // === View user list ===
  await page.evaluate(() => App.navigate('users'));
  await page.waitForTimeout(2000);
  await showOverlay(page, '查看用户列表', 2000);
  await page.waitForTimeout(1500);

  // === Assign roles to users via page UI ===
  await showOverlay(page, '8. 给用户分配角色', 2000);

  // Assign role A to user A
  if (userAInfo && userAInfo.user_id) {
    await page.evaluate((uid) => App.showUserRoles(uid), userAInfo.user_id);
    await page.waitForTimeout(800);
    await page.evaluate(() => {
      var cb = document.querySelector('#userRoleList input[value^="role_a_"]');
      if (cb) cb.checked = true;
    });
    await page.waitForTimeout(400);
    await page.evaluate((uid) => App.submitUserRoles(uid), userAInfo.user_id);
    await waitForToast(page, '成功');
    await showOverlay(page, '用户A ← 角色A', 1500);
  }

  // Assign role B to user B
  if (userBInfo && userBInfo.user_id) {
    await page.evaluate((uid) => App.showUserRoles(uid), userBInfo.user_id);
    await page.waitForTimeout(800);
    await page.evaluate(() => {
      var cb = document.querySelector('#userRoleList input[value^="role_b_"]');
      if (cb) cb.checked = true;
    });
    await page.waitForTimeout(400);
    await page.evaluate((uid) => App.submitUserRoles(uid), userBInfo.user_id);
    await waitForToast(page, '成功');
    await showOverlay(page, '用户B ← 角色B', 1500);
  }

  await showOverlay(page, '配置完成！', 2000);

  // === View Database (RocksDB raw data) ===
  await showOverlay(page, '9. 查看数据库原始数据', 2500);
  await page.evaluate(() => App.navigate('dbdata'));
  await page.waitForTimeout(1500);
  await showOverlay(page, 'users 列族数据', 2000);
  await page.waitForTimeout(1500);
  await page.selectOption('#dbCfSelect', 'menu_tree');
  await page.waitForTimeout(1500);
  await showOverlay(page, 'menu_tree 列族数据', 2000);
  await page.waitForTimeout(1500);

  // Store IDs for verify scene
  page.__demo_ids__ = { U, userA: 'usera_' + U, userB: 'userb_' + U };
}

async function userVerifyScene(page, deviceName) {
  const U = page.__demo_ids__ ? page.__demo_ids__.U : '';
  const ua = U ? 'usera_' + U : 'usera';
  const ub = U ? 'userb_' + U : 'userb';
  const pw = 'usera123';

  await showOverlay(page, `${deviceName.toUpperCase()} 设备 - 用户验证`, 2500);

  // === User A ===
  await login(page, ua, pw);
  await showOverlay(page, '用户A登录（仅仪表盘权限）', 2000);
  await page.waitForTimeout(1500);

  await page.evaluate(() => {
    const btn = document.querySelector('button[data-menu-id^="menu_dash_"]');
    if (btn) btn.click();
  });
  await page.waitForTimeout(1200);
  await waitForToast(page, '成功');
  await showOverlay(page, '点击仪表盘 → 访问成功', 2000);

  // === User B ===
  await login(page, ub, 'userb123');
  await showOverlay(page, '用户B登录（仪表盘+报表权限）', 2000);
  await page.waitForTimeout(1500);

  await page.evaluate(() => {
    const btn = document.querySelector('button[data-menu-id^="menu_rep_"]');
    if (btn) btn.click();
  });
  await page.waitForTimeout(1200);
  await waitForToast(page, '成功');
  await showOverlay(page, '点击报表中心 → 访问成功', 2000);

  // === User A 403 ===
  await login(page, ua, pw);
  await showOverlay(page, '用户A尝试访问报表API', 2000);
  const status = await page.evaluate(async () => {
    const res = await fetch('/report', { headers: { 'Authorization': 'Bearer ' + localStorage.getItem('session_token') } });
    return res.status;
  });
  await showOverlay(page, `返回 HTTP ${status} 禁止访问`, 2500);
}

async function main() {
  ensureDir(VIDEO_DIR);
  resetDatabase();

  // Wait for server to be ready
  console.log('[Video] Waiting for server...');
  let ready = false;
  for (let i = 0; i < 30; i++) {
    try {
      await fetch(BASE);
      ready = true;
      break;
    } catch (e) {
      await new Promise(r => setTimeout(r, 1000));
    }
  }
  if (!ready) {
    console.error('[Video] Server not ready');
    process.exit(1);
  }

  const browser = await chromium.launch({ headless: true });

  // PC 1280x720
  await recordScene(browser, 'pc', { width: 1280, height: 720 }, async (page, name) => {
    await adminSetupScene(page, name);
    await userVerifyScene(page, name);
  });

  // iPad 1024x768
  await recordScene(browser, 'ipad', { width: 1024, height: 768 }, async (page, name) => {
    await adminSetupScene(page, name);
    await userVerifyScene(page, name);
  });

  // Mobile 375x812
  await recordScene(browser, 'mobile', { width: 375, height: 812 }, async (page, name) => {
    await adminSetupScene(page, name);
    await userVerifyScene(page, name);
  });

  await browser.close();
  console.log('[Video] All scenes recorded');
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
