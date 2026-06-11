const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const BASE = 'http://127.0.0.1:38080';
const VIDEO_DIR = path.join(__dirname, 'videos');

async function ensureData() {
  // 确保测试数据存在
  const { execSync } = require('child_process');
  try {
    execSync('python3 init_test_data.py', { cwd: __dirname, stdio: 'inherit' });
  } catch (e) {
    console.log('Data init skipped or already exists');
  }
}

async function recordDemo() {
  if (!fs.existsSync(VIDEO_DIR)) fs.mkdirSync(VIDEO_DIR, { recursive: true });

  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    recordVideo: {
      dir: VIDEO_DIR,
      size: { width: 1280, height: 720 }
    },
    viewport: { width: 1280, height: 720 }
  });
  const page = await context.newPage();

  async function login(username, password) {
    await page.goto(`${BASE}/login.html`);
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
  }

  async function showOverlay(text, ms = 2000) {
    await page.evaluate((text) => {
      const el = document.createElement('div');
      el.id = '__demo_overlay__';
      el.style.cssText = 'position:fixed;top:20px;left:50%;transform:translateX(-50%);background:rgba(0,0,0,0.8);color:#fff;padding:12px 24px;border-radius:8px;font-size:18px;z-index:99999;pointer-events:none;';
      el.textContent = text;
      document.body.appendChild(el);
    }, text);
    await page.waitForTimeout(ms);
    await page.evaluate(() => {
      const el = document.getElementById('__demo_overlay__');
      if (el) el.remove();
    });
  }

  // === Scene 1: Admin login ===
  console.log('[Video] Scene 1: Admin login');
  await login('admin', 'admin123');
  await showOverlay('管理员登录：可见所有菜单', 3000);
  await page.waitForTimeout(2000);

  // === Scene 2: User A login (only dashboard) ===
  console.log('[Video] Scene 2: User A login');
  await login('usera', 'usera123');
  await showOverlay('普通用户 A：仅仪表盘权限', 3000);
  await page.waitForTimeout(2000);

  // Click dashboard (authorized)
  await page.click('button[data-menu-id="menu_dashboard"]');
  await page.waitForTimeout(1500);
  await showOverlay('点击仪表盘 → 访问成功', 2000);
  await page.waitForTimeout(1500);

  // === Scene 3: User B login (dashboard + report) ===
  console.log('[Video] Scene 3: User B login');
  await login('userb', 'userb123');
  await showOverlay('普通用户 B：仪表盘 + 报表权限', 3000);
  await page.waitForTimeout(2000);

  // Click report (authorized)
  await page.click('button[data-menu-id="menu_report"]');
  await page.waitForTimeout(1500);
  await showOverlay('点击报表中心 → 访问成功', 2000);
  await page.waitForTimeout(1500);

  // === Scene 4: User A access report via API (403) ===
  console.log('[Video] Scene 4: User A API 403');
  await login('usera', 'usera123');
  await showOverlay('用户 A 直接请求 /report API', 2000);
  const status = await page.evaluate(async () => {
    const res = await fetch('/report', { headers: { 'Authorization': 'Bearer ' + localStorage.getItem('session_token') } });
    return res.status;
  });
  await showOverlay(`返回 HTTP ${status}（禁止访问）`, 2500);
  await page.waitForTimeout(2000);

  await context.close();
  await browser.close();

  // Rename video file
  const files = fs.readdirSync(VIDEO_DIR).filter(f => f.endsWith('.webm'));
  if (files.length > 0) {
    const latest = files.sort((a, b) => {
      return fs.statSync(path.join(VIDEO_DIR, b)).mtimeMs - fs.statSync(path.join(VIDEO_DIR, a)).mtimeMs;
    })[0];
    const finalPath = path.join(VIDEO_DIR, 'demo_usage.webm');
    fs.renameSync(path.join(VIDEO_DIR, latest), finalPath);
    console.log(`[Video] Saved: ${finalPath}`);
  }
}

ensureData().then(() => recordDemo()).catch(err => {
  console.error(err);
  process.exit(1);
});
