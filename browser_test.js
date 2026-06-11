const { chromium } = require('playwright');

const BASE = 'http://127.0.0.1:38080';

async function login(page, username, password) {
  // 先导航到 login.html 以建立同源上下文
  await page.goto(`${BASE}/login.html`);
  // 通过 API 登录获取 token
  const response = await page.evaluate(async ({ username, password }) => {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    return res.json();
  }, { username, password });

  if (!response.token) {
    throw new Error(`Login failed for ${username}: ${JSON.stringify(response)}`);
  }

  await page.evaluate((data) => {
    localStorage.setItem('session_token', data.token);
    localStorage.setItem('user_id', data.user_id);
    localStorage.setItem('username', data.username);
    if (data.csrf_token) {
      localStorage.setItem('csrf_token', data.csrf_token);
    }
  }, response);

  await page.goto(`${BASE}/index.html`);
  await page.waitForSelector('.sidebar-nav', { timeout: 5000 });
}

async function getMenuTexts(page) {
  await page.waitForSelector('.sidebar-nav', { timeout: 5000 });
  // 等待动态菜单加载（动态菜单有 data-menu-id）
  await page.waitForSelector('.sidebar-nav button[data-menu-id]', { timeout: 5000 }).catch(() => {});
  const buttons = await page.locator('.sidebar-nav button').all();
  const texts = [];
  for (const btn of buttons) {
    const text = await btn.textContent();
    texts.push(text.trim().replace(/\s+/g, ' '));
  }
  return texts;
}

async function runTests() {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.on('console', msg => console.log('[BROWSER]', msg.text()));
  let passed = 0;
  let failed = 0;

  function check(name, condition) {
    if (condition) {
      console.log(`[PASS] ${name}`);
      passed++;
    } else {
      console.log(`[FAIL] ${name}`);
      failed++;
    }
  }

  // === Test 1: admin sees all menus ===
  await login(page, 'admin', 'admin123');
  let menus = await getMenuTexts(page);
  check('admin: has 仪表盘', menus.some(m => m.includes('仪表盘')));
  check('admin: has 报表中心', menus.some(m => m.includes('报表中心')));
  check('admin: has 系统设置', menus.some(m => m.includes('系统设置')));

  // === Test 2: usera sees only dashboard ===
  await login(page, 'usera', 'usera123');
  menus = await getMenuTexts(page);
  check('usera: has 仪表盘', menus.some(m => m.includes('仪表盘')));
  check('usera: no 报表中心', !menus.some(m => m.includes('报表中心')));
  check('usera: no 系统设置', !menus.some(m => m.includes('系统设置')));

  // === Test 3: userb sees dashboard and report ===
  await login(page, 'userb', 'userb123');
  menus = await getMenuTexts(page);
  check('userb: has 仪表盘', menus.some(m => m.includes('仪表盘')));
  check('userb: has 报表中心', menus.some(m => m.includes('报表中心')));
  check('userb: no 系统设置', !menus.some(m => m.includes('系统设置')));

  // === Test 4: usera clicks authorized menu (dashboard) shows success toast ===
  await login(page, 'usera', 'usera123');
  // 清除可能存在的旧 toast
  await page.evaluate(() => { const c = document.getElementById('toastContainer'); if (c) c.innerHTML = ''; });
  // 等待仪表盘菜单按钮出现并点击
  await page.waitForSelector('button[data-menu-id="menu_dashboard"]', { timeout: 5000 });
  await page.evaluate(() => document.querySelector('button[data-menu-id="menu_dashboard"]').click());
  await page.waitForTimeout(500);
  await page.waitForFunction(() => {
    const t = document.querySelector('.toast');
    return t && (t.textContent.includes('成功') || t.textContent.includes('权限') || t.textContent.includes('失败'));
  }, { timeout: 5000 });
  const toastText1 = await page.evaluate(() => {
    const t = document.querySelector('.toast');
    return t ? t.textContent : '';
  });
  check('usera: click dashboard shows success toast', toastText1.includes('成功'));

  // === Test 5: usera accesses unauthorized path /report via API returns 403 ===
  const respStatus = await page.evaluate(async () => {
    const res = await fetch('/report', { headers: { 'Authorization': 'Bearer ' + localStorage.getItem('session_token') } });
    return res.status;
  });
  check('usera: api access /report returns 403', respStatus === 403);

  // === Test 6: userb clicks authorized menu (report) shows success toast ===
  await login(page, 'userb', 'userb123');
  // 清除可能存在的旧 toast
  await page.evaluate(() => { const c = document.getElementById('toastContainer'); if (c) c.innerHTML = ''; });
  await page.waitForSelector('button[data-menu-id="menu_report"]', { timeout: 5000 });
  await page.evaluate(() => document.querySelector('button[data-menu-id="menu_report"]').click());
  await page.waitForTimeout(500);
  await page.waitForFunction(() => {
    const t = document.querySelector('.toast');
    return t && (t.textContent.includes('成功') || t.textContent.includes('权限') || t.textContent.includes('失败'));
  }, { timeout: 5000 });
  const toastText2 = await page.evaluate(() => {
    const t = document.querySelector('.toast');
    return t ? t.textContent : '';
  });
  check('userb: click report shows success toast', toastText2.includes('成功'));

  await browser.close();

  console.log(`\nResults: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

runTests().catch(err => {
  console.error(err);
  process.exit(1);
});
