const { chromium } = require('playwright');
const BASE = 'http://127.0.0.1:38080';

async function login(page, username, password) {
  await page.goto(`${BASE}/login.html`);
  const response = await page.evaluate(async ({ username, password }) => {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    return res.json();
  }, { username, password });

  console.log('login response:', JSON.stringify(response));

  if (!response.token) {
    throw new Error(`Login failed for ${username}: ${JSON.stringify(response)}`);
  }

  await page.evaluate((data) => {
    localStorage.setItem('session_token', data.token);
    localStorage.setItem('user_id', data.user_id);
    localStorage.setItem('username', data.username);
  }, response);

  await page.goto(`${BASE}/index.html`);
  await page.waitForSelector('.sidebar-nav', { timeout: 5000 });
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();

  // Login as usera (from init_test_data.py, user is 'usera')
  await login(page, 'usera', 'usera123');

  // Wait for menus to load
  await page.waitForTimeout(1500);

  // Check if menu button exists
  const btnExists = await page.evaluate(() => !!document.querySelector('button[data-menu-id="menu_dashboard"]'));
  console.log('dashboard button exists:', btnExists);

  // Click menu
  await page.evaluate(() => {
    const btn = document.querySelector('button[data-menu-id="menu_dashboard"]');
    if (btn) btn.click();
  });

  await page.waitForTimeout(2500);

  // Check toast
  const toast = await page.evaluate(() => {
    const t = document.querySelector('.toast');
    return t ? t.textContent : 'NO TOAST';
  });
  console.log('toast:', toast);

  // Also check console errors
  const logs = await page.evaluate(() => {
    // Can't access console logs from page.evaluate directly
    return [];
  });

  await browser.close();
})();
