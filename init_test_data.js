const BASE = 'http://127.0.0.1:38080';

async function request(method, path, body, headers) {
  const opts = {
    method,
    headers: headers || {}
  };
  if (body) {
    opts.body = JSON.stringify(body);
    opts.headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(BASE + path, opts);
  const text = await res.text();
  try { return JSON.parse(text); } catch (e) { return text; }
}

async function main() {
  // 1. Register admin
  console.log('Register admin...');
  let r = await request('POST', '/api/auth/register', { username: 'admin', password: 'admin123' });
  console.log('admin reg:', JSON.stringify(r));

  // 2. Login admin
  console.log('Login admin...');
  r = await request('POST', '/api/auth/login', { username: 'admin', password: 'admin123' });
  console.log('admin login:', JSON.stringify(r));
  const adminToken = r.token;
  const adminId = r.user_id;

  // 3. Register usera
  console.log('Register usera...');
  r = await request('POST', '/api/auth/register', { username: 'usera', password: 'usera123' });
  console.log('usera reg:', JSON.stringify(r));
  const useraId = r.id;

  // 4. Register userb
  console.log('Register userb...');
  r = await request('POST', '/api/auth/register', { username: 'userb', password: 'userb123' });
  console.log('userb reg:', JSON.stringify(r));
  const userbId = r.id;

  const h = { 'Authorization': 'Bearer ' + adminToken };

  // 5. Create permissions
  console.log('Create permissions...');
  await request('POST', '/api/permissions', { id: 'perm_dashboard', name: '查看仪表盘', resource: '/dashboard', action: 'GET' }, h);
  await request('POST', '/api/permissions', { id: 'perm_report', name: '查看报表', resource: '/report', action: 'GET' }, h);
  await request('POST', '/api/permissions', { id: 'perm_settings', name: '系统设置', resource: '/settings', action: 'GET' }, h);

  // 6. Create roles
  console.log('Create roles...');
  await request('POST', '/api/roles', { id: 'role_a', name: '角色A', description: '只能看仪表盘', parent_ids: [] }, h);
  await request('POST', '/api/roles', { id: 'role_b', name: '角色B', description: '能看仪表盘和报表', parent_ids: [] }, h);

  // 7. Grant permissions to roles
  console.log('Grant permissions...');
  await request('POST', '/api/roles/role_a/permissions', { permission_id: 'perm_dashboard' }, h);
  await request('POST', '/api/roles/role_b/permissions', { permission_id: 'perm_dashboard' }, h);
  await request('POST', '/api/roles/role_b/permissions', { permission_id: 'perm_report' }, h);

  // 8. Create menu tree
  console.log('Create menus...');
  await request('POST', '/api/menus', { id: 'menu_root', parent_id: null, name: '根菜单', path: null, icon: 'home', sort_order: 0, enabled: true, permission_id: null }, h);
  await request('POST', '/api/menus', { id: 'menu_dashboard', parent_id: 'menu_root', name: '仪表盘', path: '/dashboard', icon: 'dashboard', sort_order: 1, enabled: true, permission_id: null }, h);
  await request('POST', '/api/menus', { id: 'menu_report', parent_id: 'menu_root', name: '报表中心', path: '/report', icon: 'chart', sort_order: 2, enabled: true, permission_id: null }, h);
  await request('POST', '/api/menus', { id: 'menu_settings', parent_id: 'menu_root', name: '系统设置', path: '/settings', icon: 'gear', sort_order: 3, enabled: true, permission_id: null }, h);

  // 9. Bind permissions to menus
  console.log('Bind menu permissions...');
  await request('POST', '/api/menus/menu_dashboard/permission', { permission_id: 'perm_dashboard' }, h);
  await request('POST', '/api/menus/menu_report/permission', { permission_id: 'perm_report' }, h);
  await request('POST', '/api/menus/menu_settings/permission', { permission_id: 'perm_settings' }, h);

  // 10. Assign roles to users
  console.log('Assign roles...');
  await request('POST', '/api/users/' + useraId + '/roles', { role_id: 'role_a' }, h);
  await request('POST', '/api/users/' + userbId + '/roles', { role_id: 'role_b' }, h);

  console.log('=== INIT DONE ===');
  console.log('admin_id=' + adminId);
  console.log('usera_id=' + useraId);
  console.log('userb_id=' + userbId);
}

main().catch(e => { console.error(e); process.exit(1); });
