import urllib.request
import json

BASE = 'http://127.0.0.1:38080'

def request(method, path, body=None, headers=None):
    url = BASE + path
    data = json.dumps(body).encode('utf-8') if body else None
    req = urllib.request.Request(url, data=data, method=method)
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    if data:
        req.add_header('Content-Type', 'application/json')
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode('utf-8'))
        except:
            return {"error": str(e.code)}

def login(username, password):
    r = request('POST', '/api/auth/login', {'username': username, 'password': password})
    return r.get('user_id', ''), r.get('token', '')

def main():
    # Ensure admin exists
    r = request('POST', '/api/auth/register', {'username': 'admin', 'password': 'admin123'})
    admin_id, admin_token = login('admin', 'admin123')
    print("admin_id=" + admin_id)

    # Ensure usera exists
    r = request('POST', '/api/auth/register', {'username': 'usera', 'password': 'usera123'})
    usera_id, usera_token = login('usera', 'usera123')
    print("usera_id=" + usera_id)

    # Ensure userb exists
    r = request('POST', '/api/auth/register', {'username': 'userb', 'password': 'userb123'})
    userb_id, userb_token = login('userb', 'userb123')
    print("userb_id=" + userb_id)

    h = {'Authorization': 'Bearer ' + admin_token}

    # Create permissions
    request('POST', '/api/permissions', {'id': 'perm_dashboard', 'name': '查看仪表盘', 'resource': '/dashboard', 'action': 'GET'}, h)
    request('POST', '/api/permissions', {'id': 'perm_report', 'name': '查看报表', 'resource': '/report', 'action': 'GET'}, h)
    request('POST', '/api/permissions', {'id': 'perm_settings', 'name': '系统设置', 'resource': '/settings', 'action': 'GET'}, h)

    # Create roles
    request('POST', '/api/roles', {'id': 'role_a', 'name': '角色A', 'description': '只能看仪表盘', 'parent_ids': []}, h)
    request('POST', '/api/roles', {'id': 'role_b', 'name': '角色B', 'description': '能看仪表盘和报表', 'parent_ids': []}, h)

    # Grant permissions to roles
    request('POST', '/api/roles/role_a/permissions', {'permission_id': 'perm_dashboard'}, h)
    request('POST', '/api/roles/role_b/permissions', {'permission_id': 'perm_dashboard'}, h)
    request('POST', '/api/roles/role_b/permissions', {'permission_id': 'perm_report'}, h)

    # Create menu tree
    request('POST', '/api/menus', {'id': 'menu_root', 'parent_id': None, 'name': '根菜单', 'path': None, 'icon': 'home', 'sort_order': 0, 'enabled': True, 'permission_id': None}, h)
    request('POST', '/api/menus', {'id': 'menu_dashboard', 'parent_id': 'menu_root', 'name': '仪表盘', 'path': '/dashboard', 'icon': 'dashboard', 'sort_order': 1, 'enabled': True, 'permission_id': None}, h)
    request('POST', '/api/menus', {'id': 'menu_report', 'parent_id': 'menu_root', 'name': '报表中心', 'path': '/report', 'icon': 'chart', 'sort_order': 2, 'enabled': True, 'permission_id': None}, h)
    request('POST', '/api/menus', {'id': 'menu_settings', 'parent_id': 'menu_root', 'name': '系统设置', 'path': '/settings', 'icon': 'gear', 'sort_order': 3, 'enabled': True, 'permission_id': None}, h)

    # Bind permissions to menus
    request('POST', '/api/menus/menu_dashboard/permission', {'permission_id': 'perm_dashboard'}, h)
    request('POST', '/api/menus/menu_report/permission', {'permission_id': 'perm_report'}, h)
    request('POST', '/api/menus/menu_settings/permission', {'permission_id': 'perm_settings'}, h)

    # Assign roles to users
    request('POST', '/api/users/' + usera_id + '/roles', {'role_id': 'role_a'}, h)
    request('POST', '/api/users/' + userb_id + '/roles', {'role_id': 'role_b'}, h)

    # Verify menus
    print("\n--- Verify usera menus ---")
    r = request('GET', '/api/users/' + usera_id + '/menus', headers={'Authorization': 'Bearer ' + usera_token})
    print(json.dumps(r, ensure_ascii=False, indent=2))

    print("\n--- Verify userb menus ---")
    r = request('GET', '/api/users/' + userb_id + '/menus', headers={'Authorization': 'Bearer ' + userb_token})
    print(json.dumps(r, ensure_ascii=False, indent=2))

    print("\n=== INIT DONE ===")

if __name__ == '__main__':
    main()
