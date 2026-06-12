/**
 * RBAC权限管理系统 - 主应用逻辑
 * 纯原生JS，无外部依赖
 */
(function() {
  'use strict';

  // ===== API Helper =====
  var Api = {
    getCsrfToken: function() {
      var meta = document.querySelector('meta[name="csrf-token"]');
      return meta ? meta.getAttribute('content') : (localStorage.getItem('csrf_token') || '');
    },

    getToken: function() {
      return localStorage.getItem('session_token') || '';
    },

    request: function(method, url, data) {
      var headers = {
        'Content-Type': 'application/json'
      };
      var token = Api.getToken();
      if (token) {
        headers['Authorization'] = 'Bearer ' + token;
      }
      var csrf = Api.getCsrfToken();
      if (csrf) {
        headers['X-CSRF-Token'] = csrf;
      }

      var opts = {
        method: method,
        headers: headers
      };
      if (data && method !== 'GET') {
        opts.body = JSON.stringify(data);
      }

      console.log('[Api]', method, url, data || '');

      return fetch(url, opts)
        .then(function(res) {
          if (res.status === 401) {
            console.log('[Api] 401 未授权，跳转登录');
            localStorage.removeItem('session_token');
            localStorage.removeItem('csrf_token');
            window.location.href = 'login.html';
            return Promise.reject(new Error('未授权'));
          }
          if (res.status === 403) {
            console.log('[Api] 403 权限不足');
            App.showToast('权限不足，无法执行此操作', 'error');
            return Promise.reject(new Error('权限不足'));
          }
          return res.json().then(function(json) {
            console.log('[Api] 响应:', url, json);
            // 更新CSRF token
            if (json.csrf_token) {
              localStorage.setItem('csrf_token', json.csrf_token);
              var meta = document.querySelector('meta[name="csrf-token"]');
              if (meta) meta.setAttribute('content', json.csrf_token);
            }
            return json;
          });
        })
        .catch(function(err) {
          console.error('[Api] 请求失败:', method, url, err);
          throw err;
        });
    },

    get: function(url) { return Api.request('GET', url); },
    post: function(url, data) { return Api.request('POST', url, data); },
    put: function(url, data) { return Api.request('PUT', url, data); },
    delete: function(url) { return Api.request('DELETE', url); }
  };

  // ===== Toast =====
  function showToast(msg, type) {
    var container = document.getElementById('toastContainer');
    var el = document.createElement('div');
    el.className = 'toast toast-' + (type || 'info');
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(function() {
      el.classList.add('removing');
      setTimeout(function() {
        if (el.parentNode) el.parentNode.removeChild(el);
      }, 300);
    }, 3000);
  }

  // ===== Modal =====
  function openModal(title, bodyHtml, footerHtml) {
    document.getElementById('modalTitle').textContent = title;
    document.getElementById('modalBody').innerHTML = bodyHtml;
    document.getElementById('modalFooter').innerHTML = footerHtml || '';
    document.getElementById('modalOverlay').classList.add('active');
  }

  function closeModal() {
    document.getElementById('modalOverlay').classList.remove('active');
  }

  // ===== XSS Helper =====
  function escapeHtml(str) {
    if (!str) return '';
    var div = document.createElement('div');
    div.textContent = String(str);
    return div.innerHTML;
  }

  // ===== State =====
  var currentView = 'dashboard';
  var currentUser = null;

  // ===== Navigation =====
  function navigate(view) {
    console.log('[App] 导航到:', view);
    currentView = view;

    // 更新导航高亮
    var items = document.querySelectorAll('.nav-item');
    items.forEach(function(item) {
      item.classList.toggle('active', item.getAttribute('data-view') === view);
    });

    // 更新标题
    var titles = {
      dashboard: '仪表盘',
      roles: '角色管理',
      permissions: '权限管理',
      menus: '菜单管理',
      users: '用户管理',
      audit: '审计日志',
      help: '帮助'
    };
    document.getElementById('topbarTitle').textContent = titles[view] || view;

    // 关闭移动端侧边栏
    closeSidebar();

    // 渲染视图
    renderView(view);
  }

  // ===== Sidebar Toggle =====
  function toggleSidebar() {
    var sidebar = document.getElementById('sidebar');
    var overlay = document.getElementById('sidebarOverlay');
    sidebar.classList.toggle('open');
    overlay.classList.toggle('active');
  }

  function closeSidebar() {
    var sidebar = document.getElementById('sidebar');
    var overlay = document.getElementById('sidebarOverlay');
    sidebar.classList.remove('open');
    overlay.classList.remove('active');
  }

  // ===== Logout =====
  function logout() {
    console.log('[App] 退出登录');
    Api.post('/api/auth/logout').catch(function() {}).finally(function() {
      localStorage.removeItem('session_token');
      localStorage.removeItem('user_id');
      localStorage.removeItem('username');
      localStorage.removeItem('csrf_token');
      window.location.href = 'login.html';
    });
  }

  // ===== Render View =====
  function renderView(view) {
    var area = document.getElementById('contentArea');
    area.innerHTML = '<div class="loading"><div class="spinner"></div>加载中...</div>';

    switch (view) {
      case 'dashboard': renderDashboard(area); break;
      case 'roles': renderRoles(area); break;
      case 'permissions': renderPermissions(area); break;
      case 'menus': renderMenus(area); break;
      case 'users': renderUsers(area); break;
      case 'audit': renderAudit(area); break;
      case 'dbdata': renderDbData(area); break;
      case 'help': renderHelp(area); break;
      default:
        area.innerHTML = '<div class="permission-denied"><div class="icon">&#9888;</div><h3>未知页面</h3><p>请检查导航链接</p></div>';
    }
  }

  // ===== Dashboard =====
  function renderDashboard(area) {
    console.log('[Dashboard] 加载仪表盘');
    Promise.all([
      Api.get('/api/users').catch(function() { return []; }),
      Api.get('/api/roles').catch(function() { return []; }),
      Api.get('/api/permissions').catch(function() { return []; })
    ]).then(function(results) {
      var users = Array.isArray(results[0]) ? results[0] : (results[0].data || []);
      var roles = Array.isArray(results[1]) ? results[1] : (results[1].data || []);
      var perms = Array.isArray(results[2]) ? results[2] : (results[2].data || []);

      var html = '<div class="stats-grid">';
      html += '<div class="stat-card"><div class="stat-icon">&#9787;</div><div class="stat-label">用户总数</div><div class="stat-value">' + users.length + '</div></div>';
      html += '<div class="stat-card"><div class="stat-icon">&#9830;</div><div class="stat-label">角色总数</div><div class="stat-value">' + roles.length + '</div></div>';
      html += '<div class="stat-card"><div class="stat-icon">&#10070;</div><div class="stat-label">权限总数</div><div class="stat-value">' + perms.length + '</div></div>';
      html += '</div>';

      // 最近活动
      html += '<div class="table-container">';
      html += '<div class="table-header"><h3>最近活动</h3></div>';
      html += '<table><thead><tr><th>时间</th><th>用户</th><th>操作</th><th>详情</th></tr></thead>';
      html += '<tbody id="recentActivity"><tr><td colspan="4" class="table-empty">加载中...</td></tr></tbody></table></div>';

      area.innerHTML = html;

      // 加载审计日志
      Api.get('/api/audit?limit=5').then(function(data) {
        var logs = Array.isArray(data) ? data : (data.data || data.items || []);
        var tbody = document.getElementById('recentActivity');
        if (logs.length === 0) {
          tbody.innerHTML = '<tr><td colspan="4" class="table-empty">暂无活动记录</td></tr>';
          return;
        }
        tbody.innerHTML = '';
        logs.forEach(function(log) {
          var tr = document.createElement('tr');
          var tdTime = document.createElement('td');
          tdTime.textContent = log.created_at || log.time || '-';
          var tdUser = document.createElement('td');
          tdUser.textContent = log.username || log.user || '-';
          var tdAction = document.createElement('td');
          tdAction.textContent = log.action || '-';
          var tdDetail = document.createElement('td');
          tdDetail.className = 'audit-detail';
          tdDetail.textContent = log.detail || log.details || '-';
          tr.appendChild(tdTime);
          tr.appendChild(tdUser);
          tr.appendChild(tdAction);
          tr.appendChild(tdDetail);
          tbody.appendChild(tr);
        });
      }).catch(function() {
        var tbody = document.getElementById('recentActivity');
        tbody.innerHTML = '<tr><td colspan="4" class="table-empty">无法加载活动记录</td></tr>';
      });
    });
  }

  // ===== Roles =====
  var rolesPage = 1;

  function renderRoles(area) {
    console.log('[Roles] 加载角色列表');
    Api.get('/api/roles').then(function(data) {
      var roles = Array.isArray(data) ? data : (data.data || []);
      var html = '<div class="table-container">';
      html += '<div class="table-header"><h3>角色列表</h3><button class="btn btn-primary btn-sm" onclick="App.showCreateRole()">新建角色</button></div>';
      html += '<table><thead><tr><th>ID</th><th>名称</th><th>描述</th><th>父角色</th><th>权限数</th><th>操作</th></tr></thead>';
      html += '<tbody id="rolesBody"></tbody></table></div>';
      area.innerHTML = html;

      var tbody = document.getElementById('rolesBody');
      if (roles.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="table-empty">暂无角色</td></tr>';
        return;
      }
      roles.forEach(function(role) {
        var tr = document.createElement('tr');
        var fields = [
          String(role.id || '-'),
          role.name || '-',
          role.description || '-',
          role.parent_name || (role.parent_id ? 'ID:' + role.parent_id : '-'),
          String((role.permissions || []).length),
          ''
        ];
        for (var i = 0; i < fields.length - 1; i++) {
          var td = document.createElement('td');
          td.textContent = fields[i];
          tr.appendChild(td);
        }
        var tdAction = document.createElement('td');
        tdAction.className = 'btn-group';
        var editBtn = document.createElement('button');
        editBtn.className = 'btn btn-outline btn-sm';
        editBtn.textContent = '编辑';
        editBtn.setAttribute('data-id', role.id);
        editBtn.addEventListener('click', function() { App.showEditRole(this.getAttribute('data-id')); });
        tdAction.appendChild(editBtn);

        var permBtn = document.createElement('button');
        permBtn.className = 'btn btn-outline btn-sm';
        permBtn.textContent = '权限';
        permBtn.setAttribute('data-id', role.id);
        permBtn.addEventListener('click', function() { App.showRolePermissions(this.getAttribute('data-id')); });
        tdAction.appendChild(permBtn);

        var delBtn = document.createElement('button');
        delBtn.className = 'btn btn-danger btn-sm';
        delBtn.textContent = '删除';
        delBtn.setAttribute('data-id', role.id);
        delBtn.addEventListener('click', function() { App.deleteRole(this.getAttribute('data-id')); });
        tdAction.appendChild(delBtn);

        tr.appendChild(tdAction);
        tbody.appendChild(tr);
      });
    }).catch(function() {
      area.innerHTML = '<div class="permission-denied"><div class="icon">&#9888;</div><h3>加载失败</h3><p>无法获取角色列表</p></div>';
    });
  }

  function showCreateRole() {
    console.log('[Roles] 新建角色');
    var body = '<form id="createRoleForm">';
    body += '<div class="form-group"><label>角色ID</label><input type="text" class="form-control" id="roleId" placeholder="如: role_admin" required></div>';
    body += '<div class="form-group"><label>角色名称</label><input type="text" class="form-control" id="roleName" required></div>';
    body += '<div class="form-group"><label>描述</label><input type="text" class="form-control" id="roleDesc"></div>';
    body += '<div class="form-group"><label>父角色ID</label><input type="text" class="form-control" id="roleParentId" placeholder="留空表示顶级角色"></div>';
    body += '</form>';
    var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
    footer += '<button class="btn btn-primary" onclick="App.submitCreateRole()">创建</button>';
    openModal('新建角色', body, footer);
  }

  function submitCreateRole() {
    var id = document.getElementById('roleId').value.trim();
    var name = document.getElementById('roleName').value.trim();
    var desc = document.getElementById('roleDesc').value.trim();
    var parentId = document.getElementById('roleParentId').value.trim();
    if (!id || !name) { showToast('请输入角色ID和名称', 'error'); return; }
    var data = { id: id, name: name, description: desc, parent_ids: parentId ? [parentId] : [] };
    console.log('[Roles] 提交创建角色:', data);
    Api.post('/api/roles', data).then(function(res) {
      if (res.ok || res.id) {
        showToast('角色创建成功', 'success');
        closeModal();
        renderView('roles');
      } else {
        var msg = res.error || '创建失败';
        if (msg.indexOf('already exists') >= 0) msg = '角色ID已存在';
        showToast(msg, 'error');
      }
    }).catch(function(err) {
      showToast('请求失败: ' + (err.message || '网络错误'), 'error');
    });
  }

  function showEditRole(id) {
    console.log('[Roles] 编辑角色:', id);
    Api.get('/api/roles/' + id).then(function(role) {
      var body = '<form id="editRoleForm">';
      body += '<div class="form-group"><label>角色名称</label><input type="text" class="form-control" id="editRoleName" value="' + escapeHtml(role.name) + '" required></div>';
      body += '<div class="form-group"><label>描述</label><input type="text" class="form-control" id="editRoleDesc" value="' + escapeHtml(role.description || '') + '"></div>';
      body += '<div class="form-group"><label>父角色ID</label><input type="number" class="form-control" id="editRoleParentId" value="' + (role.parent_id || '') + '" placeholder="留空表示顶级角色"></div>';
      body += '</form>';
      var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
      footer += '<button class="btn btn-primary" onclick="App.submitEditRole(\'' + id + '\')">保存</button>';
      openModal('编辑角色', body, footer);
    });
  }

  function submitEditRole(id) {
    var name = document.getElementById('editRoleName').value.trim();
    var desc = document.getElementById('editRoleDesc').value.trim();
    var parentId = document.getElementById('editRoleParentId').value.trim();
    var data = { id: id, name: name, description: desc, parent_ids: parentId ? [parentId] : [] };
    console.log('[Roles] 提交编辑角色:', id, data);
    Api.put('/api/roles/' + id, data).then(function(res) {
      if (res.ok || res.id) {
        showToast('角色更新成功', 'success');
        closeModal();
        renderView('roles');
      } else {
        showToast(res.error || '更新失败', 'error');
      }
    });
  }

  function showRolePermissions(roleId) {
    console.log('[Roles] 管理角色权限:', roleId);
    Promise.all([
      Api.get('/api/roles/' + roleId),
      Api.get('/api/permissions')
    ]).then(function(results) {
      var role = results[0];
      var allPerms = Array.isArray(results[1]) ? results[1] : (results[1].data || []);
      var rolePermIds = (role.permissions || []).map(function(p) { return p.id || p; });

      var body = '<p style="margin-bottom:12px;">角色: <strong>' + escapeHtml(role.name) + '</strong></p>';
      body += '<div class="checkbox-list" id="rolePermList">';
      allPerms.forEach(function(perm) {
        var checked = rolePermIds.indexOf(perm.id) >= 0 ? 'checked' : '';
        body += '<div class="checkbox-item">';
        body += '<input type="checkbox" id="rp_' + perm.id + '" value="' + perm.id + '" ' + checked + '>';
        body += '<label for="rp_' + perm.id + '">' + escapeHtml(perm.name || perm.code) + '</label>';
        body += '</div>';
      });
      body += '</div>';

      var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
      footer += '<button class="btn btn-primary" onclick="App.submitRolePermissions(\'' + roleId + '\')">保存</button>';
      openModal('管理角色权限', body, footer);
    });
  }

  function submitRolePermissions(roleId) {
    var checkboxes = document.querySelectorAll('#rolePermList input[type="checkbox"]');
    var permIds = [];
    checkboxes.forEach(function(cb) {
      if (cb.checked) permIds.push(cb.value);
    });
    console.log('[Roles] 提交角色权限:', roleId, permIds);
    // 后端只支持逐个添加，这里简单化为批量 POST（忽略取消选中的）
    var promises = permIds.map(function(pid) {
      return Api.post('/api/roles/' + roleId + '/permissions', { permission_id: pid });
    });
    Promise.all(promises).then(function() {
      showToast('权限更新成功', 'success');
      closeModal();
      renderView('roles');
    }).catch(function(err) {
      showToast(err.message || '更新失败', 'error');
    });
  }

  function deleteRole(id) {
    if (!confirm('确定要删除此角色吗？')) return;
    console.log('[Roles] 删除角色:', id);
    Api.delete('/api/roles/' + id).then(function(res) {
      if (res.ok) {
        showToast('角色已删除', 'success');
        renderView('roles');
      } else {
        showToast(res.error || '删除失败', 'error');
      }
    });
  }

  // ===== Permissions =====
  function renderPermissions(area) {
    console.log('[Permissions] 加载权限列表');
    Api.get('/api/permissions').then(function(data) {
      var perms = Array.isArray(data) ? data : (data.data || []);
      var html = '<div class="table-container">';
      html += '<div class="table-header"><h3>权限列表</h3><button class="btn btn-primary btn-sm" onclick="App.showCreatePermission()">新建权限</button></div>';
      html += '<table><thead><tr><th>ID</th><th>资源路径</th><th>名称</th><th>描述</th><th>操作</th></tr></thead>';
      html += '<tbody id="permsBody"></tbody></table></div>';
      area.innerHTML = html;

      var tbody = document.getElementById('permsBody');
      if (perms.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="table-empty">暂无权限</td></tr>';
        return;
      }
      perms.forEach(function(perm) {
        var tr = document.createElement('tr');
        var tdId = document.createElement('td');
        tdId.textContent = perm.id || '-';
        tr.appendChild(tdId);
        var tdResource = document.createElement('td');
        tdResource.textContent = (perm.resource || '-') + ' [' + (perm.action || '-') + ']';
        tr.appendChild(tdResource);
        var tdName = document.createElement('td');
        tdName.textContent = perm.name || '-';
        tr.appendChild(tdName);
        var tdDesc = document.createElement('td');
        tdDesc.textContent = perm.description || '-';
        tr.appendChild(tdDesc);
        var tdAction = document.createElement('td');
        tdAction.className = 'btn-group';
        var editBtn = document.createElement('button');
        editBtn.className = 'btn btn-outline btn-sm';
        editBtn.textContent = '编辑';
        editBtn.setAttribute('data-id', perm.id);
        editBtn.addEventListener('click', function() { App.showEditPermission(this.getAttribute('data-id')); });
        tdAction.appendChild(editBtn);
        var delBtn = document.createElement('button');
        delBtn.className = 'btn btn-danger btn-sm';
        delBtn.textContent = '删除';
        delBtn.setAttribute('data-id', perm.id);
        delBtn.addEventListener('click', function() { App.deletePermission(this.getAttribute('data-id')); });
        tdAction.appendChild(delBtn);
        tr.appendChild(tdAction);
        tbody.appendChild(tr);
      });
    }).catch(function() {
      area.innerHTML = '<div class="permission-denied"><div class="icon">&#9888;</div><h3>加载失败</h3><p>无法获取权限列表</p></div>';
    });
  }

  function showCreatePermission() {
    console.log('[Permissions] 新建权限');
    var body = '<form id="createPermForm">';
    body += '<div class="form-group"><label>权限ID</label><input type="text" class="form-control" id="permId" placeholder="如: perm_dashboard" required></div>';
    body += '<div class="form-group"><label>权限名称</label><input type="text" class="form-control" id="permName" required></div>';
    body += '<div class="form-group"><label>资源路径</label><input type="text" class="form-control" id="permResource" placeholder="如: /dashboard" required></div>';
    body += '<div class="form-group"><label>操作</label><input type="text" class="form-control" id="permAction" placeholder="如: GET" required></div>';
    body += '<div class="form-group"><label>描述</label><input type="text" class="form-control" id="permDesc"></div>';
    body += '</form>';
    var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
    footer += '<button class="btn btn-primary" onclick="App.submitCreatePermission()">创建</button>';
    openModal('新建权限', body, footer);
  }

  function submitCreatePermission() {
    var id = document.getElementById('permId').value.trim();
    var name = document.getElementById('permName').value.trim();
    var resource = document.getElementById('permResource').value.trim();
    var action = document.getElementById('permAction').value.trim();
    var desc = document.getElementById('permDesc').value.trim();
    if (!id || !name || !resource || !action) { showToast('请填写所有必填项', 'error'); return; }
    console.log('[Permissions] 提交创建权限:', id, name);
    Api.post('/api/permissions', { id: id, name: name, resource: resource, action: action }).then(function(res) {
      if (res.ok || res.id) {
        showToast('权限创建成功', 'success');
        closeModal();
        renderView('permissions');
      } else {
        var msg = res.error || '创建失败';
        if (msg.indexOf('already exists') >= 0) msg = '权限ID已存在';
        showToast(msg, 'error');
      }
    }).catch(function(err) {
      showToast('请求失败: ' + (err.message || '网络错误'), 'error');
    });
  }

  function showEditPermission(id) {
    console.log('[Permissions] 编辑权限:', id);
    Api.get('/api/permissions/' + id).then(function(perm) {
      var body = '<form id="editPermForm">';
      body += '<div class="form-group"><label>权限名称</label><input type="text" class="form-control" id="editPermName" value="' + escapeHtml(perm.name) + '" required></div>';
      body += '<div class="form-group"><label>资源路径</label><input type="text" class="form-control" id="editPermResource" value="' + escapeHtml(perm.resource || '') + '" required></div>';
      body += '<div class="form-group"><label>操作</label><input type="text" class="form-control" id="editPermAction" value="' + escapeHtml(perm.action || '') + '" required></div>';
      body += '<div class="form-group"><label>描述</label><input type="text" class="form-control" id="editPermDesc" value="' + escapeHtml(perm.description || '') + '"></div>';
      body += '</form>';
      var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
      footer += '<button class="btn btn-primary" onclick="App.submitEditPermission(\'' + id + '\')">保存</button>';
      openModal('编辑权限', body, footer);
    });
  }

  function submitEditPermission(id) {
    var name = document.getElementById('editPermName').value.trim();
    var resource = document.getElementById('editPermResource').value.trim();
    var action = document.getElementById('editPermAction').value.trim();
    var desc = document.getElementById('editPermDesc').value.trim();
    console.log('[Permissions] 提交编辑权限:', id, name);
    Api.put('/api/permissions/' + id, { name: name, resource: resource, action: action }).then(function(res) {
      if (res.ok || res.id) {
        showToast('权限更新成功', 'success');
        closeModal();
        renderView('permissions');
      } else {
        showToast(res.error || '更新失败', 'error');
      }
    });
  }

  function deletePermission(id) {
    if (!confirm('确定要删除此权限吗？')) return;
    console.log('[Permissions] 删除权限:', id);
    Api.delete('/api/permissions/' + id).then(function(res) {
      if (res.ok) {
        showToast('权限已删除', 'success');
        renderView('permissions');
      } else {
        showToast(res.error || '删除失败', 'error');
      }
    });
  }

  // ===== Menus =====
  var menuTree = [];

  function renderMenus(area) {
    console.log('[Menus] 加载菜单树');
    Api.get('/api/menus').then(function(data) {
      menuTree = Array.isArray(data) ? data : (data.data || []);
      var html = '<div class="table-container">';
      html += '<div class="table-header"><h3>菜单管理</h3><button class="btn btn-primary btn-sm" onclick="App.showCreateMenu()">新建菜单</button></div>';
      html += '<div class="tree-container" id="menuTreeContainer"></div>';
      html += '</div>';
      area.innerHTML = html;
      renderMenuTree(menuTree, document.getElementById('menuTreeContainer'), 0);
    }).catch(function() {
      area.innerHTML = '<div class="permission-denied"><div class="icon">&#9888;</div><h3>加载失败</h3><p>无法获取菜单列表</p></div>';
    });
  }

  function renderMenuTree(nodes, container, depth) {
    if (!nodes || nodes.length === 0) return;
    nodes.forEach(function(node) {
      var hasChildren = node.children && node.children.length > 0;
      var nodeEl = document.createElement('div');
      nodeEl.className = 'tree-node';
      nodeEl.setAttribute('data-id', node.id);

      var row = document.createElement('div');
      row.className = 'tree-row';

      // 拖拽手柄
      var drag = document.createElement('span');
      drag.className = 'drag-handle';
      drag.textContent = '\u2630';
      drag.setAttribute('draggable', 'true');
      drag.setAttribute('data-id', node.id);
      drag.addEventListener('dragstart', function(e) {
        e.dataTransfer.setData('text/plain', node.id);
        console.log('[Menus] 拖拽开始:', node.id);
      });
      row.appendChild(drag);

      // 展开/折叠
      var toggle = document.createElement('span');
      toggle.className = 'tree-toggle' + (hasChildren ? '' : ' empty');
      if (hasChildren) {
        toggle.textContent = '\u25B6';
        toggle.classList.add('expanded');
        toggle.addEventListener('click', function(e) {
          e.stopPropagation();
          var childrenEl = nodeEl.querySelector('.tree-children');
          if (childrenEl) {
            childrenEl.classList.toggle('collapsed');
            toggle.classList.toggle('expanded');
          }
        });
      }
      row.appendChild(toggle);

      // 标签
      var label = document.createElement('span');
      label.className = 'tree-label';
      label.textContent = node.name || node.title || ('菜单#' + node.id);
      row.appendChild(label);

      // 权限徽章
      if (node.permissions && node.permissions.length > 0) {
        var badge = document.createElement('span');
        badge.className = 'tree-badge tree-badge-permission';
        badge.textContent = node.permissions.length + '个权限';
        row.appendChild(badge);
      }

      // 操作按钮
      var actions = document.createElement('span');
      actions.className = 'tree-actions';
      var addBtn = document.createElement('button');
      addBtn.className = 'btn btn-outline btn-sm';
      addBtn.textContent = '添加子菜单';
      addBtn.setAttribute('data-parent-id', node.id);
      addBtn.addEventListener('click', function(e) {
        e.stopPropagation();
        App.showCreateMenu(this.getAttribute('data-parent-id'));
      });
      actions.appendChild(addBtn);

      var permBtn = document.createElement('button');
      permBtn.className = 'btn btn-outline btn-sm';
      permBtn.textContent = '权限';
      permBtn.setAttribute('data-id', node.id);
      permBtn.addEventListener('click', function(e) {
        e.stopPropagation();
        App.showMenuPermissions(this.getAttribute('data-id'));
      });
      actions.appendChild(permBtn);

      var editBtn = document.createElement('button');
      editBtn.className = 'btn btn-outline btn-sm';
      editBtn.textContent = '编辑';
      editBtn.setAttribute('data-id', node.id);
      editBtn.addEventListener('click', function(e) {
        e.stopPropagation();
        App.showEditMenu(this.getAttribute('data-id'));
      });
      actions.appendChild(editBtn);

      var delBtn = document.createElement('button');
      delBtn.className = 'btn btn-danger btn-sm';
      delBtn.textContent = '删除';
      delBtn.setAttribute('data-id', node.id);
      delBtn.addEventListener('click', function(e) {
        e.stopPropagation();
        App.deleteMenu(this.getAttribute('data-id'));
      });
      actions.appendChild(delBtn);

      row.appendChild(actions);
      nodeEl.appendChild(row);

      // 子节点
      if (hasChildren) {
        var childrenEl = document.createElement('div');
        childrenEl.className = 'tree-children';
        renderMenuTree(node.children, childrenEl, depth + 1);
        nodeEl.appendChild(childrenEl);
      }

      // 拖放目标
      nodeEl.addEventListener('dragover', function(e) { e.preventDefault(); });
      nodeEl.addEventListener('drop', function(e) {
        e.preventDefault();
        var draggedId = e.dataTransfer.getData('text/plain');
        console.log('[Menus] 拖放:', draggedId, '->', node.id);
        Api.put('/api/menus/' + draggedId + '/move', { parent_id: node.id }).then(function(res) {
          if (res.ok) {
            showToast('菜单移动成功', 'success');
            renderView('menus');
          } else {
            showToast(res.error || '移动失败', 'error');
          }
        });
      });

      container.appendChild(nodeEl);
    });
  }

  function showCreateMenu(parentId) {
    console.log('[Menus] 新建菜单, parentId:', parentId);
    var body = '<form id="createMenuForm">';
    body += '<div class="form-group"><label>菜单ID</label><input type="text" class="form-control" id="menuId" placeholder="如: menu_dashboard" required></div>';
    body += '<div class="form-group"><label>菜单名称</label><input type="text" class="form-control" id="menuName" required></div>';
    body += '<div class="form-group"><label>路径</label><input type="text" class="form-control" id="menuPath" placeholder="/path"></div>';
    body += '<div class="form-group"><label>图标</label><input type="text" class="form-control" id="menuIcon" placeholder="图标名称"></div>';
    body += '<div class="form-group"><label>排序</label><input type="number" class="form-control" id="menuSort" value="0"></div>';
    body += '<div class="form-group"><label>反向代理地址</label><input type="text" class="form-control" id="menuExternalUrl" placeholder="http://upstream:port/path"></div>';
    if (parentId) {
      body += '<div class="form-group"><label>父菜单ID</label><input type="text" class="form-control" id="menuParentId" value="' + parentId + '" readonly></div>';
    } else {
      body += '<div class="form-group"><label>父菜单ID</label><input type="text" class="form-control" id="menuParentId" placeholder="留空表示顶级菜单"></div>';
    }
    body += '</form>';
    var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
    footer += '<button class="btn btn-primary" onclick="App.submitCreateMenu()">创建</button>';
    openModal('新建菜单', body, footer);
  }

  function submitCreateMenu() {
    var id = document.getElementById('menuId').value.trim();
    var name = document.getElementById('menuName').value.trim();
    var path = document.getElementById('menuPath').value.trim();
    var icon = document.getElementById('menuIcon').value.trim();
    var sort = document.getElementById('menuSort').value;
    var externalUrl = document.getElementById('menuExternalUrl').value.trim();
    var parentId = document.getElementById('menuParentId').value.trim();
    if (!id || !name) { showToast('请输入菜单ID和名称', 'error'); return; }
    var data = { id: id, name: name, path: path || null, icon: icon || null, sort_order: parseInt(sort || '0', 10), enabled: true, permission_id: null, external_url: externalUrl || null };
    if (parentId) data.parent_id = parentId;
    else data.parent_id = null;
    console.log('[Menus] 提交创建菜单:', data);
    Api.post('/api/menus', data).then(function(res) {
      if (res.ok || res.id) {
        showToast('菜单创建成功', 'success');
        closeModal();
        renderView('menus');
      } else {
        var msg = res.error || '创建失败';
        if (msg.indexOf('already exists') >= 0) msg = '菜单ID已存在';
        showToast(msg, 'error');
      }
    }).catch(function(err) {
      showToast('请求失败: ' + (err.message || '网络错误'), 'error');
    });
  }

  function showEditMenu(id) {
    console.log('[Menus] 编辑菜单:', id);
    Api.get('/api/menus/' + id).then(function(menu) {
      var body = '<form id="editMenuForm">';
      body += '<div class="form-group"><label>菜单名称</label><input type="text" class="form-control" id="editMenuName" value="' + escapeHtml(menu.name || '') + '" required></div>';
      body += '<div class="form-group"><label>路径</label><input type="text" class="form-control" id="editMenuPath" value="' + escapeHtml(menu.path || '') + '"></div>';
      body += '<div class="form-group"><label>图标</label><input type="text" class="form-control" id="editMenuIcon" value="' + escapeHtml(menu.icon || '') + '"></div>';
      body += '<div class="form-group"><label>排序</label><input type="number" class="form-control" id="editMenuSort" value="' + (menu.sort || 0) + '"></div>';
      body += '<div class="form-group"><label>反向代理地址</label><input type="text" class="form-control" id="editMenuExternalUrl" value="' + escapeHtml(menu.external_url || '') + '" placeholder="http://upstream:port/path"></div>';
      body += '<div class="form-group"><label>父菜单ID</label><input type="number" class="form-control" id="editMenuParentId" value="' + (menu.parent_id || '') + '" placeholder="留空表示顶级菜单"></div>';
      body += '</form>';
      var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
      footer += '<button class="btn btn-primary" onclick="App.submitEditMenu(\'' + id + '\')">保存</button>';
      openModal('编辑菜单', body, footer);
    });
  }

  function submitEditMenu(id) {
    var name = document.getElementById('editMenuName').value.trim();
    var path = document.getElementById('editMenuPath').value.trim();
    var icon = document.getElementById('editMenuIcon').value.trim();
    var sort = document.getElementById('editMenuSort').value;
    var externalUrl = document.getElementById('editMenuExternalUrl').value.trim();
    var parentId = document.getElementById('editMenuParentId').value.trim();
    var data = { name: name, path: path || null, icon: icon || null, sort_order: parseInt(sort || '0', 10), external_url: externalUrl || null };
    if (parentId) data.parent_id = parentId;
    else data.parent_id = null;
    console.log('[Menus] 提交编辑菜单:', id, data);
    Api.put('/api/menus/' + id, data).then(function(res) {
      if (res.ok || res.id) {
        showToast('菜单更新成功', 'success');
        closeModal();
        renderView('menus');
      } else {
        showToast(res.error || '更新失败', 'error');
      }
    });
  }

  function showMenuPermissions(menuId) {
    console.log('[Menus] 管理菜单权限:', menuId);
    Promise.all([
      Api.get('/api/menus/' + menuId),
      Api.get('/api/permissions')
    ]).then(function(results) {
      var menu = results[0];
      var allPerms = Array.isArray(results[1]) ? results[1] : (results[1].data || []);
      var menuPermIds = (menu.permissions || []).map(function(p) { return p.id || p; });

      var body = '<p style="margin-bottom:12px;">菜单: <strong>' + escapeHtml(menu.name || menu.title) + '</strong></p>';
      body += '<div class="checkbox-list" id="menuPermList">';
      allPerms.forEach(function(perm) {
        var checked = menuPermIds.indexOf(perm.id) >= 0 ? 'checked' : '';
        body += '<div class="checkbox-item">';
        body += '<input type="checkbox" id="mp_' + perm.id + '" value="' + perm.id + '" ' + checked + '>';
        body += '<label for="mp_' + perm.id + '">' + escapeHtml(perm.name || perm.code) + '</label>';
        body += '</div>';
      });
      body += '</div>';

      var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
      footer += '<button class="btn btn-primary" onclick="App.submitMenuPermissions(\'' + menuId + '\')">保存</button>';
      openModal('管理菜单权限', body, footer);
    });
  }

  function submitMenuPermissions(menuId) {
    var checkboxes = document.querySelectorAll('#menuPermList input[type="checkbox"]');
    var permIds = [];
    checkboxes.forEach(function(cb) {
      if (cb.checked) permIds.push(cb.value);
    });
    console.log('[Menus] 提交菜单权限:', menuId, permIds);
    var promises = permIds.map(function(pid) {
      return Api.post('/api/menus/' + menuId + '/permission', { permission_id: pid });
    });
    Promise.all(promises).then(function() {
      showToast('权限更新成功', 'success');
      closeModal();
      renderView('menus');
    }).catch(function(err) {
      showToast(err.message || '更新失败', 'error');
    });
  }

  function deleteMenu(id) {
    if (!confirm('确定要删除此菜单吗？子菜单也会被删除。')) return;
    console.log('[Menus] 删除菜单:', id);
    Api.delete('/api/menus/' + id).then(function(res) {
      if (res.ok) {
        showToast('菜单已删除', 'success');
        renderView('menus');
      } else {
        showToast(res.error || '删除失败', 'error');
      }
    });
  }

  // ===== Users =====
  var usersPage = 1;

  function renderUsers(area) {
    console.log('[Users] 加载用户列表');
    Api.get('/api/users').then(function(data) {
      var users = Array.isArray(data) ? data : (data.data || []);
      var html = '<div class="table-container">';
      html += '<div class="table-header"><h3>用户列表</h3></div>';
      html += '<table><thead><tr><th>ID</th><th>用户名</th><th>手机号</th><th>角色</th><th>操作</th></tr></thead>';
      html += '<tbody id="usersBody"></tbody></table></div>';
      area.innerHTML = html;

      var tbody = document.getElementById('usersBody');
      if (users.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="table-empty">暂无用户</td></tr>';
        return;
      }
      users.forEach(function(user) {
        var tr = document.createElement('tr');
        var tdId = document.createElement('td');
        tdId.textContent = user.id || '-';
        tr.appendChild(tdId);
        var tdName = document.createElement('td');
        tdName.textContent = user.username || '-';
        tr.appendChild(tdName);
        var tdPhone = document.createElement('td');
        tdPhone.textContent = user.phone || '-';
        tr.appendChild(tdPhone);
        var tdRoles = document.createElement('td');
        if (user.roles && user.roles.length > 0) {
          user.roles.forEach(function(role, idx) {
            if (idx > 0) tdRoles.appendChild(document.createTextNode(', '));
            var badge = document.createElement('span');
            badge.className = 'badge badge-primary';
            badge.textContent = role.name || role;
            tdRoles.appendChild(badge);
          });
        } else {
          tdRoles.textContent = '-';
        }
        tr.appendChild(tdRoles);
        var tdAction = document.createElement('td');
        tdAction.className = 'btn-group';
        var roleBtn = document.createElement('button');
        roleBtn.className = 'btn btn-outline btn-sm';
        roleBtn.textContent = '角色';
        roleBtn.setAttribute('data-id', user.id);
        roleBtn.addEventListener('click', function() { App.showUserRoles(this.getAttribute('data-id')); });
        tdAction.appendChild(roleBtn);
        tr.appendChild(tdAction);
        tbody.appendChild(tr);
      });
    }).catch(function() {
      area.innerHTML = '<div class="permission-denied"><div class="icon">&#9888;</div><h3>加载失败</h3><p>无法获取用户列表</p></div>';
    });
  }

  function showUserRoles(userId) {
    console.log('[Users] 管理用户角色:', userId);
    Promise.all([
      Api.get('/api/users/' + userId),
      Api.get('/api/roles')
    ]).then(function(results) {
      var user = results[0];
      var allRoles = Array.isArray(results[1]) ? results[1] : (results[1].data || []);
      var userRoleIds = (user.roles || []).map(function(r) { return r.id || r; });

      var body = '<p style="margin-bottom:12px;">用户: <strong>' + escapeHtml(user.username) + '</strong></p>';
      body += '<div class="checkbox-list" id="userRoleList">';
      allRoles.forEach(function(role) {
        var checked = userRoleIds.indexOf(role.id) >= 0 ? 'checked' : '';
        body += '<div class="checkbox-item">';
        body += '<input type="checkbox" id="ur_' + role.id + '" value="' + role.id + '" ' + checked + '>';
        body += '<label for="ur_' + role.id + '">' + escapeHtml(role.name) + '</label>';
        body += '</div>';
      });
      body += '</div>';

      var footer = '<button class="btn btn-outline" onclick="App.closeModal()">取消</button>';
      footer += '<button class="btn btn-primary" onclick="App.submitUserRoles(\'' + userId + '\')">保存</button>';
      openModal('管理用户角色', body, footer);
    });
  }

  function submitUserRoles(userId) {
    var checkboxes = document.querySelectorAll('#userRoleList input[type="checkbox"]');
    var roleIds = [];
    checkboxes.forEach(function(cb) {
      if (cb.checked) roleIds.push(cb.value);
    });
    console.log('[Users] 提交用户角色:', userId, roleIds);
    var promises = roleIds.map(function(rid) {
      return Api.post('/api/users/' + userId + '/roles', { role_id: rid });
    });
    Promise.all(promises).then(function() {
      showToast('角色更新成功', 'success');
      closeModal();
      renderView('users');
    }).catch(function(err) {
      showToast(err.message || '更新失败', 'error');
    });
  }

  // ===== Audit Log =====
  var auditPage = 1;

  function renderAudit(area) {
    console.log('[Audit] 加载审计日志, page:', auditPage);
    Api.get('/api/audit?page=' + auditPage + '&limit=20').then(function(data) {
      var logs = Array.isArray(data) ? data : (data.data || data.items || []);
      var totalPages = data.total_pages || data.pages || 1;

      var html = '<div class="table-container">';
      html += '<div class="table-header"><h3>审计日志</h3></div>';
      html += '<table><thead><tr><th>时间</th><th>用户</th><th>操作</th><th>目标</th><th>详情</th></tr></thead>';
      html += '<tbody id="auditBody"></tbody></table>';
      html += '<div class="pagination" id="auditPagination"></div>';
      html += '</div>';
      area.innerHTML = html;

      var tbody = document.getElementById('auditBody');
      if (logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="table-empty">暂无审计记录</td></tr>';
        return;
      }
      logs.forEach(function(log) {
        var tr = document.createElement('tr');
        var tdTime = document.createElement('td');
        tdTime.textContent = log.created_at || log.time || '-';
        tr.appendChild(tdTime);
        var tdUser = document.createElement('td');
        tdUser.textContent = log.username || log.user || '-';
        tr.appendChild(tdUser);
        var tdAction = document.createElement('td');
        tdAction.textContent = log.action || '-';
        tr.appendChild(tdAction);
        var tdTarget = document.createElement('td');
        tdTarget.textContent = log.target || log.resource || '-';
        tr.appendChild(tdTarget);
        var tdDetail = document.createElement('td');
        tdDetail.className = 'audit-detail';
        tdDetail.textContent = log.detail || log.details || '-';
        tr.appendChild(tdDetail);
        tbody.appendChild(tr);
      });

      // 分页
      var pagDiv = document.getElementById('auditPagination');
      var prevBtn = document.createElement('button');
      prevBtn.textContent = '上一页';
      prevBtn.disabled = auditPage <= 1;
      prevBtn.addEventListener('click', function() { auditPage--; renderAudit(area); });
      pagDiv.appendChild(prevBtn);

      var pageInfo = document.createElement('span');
      pageInfo.style.margin = '0 12px';
      pageInfo.textContent = '第 ' + auditPage + ' / ' + totalPages + ' 页';
      pagDiv.appendChild(pageInfo);

      var nextBtn = document.createElement('button');
      nextBtn.textContent = '下一页';
      nextBtn.disabled = auditPage >= totalPages;
      nextBtn.addEventListener('click', function() { auditPage++; renderAudit(area); });
      pagDiv.appendChild(nextBtn);
    }).catch(function() {
      area.innerHTML = '<div class="permission-denied"><div class="icon">&#9888;</div><h3>加载失败</h3><p>无法获取审计日志</p></div>';
    });
  }

  // ===== DB Data =====
  function renderDbData(area) {
    console.log('[DbData] 加载数据库原始数据');
    var cf = 'users';
    var html = '<div class="table-header"><h2>&#128187; RocksDB 原始数据</h2></div>';
    html += '<div class="form-group" style="margin:16px 0;">';
    html += '<label>选择列族：</label>';
    html += '<select class="form-control" id="dbCfSelect" onchange="App.loadDbData(this.value)" style="width:auto;display:inline-block;">';
    var cfs = ['users','roles','permissions','policies','menu_tree','sms_codes','captcha_codes','sessions','config','audit_log'];
    cfs.forEach(function(c) {
      html += '<option value="' + c + '"' + (c === cf ? ' selected' : '') + '>' + c + '</option>';
    });
    html += '</select></div>';
    html += '<div id="dbDataTable">加载中...</div>';
    area.innerHTML = html;
    loadDbData(cf);
  }

  function loadDbData(cf) {
    console.log('[DbData] 加载列族:', cf);
    var container = document.getElementById('dbDataTable');
    if (!container) return;
    container.innerHTML = '<div class="loading"><div class="spinner"></div>加载中...</div>';
    Api.get('/api/admin/db-data?cf=' + encodeURIComponent(cf)).then(function(data) {
      var items = data.items || [];
      if (items.length === 0) {
        container.innerHTML = '<div class="permission-denied"><div class="icon">&#128196;</div><h3>暂无数据</h3></div>';
        return;
      }
      var html = '<div style="overflow-x:auto;"><table><thead><tr><th style="min-width:120px;">Key</th><th style="min-width:200px;">Value</th></tr></thead><tbody>';
      items.forEach(function(item) {
        var key = escapeHtml(item.key || '');
        var val = escapeHtml(item.value || '');
        html += '<tr><td style="white-space:pre-wrap;word-break:break-all;font-family:monospace;font-size:12px;">' + key + '</td>';
        html += '<td style="white-space:pre-wrap;word-break:break-all;font-family:monospace;font-size:12px;">' + val + '</td></tr>';
      });
      html += '</tbody></table></div>';
      html += '<p style="margin-top:8px;color:var(--gray-500);font-size:12px;">共 ' + items.length + ' 条记录（最多展示 200 条）</p>';
      container.innerHTML = html;
    }).catch(function(err) {
      console.error('[DbData] 加载失败:', err);
      container.innerHTML = '<div class="permission-denied"><div class="icon">&#9888;</div><h3>加载失败</h3><p>' + escapeHtml(err.message || '无权访问') + '</p></div>';
    });
  }

  // ===== Help =====
  function renderHelp(area) {
    console.log('[Help] 加载帮助内容');
    Api.get('/api/help').then(function(data) {
      var content = data.content || data.markdown || data.html || '';
      if (!content) {
        area.innerHTML = '<div class="help-content"><h2>帮助</h2><p>暂无帮助内容</p></div>';
        return;
      }
      // 如果返回的是markdown，做简单渲染
      if (data.markdown || data.content) {
        var html = simpleMarkdown(content);
        area.innerHTML = '<div class="help-content">' + html + '</div>';
      } else {
        // 已经是HTML
        var div = document.createElement('div');
        div.className = 'help-content';
        div.textContent = content; // XSS安全
        area.innerHTML = '';
        area.appendChild(div);
      }
    }).catch(function() {
      area.innerHTML = '<div class="help-content"><h2>帮助</h2><p>无法加载帮助内容</p></div>';
    });
  }

  // 简易Markdown渲染（仅支持基本语法）
  function simpleMarkdown(text) {
    if (!text) return '';
    var html = escapeHtml(text);
    // 标题
    html = html.replace(/^### (.+)$/gm, '<h3>$1</h3>');
    html = html.replace(/^## (.+)$/gm, '<h2>$1</h2>');
    html = html.replace(/^# (.+)$/gm, '<h1>$1</h1>');
    // 粗体/斜体
    html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
    html = html.replace(/\*(.+?)\*/g, '<em>$1</em>');
    // 行内代码
    html = html.replace(/`([^`]+)`/g, '<code>$1</code>');
    // 列表
    html = html.replace(/^- (.+)$/gm, '<li>$1</li>');
    html = html.replace(/(<li>.*<\/li>\n?)+/g, '<ul>$&</ul>');
    // 段落
    html = html.replace(/\n\n/g, '</p><p>');
    html = '<p>' + html + '</p>';
    // 清理空段落
    html = html.replace(/<p>\s*<\/p>/g, '');
    html = html.replace(/<p>\s*(<h[1-3]>)/g, '$1');
    html = html.replace(/(<\/h[1-3]>)\s*<\/p>/g, '$1');
    html = html.replace(/<p>\s*(<ul>)/g, '$1');
    html = html.replace(/(<\/ul>)\s*<\/p>/g, '$1');
    return html;
  }

  // ===== Session Check =====
  function checkSession() {
    var token = localStorage.getItem('session_token');
    if (!token) {
      console.log('[App] 无会话令牌，跳转登录');
      window.location.href = 'login.html';
      return Promise.reject(new Error('no token'));
    }
    console.log('[App] 检查会话有效性');
    return Api.get('/api/auth/me').then(function(data) {
      currentUser = data;
      var userName = data.username || data.name || '用户';
      document.getElementById('userName').textContent = userName;
      document.getElementById('userAvatar').textContent = userName.charAt(0).toUpperCase();
      document.getElementById('topbarUser').textContent = userName;
      // 更新CSRF
      if (data.csrf_token) {
        localStorage.setItem('csrf_token', data.csrf_token);
        var meta = document.querySelector('meta[name="csrf-token"]');
        if (meta) meta.setAttribute('content', data.csrf_token);
      }
      return data;
    }).catch(function() {
      console.log('[App] 会话无效，跳转登录');
      localStorage.removeItem('session_token');
      localStorage.removeItem('user_id');
      localStorage.removeItem('username');
      window.location.href = 'login.html';
    });
  }

  // ===== Load User Menus =====
  function loadUserMenus() {
    var userId = localStorage.getItem('user_id');
    if (!userId) {
      console.log('[App] 无用户ID，无法加载菜单');
      return Promise.resolve([]);
    }
    console.log('[App] 加载用户菜单:', userId);
    return Api.get('/api/users/' + userId + '/menus').then(function(data) {
      var menus = Array.isArray(data) ? data : (data.data || []);
      console.log('[App] 用户菜单:', menus);
      renderSidebarMenus(menus);
      return menus;
    }).catch(function(err) {
      console.error('[App] 加载用户菜单失败:', err);
      return [];
    });
  }

  // ===== Render Sidebar Menus =====
  function renderSidebarMenus(menus) {
    var nav = document.querySelector('.sidebar-nav');
    if (!nav) return;

    // 保留原有静态菜单作为回退，但如果用户有自定义菜单则替换
    if (menus.length === 0) {
      console.log('[App] 无自定义菜单，使用默认导航');
      return;
    }

    // 清空现有导航
    nav.innerHTML = '';

    // 添加仪表盘（默认首页）
    var dashBtn = document.createElement('button');
    dashBtn.className = 'nav-item active';
    dashBtn.setAttribute('data-view', 'dashboard');
    dashBtn.onclick = function() { App.navigate('dashboard'); };
    dashBtn.innerHTML = '<span class="nav-icon">&#9632;</span> 仪表盘';
    nav.appendChild(dashBtn);

    // 递归渲染菜单树
    function appendMenus(nodes, container) {
      nodes.forEach(function(node) {
        var btn = document.createElement('button');
        btn.className = 'nav-item';
        var viewName = node.path ? node.path.replace(/^\//, '').replace(/\//g, '_') : ('menu_' + node.id);
        btn.setAttribute('data-view', viewName);
        btn.setAttribute('data-menu-id', node.id);
        btn.onclick = function() {
          if (node.path) {
            // 有路径的菜单，点击时鉴权
            checkMenuPermission(node.id, node.path);
          } else {
            App.navigate(viewName);
          }
        };
        var icon = node.icon || '&#9632;';
        btn.innerHTML = '<span class="nav-icon">' + icon + '</span> ' + escapeHtml(node.name || node.title || '菜单');
        container.appendChild(btn);

        if (node.children && node.children.length > 0) {
          appendMenus(node.children, container);
        }
      });
    }

    appendMenus(menus, nav);
  }

  // ===== Check Menu Permission =====
  function checkMenuPermission(menuId, path) {
    console.log('[App] 检查菜单权限:', menuId, path);
    // 通过 GET 请求路径来鉴权
    Api.get(path).then(function(data) {
      showToast('访问 ' + path + ' 成功', 'success');
      console.log('[App] 菜单访问成功:', path, data);
    }).catch(function(err) {
      if (err.message === '权限不足') {
        showToast('无权访问 ' + path, 'error');
      } else {
        showToast('访问 ' + path + ' 失败: ' + err.message, 'error');
      }
    });
  }

  // ===== Init =====
  function init() {
    console.log('[App] 初始化应用');
    checkSession().then(function() {
      loadUserMenus();
      navigate('dashboard');
    });
  }

  // ===== Public API =====
  window.App = {
    navigate: navigate,
    toggleSidebar: toggleSidebar,
    logout: logout,
    closeModal: closeModal,
    showToast: showToast,
    // Roles
    showCreateRole: showCreateRole,
    submitCreateRole: submitCreateRole,
    showEditRole: showEditRole,
    submitEditRole: submitEditRole,
    showRolePermissions: showRolePermissions,
    submitRolePermissions: submitRolePermissions,
    deleteRole: deleteRole,
    // Permissions
    showCreatePermission: showCreatePermission,
    submitCreatePermission: submitCreatePermission,
    showEditPermission: showEditPermission,
    submitEditPermission: submitEditPermission,
    deletePermission: deletePermission,
    // Menus
    showCreateMenu: showCreateMenu,
    submitCreateMenu: submitCreateMenu,
    showEditMenu: showEditMenu,
    submitEditMenu: submitEditMenu,
    showMenuPermissions: showMenuPermissions,
    submitMenuPermissions: submitMenuPermissions,
    deleteMenu: deleteMenu,
    // Users
    showUserRoles: showUserRoles,
    submitUserRoles: submitUserRoles,
    // Audit
    // DB Data
    loadDbData: loadDbData,
    // Help
  };

  // 启动
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
