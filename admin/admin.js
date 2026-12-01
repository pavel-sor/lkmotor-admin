// Заменяем import { csrfHeaders } from '/src/csrf.js'; на встроенную функцию:
function getCsrfToken() {
    const match = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : '';
}

function csrfHeaders(extra = {}) {
    return {
        ...extra,
        'X-CSRF-Token': getCsrfToken()
    };
}

// ===================================================
// Защита от XSS
// ===================================================
function escapeHtml(text) {
    if (!text) return '';
    return text.toString()
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

document.addEventListener('DOMContentLoaded', async () => {
    const toast = document.getElementById('toast') || document.getElementById('authToast');

    function showToast(msg) {
        if (!toast) return;
        toast.textContent = msg;
        toast.classList.add('show');
        setTimeout(() => toast.classList.remove('show'), 3000);
    }

    function formatDate(dateStr) {
        if (!dateStr) return '—';
        const [y, m, d] = dateStr.split('-');
        return `${d}.${m}.${y}`;
    }

    function getContractStatus(endDateStr) {
        if (!endDateStr) return { status: 'active', label: 'Бессрочно', class: 'status-active', daysLeft: 999 };

        const today = new Date();
        today.setHours(0, 0, 0, 0);

        const [y, m, d] = endDateStr.split('-').map(Number);
        const end = new Date(y, m - 1, d);
        end.setHours(0, 0, 0, 0);

        const diffTime = end.getTime() - today.getTime();
        const daysLeft = Math.floor(diffTime / (1000 * 60 * 60 * 24));

        if (daysLeft < 0) {
            return { status: 'expired', label: '⛔ Доступ закрыт', class: 'status-expired', daysLeft };
        } else if (daysLeft <= 30) {
            return { status: 'warning', label: `⚠️ Истекает (${daysLeft} дн.)`, class: 'status-warning', daysLeft };
        } else {
            return { status: 'active', label: `✅ Действует (${daysLeft} дн.)`, class: 'status-active', daysLeft };
        }
    }

    function copyToClipboard(text) {
        navigator.clipboard.writeText(text).then(() => {
            showToast('✅ Скопировано в буфер обмена!');
        }).catch(() => {
            showToast('Скопируйте текст вручную');
        });
    }

    function formatCredentials(user, password) {
        // Подтягиваем данные менеджера: сначала из user, потом из кеша по manager_id
        let mgrName = user.managerName || '';
        let mgrPhone = user.managerPhone || '';

        if ((!mgrName || !mgrPhone) && user.manager_id) {
            const mgr = managersListCache.find(m => String(m.id) === String(user.manager_id));
            if (mgr) {
                mgrName = mgrName || mgr.full_name || '';
                mgrPhone = mgrPhone || mgr.phone || '';
            }
        }

        const prod = Array.isArray(user.productTypes)
            ? user.productTypes.join(', ')
            : (user.productType || '—');

        return `ДОСТУП В ЛИЧНЫЙ КАБИНЕТ ООО «ЛК-Мотор»
==================================================
Клиент: ${user.company || '—'}
ИНН: ${user.inn || '—'}
Телефон клиента: ${user.phone || '—'}
Email клиента: ${user.email || '—'}
Логин: ${user.username || '—'}
Пароль: ${password || 'Установлен администратором'}

УСЛОВИЯ ДОГОВОРА:
Номер договора: ${user.contractNumber || '—'}
Период действия: с ${formatDate(user.contractStartDate)} по ${formatDate(user.contractEndDate)}
Виды продукции: ${prod}
Базис поставки: ${user.deliveryAddress || '—'}

ПЕРСОНАЛЬНЫЙ МЕНЕДЖЕР:
ФИО: ${mgrName || '—'}
Телефон: ${mgrPhone || '—'}

Вход в кабинет: ${window.location.origin}/admin/login.html
==================================================`;
    }

    // ===================================================
    // 1. АВТОРИЗАЦИЯ (login.html)
    // ===================================================
    const loginForm = document.getElementById('loginForm');
    if (loginForm) {
        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('loginUsername').value.trim();
            const password = document.getElementById('loginPassword').value.trim();

            try {
                // /api/login в exempt-листе CSRF — заголовок не обязателен
                const res = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });
                const data = await res.json();

                if (!res.ok) {
                    showToast(`❌ ${data.error || 'Ошибка входа'}`);
                    return;
                }

                showToast('✅ Успешный вход!');
                setTimeout(() => {
                    if (data.user.role === 'admin' || data.user.role === 'manager') {
                        window.location.href = 'dashboard.html';
                    } else {
                        window.location.href = '../app.html';
                    }
                }, 700);
            } catch (err) {
                showToast('❌ Ошибка сети при попытке входа');
            }
        });
        return;
    }

    // ===================================================
    // 2. ЗАЩИТА И УПРАВЛЕНИЕ В ДАШБОРДЕ (dashboard.html)
    // ===================================================
    const createUserForm = document.getElementById('createUserForm');
    const usersTableBody = document.getElementById('usersTableBody');
    const logoutBtn = document.getElementById('logoutBtn');
    const btnGenPass = document.getElementById('btnGenPass');
    const issuedBlock = document.getElementById('issuedCredentialsBlock');
    const credentialsText = document.getElementById('credentialsText');
    const btnCopyCredentials = document.getElementById('btnCopyCredentials');

    const editClientModal = document.getElementById('editClientModal');
    const editUserForm = document.getElementById('editUserForm');
    const btnCancelEditModal = document.getElementById('btnCancelEditModal');
    const btnCancelEdit = document.getElementById('btnCancelEdit');

    // Проверка сессии на сервере
    let currentUserRole = 'admin';
    let currentManagerId = null;
    let currentManagerData = null;   // ← данные самого менеджера (если роль manager)
    let managersListCache = [];

    try {
        const authCheck = await fetch('/api/me');
        if (!authCheck.ok) {
            window.location.href = 'login.html';
            return;
        }
        const authUser = await authCheck.json();

        if (authUser.role !== 'admin' && authUser.role !== 'manager') {
            window.location.href = 'login.html';
            return;
        }

        currentUserRole = authUser.role;
        currentManagerId = authUser.managerId || null;

        // Для менеджера — сохраняем его собственные данные,
        // чтобы подставлять их в карточку доступа созданного клиента
        if (authUser.role === 'manager') {
            currentManagerData = {
                full_name: authUser.company || authUser.username || '—',
                phone: authUser.phone || '—'
            };
        }
    } catch (err) {
        window.location.href = 'login.html';
        return;
    }

    // Скрытие вкладок для менеджера (Этап 6)
    if (currentUserRole === 'manager') {
        // Менеджеру доступны только: Клиенты, Заявки, Продления
        document.getElementById('tabManagersBtn')?.remove();
        document.querySelector('[data-tab="tab-content"]')?.remove();
        document.querySelector('[data-tab="tab-vacancies"]')?.remove();
    }

    // ===================================================
    // 3. ПЕРЕКЛЮЧЕНИЕ ВКЛАДОК (ТАБОВ) ПАНЕЛИ УПРАВЛЕНИЯ
    // ===================================================
    const tabBtns = document.querySelectorAll('.admin-tab-btn');
    const tabPanes = document.querySelectorAll('.admin-tab-pane');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const targetTabId = btn.getAttribute('data-tab');
            if (!targetTabId) return;

            tabBtns.forEach(b => b.classList.remove('active'));
            tabPanes.forEach(p => p.classList.remove('active'));

            btn.classList.add('active');
            const targetPane = document.getElementById(targetTabId);
            if (targetPane) {
                targetPane.classList.add('active');
                // Подгрузка данных при переключении на вкладку
                if (targetTabId === 'tab-vacancies') {
                    loadAndRenderVacancies();
                } else if (targetTabId === 'tab-renewals') {
                    loadAndRenderRenewals();
                } else if (targetTabId === 'tab-orders') {
                    loadAndRenderOrders();
                } else if (targetTabId === 'tab-managers') {
                    loadAndRenderManagers();
                }
            }
        });
    });

    if (logoutBtn) {
        logoutBtn.addEventListener('click', async () => {
            try {
                await fetch('/api/logout', {
                    method: 'POST',
                    headers: csrfHeaders()
                });
            } catch (e) { }
            window.location.href = 'login.html';
        });
    }

    if (btnGenPass) {
        btnGenPass.addEventListener('click', () => {
            const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789#@!';
            let pass = '';
            for (let i = 0; i < 9; i++) {
                pass += chars.charAt(Math.floor(Math.random() * chars.length));
            }
            const passInput = document.getElementById('newPassword');
            if (passInput) passInput.value = pass;
            showToast('🔑 Сгенерирован новый пароль');
        });
    }

    function getSelectedProducts(containerSelector) {
        return Array.from(document.querySelectorAll(`${containerSelector} input[type="checkbox"]:checked`)).map(cb => cb.value);
    }

    let clientsCache = [];

    async function loadAndRenderUsers() {
        if (!usersTableBody) return;
        try {
            const res = await fetch('/api/admin/users');
            if (!res.ok) {
                showToast('❌ Ошибка загрузки списка клиентов');
                return;
            }
            clientsCache = await res.json();
            renderUsers(clientsCache);

            // Заполняем dropdown-менеджеров (только админ)
            await populateManagerDropdowns();
        } catch (err) {
            showToast('❌ Ошибка сети при получении клиентов');
        }
    }

    // ===================================================
    // DROPDOWN МЕНЕДЖЕРОВ ДЛЯ КАРТОЧКИ КЛИЕНТА
    // ===================================================


    async function populateManagerDropdowns() {
        if (currentUserRole !== 'admin') return;

        const newSelect = document.getElementById('newManagerSelect');
        const editSelect = document.getElementById('editManagerSelect');
        if (!newSelect && !editSelect) return;

        try {
            const res = await fetch('/api/admin/managers');
            if (!res.ok) return;
            const managers = await res.json();

            // Только активные
            managersListCache = managers.filter(m => m.is_active);

            const optionsHtml = '<option value="">— Выберите менеджера —</option>' +
                managersListCache.map(m =>
                    `<option value="${m.id}">${escapeHtml(m.full_name)} (${escapeHtml(m.email || '—')})</option>`
                ).join('');

            if (newSelect) newSelect.innerHTML = optionsHtml;
            if (editSelect) editSelect.innerHTML = optionsHtml;
        } catch (e) {
            console.error('Ошибка загрузки менеджеров для dropdown:', e);
        }
    }

    // Показ инфо о выбранном менеджере
    function showManagerInfo(selectEl, infoEl) {
        if (!selectEl || !infoEl) return;

        const id = selectEl.value;
        if (!id) {
            infoEl.style.display = 'none';
            return;
        }

        const mgr = managersListCache.find(m => String(m.id) === String(id));
        if (!mgr) {
            infoEl.style.display = 'none';
            return;
        }

        infoEl.style.display = 'block';
        infoEl.innerHTML = `
            <strong>${escapeHtml(mgr.full_name)}</strong><br>
            Email: ${escapeHtml(mgr.email || '—')}<br>
            Телефон: ${escapeHtml(mgr.phone || '—')}
        `;
    }

    // Подписки на изменения
    document.getElementById('newManagerSelect')?.addEventListener('change', (e) => {
        showManagerInfo(e.target, document.getElementById('newManagerInfo'));
    });
    document.getElementById('editManagerSelect')?.addEventListener('change', (e) => {
        showManagerInfo(e.target, document.getElementById('editManagerInfo'));
    });

    function renderUsers(clients) {
        usersTableBody.innerHTML = '';

        if (!clients || clients.length === 0) {
            usersTableBody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: #94a3b8; padding: 24px;">Клиенты пока не добавлены</td></tr>`;
            return;
        }

        clients.forEach(c => {
            const contractStat = getContractStatus(c.contractEndDate);
            const productsList = Array.isArray(c.productTypes) && c.productTypes.length > 0
                ? c.productTypes
                : [];

            const productsHtml = productsList.length > 0
                ? productsList.map(p => `<span class="badge-product" style="display:inline-block; margin: 1px;">${escapeHtml(p)}</span>`).join(' ')
                : '<span class="badge-product">—</span>';

            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>
                    <strong>${escapeHtml(c.company || '—')}</strong>
                    <div style="font-size: 11px; margin-top: 2px;">Логин: <code>${escapeHtml(c.username)}</code></div>
                </td>
                <td>
                    <code>${escapeHtml(c.inn || '—')}</code>
                </td>
                <td>
                    <div><i class="fas fa-phone"></i> ${escapeHtml(c.phone || '—')}</div>
                    <div style="font-size: 11px; color: #64748b;"><i class="fas fa-envelope"></i> ${escapeHtml(c.email || '—')}</div>
                </td>
                <td>
                    <div><strong>№:</strong> ${escapeHtml(c.contractNumber || '—')}</div>
                    <div style="margin-top: 4px;">${productsHtml}</div>
                </td>
                <td>
                    <div>с: <strong>${formatDate(c.contractStartDate)}</strong></div>
                    <div>по: <strong>${formatDate(c.contractEndDate)}</strong></div>
                </td>
                <td>
                    <span class="status-badge ${contractStat.class}">${contractStat.label}</span>
                </td>
                <td>
                    <div>${escapeHtml(c.managerName || '—')}</div>
                    <div style="font-size: 11px; color: #64748b;">${escapeHtml(c.managerPhone || '—')}</div>
                </td>
                <td>
                    <div class="table-actions-grid">
                        <button class="btn-sm btn-edit" data-id="${c.id}" title="Редактировать карточку клиента">
                            <i class="fas fa-pen"></i>
                        </button>
                        <button class="btn-sm btn-renew" data-id="${c.id}" title="Продлить договор на новую дату">
                            📅
                        </button>
                        <button class="btn-sm btn-copy-one" data-id="${c.id}" title="Скопировать карточку доступа">
                            <i class="fas fa-copy"></i>
                        </button>
                        <button class="btn-sm btn-del" data-id="${c.id}" title="Удалить">
                            <i class="fas fa-trash"></i>
                        </button>
                    </div>
                </td>
            `;
            usersTableBody.appendChild(tr);
        });

        usersTableBody.querySelectorAll('.btn-edit').forEach(btn => {
            btn.addEventListener('click', () => {
                const id = btn.getAttribute('data-id');
                const client = clientsCache.find(x => String(x.id) === String(id));
                if (client) openEditModal(client);
            });
        });

        usersTableBody.querySelectorAll('.btn-renew').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const client = clientsCache.find(x => String(x.id) === String(id));
                if (!client) return;

                const newDate = prompt(
                    `Введите новую дату окончания договора для "${client.company}" (ГГГГ-ММ-ДД):`,
                    client.contractEndDate || '2027-12-31'
                );

                if (!newDate || !/^\d{4}-\d{2}-\d{2}$/.test(newDate.trim())) return;

                const payload = {
                    username: client.username || '',
                    company: client.company || '',
                    inn: client.inn || '',
                    phone: client.phone || '',
                    email: client.email || '',
                    contractNumber: client.contractNumber || '',
                    productTypes: Array.isArray(client.productTypes) ? client.productTypes : [],
                    contractStartDate: client.contractStartDate || '',
                    contractEndDate: newDate.trim(),
                    deliveryAddress: client.deliveryAddress || '',
                    managerId: client.managerId ?? client.manager_id ?? null
                };

                try {
                    const res = await fetch(`/api/admin/users/${client.id}`, {
                        method: 'PUT',
                        headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                        body: JSON.stringify(payload)
                    });

                    if (res.ok) {
                        showToast(`✅ Договор продлён до ${formatDate(newDate.trim())}!`);
                        loadAndRenderUsers();
                    } else {
                        const data = await res.json().catch(() => ({}));
                        showToast(`❌ ${data.error || 'Ошибка при обновлении даты'}`);
                    }
                } catch (e) {
                    showToast('❌ Ошибка сети');
                }
            });
        });

        usersTableBody.querySelectorAll('.btn-del').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const client = clientsCache.find(x => String(x.id) === String(id));
                if (!client) return;

                if (confirm(`Удалить клиента "${client.company}" (${client.username})?`)) {
                    try {
                        const res = await fetch(`/api/admin/users/${id}`, {
                            method: 'DELETE',
                            headers: csrfHeaders()
                        });
                        if (res.ok) {
                            showToast('🗑️ Клиент удален');
                            loadAndRenderUsers();
                        } else {
                            showToast('❌ Ошибка удаления');
                        }
                    } catch (e) {
                        showToast('❌ Ошибка сети');
                    }
                }
            });
        });

        usersTableBody.querySelectorAll('.btn-copy-one').forEach(btn => {
            btn.addEventListener('click', () => {
                const id = btn.getAttribute('data-id');
                const client = clientsCache.find(x => String(x.id) === String(id));
                if (client) {
                    copyToClipboard(formatCredentials(client));
                }
            });
        });
    }

    let currentEditingId = null;

    function openEditModal(client) {
        console.log('🎯 openEditModal START');
        console.log('🎯 client:', client);
        try {
            currentEditingId = client.id;
            console.log('🎯 step 1: currentEditingId =', currentEditingId);

            document.getElementById('editCompany').value = client.company || '';
            console.log('🎯 step 2: editCompany set');

            const editInnInput = document.getElementById('editInn');
            if (editInnInput) editInnInput.value = client.inn || '';
            console.log('🎯 step 3: editInn set');

            document.getElementById('editPhone').value = client.phone || '';
            document.getElementById('editEmail').value = client.email || '';
            document.getElementById('editUsername').value = client.username || '';
            document.getElementById('editPassword').value = '';
            document.getElementById('editContract').value = client.contractNumber || '';
            document.getElementById('editContractStartDate').value = client.contractStartDate || '';
            document.getElementById('editContractEndDate').value = client.contractEndDate || '';
            document.getElementById('editDeliveryAddress').value = client.deliveryAddress || '';
            console.log('🎯 step 4: all text fields set');

            // ✅ Сброс и установка чекбоксов продукции
            const selected = Array.isArray(client.productTypes) ? client.productTypes : [];
            document.querySelectorAll('#editProductGroup input[type="checkbox"]').forEach(cb => {
                cb.checked = selected.includes(cb.value);
            });
            console.log('🎯 step 5: checkboxes set');

            // Менеджер — через dropdown (только если он есть в DOM)
            const editManagerSelect = document.getElementById('editManagerSelect');
            if (editManagerSelect) {
                editManagerSelect.value = client.manager_id || client.managerId || '';
                console.log('🎯 step 6: manager select set');
                showManagerInfo(editManagerSelect, document.getElementById('editManagerInfo'));
                console.log('🎯 step 7: showManagerInfo called');
            }

            console.log('🎯 step 8: opening modal');
        } catch (err) {
            console.error('❌ openEditModal ERROR:', err);
            console.error('❌ stack:', err.stack);
            return;
        }

        // ← ВАЖНО: показ модалки — вне try/catch, чтобы точно выполнился
        document.getElementById('editClientModal').style.display = 'flex';
        console.log('🎯 step 9: modal display = flex');
    }

    function closeEditModal() {
        if (editClientModal) editClientModal.style.display = 'none';
        currentEditingId = null;
    }

    if (btnCancelEditModal) btnCancelEditModal.addEventListener('click', closeEditModal);
    if (btnCancelEdit) btnCancelEdit.addEventListener('click', closeEditModal);

    if (editClientModal) {
        editClientModal.addEventListener('click', (e) => {
            if (e.target === editClientModal) closeEditModal();
        });
    }

    if (editUserForm) {
        editUserForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!currentEditingId) return;

            const selectedProducts = getSelectedProducts('#editProductGroup');
            if (selectedProducts.length === 0) {
                alert('Пожалуйста, выберите хотя бы один вид продукции по договору!');
                return;
            }

            // Менеджер обязателен только для админа
            let managerId = null;
            const managerSelect = document.getElementById('editManagerSelect');
            if (managerSelect) {
                managerId = managerSelect.value || null;
            }

            if (currentUserRole === 'admin' && !managerId) {
                alert('Пожалуйста, выберите персонального менеджера!');
                return;
            }

            const updateData = {
                company: document.getElementById('editCompany').value.trim(),
                inn: document.getElementById('editInn')
                    ? document.getElementById('editInn').value.trim()
                    : '',
                phone: document.getElementById('editPhone').value.trim(),
                email: document.getElementById('editEmail').value.trim(),
                username: document.getElementById('editUsername').value.trim(),
                password: document.getElementById('editPassword').value.trim(),
                contractNumber: document.getElementById('editContract').value.trim(),
                productTypes: selectedProducts,
                contractStartDate: document.getElementById('editContractStartDate').value,
                contractEndDate: document.getElementById('editContractEndDate').value,
                managerId: managerId ? Number(managerId) : null,
                deliveryAddress: document.getElementById('editDeliveryAddress').value.trim()
            };

            try {
                const res = await fetch(`/api/admin/users/${currentEditingId}`, {
                    method: 'PUT',
                    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify(updateData)
                });
                const data = await res.json();

                if (!res.ok) {
                    showToast(`❌ ${data.error || 'Ошибка сохранения'}`);
                    return;
                }

                closeEditModal();
                showToast('✅ Данные клиента успешно обновлены');
                loadAndRenderUsers();
            } catch (err) {
                showToast('❌ Ошибка сети при обновлении данных');
            }
        });
    }

    if (createUserForm) {
        createUserForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            const selectedProducts = getSelectedProducts('#newProductGroup');
            if (selectedProducts.length === 0) {
                alert('Пожалуйста, выберите хотя бы один вид продукции по договору!');
                return;
            }

            const rawPassword = document.getElementById('newPassword').value.trim();

            const managerSelect = document.getElementById('newManagerSelect');
            const managerId = managerSelect ? managerSelect.value : null;

            // Для менеджера dropdown отсутствует — сервер сам привяжет к нему
            if (currentUserRole === 'admin' && !managerId) {
                alert('Пожалуйста, выберите персонального менеджера!');
                return;
            }

            const newClientData = {
                company: document.getElementById('newCompany').value.trim(),
                inn: document.getElementById('newInn') ? document.getElementById('newInn').value.trim() : '',
                phone: document.getElementById('newPhone').value.trim(),
                email: document.getElementById('newEmail').value.trim(),
                username: document.getElementById('newUsername').value.trim(),
                password: rawPassword,
                contractNumber: document.getElementById('newContract').value.trim(),
                productTypes: selectedProducts,
                contractStartDate: document.getElementById('newContractStartDate').value,
                contractEndDate: document.getElementById('newContractEndDate').value,
                managerId: managerId ? Number(managerId) : null,
                deliveryAddress: document.getElementById('newDeliveryAddress').value.trim()
            };

            try {
                const res = await fetch('/api/admin/users', {
                    method: 'POST',
                    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify(newClientData)
                });
                const data = await res.json();

                if (!res.ok) {
                    showToast(`❌ ${data.error || 'Ошибка при создании'}`);
                    return;
                }

                // Определяем, чьи данные менеджера попали в карточку
                let mgrForCard = null;
                let mgrIdForCard = null;

                if (currentUserRole === 'admin' && managerId) {
                    mgrForCard = managersListCache.find(m => String(m.id) === String(managerId)) || null;
                    mgrIdForCard = Number(managerId);
                } else if (currentUserRole === 'manager' && currentManagerData) {
                    mgrForCard = currentManagerData;
                    mgrIdForCard = currentManagerId;
                }

                // Показываем карточку доступа с паролем
                if (issuedBlock && credentialsText) {
                    const credentialData = {
                        ...newClientData,
                        manager_id: mgrIdForCard,
                        managerName: mgrForCard ? (mgrForCard.full_name || '—') : '—',
                        managerPhone: mgrForCard ? (mgrForCard.phone || '—') : '—'
                    };
                    credentialsText.textContent = formatCredentials(credentialData, rawPassword);
                    issuedBlock.style.display = 'block';
                    issuedBlock.scrollIntoView({ behavior: 'smooth' });
                }

                // Сбрасываем форму и dropdown менеджера
                createUserForm.reset();

                const newMgrSel = document.getElementById('newManagerSelect');
                if (newMgrSel) newMgrSel.value = '';
                const newMgrInfo = document.getElementById('newManagerInfo');
                if (newMgrInfo) newMgrInfo.style.display = 'none';

                showToast('🎉 Клиент создан и сохранен на сервере!');
                loadAndRenderUsers();
            } catch (err) {
                showToast('❌ Ошибка сети при создании клиента');
            }
        });
    }

    if (btnCopyCredentials && credentialsText) {
        btnCopyCredentials.addEventListener('click', () => {
            copyToClipboard(credentialsText.textContent);
        });
    }

    // ===================================================
    // 4. ИНИЦИАЛИЗАЦИЯ QUILL.JS ДЛЯ РЕДАКТОРА СТАТЕЙ
    // ===================================================
    let quillCreate = null;
    if (document.getElementById('editor-container')) {
        quillCreate = new Quill('#editor-container', {
            theme: 'snow',
            modules: {
                toolbar: [
                    ['bold', 'italic', 'underline', 'strike'],
                    ['link'],
                    ['blockquote', 'code-block'],
                    [{ 'list': 'ordered' }, { 'list': 'bullet' }],
                    [{ 'header': [1, 2, 3, false] }],
                    ['clean']
                ]
            }
        });
    }

    let quillEdit = null;
    if (document.getElementById('edit-editor-container')) {
        quillEdit = new Quill('#edit-editor-container', {
            theme: 'snow',
            modules: {
                toolbar: [
                    ['bold', 'italic', 'underline', 'strike'],
                    ['link'],
                    ['blockquote', 'code-block'],
                    [{ 'list': 'ordered' }, { 'list': 'bullet' }],
                    [{ 'header': [1, 2, 3, false] }],
                    ['clean']
                ]
            }
        });
    }

    // ===================================================
    // Quill-редактор для описания вакансии (с поддержкой ссылок)
    // ===================================================
    let quillVacancy = null;
    if (document.getElementById('vacancy-editor-container')) {
        quillVacancy = new Quill('#vacancy-editor-container', {
            theme: 'snow',
            placeholder: 'Обязанности, требования, условия работы...',
            modules: {
                toolbar: [
                    ['bold', 'italic', 'underline', 'strike'],
                    ['link'],
                    [{ 'list': 'ordered' }, { 'list': 'bullet' }],
                    [{ 'header': [1, 2, 3, false] }],
                    ['blockquote', 'clean']
                ]
            }
        });
    }

    // Публикация новости из панели управления
    const newsForm = document.getElementById('newsPublishForm');
    if (newsForm) {
        newsForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            if (quillCreate) {
                document.getElementById('newsContent').value = quillCreate.root.innerHTML;
            }

            const title = document.getElementById('newsTitle').value.trim();
            const category = document.getElementById('newsCategory').value;
            const excerpt = document.getElementById('newsExcerpt').value.trim();
            const content = document.getElementById('newsContent').value.trim();
            const imageAlt = document.getElementById('newsImageAlt').value.trim();
            const fileInput = document.getElementById('newsImageFile');

            const btn = document.getElementById('btnPublishNews');
            btn.disabled = true;
            btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Публикация...';

            const formData = new FormData();
            formData.append('title', title);
            formData.append('category', category);
            formData.append('excerpt', excerpt);
            formData.append('content', content);
            formData.append('imageAlt', imageAlt);

            if (fileInput && fileInput.files[0]) {
                formData.append('imageFile', fileInput.files[0]);
            }

            try {
                const res = await fetch('/api/admin/news', {
                    method: 'POST',
                    credentials: 'include',
                    headers: csrfHeaders(),      // Content-Type НЕ ставим — браузер сам для FormData
                    body: formData
                });

                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Ошибка при публикации');

                showToast('✅ Статья и изображение успешно опубликованы!');
                newsForm.reset();
                if (quillCreate) quillCreate.setContents([]);
                loadAndRenderNews();
            } catch (err) {
                showToast(`❌ ${err.message}`);
            } finally {
                btn.disabled = false;
                btn.innerHTML = '<i class="fas fa-upload"></i> Опубликовать статью';
            }
        });
    }

    // ===================================================
    // 5. УПРАВЛЕНИЕ ИСТОРИЕЙ НОВОСТЕЙ (РЕДАКТИРОВАНИЕ / УДАЛЕНИЕ)
    // ===================================================
    const newsTableBody = document.getElementById('newsTableBody');
    const editNewsModal = document.getElementById('editNewsModal');
    const editNewsForm = document.getElementById('editNewsForm');
    const btnCancelEditNewsModal = document.getElementById('btnCancelEditNewsModal');
    const btnCancelEditNews = document.getElementById('btnCancelEditNews');
    let newsCache = [];

    async function loadAndRenderNews() {
        if (!newsTableBody) return;
        try {
            const res = await fetch('/api/news');
            if (!res.ok) return;
            newsCache = await res.json();
            renderNewsTable(newsCache);
        } catch (err) {
            showToast('❌ Ошибка загрузки списка новостей');
        }
    }

    function renderNewsTable(newsList) {
        newsTableBody.innerHTML = '';

        if (!newsList || newsList.length === 0) {
            newsTableBody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: #94a3b8; padding: 24px;">Статьи пока не добавлены</td></tr>`;
            return;
        }

        newsList.forEach(item => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>
                    <img src="${item.image || '/img/news-dopog-2026.jpg'}" alt="" style="width: 60px; height: 42px; object-fit: cover; border-radius: 6px; border: 1px solid #cbd5e1;">
                </td>
                <td>
                    <strong style="display:block; font-size: 14px;">${escapeHtml(item.title)}</strong>
                    <a href="${item.url}" target="_blank" style="font-size: 12px; color: #00966a; text-decoration: none;">
                        <i class="fas fa-external-link-alt"></i> Открыть страницу
                    </a>
                </td>
                <td>
                    <span class="badge-product">${escapeHtml(item.category || 'Законодательство')}</span>
                </td>
                <td>
                    ${escapeHtml(item.date || '—')}
                </td>
                <td>
                    <div class="table-actions-grid">
                        <button class="btn-sm btn-edit-news" data-id="${item.id}" title="Редактировать новость"><i class="fas fa-pen"></i></button>
                        <button class="btn-sm btn-del-news" data-id="${item.id}" title="Удалить новость"><i class="fas fa-trash"></i></button>
                    </div>
                </td>
            `;
            newsTableBody.appendChild(tr);
        });

        newsTableBody.querySelectorAll('.btn-edit-news').forEach(btn => {
            btn.addEventListener('click', () => {
                const id = btn.getAttribute('data-id');
                const article = newsCache.find(x => String(x.id) === String(id));
                if (article) openEditNewsModal(article);
            });
        });

        newsTableBody.querySelectorAll('.btn-del-news').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const article = newsCache.find(x => String(x.id) === String(id));
                if (!article) return;

                if (confirm(`Удалить новость "${article.title}"?\nСтраница статьи и ссылка в sitemap.xml будут удалены.`)) {
                    try {
                        const res = await fetch(`/api/admin/news/${id}`, {
                            method: 'DELETE',
                            credentials: 'include',
                            headers: csrfHeaders()
                        });
                        if (res.ok) {
                            showToast('🗑️ Новость успешно удалена');
                            loadAndRenderNews();
                        } else {
                            showToast('❌ Ошибка при удалении');
                        }
                    } catch (e) {
                        showToast('❌ Ошибка сети');
                    }
                }
            });
        });
    }

    function openEditNewsModal(article) {
        document.getElementById('editNewsId').value = article.id;
        document.getElementById('editNewsTitle').value = article.title || '';
        document.getElementById('editNewsCategory').value = article.category || 'Законодательство';
        document.getElementById('editNewsExcerpt').value = article.excerpt || '';

        if (quillEdit) {
            quillEdit.root.innerHTML = article.content || '';
        }

        document.getElementById('editNewsImageAlt').value = article.imageAlt || '';
        document.getElementById('editNewsImageFile').value = '';
        editNewsModal.style.display = 'flex';
    }

    function closeEditNewsModal() {
        if (editNewsModal) editNewsModal.style.display = 'none';
    }

    if (btnCancelEditNewsModal) btnCancelEditNewsModal.addEventListener('click', closeEditNewsModal);
    if (btnCancelEditNews) btnCancelEditNews.addEventListener('click', closeEditNewsModal);

    if (editNewsForm) {
        editNewsForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            if (quillEdit) {
                document.getElementById('editNewsContent').value = quillEdit.root.innerHTML;
            }

            const id = document.getElementById('editNewsId').value;
            const fileInput = document.getElementById('editNewsImageFile');
            const editContent = document.getElementById('editNewsContent').value.trim();

            const formData = new FormData();
            formData.append('title', document.getElementById('editNewsTitle').value.trim());
            formData.append('category', document.getElementById('editNewsCategory').value);
            formData.append('excerpt', document.getElementById('editNewsExcerpt').value.trim());
            formData.append('content', editContent);
            formData.append('imageAlt', document.getElementById('editNewsImageAlt').value.trim());

            if (fileInput && fileInput.files[0]) {
                formData.append('imageFile', fileInput.files[0]);
            }

            try {
                const res = await fetch(`/api/admin/news/${id}`, {
                    method: 'PUT',
                    credentials: 'include',
                    headers: csrfHeaders(),
                    body: formData
                });

                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Ошибка при сохранении');

                showToast('✅ Новость успешно обновлена!');
                closeEditNewsModal();
                loadAndRenderNews();
            } catch (err) {
                showToast(`❌ ${err.message}`);
            }
        });
    }

    // ===================================================
    // 6. УПРАВЛЕНИЕ ВАКАНСИЯМИ
    // ===================================================
    const vacanciesTableBody = document.getElementById('vacanciesTableBody');
    const addVacancyForm = document.getElementById('addVacancyForm');
    let vacanciesCache = [];

    // Quill-редактор для редактирования вакансии (создаётся один раз)
    let quillEditVacancy = null;
    if (document.getElementById('edit-vacancy-editor-container')) {
        quillEditVacancy = new Quill('#edit-vacancy-editor-container', {
            theme: 'snow',
            placeholder: 'Обязанности, требования, условия работы...',
            modules: {
                toolbar: [
                    ['bold', 'italic', 'underline', 'strike'],
                    ['link'],
                    [{ 'list': 'ordered' }, { 'list': 'bullet' }],
                    [{ 'header': [1, 2, 3, false] }],
                    ['blockquote', 'clean']
                ]
            }
        });
    }

    async function loadAndRenderVacancies() {
        if (!vacanciesTableBody) return;
        try {
            const res = await fetch('/api/admin/vacancies', { credentials: 'include' });
            if (!res.ok) return;
            vacanciesCache = await res.json();
            renderVacanciesTable(vacanciesCache);
        } catch (err) {
            showToast('❌ Ошибка загрузки списка вакансий');
        }
    }

    // Убираем HTML-теги и обрезаем текст для превью в таблице
    function stripHtml(html) {
        if (!html) return '';
        const tmp = document.createElement('div');
        tmp.innerHTML = html;
        return (tmp.textContent || tmp.innerText || '').trim();
    }

    function renderVacanciesTable(list) {
        vacanciesTableBody.innerHTML = '';
        if (!list || list.length === 0) {
            vacanciesTableBody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: #94a3b8; padding: 24px;">Вакансии пока не добавлены</td></tr>`;
            return;
        }

        list.forEach(v => {
            const plainDesc = stripHtml(v.description ?? v.desc);
            const previewDesc = plainDesc.length > 80
                ? plainDesc.substring(0, 80) + '...'
                : plainDesc;

            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><strong>${escapeHtml(v.title)}</strong></td>
                <td>${escapeHtml(v.details)}</td>
                <td style="max-width: 320px; font-size: 12px; color: #475569; line-height: 1.4;">${escapeHtml(previewDesc)}</td>
                <td>
                    <div class="table-actions-grid">
                        <button class="btn-sm btn-edit-vacancy" data-id="${v.id}" title="Редактировать вакансию">
                            <i class="fas fa-pen"></i>
                        </button>
                        <button class="btn-sm btn-del-vacancy" data-id="${v.id}" title="Удалить вакансию">
                            <i class="fas fa-trash"></i>
                        </button>
                    </div>
                </td>
            `;
            vacanciesTableBody.appendChild(tr);
        });

        // Обработчик кнопки «Редактировать вакансию»
        vacanciesTableBody.querySelectorAll('.btn-edit-vacancy').forEach(btn => {
            btn.addEventListener('click', () => {
                const id = btn.getAttribute('data-id');
                const vacancy = vacanciesCache.find(x => String(x.id) === String(id));
                if (vacancy) openEditVacancyModal(vacancy);
            });
        });

        // Обработчик кнопки «Удалить вакансию»
        vacanciesTableBody.querySelectorAll('.btn-del-vacancy').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                if (confirm('Удалить эту вакансию?')) {
                    try {
                        const res = await fetch(`/api/admin/vacancies/${id}`, {
                            method: 'DELETE',
                            credentials: 'include',
                            headers: csrfHeaders()
                        });
                        if (res.ok) {
                            showToast('🗑️ Вакансия удалена');
                            loadAndRenderVacancies();
                        } else {
                            showToast('❌ Ошибка удаления');
                        }
                    } catch (e) {
                        showToast('❌ Ошибка сети');
                    }
                }
            });
        });
    }

    // Открытие/закрытие модального окна редактирования вакансии
    const editVacancyModal = document.getElementById('editVacancyModal');
    const editVacancyForm = document.getElementById('editVacancyForm');

    function openEditVacancyModal(vacancy) {
        if (!editVacancyModal) return;

        document.getElementById('editVacancyId').value = vacancy.id;
        document.getElementById('editVacTitle').value = vacancy.title || '';
        document.getElementById('editVacDetails').value = vacancy.details || '';

        if (quillEditVacancy) {
            quillEditVacancy.root.innerHTML = vacancy.description ?? vacancy.desc ?? '';
        }

        editVacancyModal.style.display = 'flex';
    }

    function closeEditVacancyModal() {
        if (editVacancyModal) editVacancyModal.style.display = 'none';
    }

    document.getElementById('btnCancelEditVacancyModal')?.addEventListener('click', closeEditVacancyModal);
    document.getElementById('btnCancelEditVacancy')?.addEventListener('click', closeEditVacancyModal);

    if (editVacancyModal) {
        editVacancyModal.addEventListener('click', (e) => {
            if (e.target === editVacancyModal) closeEditVacancyModal();
        });
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && editVacancyModal && editVacancyModal.style.display === 'flex') {
            closeEditVacancyModal();
        }
    });

    // Обработчик отправки формы редактирования вакансии
    if (editVacancyForm) {
        editVacancyForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            if (quillEditVacancy) {
                document.getElementById('editVacDesc').value = quillEditVacancy.root.innerHTML;
            }

            const id = document.getElementById('editVacancyId').value;
            const title = document.getElementById('editVacTitle').value.trim();
            const details = document.getElementById('editVacDetails').value.trim();
            const description = document.getElementById('editVacDesc').value.trim();

            if (!description || description === '<p><br></p>') {
                showToast('❌ Введите описание вакансии');
                return;
            }

            try {
                const res = await fetch(`/api/admin/vacancies/${id}`, {
                    method: 'PUT',
                    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                    credentials: 'include',
                    body: JSON.stringify({ title, details, description })
                });

                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Ошибка сохранения');

                showToast('✅ Вакансия успешно обновлена!');
                closeEditVacancyModal();
                loadAndRenderVacancies();
            } catch (err) {
                showToast(`❌ ${err.message}`);
            }
        });
    }

    if (addVacancyForm) {
        addVacancyForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            if (quillVacancy) {
                document.getElementById('vacDesc').value = quillVacancy.root.innerHTML;
            }

            const title = document.getElementById('vacTitle').value.trim();
            const details = document.getElementById('vacDetails').value.trim();
            const description = document.getElementById('vacDesc').value.trim();

            if (!description || description === '<p><br></p>') {
                showToast('❌ Введите описание вакансии');
                return;
            }

            try {
                const res = await fetch('/api/admin/vacancies', {
                    method: 'POST',
                    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                    credentials: 'include',
                    body: JSON.stringify({ title, details, description })
                });

                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Ошибка создания');

                showToast('✅ Вакансия успешно опубликована!');
                addVacancyForm.reset();

                if (quillVacancy) {
                    quillVacancy.setContents([]);
                }

                loadAndRenderVacancies();
            } catch (err) {
                showToast(`❌ ${err.message}`);
            }
        });
    }

    // ===================================================
    // 7. ЗАЯВКИ НА ПРОДЛЕНИЕ ДОГОВОРОВ
    // ===================================================
    const renewalsTableBody = document.getElementById('renewalsTableBody');
    const renewalsBadge = document.getElementById('renewalsBadge');
    let renewalsCache = [];

    async function loadAndRenderRenewals() {
        if (!renewalsTableBody) return;

        try {
            const res = await fetch('/api/admin/renewal-requests');
            if (!res.ok) {
                showToast('❌ Ошибка загрузки заявок');
                return;
            }
            renewalsCache = await res.json();
            renderRenewalsTable(renewalsCache);
            updateRenewalsBadge(renewalsCache);
        } catch (err) {
            showToast('❌ Ошибка сети при получении заявок');
        }
    }

    function updateRenewalsBadge(list) {
        if (!renewalsBadge) return;
        const newCount = list.filter(r => r.status === 'new').length;
        if (newCount > 0) {
            renewalsBadge.textContent = newCount;
            renewalsBadge.style.display = 'inline-flex';
        } else {
            renewalsBadge.style.display = 'none';
        }
    }

    function formatDateTime(sqliteDate) {
        if (!sqliteDate) return '—';
        // SQLite формат: "2026-10-06 19:03:34" → "06.10.2026 19:03"
        const [datePart, timePart] = sqliteDate.split(' ');
        if (!datePart) return sqliteDate;
        const [y, m, d] = datePart.split('-');
        const time = timePart ? timePart.substring(0, 5) : '';
        return `${d}.${m}.${y}${time ? ' ' + time : ''}`;
    }

    const STATUS_LABELS = {
        'new': '🆕 Новая',
        'in_progress': '⏳ В работе',
        'done': '✅ Обработана'
    };

    function renderRenewalsTable(list) {
        renewalsTableBody.innerHTML = '';

        if (!list || list.length === 0) {
            renewalsTableBody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: #94a3b8; padding: 24px;">Заявок пока нет</td></tr>`;
            return;
        }

        list.forEach(r => {
            const statusLabel = STATUS_LABELS[r.status] || r.status;
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>
                    <strong>#${r.id}</strong>
                    <div style="font-size: 11px; color: #64748b; margin-top: 2px;">${formatDateTime(r.created_at)}</div>
                </td>
                <td>
                    <strong>${escapeHtml(r.company || '—')}</strong>
                    <div style="font-size: 11px; color: #64748b; margin-top: 2px;">Договор: <code>${escapeHtml(r.contract_number || '—')}</code></div>
                </td>
                <td>
                    <div><i class="fas fa-phone"></i> ${escapeHtml(r.phone || '—')}</div>
                    <div style="font-size: 11px; color: #64748b;"><i class="fas fa-envelope"></i> ${escapeHtml(r.email || '—')}</div>
                </td>
                <td>
                    <div>${escapeHtml(r.manager_name || '—')}</div>
                    <div style="font-size: 11px; color: #64748b;">${escapeHtml(r.manager_phone || '—')}</div>
                </td>
                <td style="max-width: 240px; font-size: 12px; color: #475569; line-height: 1.4;">
                    ${r.comment ? escapeHtml(r.comment) : '<span style="color:#94a3b8;">—</span>'}
                </td>
                <td>
                    <span class="status-badge status-${r.status}">${statusLabel}</span>
                </td>
                <td>
                    <div class="table-actions-grid">
    ${r.status !== 'in_progress' && r.status !== 'done' ? `
        <button class="btn-sm btn-renew-take" data-id="${r.id}" title="Взять в работу">
            <i class="fas fa-play"></i>
        </button>
    ` : `
        <button class="btn-sm btn-renew-done" data-id="${r.id}" title="Отметить обработанной" ${r.status === 'done' ? 'disabled' : ''}>
            <i class="fas fa-check"></i>
        </button>
    `}
    ${currentUserRole === 'admin' ? `
        <button class="btn-sm btn-del" data-id="${r.id}" title="Удалить заявку">
            <i class="fas fa-trash"></i>
        </button>
    ` : ''}
</div>
                </td>
            `;
            renewalsTableBody.appendChild(tr);
        });

        // Взять в работу
        renewalsTableBody.querySelectorAll('.btn-renew-take').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                await changeRenewalStatus(id, 'in_progress');
            });
        });

        // Отметить обработанной
        renewalsTableBody.querySelectorAll('.btn-renew-done').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                await changeRenewalStatus(id, 'done');
            });
        });

        // Удалить
        renewalsTableBody.querySelectorAll('.btn-del').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const item = renewalsCache.find(x => String(x.id) === String(id));
                if (!item) return;

                if (!confirm(`Удалить заявку #${id} от ${item.company}?`)) return;

                try {
                    const res = await fetch(`/api/admin/renewal-requests/${id}`, {
                        method: 'DELETE',
                        headers: csrfHeaders()
                    });

                    if (res.ok) {
                        showToast('🗑️ Заявка удалена');
                        loadAndRenderRenewals();
                    } else {
                        showToast('❌ Ошибка удаления');
                    }
                } catch (e) {
                    showToast('❌ Ошибка сети');
                }
            });
        });
    }

    async function changeRenewalStatus(id, newStatus) {
        try {
            const res = await fetch(`/api/admin/renewal-requests/${id}`, {
                method: 'PUT',
                headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                body: JSON.stringify({ status: newStatus })
            });

            const data = await res.json();

            if (!res.ok) {
                showToast(`❌ ${data.error || 'Ошибка смены статуса'}`);
                return;
            }

            const label = STATUS_LABELS[newStatus] || newStatus;
            showToast(`✅ Статус изменён на «${label}»`);
            loadAndRenderRenewals();
        } catch (e) {
            showToast('❌ Ошибка сети');
        }
    }

    // ===================================================
    // 8. ЗАЯВКИ НА ОТГРУЗКУ
    // ===================================================
    const ordersTableBody = document.getElementById('ordersTableBody');
    const ordersBadge = document.getElementById('ordersBadge');
    const ordersFilterStatus = document.getElementById('ordersFilterStatus');
    const ordersFilterFrom = document.getElementById('ordersFilterFrom');
    const ordersFilterTo = document.getElementById('ordersFilterTo');
    const ordersFilterSearch = document.getElementById('ordersFilterSearch');
    const ordersBtnApplyFilter = document.getElementById('ordersBtnApplyFilter');
    const ordersBtnResetFilter = document.getElementById('ordersBtnResetFilter');
    const ordersBtnExport = document.getElementById('ordersBtnExport');
    const ordersBtnPrint = document.getElementById('ordersBtnPrint');
    const btnCreateOrder = document.getElementById('btnCreateOrder');
    const createOrderModal = document.getElementById('createOrderModal');
    const createOrderForm = document.getElementById('createOrderForm');
    const btnCancelCreateOrderModal = document.getElementById('btnCancelCreateOrderModal');
    const btnCancelCreateOrder = document.getElementById('btnCancelCreateOrder');
    const orderClientSelect = document.getElementById('orderClientSelect');
    const orderProductSelect = document.getElementById('orderProductSelect');
    const orderClientInfo = document.getElementById('orderClientInfo');

    let ordersCache = [];

    const ORDER_STATUS_LABELS = {
        'new': '🆕 Новая',
        'confirmed': '✔️ Подтверждена',
        'in_progress': '⏳ В работе',
        'done': '✅ Выполнена'
    };

    const ORDER_STATUS_NEXT = {
        'new': 'confirmed',
        'confirmed': 'in_progress',
        'in_progress': 'done'
    };

    const ORDER_STATUS_NEXT_LABEL = {
        'new': '✔️ Подтвердить',
        'confirmed': '⏳ В работу',
        'in_progress': '✅ Выполнено'
    };

    async function loadAndRenderOrders() {
        if (!ordersTableBody) return;

        try {
            // Собираем query params
            const params = new URLSearchParams();
            if (ordersFilterStatus?.value) params.set('status', ordersFilterStatus.value);
            if (ordersFilterFrom?.value) params.set('from', ordersFilterFrom.value);
            if (ordersFilterTo?.value) params.set('to', ordersFilterTo.value);
            if (ordersFilterSearch?.value.trim()) params.set('search', ordersFilterSearch.value.trim());

            const url = '/api/admin/orders' + (params.toString() ? '?' + params.toString() : '');
            const res = await fetch(url);

            if (!res.ok) {
                showToast('❌ Ошибка загрузки заявок');
                return;
            }

            ordersCache = await res.json();
            renderOrdersTable(ordersCache);
            updateOrdersBadge();
        } catch (err) {
            console.error(err);
            showToast('❌ Ошибка сети при получении заявок');
        }
    }

    async function updateOrdersBadge() {
        if (!ordersBadge) return;
        try {
            // Отдельный запрос только для количества новых
            const res = await fetch('/api/admin/orders?status=new');
            if (!res.ok) return;
            const list = await res.json();
            const newCount = list.length;
            if (newCount > 0) {
                ordersBadge.textContent = newCount;
                ordersBadge.style.display = 'inline-flex';
            } else {
                ordersBadge.style.display = 'none';
            }
        } catch (e) { /* ignore */ }
    }

    function renderOrdersTable(list) {
        ordersTableBody.innerHTML = '';

        if (!list || list.length === 0) {
            ordersTableBody.innerHTML = `<tr><td colspan="8" style="text-align:center; color:#94a3b8; padding:24px;">Заявок пока нет</td></tr>`;
            return;
        }

        list.forEach(o => {
            const statusLabel = ORDER_STATUS_LABELS[o.status] || o.status;
            const volumeDisplay = o.volume ? `${escapeHtml(o.volume)} ${escapeHtml(o.unit || 'тонн')}` : '—';
            const productDisplay = o.product || extractProductFromTypes(o.product_types) || '—';

            const nextStatus = ORDER_STATUS_NEXT[o.status];
            const nextLabel = ORDER_STATUS_NEXT_LABEL[o.status];

            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>
                    <strong>#${o.id}</strong>
                    <div style="font-size:11px; color:#64748b; margin-top:2px;">${formatDateTime(o.created_at)}</div>
                </td>
                <td>
                    <strong>${escapeHtml(o.company || '—')}</strong>
                    <div style="font-size:11px; color:#64748b; margin-top:2px;">Договор: <code>${escapeHtml(o.contract_number || '—')}</code></div>
                </td>
                <td style="font-size:13px;">${escapeHtml(productDisplay)}</td>
                <td><strong>${volumeDisplay}</strong></td>
                <td style="max-width:180px; font-size:12px; color:#475569; line-height:1.4;">
                    ${o.comment ? escapeHtml(o.comment) : '<span style="color:#94a3b8;">—</span>'}
                    ${o.admin_comment ? `<div style="margin-top:4px; padding-top:4px; border-top:1px dashed #cbd5e1; font-size:11px; color:#00966a;"><i class="fas fa-comment"></i> ${escapeHtml(o.admin_comment)}</div>` : ''}
                </td>
                <td>
                    <div style="font-size:12px;">${escapeHtml(o.manager_name || '—')}</div>
                    <div style="font-size:11px; color:#64748b;">${escapeHtml(o.manager_phone || '')}</div>
                </td>
                <td>
                    <span class="status-badge status-${o.status}">${statusLabel}</span>
                </td>
                                <td>
                    <div class="table-actions-grid" style="grid-template-columns: repeat(2, 1fr); grid-template-rows: repeat(2, auto);">
                        ${nextStatus ? `
                            <button class="btn-sm btn-order-next" data-id="${o.id}" data-next="${nextStatus}" title="${nextLabel}">
                                <i class="fas fa-arrow-right"></i>
                            </button>
                        ` : `
                            <button class="btn-sm btn-order-back" data-id="${o.id}" data-back="in_progress" title="↶ Вернуть в работу">
                                <i class="fas fa-undo"></i>
                            </button>
                        `}
                        <button class="btn-sm btn-order-print" data-id="${o.id}" title="Печать">
                            <i class="fas fa-print"></i>
                        </button>
                        <button class="btn-sm btn-order-view" data-id="${o.id}" title="Подробнее">
                            <i class="fas fa-eye"></i>
                        </button>
                        <button class="btn-sm btn-del" data-id="${o.id}" title="Удалить">
                            <i class="fas fa-trash"></i>
                        </button>
                    </div>
                </td>
            `;
            ordersTableBody.appendChild(tr);
        });

        // Обработчики
        ordersTableBody.querySelectorAll('.btn-order-next').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const next = btn.getAttribute('data-next');
                if (!confirm(`Сменить статус заявки #${id} на «${ORDER_STATUS_LABELS[next]}»?`)) return;
                await changeOrderStatus(id, next);
            });
        });

        ordersTableBody.querySelectorAll('.btn-order-back').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const back = btn.getAttribute('data-back');
                if (!confirm(`Вернуть заявку #${id} в статус «${ORDER_STATUS_LABELS[back]}»?`)) return;
                await changeOrderStatus(id, back);
            });
        });

        ordersTableBody.querySelectorAll('.btn-order-print').forEach(btn => {
            btn.addEventListener('click', () => {
                const id = btn.getAttribute('data-id');
                printOrder(id);
            });
        });

        ordersTableBody.querySelectorAll('.btn-order-view').forEach(btn => {
            btn.addEventListener('click', () => {
                const id = btn.getAttribute('data-id');
                showOrderDetails(id);
            });
        });

        ordersTableBody.querySelectorAll('.btn-del').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const item = ordersCache.find(x => String(x.id) === String(id));
                if (!confirm(`Удалить заявку #${id} от ${item?.company || ''}?`)) return;

                try {
                    const res = await fetch(`/api/admin/orders/${id}`, {
                        method: 'DELETE',
                        headers: csrfHeaders()
                    });
                    if (res.ok) {
                        showToast('🗑️ Заявка удалена');
                        loadAndRenderOrders();
                    } else {
                        showToast('❌ Ошибка удаления');
                    }
                } catch (e) {
                    showToast('❌ Ошибка сети');
                }
            });
        });
    }

    function extractProductFromTypes(productTypesJson) {
        try {
            const arr = JSON.parse(productTypesJson || '[]');
            return Array.isArray(arr) && arr.length > 0 ? arr.join(', ') : null;
        } catch (e) {
            return null;
        }
    }
    async function changeOrderStatus(id, newStatus) {
        // Запрашиваем комментарий (опционально)
        const adminComment = prompt(
            `Смена статуса заявки #${id} на «${ORDER_STATUS_LABELS[newStatus]}»\n\n` +
            `Комментарий к изменению (опционально):`,
            ''
        );

        // null означает «Отмена» — тогда вообще не меняем статус
        if (adminComment === null) return;

        try {
            const res = await fetch(`/api/admin/orders/${id}`, {
                method: 'PUT',
                headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                body: JSON.stringify({
                    status: newStatus,
                    admin_comment: adminComment.trim()
                })
            });
            const data = await res.json();

            if (!res.ok) {
                showToast(`❌ ${data.error || 'Ошибка смены статуса'}`);
                return;
            }

            showToast(`✅ Статус: ${ORDER_STATUS_LABELS[newStatus]}`);
            loadAndRenderOrders();
        } catch (e) {
            showToast('❌ Ошибка сети');
        }
    }

    function showOrderDetails(id) {
        const order = ordersCache.find(x => String(x.id) === String(id));
        if (!order) return;

        const lines = [
            `Заявка №${order.id}`,
            `Дата: ${formatDateTime(order.created_at)}`,
            ``,
            `КЛИЕНТ:`,
            `  Компания: ${order.company || '—'}`,
            `  ИНН: ${order.inn || '—'}`,
            `  Договор: ${order.contract_number || '—'}`,
            `  Адрес: ${order.delivery_address || '—'}`,
            ``,
            `ЗАЯВКА:`,
            `  Продукция: ${order.product || extractProductFromTypes(order.product_types) || '—'}`,
            `  Объём: ${order.volume || '—'} ${order.unit || 'тонн'}`,
            `  Комментарий клиента: ${order.comment || '—'}`,
            order.admin_comment ? `  Комментарий менеджера: ${order.admin_comment}` : '',
            ``,
            `МЕНЕДЖЕР:`,
            `  ${order.manager_name || '—'} (${order.manager_phone || '—'})`,
            ``,
            `СТАТУС: ${ORDER_STATUS_LABELS[order.status] || order.status}`
        ].filter(l => l !== '');
        alert(lines.join('\n'));
    }

    function printOrder(id) {
        const order = ordersCache.find(x => String(x.id) === String(id));
        if (!order) return;

        const product = order.product || extractProductFromTypes(order.product_types) || '—';
        const volumeDisplay = order.volume ? `${order.volume} ${order.unit || 'тонн'}` : '—';

        // Экранируем все пользовательские данные для безопасной вставки в HTML
        const safe = {
            id: escapeHtml(String(order.id)),
            company: escapeHtml(order.company || '—'),
            inn: escapeHtml(order.inn || '—'),
            contract_number: escapeHtml(order.contract_number || '—'),
            delivery_address: escapeHtml(order.delivery_address || '—'),
            product: escapeHtml(product),
            volumeDisplay: escapeHtml(volumeDisplay),
            comment: order.comment ? escapeHtml(order.comment) : '—',
            admin_comment: order.admin_comment ? escapeHtml(order.admin_comment) : '',
            manager_name: escapeHtml(order.manager_name || '—'),
            manager_phone: escapeHtml(order.manager_phone || '—'),
            statusLabel: escapeHtml(ORDER_STATUS_LABELS[order.status] || order.status || '—'),
            statusClass: escapeHtml(order.status || 'new'),
            created_at: escapeHtml(formatDateTime(order.created_at)),
            generated_at: escapeHtml(new Date().toLocaleString('ru-RU'))
        };

        const html = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>Заявка №${safe.id} — ООО «ЛК-Мотор»</title>
<style>
  @media print { @page { size: A4; margin: 15mm; } body { margin: 0; } }
  body { font-family: 'Segoe UI', Arial, sans-serif; color: #1e293b; font-size: 12px; line-height: 1.5; max-width: 800px; margin: 0 auto; padding: 20px; }
  h1 { font-size: 20px; color: #053c3c; margin: 0 0 6px; }
  .sub { font-size: 11px; color: #64748b; margin-bottom: 20px; }
  .header-row { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #00966a; padding-bottom: 12px; margin-bottom: 20px; }
  .section { margin-bottom: 16px; }
  .section h2 { font-size: 13px; color: #053c3c; text-transform: uppercase; letter-spacing: 0.5px; margin: 0 0 8px; padding-bottom: 4px; border-bottom: 1px solid #e2e8f0; }
  .row { display: flex; padding: 3px 0; }
  .row .label { width: 180px; color: #64748b; font-weight: 600; }
  .row .value { flex: 1; }
  .status-badge { display: inline-block; padding: 4px 12px; border-radius: 12px; font-weight: 700; font-size: 11px; }
  .footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 10px; color: #94a3b8; text-align: center; }
  .signature { margin-top: 40px; display: flex; justify-content: space-between; }
  .signature .sig-block { width: 45%; }
  .signature .sig-line { border-bottom: 1px solid #94a3b8; margin-top: 30px; height: 1px; }
  .signature .sig-label { font-size: 10px; color: #64748b; margin-top: 4px; }
</style>
</head>
<body>
  <div class="header-row">
    <div>
      <h1>Заявка на отгрузку №${safe.id}</h1>
      <div class="sub">ООО «ЛК-Мотор» · ОГРН 1075603000076 · ИНН 5603018575<br>г. Самара, ул. Крупской, 1А, этаж 3, комната 306 · +7 (846) 300-20-20</div>
    </div>
    <div style="text-align:right;">
      <div style="font-size:11px; color:#64748b;">Создана</div>
      <div style="font-weight:700;">${safe.created_at}</div>
      <div style="margin-top:6px;"><span class="status-badge status-${safe.statusClass}">${safe.statusLabel}</span></div>
    </div>
  </div>

  <div class="section">
    <h2>Клиент</h2>
    <div class="row"><div class="label">Компания:</div><div class="value">${safe.company}</div></div>
    <div class="row"><div class="label">ИНН:</div><div class="value">${safe.inn}</div></div>
    <div class="row"><div class="label">Договор:</div><div class="value">${safe.contract_number}</div></div>
    <div class="row"><div class="label">Адрес доставки:</div><div class="value">${safe.delivery_address}</div></div>
  </div>

  <div class="section">
    <h2>Заявка</h2>
    <div class="row"><div class="label">Продукция:</div><div class="value">${safe.product}</div></div>
    <div class="row"><div class="label">Объём:</div><div class="value"><strong>${safe.volumeDisplay}</strong></div></div>
    <div class="row"><div class="label">Комментарий клиента:</div><div class="value">${safe.comment}</div></div>
    ${safe.admin_comment ? `<div class="row"><div class="label">Комментарий менеджера:</div><div class="value">${safe.admin_comment}</div></div>` : ''}
  </div>

  <div class="section">
    <h2>Менеджер</h2>
    <div class="row"><div class="label">ФИО:</div><div class="value">${safe.manager_name}</div></div>
    <div class="row"><div class="label">Телефон:</div><div class="value">${safe.manager_phone}</div></div>
  </div>

  <div class="signature">
    <div class="sig-block"><div class="sig-line"></div><div class="sig-label">Подпись менеджера</div></div>
    <div class="sig-block"><div class="sig-line"></div><div class="sig-label">Подпись клиента</div></div>
  </div>

  <div class="footer">
    Документ сформирован автоматически ${safe.generated_at} · lkmotor.ru
  </div>

  <script>window.onload = function() { window.print(); };</script>
</body>
</html>`;

        const w = window.open('', '_blank', 'width=900,height=700');
        w.document.write(html);
        w.document.close();
    }

    // ----- Фильтры -----
    if (ordersBtnApplyFilter) {
        ordersBtnApplyFilter.addEventListener('click', () => {
            loadAndRenderOrders();
        });
    }

    if (ordersBtnResetFilter) {
        ordersBtnResetFilter.addEventListener('click', () => {
            if (ordersFilterStatus) ordersFilterStatus.value = '';
            if (ordersFilterFrom) ordersFilterFrom.value = '';
            if (ordersFilterTo) ordersFilterTo.value = '';
            if (ordersFilterSearch) ordersFilterSearch.value = '';
            loadAndRenderOrders();
        });
    }

    // Enter в поиске
    if (ordersFilterSearch) {
        ordersFilterSearch.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                loadAndRenderOrders();
            }
        });
    }

    // ----- Печать журнала заявок -----
    if (ordersBtnPrint) {
        ordersBtnPrint.addEventListener('click', () => {
            printOrdersJournal();
        });
    }

    function printOrdersJournal() {
        if (!ordersCache || ordersCache.length === 0) {
            showToast('❌ Нет заявок для печати');
            return;
        }

        // Собираем описание активных фильтров
        const filtersActive = [];
        if (ordersFilterStatus?.value) {
            filtersActive.push(`Статус: ${ORDER_STATUS_LABELS[ordersFilterStatus.value] || ordersFilterStatus.value}`);
        }
        if (ordersFilterFrom?.value) filtersActive.push(`С даты: ${formatDate(ordersFilterFrom.value)}`);
        if (ordersFilterTo?.value) filtersActive.push(`По дату: ${formatDate(ordersFilterTo.value)}`);
        if (ordersFilterSearch?.value.trim()) filtersActive.push(`Поиск: «${ordersFilterSearch.value.trim()}»`);

        const filterText = filtersActive.length > 0
            ? `Фильтры: ${filtersActive.join(' · ')}`
            : 'Показаны все заявки';

        // Формируем строки таблицы
        const rowsHtml = ordersCache.map(o => {
            const product = o.product || extractProductFromTypes(o.product_types) || '—';
            const volumeDisplay = o.volume ? `${o.volume} ${o.unit || 'тонн'}` : '—';
            const statusLabel = ORDER_STATUS_LABELS[o.status] || o.status;

            return `
                <tr>
                    <td style="white-space:nowrap;">
                        <strong>№${o.id}</strong><br>
                        <span style="font-size:9px; color:#64748b;">${formatDateTime(o.created_at)}</span>
                    </td>
                    <td>
                        <strong>${escapeHtml(o.company || '—')}</strong><br>
                        <span style="font-size:9px; color:#64748b;">Договор: ${escapeHtml(o.contract_number || '—')}</span>
                    </td>
                    <td>${escapeHtml(product)}</td>
                    <td style="white-space:nowrap;"><strong>${volumeDisplay}</strong></td>
                    <td style="font-size:10px; color:#475569;">${o.comment ? escapeHtml(o.comment) : '—'}</td>
                    <td style="font-size:10px;">
                        ${escapeHtml(o.manager_name || '—')}<br>
                        <span style="color:#64748b;">${escapeHtml(o.manager_phone || '')}</span>
                    </td>
                    <td><span class="status-badge status-${o.status}">${statusLabel}</span></td>
                </tr>
            `;
        }).join('');

        // Статистика по статусам
        const total = ordersCache.length;
        const byStatus = {
            new: ordersCache.filter(o => o.status === 'new').length,
            confirmed: ordersCache.filter(o => o.status === 'confirmed').length,
            in_progress: ordersCache.filter(o => o.status === 'in_progress').length,
            done: ordersCache.filter(o => o.status === 'done').length
        };

        const html = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>Журнал заявок на отгрузку — ООО «ЛК-Мотор»</title>
<style>
  @page { size: A4 landscape; margin: 10mm; }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', Arial, sans-serif; color: #1e293b; font-size: 10px; line-height: 1.35; margin: 0; padding: 0; }

  .header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    border-bottom: 2px solid #00966a;
    padding-bottom: 8px;
    margin-bottom: 12px;
  }
  h1 { font-size: 16px; color: #053c3c; margin: 0 0 4px; }
  .sub { font-size: 9px; color: #64748b; line-height: 1.4; }
  .meta { text-align: right; font-size: 9px; color: #475569; }
  .meta strong { color: #053c3c; font-size: 10px; }

  .filters {
    background: #f1f5f9;
    border-left: 3px solid #00966a;
    padding: 6px 10px;
    font-size: 9px;
    color: #334155;
    margin-bottom: 10px;
  }

  .stats {
    display: flex;
    gap: 16px;
    margin-bottom: 12px;
    font-size: 10px;
  }
  .stats .stat {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .stats .stat strong { color: #053c3c; }

  table { width: 100%; border-collapse: collapse; }
  thead { background: #053c3c; color: #ffffff; }
  th {
    padding: 6px 5px;
    text-align: left;
    font-size: 9px;
    text-transform: uppercase;
    letter-spacing: 0.3px;
    font-weight: 700;
  }
  td {
    padding: 5px;
    border-bottom: 1px solid #e2e8f0;
    vertical-align: top;
    font-size: 10px;
  }
  tbody tr:nth-child(even) { background: #f8fafc; }

  .status-badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 10px;
    font-weight: 700;
    font-size: 9px;
    white-space: nowrap;
  }
  .status-new { background: #fee2e2; color: #991b1b; }
  .status-confirmed { background: #dbeafe; color: #1e40af; }
  .status-in_progress { background: #fef3c7; color: #92400e; }
  .status-done { background: #dcfce7; color: #166534; }

  .footer {
    margin-top: 16px;
    padding-top: 8px;
    border-top: 1px solid #e2e8f0;
    display: flex;
    justify-content: space-between;
    font-size: 9px;
    color: #94a3b8;
  }

  .signature {
    margin-top: 30px;
    display: flex;
    justify-content: space-between;
    font-size: 10px;
  }
  .sig-block { width: 40%; }
  .sig-line { border-bottom: 1px solid #94a3b8; height: 1px; margin-bottom: 4px; margin-top: 25px; }
  .sig-label { font-size: 9px; color: #64748b; }
</style>
</head>
<body>

  <div class="header">
    <div>
      <h1>Журнал заявок на отгрузку продукции</h1>
      <div class="sub">
        <strong>ООО «ЛК-Мотор»</strong> · ОГРН 1075603000076 · ИНН 5603018575<br>
        г. Самара, ул. Крупской, 1А, этаж 3, комната 306 · +7 (846) 300-20-20
      </div>
    </div>
    <div class="meta">
      <div>Сформирован</div>
      <div><strong>${new Date().toLocaleString('ru-RU')}</strong></div>
      <div style="margin-top:4px;">Всего заявок: <strong>${total}</strong></div>
    </div>
  </div>

  <div class="filters">
    ${escapeHtml(filterText)}
  </div>

  <div class="stats">
    <div class="stat">🆕 Новых: <strong>${byStatus.new}</strong></div>
    <div class="stat">✔️ Подтверждено: <strong>${byStatus.confirmed}</strong></div>
    <div class="stat">⏳ В работе: <strong>${byStatus.in_progress}</strong></div>
    <div class="stat">✅ Выполнено: <strong>${byStatus.done}</strong></div>
  </div>

  <table>
    <thead>
      <tr>
        <th style="width:8%;">№ / Дата</th>
        <th style="width:16%;">Клиент / Договор</th>
        <th style="width:16%;">Продукция</th>
        <th style="width:9%;">Объём</th>
        <th style="width:16%;">Комментарий</th>
        <th style="width:14%;">Менеджер</th>
        <th style="width:11%;">Статус</th>
      </tr>
    </thead>
    <tbody>
      ${rowsHtml}
    </tbody>
  </table>

  <div class="signature">
    <div class="sig-block">
      <div class="sig-line"></div>
      <div class="sig-label">Подпись менеджера</div>
    </div>
    <div class="sig-block">
      <div class="sig-line"></div>
      <div class="sig-label">Дата</div>
    </div>
  </div>

  <div class="footer">
    <div>Документ сформирован автоматически · lkmotor.ru</div>
    <div>Стр. 1</div>
  </div>

  <script>window.onload = function() { window.print(); };</script>
</body>
</html>`;

        const w = window.open('', '_blank', 'width=1200,height=800');
        w.document.write(html);
        w.document.close();
    }

    // ----- Экспорт CSV -----
    if (ordersBtnExport) {
        ordersBtnExport.addEventListener('click', () => {
            const params = new URLSearchParams();
            if (ordersFilterStatus?.value) params.set('status', ordersFilterStatus.value);
            const url = '/api/admin/orders/export' + (params.toString() ? '?' + params.toString() : '');
            window.location.href = url;
        });
    }

    // ===================================================
    // 9. СОЗДАНИЕ ЗАЯВКИ МЕНЕДЖЕРОМ
    // ===================================================

    // Собираем клиентов для выпадающего списка
    function populateClientsDropdown() {
        if (!orderClientSelect) return;

        // Очищаем, оставляя первый option
        orderClientSelect.innerHTML = '<option value="">— Выберите клиента —</option>';

        if (!clientsCache || clientsCache.length === 0) {
            orderClientSelect.innerHTML += '<option value="" disabled>Клиенты не найдены</option>';
            return;
        }

        clientsCache.forEach(c => {
            const opt = document.createElement('option');
            opt.value = c.id;
            opt.textContent = `${c.company || c.username} (договор ${c.contractNumber || '—'})`;
            opt.dataset.productTypes = c.product_types || '[]';
            opt.dataset.contractNumber = c.contractNumber || '';
            opt.dataset.inn = c.inn || '';
            opt.dataset.deliveryAddress = c.deliveryAddress || '';
            opt.dataset.managerName = c.managerName || '';
            opt.dataset.managerPhone = c.managerPhone || '';
            orderClientSelect.appendChild(opt);
        });
    }

    // Обработка выбора клиента
    if (orderClientSelect) {
        orderClientSelect.addEventListener('change', () => {
            const selected = orderClientSelect.options[orderClientSelect.selectedIndex];

            if (!selected || !selected.value) {
                orderProductSelect.disabled = true;
                orderProductSelect.innerHTML = '<option value="">— Сначала выберите клиента —</option>';
                orderClientInfo.style.display = 'none';
                return;
            }

            // Продукция
            let products = [];
            try {
                products = JSON.parse(selected.dataset.productTypes || '[]');
            } catch (e) { products = []; }

            if (products.length === 0) {
                orderProductSelect.disabled = true;
                orderProductSelect.innerHTML = '<option value="">— У клиента нет продукции по договору —</option>';
            } else {
                orderProductSelect.disabled = false;
                orderProductSelect.innerHTML = '<option value="">— Выберите продукцию —</option>' +
                    products.map(p => `<option value="${escapeHtml(p)}">${escapeHtml(p)}</option>`).join('');
            }

            // Инфо о клиенте
            orderClientInfo.style.display = 'block';
            orderClientInfo.innerHTML = `
                <strong>${escapeHtml(selected.textContent)}</strong><br>
                Договор: ${escapeHtml(selected.dataset.contractNumber || '—')}<br>
                ИНН: ${escapeHtml(selected.dataset.inn || '—')}<br>
                Адрес доставки: ${escapeHtml(selected.dataset.deliveryAddress || '—')}<br>
                Менеджер: ${escapeHtml(selected.dataset.managerName || '—')} (${escapeHtml(selected.dataset.managerPhone || '—')})
            `;
        });
    }

    // Открытие модалки
    if (btnCreateOrder) {
        btnCreateOrder.addEventListener('click', () => {
            if (createOrderForm) createOrderForm.reset();
            if (orderClientSelect) orderClientSelect.value = '';
            if (orderProductSelect) {
                orderProductSelect.disabled = true;
                orderProductSelect.innerHTML = '<option value="">— Сначала выберите клиента —</option>';
            }
            if (orderClientInfo) orderClientInfo.style.display = 'none';

            populateClientsDropdown();
            createOrderModal.style.display = 'flex';
        });
    }

    // Закрытие
    function closeCreateOrderModal() {
        if (createOrderModal) createOrderModal.style.display = 'none';
    }

    if (btnCancelCreateOrderModal) btnCancelCreateOrderModal.addEventListener('click', closeCreateOrderModal);
    if (btnCancelCreateOrder) btnCancelCreateOrder.addEventListener('click', closeCreateOrderModal);

    if (createOrderModal) {
        createOrderModal.addEventListener('click', (e) => {
            if (e.target === createOrderModal) closeCreateOrderModal();
        });
    }

    // Отправка формы
    if (createOrderForm) {
        createOrderForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            const user_id = orderClientSelect.value;
            const product = orderProductSelect.value;
            const volume = document.getElementById('orderVolumeCreate').value.trim();
            const unit = document.getElementById('orderUnitCreate').value;
            const comment = document.getElementById('orderCommentCreate').value.trim();

            if (!user_id) {
                showToast('❌ Выберите клиента');
                return;
            }
            if (!product) {
                showToast('❌ Выберите продукцию');
                return;
            }

            const volumeNum = parseFloat(volume.replace(',', '.'));
            if (isNaN(volumeNum) || volumeNum <= 0) {
                showToast('❌ Укажите корректный объём');
                return;
            }

            const submitBtn = createOrderForm.querySelector('button[type="submit"]');
            const originalText = submitBtn.innerHTML;
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Создание...';

            try {
                const res = await fetch('/api/admin/orders', {
                    method: 'POST',
                    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({
                        user_id,
                        product,
                        volume: String(volumeNum),
                        unit,
                        comment
                    })
                });
                const data = await res.json();

                if (!res.ok) {
                    showToast(`❌ ${data.error || 'Ошибка создания'}`);
                    return;
                }

                showToast(`✅ Заявка №${data.orderId} создана`);
                closeCreateOrderModal();
                loadAndRenderOrders();
            } catch (err) {
                showToast('❌ Ошибка сети');
            } finally {
                submitBtn.disabled = false;
                submitBtn.innerHTML = originalText;
            }
        });
    }

    loadAndRenderUsers();
    loadAndRenderNews();

    // Загружаем бейдж при старте — чтобы число новых заявок было видно сразу
    loadAndRenderRenewals();

    // Загружаем список заявок сразу, чтобы при переключении на вкладку данные уже были готовы
    loadAndRenderOrders();

    // ===================================================
    // 10. УПРАВЛЕНИЕ МЕНЕДЖЕРАМИ
    // ===================================================
    const managersTableBody = document.getElementById('managersTableBody');
    const btnCreateManager = document.getElementById('btnCreateManager');
    const createManagerModal = document.getElementById('createManagerModal');
    const createManagerForm = document.getElementById('createManagerForm');
    const btnCancelCreateManagerModal = document.getElementById('btnCancelCreateManagerModal');
    const btnCancelCreateManager = document.getElementById('btnCancelCreateManager');
    const btnGenMgrPass = document.getElementById('btnGenMgrPass');

    const editManagerModal = document.getElementById('editManagerModal');
    const editManagerForm = document.getElementById('editManagerForm');
    const btnCancelEditManagerModal = document.getElementById('btnCancelEditManagerModal');
    const btnCancelEditManager = document.getElementById('btnCancelEditManager');

    let managersCache = [];

    // ===== Загрузка списка менеджеров =====
    async function loadAndRenderManagers() {
        if (!managersTableBody) return;
        if (currentUserRole !== 'admin') return;   // ← добавили защиту

        try {
            const res = await fetch('/api/admin/managers');
            if (!res.ok) {
                showToast('❌ Ошибка загрузки списка менеджеров');
                return;
            }
            managersCache = await res.json();
            renderManagersTable(managersCache);
        } catch (err) {
            console.error(err);
            showToast('❌ Ошибка сети при получении менеджеров');
        }
    }

    // ===== Рендер таблицы менеджеров =====
    function renderManagersTable(list) {
        managersTableBody.innerHTML = '';

        if (!list || list.length === 0) {
            managersTableBody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:#94a3b8; padding:24px;">Менеджеры пока не добавлены</td></tr>`;
            return;
        }

        list.forEach(m => {
            const statusClass = m.is_active ? 'status-active' : 'status-expired';
            const statusLabel = m.is_active ? '✅ Активен' : '⛔ Деактивирован';

            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>
                    <strong>${escapeHtml(m.full_name || '—')}</strong>
                    <div style="font-size:11px; margin-top:2px;">Логин: <code>${escapeHtml(m.username || '—')}</code></div>
                </td>
                <td>
                    <div><i class="fas fa-envelope"></i> ${escapeHtml(m.email || '—')}</div>
                    <div style="font-size:11px; color:#64748b;"><i class="fas fa-phone"></i> ${escapeHtml(m.phone || '—')}</div>
                </td>
                <td>
                    <strong>${m.clients_count || 0}</strong>
                </td>
                <td>
                    <span class="status-badge ${statusClass}">${statusLabel}</span>
                </td>
                <td>
                    <div class="table-actions-grid" style="grid-template-columns: repeat(2, 1fr); grid-template-rows: repeat(1, auto);">
                        <button class="btn-sm btn-edit-manager" data-id="${m.id}" title="Редактировать">
                            <i class="fas fa-pen"></i>
                        </button>
                        <button class="btn-sm ${m.is_active ? 'btn-del' : 'btn-renew'}" data-id="${m.id}" data-toggle="1" title="${m.is_active ? 'Деактивировать' : 'Активировать'}">
                            <i class="fas ${m.is_active ? 'fa-ban' : 'fa-check'}"></i>
                        </button>
                    </div>
                </td>
            `;
            managersTableBody.appendChild(tr);
        });

        // ===== Обработчики =====
        managersTableBody.querySelectorAll('.btn-edit-manager').forEach(btn => {
            btn.addEventListener('click', () => {
                const id = btn.getAttribute('data-id');
                const manager = managersCache.find(x => String(x.id) === String(id));
                if (manager) openEditManagerModal(manager);
            });
        });

        managersTableBody.querySelectorAll('[data-toggle="1"]').forEach(btn => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-id');
                const manager = managersCache.find(x => String(x.id) === String(id));
                if (!manager) return;

                const action = manager.is_active ? 'деактивировать' : 'активировать';
                if (!confirm(`${action[0].toUpperCase() + action.slice(1)} менеджера «${manager.full_name}»?`)) return;

                try {
                    const res = await fetch(`/api/admin/managers/${id}/toggle-active`, {
                        method: 'POST',
                        headers: csrfHeaders()
                    });

                    const data = await res.json();

                    if (!res.ok) {
                        showToast(`❌ ${data.error || 'Ошибка смены статуса'}`);
                        return;
                    }

                    showToast(data.is_active ? '✅ Менеджер активирован' : '⛔ Менеджер деактивирован');
                    loadAndRenderManagers();
                } catch (e) {
                    showToast('❌ Ошибка сети');
                }
            });
        });
    }

    // ===== Генератор пароля для менеджера =====
    if (btnGenMgrPass) {
        btnGenMgrPass.addEventListener('click', () => {
            const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789#@!';
            let pass = '';
            for (let i = 0; i < 10; i++) {
                pass += chars.charAt(Math.floor(Math.random() * chars.length));
            }
            const input = document.getElementById('mgrPassword');
            if (input) input.value = pass;
            showToast('🔑 Сгенерирован новый пароль');
        });
    }

    // ===== Открытие/закрытие модалки создания =====
    if (btnCreateManager) {
        btnCreateManager.addEventListener('click', () => {
            if (createManagerForm) createManagerForm.reset();
            createManagerModal.style.display = 'flex';
        });
    }

    function closeCreateManagerModal() {
        if (createManagerModal) createManagerModal.style.display = 'none';
    }

    if (btnCancelCreateManagerModal) btnCancelCreateManagerModal.addEventListener('click', closeCreateManagerModal);
    if (btnCancelCreateManager) btnCancelCreateManager.addEventListener('click', closeCreateManagerModal);

    if (createManagerModal) {
        createManagerModal.addEventListener('click', (e) => {
            if (e.target === createManagerModal) closeCreateManagerModal();
        });
    }

    // ===== Отправка формы создания =====
    if (createManagerForm) {
        createManagerForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            const full_name = document.getElementById('mgrFullName').value.trim();
            const phone = document.getElementById('mgrPhone').value.trim();
            const email = document.getElementById('mgrEmail').value.trim();
            const username = document.getElementById('mgrUsername').value.trim();
            const password = document.getElementById('mgrPassword').value.trim();

            if (!full_name || !email || !username || !password) {
                showToast('❌ Заполните обязательные поля');
                return;
            }
            if (password.length < 6) {
                showToast('❌ Пароль должен быть не короче 6 символов');
                return;
            }

            const submitBtn = createManagerForm.querySelector('button[type="submit"]');
            const originalText = submitBtn.innerHTML;
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Создание...';

            try {
                const res = await fetch('/api/admin/managers', {
                    method: 'POST',
                    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({ full_name, phone, email, username, password })
                });
                const data = await res.json();

                if (!res.ok) {
                    showToast(`❌ ${data.error || 'Ошибка создания'}`);
                    return;
                }

                showToast(`✅ Менеджер «${full_name}» создан`);
                closeCreateManagerModal();
                loadAndRenderManagers();
            } catch (err) {
                showToast('❌ Ошибка сети');
            } finally {
                submitBtn.disabled = false;
                submitBtn.innerHTML = originalText;
            }
        });
    }

    // ===== Открытие модалки редактирования =====
    function openEditManagerModal(manager) {
        document.getElementById('editManagerId').value = manager.id;
        document.getElementById('editMgrFullName').value = manager.full_name || '';
        document.getElementById('editMgrPhone').value = manager.phone || '';
        document.getElementById('editMgrEmail').value = manager.email || '';
        document.getElementById('editMgrPassword').value = '';

        document.getElementById('editMgrStatusText').textContent = manager.is_active ? '✅ Активен' : '⛔ Деактивирован';
        document.getElementById('editMgrClientsInfo').textContent = `Клиентов: ${manager.clients_count || 0}`;

        editManagerModal.style.display = 'flex';
    }

    function closeEditManagerModal() {
        if (editManagerModal) editManagerModal.style.display = 'none';
    }

    if (btnCancelEditManagerModal) btnCancelEditManagerModal.addEventListener('click', closeEditManagerModal);
    if (btnCancelEditManager) btnCancelEditManager.addEventListener('click', closeEditManagerModal);

    if (editManagerModal) {
        editManagerModal.addEventListener('click', (e) => {
            if (e.target === editManagerModal) closeEditManagerModal();
        });
    }

    // ===== Отправка формы редактирования =====
    if (editManagerForm) {
        editManagerForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            const id = document.getElementById('editManagerId').value;
            const full_name = document.getElementById('editMgrFullName').value.trim();
            const phone = document.getElementById('editMgrPhone').value.trim();
            const email = document.getElementById('editMgrEmail').value.trim();
            const password = document.getElementById('editMgrPassword').value.trim();

            if (!full_name || !email) {
                showToast('❌ Заполните обязательные поля');
                return;
            }
            if (password && password.length < 6) {
                showToast('❌ Новый пароль должен быть не короче 6 символов');
                return;
            }

            const submitBtn = editManagerForm.querySelector('button[type="submit"]');
            const originalText = submitBtn.innerHTML;
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Сохранение...';

            try {
                const res = await fetch(`/api/admin/managers/${id}`, {
                    method: 'PUT',
                    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({ full_name, phone, email, password })
                });
                const data = await res.json();

                if (!res.ok) {
                    showToast(`❌ ${data.error || 'Ошибка сохранения'}`);
                    return;
                }

                showToast('✅ Данные менеджера обновлены');
                closeEditManagerModal();
                loadAndRenderManagers();
            } catch (err) {
                showToast('❌ Ошибка сети');
            } finally {
                submitBtn.disabled = false;
                submitBtn.innerHTML = originalText;
            }
        });
    }

    // Загружаем менеджеров только для админа (у менеджера нет прав на этот эндпоинт)
    if (currentUserRole === 'admin') {
        loadAndRenderManagers();
    }
});