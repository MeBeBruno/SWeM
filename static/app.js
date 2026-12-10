(() => {
	const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';
	const CLIPBOARD_KEY = 'swem_clipboard';
	let toastTimer = null;

	function showToast(message, isError = false) {
		const el = document.getElementById('toast');
		if (!el) return;
		el.textContent = message;
		el.classList.toggle('toast-error', isError);
		el.hidden = false;
		clearTimeout(toastTimer);
		toastTimer = setTimeout(() => {
			el.hidden = true;
		}, 2600);
	}

	function escapeHtml(str) {
		return String(str ?? '')
			.replace(/&/g, '&amp;')
			.replace(/</g, '&lt;')
			.replace(/>/g, '&gt;')
			.replace(/"/g, '&quot;')
			.replace(/'/g, '&#39;');
	}

	function formatBytes(bytes) {
		if (bytes === 0) return '0 B';
		const units = ['B', 'KB', 'MB', 'GB'];
		const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
		const val = bytes / Math.pow(1024, idx);
		return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
	}

	function accessLabel(mode) {
		const map = {
			open: 'Open',
			closed: 'Closed',
			password: 'Password',
			password_totp: 'PW + TOTP',
			totp_only: 'TOTP',
		};
		return map[mode] || mode;
	}

	async function apiFetch(url, options = {}) {
		const headers = new Headers(options.headers || {});
		if (options.method && options.method !== 'GET') {
			headers.set('X-CSRF-Token', csrfToken);
		}
		if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
			headers.set('Content-Type', 'application/json');
		}
		const response = await fetch(url, { ...options, headers });
		const contentType = response.headers.get('Content-Type') || '';
		const payload = contentType.includes('application/json') ? await response.json() : await response.text();
		if (!response.ok) {
			throw new Error(payload?.error || `Error (${response.status})`);
		}
		return payload;
	}

	function readClipboard() {
		try {
			const raw = sessionStorage.getItem(CLIPBOARD_KEY);
			return raw ? JSON.parse(raw) : null;
		} catch {
			return null;
		}
	}

	function writeClipboard(data) {
		if (!data) sessionStorage.removeItem(CLIPBOARD_KEY);
		else sessionStorage.setItem(CLIPBOARD_KEY, JSON.stringify(data));
	}

	function svgIcon(kind) {
		const icons = {
			folder: '<svg class="icon" viewBox="0 0 24 24"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
			code: '<svg class="icon" viewBox="0 0 24 24"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>',
			image: '<svg class="icon" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>',
			file: '<svg class="icon" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
			rename: '<svg class="icon" viewBox="0 0 24 24"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>',
			copy: '<svg class="icon" viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
			cut: '<svg class="icon" viewBox="0 0 24 24"><circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><line x1="20" y1="4" x2="8.12" y2="15.88"/><line x1="14.47" y1="14.48" x2="20" y2="20"/><line x1="8.12" y1="8.12" x2="12" y2="12"/></svg>',
			download: '<svg class="icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
			trash: '<svg class="icon" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>',
		};
		return icons[kind] || icons.file;
	}

	function detectLang(path) {
		const ext = (path.split('.').pop() || '').toLowerCase();
		const map = {
			html: 'HTML', htm: 'HTML', css: 'CSS', js: 'JavaScript', mjs: 'JavaScript',
			ts: 'TypeScript', json: 'JSON', py: 'Python', md: 'Markdown', xml: 'XML', svg: 'SVG',
		};
		return map[ext] || 'Plain';
	}

	function highlightCode(code, lang) {
		let html = escapeHtml(code);
		if (lang === 'HTML' || lang === 'XML' || lang === 'SVG') {
			html = html.replace(/(&lt;!--[\s\S]*?--&gt;)/g, '<span class="tok-com">$1</span>');
			html = html.replace(/(&lt;\/?[a-zA-Z0-9:-]+)/g, '<span class="tok-tag">$1</span>');
			html = html.replace(/(&quot;[^&]*?&quot;)/g, '<span class="tok-str">$1</span>');
		} else {
			html = html.replace(/(\/\/[^\n]*|#[^\n]*)/g, '<span class="tok-com">$1</span>');
			html = html.replace(/(&quot;[^&]*?&quot;|&#39;[^&]*?&#39;)/g, '<span class="tok-str">$1</span>');
			html = html.replace(/\b(const|let|var|function|return|if|else|for|while|class|import|from|def|async|await|try|catch|true|false|null|None)\b/g, '<span class="tok-kw">$1</span>');
			html = html.replace(/\b(\d+(\.\d+)?)\b/g, '<span class="tok-num">$1</span>');
		}
		return html + '\n';
	}

	document.addEventListener('click', (event) => {
		const copyBtn = event.target.closest('[data-copy-text]');
		if (copyBtn) {
			navigator.clipboard.writeText(copyBtn.dataset.copyText).then(
				() => showToast('Copied'),
				() => showToast('Copy failed', true)
			);
			return;
		}
		const closeBtn = event.target.closest('[data-close-modal]');
		if (closeBtn) {
			document.getElementById(closeBtn.dataset.closeModal)?.close();
		}
	});

	const toggleRecoveryBtn = document.getElementById('toggle-recovery-btn');
	if (toggleRecoveryBtn) {
		toggleRecoveryBtn.addEventListener('click', () => {
			const useInput = document.getElementById('use-recovery-input');
			const totpField = document.getElementById('totp-field');
			const recField = document.getElementById('recovery-field');
			const totpInput = document.getElementById('totp-code-input');
			const recInput = document.getElementById('recovery-code-input');
			const switching = useInput.value === '0';
			useInput.value = switching ? '1' : '0';
			totpField.hidden = switching;
			recField.hidden = !switching;
			totpInput.required = !switching;
			recInput.required = switching;
			toggleRecoveryBtn.textContent = switching ? 'Use TOTP' : 'Use recovery code';
			(switching ? recInput : totpInput).focus();
		});
	}

	function setupProjectModal(onSaved) {
		const modal = document.getElementById('project-modal');
		const form = document.getElementById('project-form');
		if (!modal || !form) return null;

		const idInput = document.getElementById('pm-id');
		const nameInput = document.getElementById('pm-name');
		const slugInput = document.getElementById('pm-slug');
		const accessSelect = document.getElementById('pm-access');
		const pwWrap = document.getElementById('pm-password-wrap');
		const pwLabel = document.getElementById('pm-password-label');
		const pwInput = document.getElementById('pm-password');
		const totpBox = document.getElementById('pm-totp-box');
		const qrContainer = document.getElementById('pm-qr-container');
		const secretCode = document.getElementById('pm-totp-secret');
		const regenBtn = document.getElementById('pm-regen-totp-btn');
		const copyTotpBtn = document.getElementById('pm-copy-totp-btn');
		const gitUrlInput = document.getElementById('pm-git-url');
		const gitBranchInput = document.getElementById('pm-git-branch');
		const gitModeSelect = document.getElementById('pm-git-mode');
		const titleEl = document.getElementById('project-modal-title');
		let currentProject = null;
		let slugManuallyEdited = false;

		function slugify(val) {
			return val.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 62);
		}

		nameInput.addEventListener('input', () => {
			if (!idInput.value && !slugManuallyEdited) slugInput.value = slugify(nameInput.value);
		});
		slugInput.addEventListener('input', () => { slugManuallyEdited = true; });

		async function loadProjectTotp(projectId) {
			if (!projectId) { totpBox.hidden = true; return; }
			try {
				const data = await apiFetch(`/_swem/api/projects/${projectId}/totp`);
				qrContainer.innerHTML = data.qr_svg;
				secretCode.textContent = data.secret;
				totpBox.hidden = false;
			} catch (err) {
				showToast(err.message, true);
			}
		}

		function syncAccessFields() {
			const mode = accessSelect.value;
			const needsPw = mode === 'password' || mode === 'password_totp';
			const needsTotp = mode === 'password_totp' || mode === 'totp_only';
			pwWrap.hidden = !needsPw;
			const hasExistingPw = Boolean(currentProject?.has_password);
			pwInput.required = needsPw && !hasExistingPw;
			pwLabel.textContent = hasExistingPw ? 'New password (optional)' : 'Password';
			if (needsTotp && idInput.value) loadProjectTotp(idInput.value);
			else totpBox.hidden = true;
		}

		accessSelect.addEventListener('change', syncAccessFields);

		regenBtn?.addEventListener('click', async () => {
			if (!idInput.value || !confirm('Regenerate TOTP secret?')) return;
			try {
				const data = await apiFetch(`/_swem/api/projects/${idInput.value}`, {
					method: 'PUT',
					body: JSON.stringify({ regenerate_totp: true }),
				});
				if (data.totp) {
					qrContainer.innerHTML = data.totp.qr_svg;
					secretCode.textContent = data.totp.secret;
				}
				showToast('TOTP regenerated');
			} catch (err) {
				showToast(err.message, true);
			}
		});

		copyTotpBtn?.addEventListener('click', () => {
			navigator.clipboard.writeText(secretCode.textContent).then(
				() => showToast('Copied'),
				() => showToast('Copy failed', true)
			);
		});

		form.addEventListener('submit', async (event) => {
			event.preventDefault();
			const isEdit = Boolean(idInput.value);
			const payload = {
				name: nameInput.value.trim(),
				url_id: slugInput.value.trim().toLowerCase(),
				access_mode: accessSelect.value,
				git_url: gitUrlInput.value.trim(),
				git_branch: gitBranchInput.value.trim(),
				git_mode: gitModeSelect.value,
			};
			if (pwInput.value) payload.password = pwInput.value;
			try {
				const url = isEdit ? `/_swem/api/projects/${idInput.value}` : '/_swem/api/projects';
				const data = await apiFetch(url, { method: isEdit ? 'PUT' : 'POST', body: JSON.stringify(payload) });
				modal.close();
				if (data.sync_error) showToast(`Saved (Git: ${data.sync_error})`, true);
				else showToast(isEdit ? 'Saved' : 'Created');
				if (onSaved) onSaved(data, isEdit);
			} catch (err) {
				showToast(err.message, true);
			}
		});

		return {
			openCreate() {
				currentProject = null;
				slugManuallyEdited = false;
				titleEl.textContent = 'New project';
				idInput.value = '';
				nameInput.value = '';
				slugInput.value = '';
				accessSelect.value = 'closed';
				pwInput.value = '';
				gitUrlInput.value = '';
				gitBranchInput.value = '';
				gitModeSelect.value = 'none';
				syncAccessFields();
				modal.showModal();
				nameInput.focus();
			},
			openEdit(project) {
				currentProject = project;
				slugManuallyEdited = true;
				titleEl.textContent = 'Settings';
				idInput.value = project.id;
				nameInput.value = project.name;
				slugInput.value = project.url_id;
				accessSelect.value = project.access_mode;
				pwInput.value = '';
				gitUrlInput.value = project.git_url || '';
				gitBranchInput.value = project.git_branch || '';
				gitModeSelect.value = project.git_mode || 'none';
				syncAccessFields();
				modal.showModal();
				nameInput.focus();
			},
		};
	}

	const dashboardRoot = document.getElementById('dashboard-root');
	if (dashboardRoot) {
		const modalCtrl = setupProjectModal((data, isEdit) => {
			if (!isEdit && data.project) window.location.href = `/_swem/project/${data.project.id}`;
			else window.location.reload();
		});

		document.getElementById('new-project-btn')?.addEventListener('click', () => modalCtrl.openCreate());
		document.querySelector('[data-trigger-new-project]')?.addEventListener('click', () => modalCtrl.openCreate());

		const fwTbody = document.getElementById('fw-tbody');
		const fwEmpty = document.getElementById('fw-empty');
		const fwDuration = document.getElementById('fw-duration');
		const fwCustomMin = document.getElementById('fw-custom-min');
		let errorPagesCache = {};
		let activeErrorCode = '404';
		const errorEditor = document.getElementById('error-page-editor');

		fwDuration?.addEventListener('change', () => {
			fwCustomMin.hidden = fwDuration.value !== 'custom';
		});

		async function loadFirewall() {
			try {
				const data = await apiFetch('/_swem/api/firewall');
				fwEmpty.hidden = data.blocks.length > 0;
				fwTbody.innerHTML = data.blocks.map((b) => `
					<tr>
						<td>${escapeHtml(b.pattern)}</td>
						<td><span class="pill">${b.permanent ? 'Permanent' : 'Temp'} (${escapeHtml(b.source)})</span></td>
						<td>${b.expires_at ? escapeHtml(b.expires_at.replace('T', ' ').replace('+00:00', '')) : 'Never'}</td>
						<td>${escapeHtml(b.reason || '')}</td>
						<td class="col-actions">
							<button type="button" class="icon-btn icon-btn-danger" data-unblock-id="${escapeHtml(b.id)}" title="Remove">${svgIcon('trash')}</button>
						</td>
					</tr>
				`).join('');
			} catch (err) {
				showToast(err.message, true);
			}
		}

		document.getElementById('firewall-form')?.addEventListener('submit', async (event) => {
			event.preventDefault();
			const pattern = document.getElementById('fw-pattern').value.trim();
			const reason = document.getElementById('fw-reason').value.trim();
			const dur = fwDuration.value;
			const permanent = dur === 'indefinite';
			const duration_minutes = dur === 'custom' ? Number(fwCustomMin.value) : (permanent ? null : Number(dur));
			try {
				await apiFetch('/_swem/api/firewall', {
					method: 'POST',
					body: JSON.stringify({ pattern, reason, permanent, duration_minutes }),
				});
				document.getElementById('fw-pattern').value = '';
				document.getElementById('fw-reason').value = '';
				showToast('Blocked');
				loadFirewall();
			} catch (err) {
				showToast(err.message, true);
			}
		});

		async function loadErrorPages() {
			try {
				const data = await apiFetch('/_swem/api/errors');
				errorPagesCache = data.pages || {};
				errorEditor.value = errorPagesCache[activeErrorCode] || '';
			} catch (err) {
				showToast(err.message, true);
			}
		}

		document.querySelectorAll('[data-error-code]').forEach((btn) => {
			btn.addEventListener('click', () => {
				activeErrorCode = btn.dataset.errorCode;
				document.querySelectorAll('[data-error-code]').forEach((b) => {
					b.classList.toggle('active-filter', b.dataset.errorCode === activeErrorCode);
				});
				errorEditor.value = errorPagesCache[activeErrorCode] || '';
			});
		});

		document.getElementById('btn-save-error-page')?.addEventListener('click', async () => {
			try {
				await apiFetch(`/_swem/api/errors/${activeErrorCode}`, {
					method: 'PUT',
					body: JSON.stringify({ content: errorEditor.value }),
				});
				errorPagesCache[activeErrorCode] = errorEditor.value;
				showToast(`${activeErrorCode} saved`);
			} catch (err) {
				showToast(err.message, true);
			}
		});

		document.querySelectorAll('[data-dash-tab]').forEach((btn) => {
			btn.addEventListener('click', () => {
				const target = btn.dataset.dashTab;
				document.querySelectorAll('[data-dash-tab]').forEach((b) => {
					const active = b.dataset.dashTab === target;
					b.classList.toggle('active', active);
					b.setAttribute('aria-selected', String(active));
				});
				document.getElementById('dash-projects').hidden = target !== 'projects';
				document.getElementById('dash-firewall').hidden = target !== 'firewall';
				document.getElementById('dash-errors').hidden = target !== 'errors';
				if (target === 'firewall') loadFirewall();
				if (target === 'errors') loadErrorPages();
			});
		});

		dashboardRoot.addEventListener('click', async (event) => {
			const unblockBtn = event.target.closest('[data-unblock-id]');
			if (unblockBtn) {
				try {
					await apiFetch(`/_swem/api/firewall/${unblockBtn.dataset.unblockId}`, { method: 'DELETE' });
					showToast('Removed');
					loadFirewall();
				} catch (err) {
					showToast(err.message, true);
				}
				return;
			}
			const editBtn = event.target.closest('[data-edit-project]');
			if (editBtn) {
				modalCtrl.openEdit(JSON.parse(editBtn.dataset.editProject));
				return;
			}
			const delBtn = event.target.closest('[data-delete-project-id]');
			if (delBtn) {
				if (!confirm(`Delete "${delBtn.dataset.deleteProjectName}"?`)) return;
				try {
					await apiFetch(`/_swem/api/projects/${delBtn.dataset.deleteProjectId}`, { method: 'DELETE' });
					window.location.reload();
				} catch (err) {
					showToast(err.message, true);
				}
			}
		});
	}

	const projectRoot = document.getElementById('project-root');
	if (projectRoot) {
		let project = JSON.parse(projectRoot.dataset.project);
		let currentDir = '';
		let currentItems = [];
		const selectedPaths = new Set();
		let activeLogFilter = 'all';

		const openBuffers = new Map();
		let activeTabPath = null;

		const tbody = document.getElementById('file-tbody');
		const emptyFilesEl = document.getElementById('files-empty');
		const breadcrumbsEl = document.getElementById('breadcrumbs');
		const selectAllCheckbox = document.getElementById('select-all-checkbox');
		const btnCopy = document.getElementById('btn-copy');
		const btnCut = document.getElementById('btn-cut');
		const btnPaste = document.getElementById('btn-paste');
		const btnDuplicate = document.getElementById('btn-duplicate');
		const btnDeleteSelected = document.getElementById('btn-delete-selected');
		const btnGitSync = document.getElementById('btn-git-sync');
		const fileUploadInput = document.getElementById('file-upload-input');
		const folderUploadInput = document.getElementById('folder-upload-input');
		const dropZone = document.getElementById('file-drop-zone');

		const editorModal = document.getElementById('editor-modal');
		const ideTabs = document.getElementById('ide-tabs');
		const ideTree = document.getElementById('ide-tree');
		const ideGutter = document.getElementById('ide-gutter');
		const ideCode = document.getElementById('ide-code');
		const ideHighlight = document.getElementById('ide-highlight');
		const ideCodeStack = ideHighlight?.parentElement;
		const editorTextarea = document.getElementById('editor-textarea');
		const ideStatusPath = document.getElementById('ide-status-path');
		const ideStatusCursor = document.getElementById('ide-status-cursor');
		const ideStatusLang = document.getElementById('ide-status-lang');
		const ideFindbar = document.getElementById('ide-findbar');
		const ideFindInput = document.getElementById('ide-find-input');
		const ideReplaceInput = document.getElementById('ide-replace-input');

		const previewModal = document.getElementById('preview-modal');
		const previewFilename = document.getElementById('preview-filename');
		const previewImage = document.getElementById('preview-image');

		const promptModal = document.getElementById('prompt-modal');
		const promptForm = document.getElementById('prompt-form');
		const promptTitle = document.getElementById('prompt-title');
		const promptLabel = document.getElementById('prompt-label');
		const promptInput = document.getElementById('prompt-input');
		const promptSubmitBtn = document.getElementById('prompt-submit-btn');
		let promptResolver = null;

		function openPrompt({ title, label, value = '', placeholder = '', submitText = 'OK' }) {
			promptTitle.textContent = title;
			promptLabel.textContent = label;
			promptInput.value = value;
			promptInput.placeholder = placeholder;
			promptSubmitBtn.textContent = submitText;
			promptModal.showModal();
			promptInput.focus();
			promptInput.select();
			return new Promise((resolve) => { promptResolver = resolve; });
		}

		promptForm.addEventListener('submit', (event) => {
			event.preventDefault();
			const val = promptInput.value.trim();
			promptModal.close();
			if (promptResolver) { promptResolver(val); promptResolver = null; }
		});

		promptModal.addEventListener('close', () => {
			if (promptResolver) { promptResolver(null); promptResolver = null; }
		});

		const modalCtrl = setupProjectModal((data) => {
			project = data.project;
			document.getElementById('project-title-text').textContent = project.name;
			const liveLink = document.getElementById('live-url-link');
			liveLink.href = `/${project.url_id}/`;
			liveLink.querySelector('span').textContent = `/${project.url_id}/`;
			const badge = document.getElementById('project-access-badge');
			badge.className = `pill pill-${project.access_mode}`;
			badge.textContent = accessLabel(project.access_mode);
			btnGitSync.hidden = !project.git_url;
			document.title = `SWeM — ${project.name}`;
		});

		document.getElementById('edit-current-project-btn').addEventListener('click', () => modalCtrl.openEdit(project));

		btnGitSync?.addEventListener('click', async () => {
			btnGitSync.disabled = true;
			try {
				const data = await apiFetch(`/_swem/api/projects/${project.id}/git-sync`, { method: 'POST' });
				project = data.project;
				showToast(`Synced ${data.synced_files} files`);
				loadDirectory('');
			} catch (err) {
				showToast(err.message, true);
			} finally {
				btnGitSync.disabled = false;
			}
		});

		document.getElementById('pm-delete-project-btn').addEventListener('click', async () => {
			if (!confirm(`Delete "${project.name}"?`)) return;
			try {
				await apiFetch(`/_swem/api/projects/${project.id}`, { method: 'DELETE' });
				window.location.href = '/';
			} catch (err) {
				showToast(err.message, true);
			}
		});

		function updateToolbarState() {
			const count = selectedPaths.size;
			btnCopy.disabled = count === 0;
			btnCut.disabled = count === 0;
			btnDuplicate.disabled = count === 0;
			btnDeleteSelected.disabled = count === 0;
			const clip = readClipboard();
			btnPaste.disabled = !(clip && clip.items && clip.items.length > 0);
			if (currentItems.length === 0) {
				selectAllCheckbox.checked = false;
				selectAllCheckbox.indeterminate = false;
			} else {
				selectAllCheckbox.checked = count === currentItems.length;
				selectAllCheckbox.indeterminate = count > 0 && count < currentItems.length;
			}
		}

		function renderBreadcrumbs(crumbs) {
			breadcrumbsEl.innerHTML = crumbs.map((c, idx) => {
				const isLast = idx === crumbs.length - 1;
				const sep = idx > 0 ? '<span>/</span>' : '';
				return `${sep}<button type="button" class="crumb-btn ${isLast ? 'current' : ''}" data-nav-dir="${escapeHtml(c.path)}">${escapeHtml(c.name)}</button>`;
			}).join('');
		}

		function renderFiles() {
			emptyFilesEl.hidden = currentItems.length > 0;
			tbody.innerHTML = currentItems.map((item) => {
				const isSelected = selectedPaths.has(item.path);
				const iconKind = item.type === 'folder' ? 'folder' : item.previewable ? 'image' : item.editable ? 'code' : 'file';
				const sizeText = item.type === 'folder' ? '—' : formatBytes(item.size);
				const dateText = (item.updated_at || '').slice(0, 16).replace('T', ' ');
				const downloadBtn = item.type === 'file'
					? `<a class="icon-btn" href="/_swem/api/projects/${project.id}/file?path=${encodeURIComponent(item.path)}&download=1" title="Download" aria-label="Download">${svgIcon('download')}</a>`
					: '';
				return `
					<tr class="${isSelected ? 'selected' : ''}" data-path="${escapeHtml(item.path)}">
						<td class="col-check"><input type="checkbox" class="row-checkbox" data-path="${escapeHtml(item.path)}" ${isSelected ? 'checked' : ''} aria-label="${escapeHtml(item.name)}"></td>
						<td>
							<button type="button" class="entry-name-btn ${item.type === 'folder' ? 'entry-folder' : ''}" data-open-path="${escapeHtml(item.path)}">
								${svgIcon(iconKind)}
								<span>${escapeHtml(item.name)}</span>
							</button>
						</td>
						<td class="col-size">${sizeText}</td>
						<td class="col-date">${escapeHtml(dateText)}</td>
						<td class="col-actions">
							<div class="row-actions">
								<button type="button" class="icon-btn" data-action="rename" data-path="${escapeHtml(item.path)}" title="Rename">${svgIcon('rename')}</button>
								<button type="button" class="icon-btn" data-action="copy" data-path="${escapeHtml(item.path)}" title="Copy">${svgIcon('copy')}</button>
								<button type="button" class="icon-btn" data-action="cut" data-path="${escapeHtml(item.path)}" title="Cut">${svgIcon('cut')}</button>
								${downloadBtn}
								<button type="button" class="icon-btn icon-btn-danger" data-action="delete" data-path="${escapeHtml(item.path)}" title="Delete">${svgIcon('trash')}</button>
							</div>
						</td>
					</tr>
				`;
			}).join('');
			updateToolbarState();
		}

		async function loadDirectory(dirPath = currentDir) {
			try {
				const data = await apiFetch(`/_swem/api/projects/${project.id}/entries?path=${encodeURIComponent(dirPath)}`);
				currentDir = data.current_dir;
				currentItems = data.items;
				selectedPaths.clear();
				renderBreadcrumbs(data.breadcrumbs);
				renderFiles();
			} catch (err) {
				showToast(err.message, true);
			}
		}

		function syncEditorVisuals() {
			const val = editorTextarea.value;
			const lang = activeTabPath ? detectLang(activeTabPath) : 'Plain';
			ideCode.innerHTML = highlightCode(val, lang);
			const lines = val.split('\n').length;
			let nums = '';
			for (let i = 1; i <= lines; i++) nums += i + '\n';
			ideGutter.textContent = nums;
			ideStatusLang.textContent = lang;
			updateCursorStatus();
		}

		function updateCursorStatus() {
			const pos = editorTextarea.selectionStart || 0;
			const before = editorTextarea.value.slice(0, pos);
			const lines = before.split('\n');
			ideStatusCursor.textContent = `Ln ${lines.length}, Col ${lines[lines.length - 1].length + 1}`;
		}

		function renderIdeTabs() {
			ideTabs.innerHTML = Array.from(openBuffers.entries()).map(([p, buf]) => {
				const active = p === activeTabPath;
				const name = p.split('/').pop();
				return `
					<div class="ide-tab ${active ? 'active' : ''}" data-ide-tab="${escapeHtml(p)}">
						<span>${escapeHtml(name)}${buf.dirty ? ' *' : ''}</span>
						<button type="button" class="ide-tab-close" data-ide-close="${escapeHtml(p)}" aria-label="Close">&times;</button>
					</div>
				`;
			}).join('');
		}

		async function loadIdeTree() {
			try {
				const data = await apiFetch(`/_swem/api/projects/${project.id}/tree`);
				ideTree.innerHTML = data.items
					.filter((i) => i.type === 'file' && i.editable)
					.map((i) => `
						<button type="button" class="ide-tree-item ${i.path === activeTabPath ? 'active' : ''}" data-ide-open="${escapeHtml(i.path)}">
							<span class="truncate">${escapeHtml(i.path)}</span>
						</button>
					`).join('');
			} catch {
				ideTree.innerHTML = '';
			}
		}

		function activateIdeTab(filePath) {
			activeTabPath = filePath;
			const buf = openBuffers.get(filePath);
			editorTextarea.value = buf ? buf.content : '';
			ideStatusPath.textContent = filePath || '';
			renderIdeTabs();
			syncEditorVisuals();
			ideTree.querySelectorAll('.ide-tree-item').forEach((el) => {
				el.classList.toggle('active', el.dataset.ideOpen === filePath);
			});
			editorTextarea.focus();
		}

		async function openEditor(filePath) {
			if (!openBuffers.has(filePath)) {
				try {
					const data = await apiFetch(`/_swem/api/projects/${project.id}/file?path=${encodeURIComponent(filePath)}`);
					openBuffers.set(data.path, { content: data.content, dirty: false });
				} catch (err) {
					showToast(err.message, true);
					return;
				}
			}
			if (!editorModal.open) {
				editorModal.showModal();
				loadIdeTree();
			}
			activateIdeTab(filePath);
		}

		async function saveEditor() {
			if (!activeTabPath) return;
			try {
				await apiFetch(`/_swem/api/projects/${project.id}/file`, {
					method: 'POST',
					body: JSON.stringify({ path: activeTabPath, content: editorTextarea.value }),
				});
				const buf = openBuffers.get(activeTabPath);
				if (buf) { buf.content = editorTextarea.value; buf.dirty = false; }
				renderIdeTabs();
				showToast('Saved');
				loadDirectory(currentDir);
			} catch (err) {
				showToast(err.message, true);
			}
		}

		ideTabs?.addEventListener('click', (event) => {
			const closeBtn = event.target.closest('[data-ide-close]');
			if (closeBtn) {
				const p = closeBtn.dataset.ideClose;
				openBuffers.delete(p);
				if (openBuffers.size === 0) {
					activeTabPath = null;
					editorModal.close();
				} else if (activeTabPath === p) {
					activateIdeTab(openBuffers.keys().next().value);
				} else {
					renderIdeTabs();
				}
				return;
			}
			const tab = event.target.closest('[data-ide-tab]');
			if (tab) activateIdeTab(tab.dataset.ideTab);
		});

		ideTree?.addEventListener('click', (event) => {
			const btn = event.target.closest('[data-ide-open]');
			if (btn) openEditor(btn.dataset.ideOpen);
		});

		editorTextarea.addEventListener('input', () => {
			if (activeTabPath && openBuffers.has(activeTabPath)) {
				const buf = openBuffers.get(activeTabPath);
				buf.content = editorTextarea.value;
				buf.dirty = true;
				renderIdeTabs();
			}
			syncEditorVisuals();
		});

		editorTextarea.addEventListener('scroll', () => {
			ideHighlight.scrollTop = editorTextarea.scrollTop;
			ideHighlight.scrollLeft = editorTextarea.scrollLeft;
			ideGutter.scrollTop = editorTextarea.scrollTop;
		});

		editorTextarea.addEventListener('keyup', updateCursorStatus);
		editorTextarea.addEventListener('click', updateCursorStatus);

		editorTextarea.addEventListener('keydown', (event) => {
			const pairs = { '(': ')', '[': ']', '{': '}', '"': '"', "'": "'", '`': '`' };
			if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
				event.preventDefault();
				saveEditor();
			} else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'f') {
				event.preventDefault();
				ideFindbar.hidden = !ideFindbar.hidden;
				if (!ideFindbar.hidden) ideFindInput.focus();
			} else if (event.key === 'Tab') {
				event.preventDefault();
				const start = editorTextarea.selectionStart;
				const end = editorTextarea.selectionEnd;
				editorTextarea.value = editorTextarea.value.substring(0, start) + '\t' + editorTextarea.value.substring(end);
				editorTextarea.selectionStart = editorTextarea.selectionEnd = start + 1;
				editorTextarea.dispatchEvent(new Event('input'));
			} else if (pairs[event.key] && editorTextarea.selectionStart === editorTextarea.selectionEnd) {
				event.preventDefault();
				const start = editorTextarea.selectionStart;
				editorTextarea.value = editorTextarea.value.slice(0, start) + event.key + pairs[event.key] + editorTextarea.value.slice(start);
				editorTextarea.selectionStart = editorTextarea.selectionEnd = start + 1;
				editorTextarea.dispatchEvent(new Event('input'));
			}
		});

		document.getElementById('ide-find-toggle')?.addEventListener('click', () => {
			ideFindbar.hidden = !ideFindbar.hidden;
			if (!ideFindbar.hidden) ideFindInput.focus();
		});

		document.getElementById('ide-wrap-toggle')?.addEventListener('click', () => {
			ideCodeStack?.classList.toggle('wrap');
		});

		document.getElementById('ide-find-next')?.addEventListener('click', () => {
			const q = ideFindInput.value;
			if (!q) return;
			const start = editorTextarea.selectionEnd;
			let idx = editorTextarea.value.indexOf(q, start);
			if (idx === -1) idx = editorTextarea.value.indexOf(q, 0);
			if (idx !== -1) {
				editorTextarea.focus();
				editorTextarea.setSelectionRange(idx, idx + q.length);
				updateCursorStatus();
			}
		});

		document.getElementById('ide-replace-one')?.addEventListener('click', () => {
			const q = ideFindInput.value;
			if (!q) return;
			const sel = editorTextarea.value.slice(editorTextarea.selectionStart, editorTextarea.selectionEnd);
			if (sel === q) {
				const start = editorTextarea.selectionStart;
				editorTextarea.value = editorTextarea.value.slice(0, start) + ideReplaceInput.value + editorTextarea.value.slice(editorTextarea.selectionEnd);
				editorTextarea.setSelectionRange(start, start + ideReplaceInput.value.length);
				editorTextarea.dispatchEvent(new Event('input'));
			}
		});

		document.getElementById('ide-replace-all')?.addEventListener('click', () => {
			const q = ideFindInput.value;
			if (!q) return;
			editorTextarea.value = editorTextarea.value.split(q).join(ideReplaceInput.value);
			editorTextarea.dispatchEvent(new Event('input'));
		});

		document.getElementById('editor-save-btn').addEventListener('click', saveEditor);

		function openPreview(filePath) {
			previewFilename.textContent = filePath;
			previewImage.src = `/_swem/api/projects/${project.id}/file?path=${encodeURIComponent(filePath)}&raw=1&t=${Date.now()}`;
			previewModal.showModal();
		}

		function copyItems(paths, mode) {
			if (!paths.length) return;
			writeClipboard({ mode, sourceProjectId: project.id, items: paths });
			updateToolbarState();
			showToast(mode === 'cut' ? 'Cut' : 'Copied');
		}

		async function pasteItems() {
			const clip = readClipboard();
			if (!clip || !clip.items?.length) return;
			try {
				const data = await apiFetch(`/_swem/api/projects/${project.id}/paste`, {
					method: 'POST',
					body: JSON.stringify({
						mode: clip.mode,
						source_project_id: clip.sourceProjectId,
						source_paths: clip.items,
						target_dir: currentDir,
					}),
				});
				if (clip.mode === 'cut') writeClipboard(null);
				showToast(`Pasted ${data.count}`);
				loadDirectory(currentDir);
			} catch (err) {
				showToast(err.message, true);
			}
		}

		async function duplicateItems(paths) {
			if (!paths.length) return;
			try {
				await apiFetch(`/_swem/api/projects/${project.id}/duplicate`, {
					method: 'POST',
					body: JSON.stringify({ paths }),
				});
				showToast('Duplicated');
				loadDirectory(currentDir);
			} catch (err) {
				showToast(err.message, true);
			}
		}

		async function deleteItems(paths) {
			if (!paths.length || !confirm(`Delete ${paths.length} item(s)?`)) return;
			try {
				await apiFetch(`/_swem/api/projects/${project.id}/delete`, {
					method: 'POST',
					body: JSON.stringify({ paths }),
				});
				showToast('Deleted');
				loadDirectory(currentDir);
			} catch (err) {
				showToast(err.message, true);
			}
		}

		async function renameItem(pathStr) {
			const currentName = pathStr.split('/').pop();
			const newName = await openPrompt({ title: 'Rename', label: 'Name', value: currentName, submitText: 'Rename' });
			if (!newName || newName === currentName) return;
			try {
				await apiFetch(`/_swem/api/projects/${project.id}/rename`, {
					method: 'POST',
					body: JSON.stringify({ path: pathStr, new_name: newName }),
				});
				showToast('Renamed');
				loadDirectory(currentDir);
			} catch (err) {
				showToast(err.message, true);
			}
		}

		async function uploadFileList(fileList, explicitPaths = null) {
			const files = Array.from(fileList || []);
			if (!files.length) return;
			const formData = new FormData();
			formData.append('parent', currentDir);
			files.forEach((file, idx) => {
				formData.append('files', file);
				formData.append('relative_paths', explicitPaths ? explicitPaths[idx] : file.webkitRelativePath || file.name);
			});
			try {
				const data = await apiFetch(`/_swem/api/projects/${project.id}/upload`, { method: 'POST', body: formData });
				showToast(`Uploaded ${data.count}`);
				loadDirectory(currentDir);
			} catch (err) {
				showToast(err.message, true);
			}
		}

		document.getElementById('btn-new-file').addEventListener('click', async () => {
			const name = await openPrompt({ title: 'New file', label: 'Name', placeholder: 'index.html', submitText: 'Create' });
			if (!name) return;
			try {
				const data = await apiFetch(`/_swem/api/projects/${project.id}/file`, {
					method: 'POST',
					body: JSON.stringify({ parent: currentDir, name, content: '', create_only: true }),
				});
				await loadDirectory(currentDir);
				openEditor(data.path);
			} catch (err) {
				showToast(err.message, true);
			}
		});

		document.getElementById('btn-new-folder').addEventListener('click', async () => {
			const name = await openPrompt({ title: 'New folder', label: 'Name', placeholder: 'assets', submitText: 'Create' });
			if (!name) return;
			try {
				await apiFetch(`/_swem/api/projects/${project.id}/folder`, {
					method: 'POST',
					body: JSON.stringify({ parent: currentDir, name }),
				});
				showToast('Created');
				loadDirectory(currentDir);
			} catch (err) {
				showToast(err.message, true);
			}
		});

		document.getElementById('btn-upload-files').addEventListener('click', () => { fileUploadInput.value = ''; fileUploadInput.click(); });
		document.getElementById('btn-upload-folder').addEventListener('click', () => { folderUploadInput.value = ''; folderUploadInput.click(); });
		fileUploadInput.addEventListener('change', () => uploadFileList(fileUploadInput.files));
		folderUploadInput.addEventListener('change', () => uploadFileList(folderUploadInput.files));

		btnCopy.addEventListener('click', () => copyItems(Array.from(selectedPaths), 'copy'));
		btnCut.addEventListener('click', () => copyItems(Array.from(selectedPaths), 'cut'));
		btnPaste.addEventListener('click', pasteItems);
		btnDuplicate.addEventListener('click', () => duplicateItems(Array.from(selectedPaths)));
		btnDeleteSelected.addEventListener('click', () => deleteItems(Array.from(selectedPaths)));

		selectAllCheckbox.addEventListener('change', () => {
			selectedPaths.clear();
			if (selectAllCheckbox.checked) currentItems.forEach((item) => selectedPaths.add(item.path));
			renderFiles();
		});

		breadcrumbsEl.addEventListener('click', (event) => {
			const btn = event.target.closest('[data-nav-dir]');
			if (btn) loadDirectory(btn.dataset.navDir);
		});

		tbody.addEventListener('change', (event) => {
			const cb = event.target.closest('.row-checkbox');
			if (!cb) return;
			if (cb.checked) selectedPaths.add(cb.dataset.path);
			else selectedPaths.delete(cb.dataset.path);
			cb.closest('tr')?.classList.toggle('selected', cb.checked);
			updateToolbarState();
		});

		tbody.addEventListener('click', (event) => {
			const actionBtn = event.target.closest('[data-action]');
			if (actionBtn) {
				const pathStr = actionBtn.dataset.path;
				const action = actionBtn.dataset.action;
				if (action === 'rename') renameItem(pathStr);
				else if (action === 'copy') copyItems([pathStr], 'copy');
				else if (action === 'cut') copyItems([pathStr], 'cut');
				else if (action === 'delete') deleteItems([pathStr]);
				return;
			}
			const openBtn = event.target.closest('[data-open-path]');
			if (openBtn) {
				const item = currentItems.find((i) => i.path === openBtn.dataset.openPath);
				if (!item) return;
				if (item.type === 'folder') loadDirectory(item.path);
				else if (item.previewable && !item.path.endsWith('.svg')) openPreview(item.path);
				else if (item.editable) openEditor(item.path);
				else window.location.href = `/_swem/api/projects/${project.id}/file?path=${encodeURIComponent(item.path)}&download=1`;
			}
		});

		async function collectDroppedEntries(entry, prefix = '') {
			if (entry.isFile) {
				return new Promise((resolve) => {
					entry.file((file) => resolve([{ file, relPath: prefix ? `${prefix}/${file.name}` : file.name }]));
				});
			}
			if (entry.isDirectory) {
				const reader = entry.createReader();
				const entries = await new Promise((resolve) => {
					const all = [];
					function readBatch() {
						reader.readEntries((batch) => {
							if (!batch.length) resolve(all);
							else { all.push(...batch); readBatch(); }
						});
					}
					readBatch();
				});
				const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
				const results = [];
				for (const child of entries) results.push(...(await collectDroppedEntries(child, nextPrefix)));
				return results;
			}
			return [];
		}

		dropZone.addEventListener('dragover', (event) => { event.preventDefault(); dropZone.classList.add('drag-over'); });
		dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
		dropZone.addEventListener('drop', async (event) => {
			event.preventDefault();
			dropZone.classList.remove('drag-over');
			const items = Array.from(event.dataTransfer?.items || []);
			if (items.some((i) => typeof i.webkitGetAsEntry === 'function')) {
				const collected = [];
				for (const item of items) {
					const entry = item.webkitGetAsEntry();
					if (entry) collected.push(...(await collectDroppedEntries(entry)));
				}
				if (collected.length) {
					uploadFileList(collected.map((c) => c.file), collected.map((c) => c.relPath));
					return;
				}
			}
			uploadFileList(event.dataTransfer?.files);
		});

		document.addEventListener('keydown', (event) => {
			const tag = document.activeElement?.tagName;
			if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
			if (document.querySelector('dialog[open]')) return;
			if (document.getElementById('tab-files').hidden) return;
			if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'c' && selectedPaths.size) {
				event.preventDefault(); copyItems(Array.from(selectedPaths), 'copy');
			} else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'x' && selectedPaths.size) {
				event.preventDefault(); copyItems(Array.from(selectedPaths), 'cut');
			} else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'v' && !btnPaste.disabled) {
				event.preventDefault(); pasteItems();
			} else if (event.key === 'Delete' && selectedPaths.size) {
				event.preventDefault(); deleteItems(Array.from(selectedPaths));
			} else if (event.key === 'F2' && selectedPaths.size === 1) {
				event.preventDefault(); renameItem(Array.from(selectedPaths)[0]);
			}
		});

		const logsTbody = document.getElementById('logs-tbody');
		const logsEmpty = document.getElementById('logs-empty');
		const logSearch = document.getElementById('log-search');

		async function loadLogs() {
			try {
				const params = new URLSearchParams({ filter: activeLogFilter, q: logSearch.value.trim() });
				const data = await apiFetch(`/_swem/api/projects/${project.id}/logs?${params}`);
				logsEmpty.hidden = data.logs.length > 0;
				logsTbody.innerHTML = data.logs.map((entry) => {
					const st = entry.status || 0;
					const stClass = st >= 500 ? 'status-5xx' : st >= 400 ? 'status-4xx' : st >= 300 ? 'status-3xx' : 'status-2xx';
					const ts = (entry.timestamp || '').replace('T', ' ').replace('+00:00', '');
					return `
						<tr>
							<td class="col-ts">${escapeHtml(ts)}</td>
							<td class="col-status"><span class="status-pill ${stClass}">${st}</span></td>
							<td class="col-method">${escapeHtml(entry.method)}</td>
							<td>${escapeHtml(entry.path)}</td>
							<td class="col-ip">${escapeHtml(entry.ip)}</td>
							<td class="col-ms">${entry.duration_ms} ms</td>
							<td title="${escapeHtml(entry.user_agent)}">${escapeHtml(entry.detail || entry.user_agent)}</td>
						</tr>
					`;
				}).join('');
			} catch (err) {
				showToast(err.message, true);
			}
		}

		document.querySelectorAll('[data-tab]').forEach((tabBtn) => {
			tabBtn.addEventListener('click', () => {
				const target = tabBtn.dataset.tab;
				document.querySelectorAll('[data-tab]').forEach((b) => {
					const active = b.dataset.tab === target;
					b.classList.toggle('active', active);
					b.setAttribute('aria-selected', String(active));
				});
				document.getElementById('tab-files').hidden = target !== 'files';
				document.getElementById('tab-logs').hidden = target !== 'logs';
				if (target === 'logs') loadLogs();
			});
		});

		document.querySelectorAll('[data-log-filter]').forEach((btn) => {
			btn.addEventListener('click', () => {
				activeLogFilter = btn.dataset.logFilter;
				document.querySelectorAll('[data-log-filter]').forEach((b) => {
					const active = b.dataset.logFilter === activeLogFilter;
					b.classList.toggle('active-filter', active);
					b.classList.toggle('btn-secondary', active);
					b.classList.toggle('btn-ghost', !active);
				});
				loadLogs();
			});
		});

		logSearch.addEventListener('input', loadLogs);
		document.getElementById('btn-refresh-logs').addEventListener('click', loadLogs);
		document.getElementById('btn-clear-logs').addEventListener('click', async () => {
			if (!confirm('Clear all logs?')) return;
			try {
				await apiFetch(`/_swem/api/projects/${project.id}/logs`, { method: 'DELETE' });
				showToast('Cleared');
				loadLogs();
			} catch (err) {
				showToast(err.message, true);
			}
		});

		loadDirectory('');
	}
})();