/**
 * PraisonAI MCP Server — Modern Accessible Admin & 10-Client Integration Wizard Controller
 * Safe DOM APIs only (createElement/textContent/replaceChildren), native <dialog> modals & accessible tabs.
 */
(function () {
	'use strict';

	const cfg = window.praisonaiMcpAdmin || {};
	const modal = document.getElementById('pmcp-modal');
	const modalTitle = document.getElementById('pmcp-modal-title');
	const modalBody = document.getElementById('pmcp-modal-body');
	const modalConfirm = document.getElementById('pmcp-modal-confirm');

	// In-memory state (never persisted in localStorage/sessionStorage for XSS safety).
	let activeClient = 'claude_web';
	let activePresetScopes = 'mcp:read mcp:write mcp:seo';
	let activePresetName = 'Content & SEO Editor';
	let mintedToken = '';

	/**
	 * Light-dismiss fallback for browsers without native <dialog closedby="any">.
	 */
	if (modal && !('closedBy' in HTMLDialogElement.prototype)) {
		const isOutside = (e) => {
			const r = modal.getBoundingClientRect();
			return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
		};
		let pressedOutside = false;
		modal.addEventListener('pointerdown', (e) => {
			pressedOutside = isOutside(e);
		});
		modal.addEventListener('pointerup', (e) => {
			if (pressedOutside && isOutside(e)) {
				modal.close('');
			}
		});
	}

	function showModal(title, nodes, requireConfirm) {
		return new Promise((resolve) => {
			if (!modal) {
				resolve(false);
				return;
			}
			modalTitle.textContent = title;
			modalBody.replaceChildren(...nodes);
			modalConfirm.hidden = !requireConfirm;

			const onClose = () => {
				const confirmed = modal.returnValue === 'confirm';
				modal.returnValue = '';
				modal.removeEventListener('close', onClose);
				resolve(confirmed);
			};
			modal.addEventListener('close', onClose);
			modal.showModal();
		});
	}

	function createTextParagraph(text) {
		const p = document.createElement('p');
		p.textContent = text;
		return p;
	}

	function createCodeBlock(text) {
		const pre = document.createElement('pre');
		pre.className = 'pmcp-code';
		pre.textContent = text;
		return pre;
	}

	function toBase64Utf8(str) {
		const bytes = new TextEncoder().encode(String(str));
		let binary = '';
		bytes.forEach((b) => {
			binary += String.fromCharCode(b);
		});
		return btoa(binary);
	}

	function shellQuote(val) {
		return "'" + String(val || 'admin').replace(/'/g, "'\\''") + "'";
	}

	async function postAjax(action, fields) {
		const formData = new FormData();
		formData.append('action', action);
		formData.append('nonce', cfg.ajaxNonce || '');
		Object.entries(fields).forEach(([k, v]) => formData.append(k, String(v)));

		try {
			const res = await fetch(cfg.ajaxUrl, {
				method: 'POST',
				credentials: 'same-origin',
				body: formData,
			});
			let data = null;
			try {
				data = await res.json();
			} catch (_) {
				data = null;
			}
			if (!res.ok) {
				const msg = (data && data.data && data.data.message) || ('Request failed (HTTP ' + res.status + ').');
				return { success: false, data: { message: msg } };
			}
			if (!data || typeof data !== 'object') {
				return { success: false, data: { message: 'Unexpected non-JSON response from server.' } };
			}
			return data;
		} catch (err) {
			return { success: false, data: { message: (err && err.message) || 'Network request failed.' } };
		}
	}

	/**
	 * Accessible Tabs controller (keyboard arrow navigation + hidden="until-found" beforematch sync).
	 */
	const tabRoot = document.querySelector('[data-pmcp-tabs]');
	if (tabRoot) {
		const tabs = Array.from(tabRoot.querySelectorAll('[role="tab"]'));
		const panels = Array.from(tabRoot.querySelectorAll('[role="tabpanel"]'));

		function selectTab(targetTab, focusTab) {
			const slug = targetTab.dataset.tab;
			tabs.forEach((tab) => {
				const isSelected = tab === targetTab;
				tab.setAttribute('aria-selected', isSelected ? 'true' : 'false');
				tab.tabIndex = isSelected ? 0 : -1;
				tab.toggleAttribute('focusgroupstart', isSelected);
			});

			panels.forEach((panel) => {
				if (panel.id === 'pmcp-panel-' + slug) {
					panel.removeAttribute('hidden');
				} else {
					panel.setAttribute('hidden', 'until-found');
				}
			});

			targetTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
			if (focusTab) {
				targetTab.focus();
			}
		}

		tabs.forEach((tab, index) => {
			tab.addEventListener('click', () => selectTab(tab, false));
			tab.addEventListener('keydown', (e) => {
				let next = -1;
				if (e.key === 'ArrowRight') next = (index + 1) % tabs.length;
				else if (e.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
				else if (e.key === 'Home') next = 0;
				else if (e.key === 'End') next = tabs.length - 1;
				if (next !== -1) {
					e.preventDefault();
					selectTab(tabs[next], true);
				}
			});
		});

		panels.forEach((panel) => {
			panel.addEventListener('beforematch', () => {
				const slug = panel.id.replace('pmcp-panel-', '');
				const matchingTab = tabs.find((t) => t.dataset.tab === slug);
				if (matchingTab) {
					selectTab(matchingTab, false);
				}
			});
		});
	}

	/**
	 * 10-Client Integration Guide Generator.
	 */
	function buildClientGuide(clientId) {
		const url = cfg.mcpUrl || '';
		const slug = (cfg.siteName || 'wordpress') + '-mcp';
		const serverKey = slug.replace(/-/g, '_').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
		const token = mintedToken || 'YOUR_PERSONAL_ACCESS_TOKEN';
		const authHeader = 'Bearer ' + token;

		const cursorObj = { url, headers: { Authorization: authHeader } };
		const cursorDeepLink = 'cursor://anysphere.cursor-deeplink/mcp/install?name=' +
			encodeURIComponent(slug) + '&config=' + encodeURIComponent(toBase64Utf8(JSON.stringify(cursorObj)));

		const vscodeObj = { name: slug, type: 'http', url, headers: { Authorization: authHeader } };
		const vscodeDeepLink = 'vscode:mcp/install?' + encodeURIComponent(JSON.stringify(vscodeObj));

		const guides = {
			claude_web: {
				title: 'Connect Claude.ai (Web & Mobile)',
				subtitle: 'Uses native OAuth 2.1 + PKCE (RFC 9728 discovery) — zero static secrets required.',
				steps: [
					'Open claude.ai → Settings → Connectors → Add custom connector.',
					'Paste your Streamable HTTP MCP Endpoint URL below and click Add.',
					'Claude automatically discovers /.well-known/oauth-protected-resource, opens your WordPress login + consent screen, and binds access to your WordPress role.',
				],
				codeLabel: 'Remote MCP Server URL (paste into Claude.ai Connectors)',
				snippet: url,
				altLabel: 'OAuth 2.1 Protected Resource Metadata URL',
				altSnippet: cfg.oauthPrmUrl || '',
			},
			claude_desktop: {
				title: 'Connect Claude Desktop (macOS / Windows)',
				subtitle: 'Edit ~/Library/Application Support/Claude/claude_desktop_config.json (macOS) or %APPDATA%\\Claude\\claude_desktop_config.json (Windows).',
				steps: [
					'Generate a scoped token in Step 2 (or use mcp-remote for OAuth 2.1 browser sign-in).',
					'Paste the JSON below into claude_desktop_config.json.',
					'Restart Claude Desktop — your governed WordPress tools appear in the hammer/tools menu.',
				],
				codeLabel: 'claude_desktop_config.json (with mcp-remote bridge)',
				snippet: JSON.stringify({
					mcpServers: {
						[slug]: {
							command: 'npx',
							args: ['-y', 'mcp-remote', url, '--header', 'Authorization: ' + authHeader],
						},
					},
				}, null, 2),
				altLabel: 'Direct OAuth 2.1 Bridge (zero static token)',
				altSnippet: JSON.stringify({
					mcpServers: {
						[slug]: { command: 'npx', args: ['-y', 'mcp-remote', url] },
					},
				}, null, 2),
			},
			claude_code: {
				title: 'Connect Claude Code (Terminal CLI)',
				subtitle: 'Add your WordPress site in a single terminal command.',
				steps: [
					'Run the 1-line command below in your terminal.',
					'Verify connection with: claude mcp list',
					'Ask Claude Code to audit SEO, edit Gutenberg blocks, or inspect site health.',
				],
				codeLabel: '1-Line Claude Code CLI Command',
				snippet: 'claude mcp add --transport http ' + slug + ' "' + url + '" --header "Authorization: ' + authHeader + '"',
				altLabel: 'Project .mcp.json format',
				altSnippet: JSON.stringify({
					mcpServers: {
						[slug]: { type: 'http', url, headers: { Authorization: authHeader } },
					},
				}, null, 2),
			},
			chatgpt: {
				title: 'Connect ChatGPT (OpenAI MCP Connectors)',
				subtitle: 'Connect via Remote Streamable HTTP + OAuth 2.1 directly in ChatGPT Settings.',
				steps: [
					'Open ChatGPT → Settings → Apps & Connectors → Create / Add MCP Server.',
					'Paste the Server URL below and choose OAuth (automatic RFC 9728 + PKCE discovery) or Bearer Token.',
					'Approve the WordPress consent screen to bind ChatGPT strictly to your WordPress user role.',
				],
				codeLabel: 'ChatGPT Remote MCP Server URL',
				snippet: url,
				altLabel: 'Optional Bearer Authorization Header (if using PAT mode)',
				altSnippet: 'Authorization: ' + authHeader,
			},
			grok: {
				title: 'Connect Grok / xAI (Web, CLI & API)',
				subtitle: 'Full native support for grok.com/connectors, grok CLI, ~/.grok/config.toml, and xAI Responses API.',
				steps: [
					'Web UI: Visit grok.com/connectors → New Connector → Custom → paste your MCP Server URL.',
					'CLI: Run the 1-line grok mcp add command below or paste into ~/.grok/config.toml.',
					'xAI API: Pass the JSON tools payload below with your Bearer token.',
				],
				codeLabel: 'Grok CLI (1-Line Command) & ~/.grok/config.toml',
				snippet: '# Option A: Grok CLI\ngrok mcp add --transport http ' + slug + ' "' + url + '" --header "Authorization: ' + authHeader + '"\n\n# Option B: ~/.grok/config.toml\n[mcp_servers."' + serverKey + '"]\nurl = "' + url + '"\nheaders = { "Authorization" = "' + authHeader + '" }',
				altLabel: 'xAI API Remote MCP Tool Payload',
				altSnippet: JSON.stringify({
					model: 'grok-4',
					tools: [
						{
							type: 'mcp',
							server_url: url,
							server_label: slug,
							authorization: authHeader,
						},
					],
				}, null, 2),
			},
			cursor: {
				title: 'Connect Cursor IDE (1-Click Install)',
				subtitle: 'Click the button below to auto-install into Cursor, or paste into ~/.cursor/mcp.json.',
				steps: [
					'Generate a scoped token in Step 2 so it is automatically injected into the install link.',
					'Click "Open & Install in Cursor" below (or copy into ~/.cursor/mcp.json).',
					'Cursor immediately lists all authorized WordPress tools in Agent mode.',
				],
				deeplinkUrl: cursorDeepLink,
				deeplinkLabel: 'Open & Install in Cursor',
				codeLabel: '~/.cursor/mcp.json',
				snippet: JSON.stringify({
					mcpServers: {
						[slug]: { url, headers: { Authorization: authHeader } },
					},
				}, null, 2),
			},
			vscode: {
				title: 'Connect VS Code / GitHub Copilot (1-Click Install)',
				subtitle: 'Note: VS Code uses top-level "servers" (not "mcpServers") in .vscode/mcp.json.',
				steps: [
					'Generate a scoped token in Step 2 to pre-fill the install link.',
					'Click "Open & Install in VS Code" or save the snippet to .vscode/mcp.json.',
					'Open Copilot Chat → Agent Mode → click the Tools icon to verify WordPress tools.',
				],
				deeplinkUrl: vscodeDeepLink,
				deeplinkLabel: 'Open & Install in VS Code',
				codeLabel: '.vscode/mcp.json',
				snippet: JSON.stringify({
					servers: {
						[slug]: { type: 'http', url, headers: { Authorization: authHeader } },
					},
				}, null, 2),
			},
			windsurf: {
				title: 'Connect Windsurf IDE',
				subtitle: 'Add to ~/.codeium/windsurf/mcp_config.json.',
				steps: [
					'Open Windsurf → Cascade → MCP Servers → View Raw Config.',
					'Paste the JSON snippet below and save.',
					'Click Refresh in Windsurf MCP panel to load your WordPress tools.',
				],
				codeLabel: '~/.codeium/windsurf/mcp_config.json',
				snippet: JSON.stringify({
					mcpServers: {
						[slug]: { serverUrl: url, headers: { Authorization: authHeader } },
					},
				}, null, 2),
			},
			gemini_cli: {
				title: 'Connect Gemini CLI / Antigravity',
				subtitle: 'Add to ~/.gemini/settings.json (Gemini CLI) or your Antigravity MCP config.',
				steps: [
					'Open ~/.gemini/settings.json (or project .gemini/settings.json).',
					'Add the mcpServers entry below and save.',
					'Run `gemini` and type `/mcp` to confirm PraisonAI MCP is connected.',
				],
				codeLabel: '~/.gemini/settings.json',
				snippet: JSON.stringify({
					mcpServers: {
						[slug]: { httpUrl: url, headers: { Authorization: authHeader } },
					},
				}, null, 2),
			},
			praisonai: {
				title: 'Connect PraisonAI Agents, n8n, curl & WP-CLI STDIO',
				subtitle: 'Works natively with PraisonAI Python SDK, n8n MCP Client node, any HTTP client, or local WP-CLI STDIO.',
				steps: [
					'For PraisonAI Python Agents: install `pip install praisonaiagents` and run the snippet below.',
					'For n8n / Make / Zapier: use the MCP Client (Streamable HTTP) node with URL + Bearer header.',
					'For zero-HTTP local STDIO agents: run `wp praisonai-mcp serve --user=' + shellQuote(cfg.currentUser || 'admin') + '`.',
				],
				codeLabel: 'PraisonAI Python Agent Quickstart',
				snippet: 'from praisonaiagents import Agent, MCP\n\nagent = Agent(\n    instructions="Audit and optimize WordPress content & SEO safely.",\n    tools=MCP("' + url + '", headers={"Authorization": "' + authHeader + '"})\n)\nagent.start("Run an SEO audit on our latest 5 posts")',
				altLabel: 'curl Smoke Test & WP-CLI STDIO',
				altSnippet: '# Live JSON-RPC curl test\ncurl -s -X POST "' + url + '" \\\n  -H "Content-Type: application/json" \\\n  -H "Authorization: ' + authHeader + '" \\\n  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\'\n\n# Local WP-CLI STDIO transport\nwp praisonai-mcp serve --user=' + shellQuote(cfg.currentUser || 'admin'),
			},
		};

		return guides[clientId] || guides.claude_web;
	}

	function renderClientGuide() {
		const titleEl = document.getElementById('pmcp-guide-title');
		if (!titleEl) return;

		const guide = buildClientGuide(activeClient);
		titleEl.textContent = guide.title;
		document.getElementById('pmcp-guide-subtitle').textContent = guide.subtitle;

		const stepsList = document.getElementById('pmcp-guide-steps');
		stepsList.replaceChildren(...guide.steps.map((s) => {
			const li = document.createElement('li');
			li.textContent = s;
			return li;
		}));

		const dlWrap = document.getElementById('pmcp-guide-deeplink-wrap');
		const dlLink = document.getElementById('pmcp-guide-deeplink');
		if (guide.deeplinkUrl) {
			dlLink.href = guide.deeplinkUrl;
			dlLink.textContent = guide.deeplinkLabel;
			dlWrap.hidden = false;
		} else {
			dlWrap.hidden = true;
		}

		document.getElementById('pmcp-guide-code-label').textContent = guide.codeLabel;
		document.getElementById('pmcp-guide-snippet').textContent = guide.snippet;

		const altWrap = document.getElementById('pmcp-guide-alt-wrap');
		if (guide.altSnippet) {
			document.getElementById('pmcp-guide-alt-label').textContent = guide.altLabel;
			document.getElementById('pmcp-guide-alt-snippet').textContent = guide.altSnippet;
			altWrap.hidden = false;
		} else {
			altWrap.hidden = true;
		}
	}

	// Client card picker events.
	const clientBtns = Array.from(document.querySelectorAll('[data-client-pick]'));
	clientBtns.forEach((btn) => {
		btn.addEventListener('click', () => {
			activeClient = btn.dataset.clientPick;
			clientBtns.forEach((b) => {
				const active = b === btn;
				b.classList.toggle('is-active', active);
				b.setAttribute('aria-pressed', active ? 'true' : 'false');
			});
			renderClientGuide();
		});
	});

	// Scope preset picker events.
	const presetBtns = Array.from(document.querySelectorAll('[data-preset-scopes]'));
	presetBtns.forEach((btn) => {
		btn.addEventListener('click', () => {
			activePresetScopes = btn.dataset.presetScopes;
			activePresetName = btn.dataset.presetName;
			presetBtns.forEach((b) => {
				const active = b === btn;
				b.classList.toggle('is-active', active);
				b.setAttribute('aria-pressed', active ? 'true' : 'false');
			});
		});
	});

	renderClientGuide();

	// Step 2: Generate Scoped Token & Pre-Fill All Configs.
	const wizardMintBtn = document.getElementById('pmcp-wizard-mint-token');
	const wizardStatus = document.getElementById('pmcp-wizard-token-status');
	if (wizardMintBtn) {
		wizardMintBtn.addEventListener('click', async () => {
			wizardMintBtn.disabled = true;
			try {
				const json = await postAjax('praisonai_mcp_create_pat', {
					label: activePresetName + ' (' + activeClient + ')',
					scopes: activePresetScopes,
					days: '90',
				});
				if (!json.success) {
					await showModal('Error', [createTextParagraph((json.data && json.data.message) || 'Failed to generate token.')], false);
					return;
				}
				mintedToken = json.data.token || '';
				renderClientGuide();
				if (wizardStatus) {
					wizardStatus.textContent = 'Live token minted (' + (json.data.token_prefix || '') + '…) and injected into all snippets below. Copy now — it will not be shown again after reload.';
				}
			} finally {
				wizardMintBtn.disabled = false;
			}
		});
	}

	/**
	 * Live 5-Point Connection Self-Test.
	 */
	async function runLiveSelfTest() {
		const list = document.getElementById('pmcp-selftest-list');
		if (!list) return;

		const addResult = (ok, text) => {
			const li = document.createElement('li');
			li.className = ok ? 'is-ok' : 'is-fail';
			li.textContent = (ok ? '✓ ' : '✗ ') + text;
			list.appendChild(li);
		};

		list.replaceChildren();

		// 1. Diagnostics endpoint.
		try {
			const t0 = performance.now();
			const diagRes = await fetch(cfg.diagnosticsUrl, {
				credentials: 'same-origin',
				headers: { 'X-WP-Nonce': cfg.restNonce || '' },
			});
			const diag = await diagRes.json();
			const ms = Math.round(performance.now() - t0);
			addResult(diagRes.ok && diag.status === 'ok', 'Diagnostics API reachable (' + ms + ' ms) · WP ' + (diag.wp_version || '') + ' · ' + (diag.tool_count || 0) + ' tools');
			addResult(Boolean(diag.pretty_permalinks), diag.pretty_permalinks ? 'Pretty permalinks active (required for OAuth /.well-known)' : 'Enable Pretty Permalinks in Settings → Permalinks');
		} catch (err) {
			addResult(false, 'Diagnostics endpoint unreachable: ' + (err && err.message ? err.message : 'network error'));
		}

		// 2. OAuth 2.1 RFC 9728 Discovery.
		try {
			const prmRes = await fetch(cfg.oauthPrmUrl);
			const prm = await prmRes.json();
			addResult(prmRes.ok && Boolean(prm.resource), 'OAuth 2.1 Protected Resource Metadata (/.well-known/oauth-protected-resource) valid');
		} catch (_) {
			addResult(false, 'OAuth 2.1 /.well-known/oauth-protected-resource returned error (flush Permalinks to activate rewrite rules)');
		}

		// 3. Live MCP JSON-RPC initialize + tools/list.
		try {
			const headers = { 'Content-Type': 'application/json', 'X-WP-Nonce': cfg.restNonce || '' };
			if (mintedToken) {
				headers.Authorization = 'Bearer ' + mintedToken;
			}
			const t1 = performance.now();
			const initRes = await fetch(cfg.mcpUrl, {
				method: 'POST',
				credentials: 'same-origin',
				headers,
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 1,
					method: 'initialize',
					params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'selftest', version: '1.0' } },
				}),
			});
			const initJson = await initRes.json();
			const msInit = Math.round(performance.now() - t1);
			addResult(Boolean(initJson.result && initJson.result.protocolVersion), 'MCP initialize handshake passed (' + msInit + ' ms) · Protocol ' + (initJson.result ? initJson.result.protocolVersion : 'error'));

			const listRes = await fetch(cfg.mcpUrl, {
				method: 'POST',
				credentials: 'same-origin',
				headers,
				body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
			});
			const listJson = await listRes.json();
			const count = (listJson.result && listJson.result.tools) ? listJson.result.tools.length : 0;
			addResult(count > 0, 'MCP tools/list returned ' + count + ' authorized tools' + (mintedToken ? ' via Bearer token' : ' via WP session'));
		} catch (err) {
			addResult(false, 'MCP JSON-RPC test failed: ' + (err && err.message ? err.message : 'network error'));
		}
	}

	const selfTestBtn = document.getElementById('pmcp-run-selftest');
	if (selfTestBtn) {
		selfTestBtn.addEventListener('click', runLiveSelfTest);
	}
	const headerSelfTestBtn = document.getElementById('pmcp-header-selftest');
	if (headerSelfTestBtn) {
		headerSelfTestBtn.addEventListener('click', () => {
			const overviewTab = document.getElementById('pmcp-tab-overview');
			if (overviewTab) overviewTab.click();
			runLiveSelfTest();
		});
	}

	/**
	 * Copy-to-clipboard buttons.
	 */
	async function copyText(text, btn) {
		const original = btn.textContent;
		try {
			await navigator.clipboard.writeText(text);
			btn.textContent = (cfg.i18n && cfg.i18n.copied) || 'Copied!';
			setTimeout(() => {
				btn.textContent = original;
			}, 1800);
		} catch (_) {
			await showModal('Copy Value', [createCodeBlock(text)], false);
		}
	}

	document.querySelectorAll('[data-copy-target]').forEach((btn) => {
		btn.addEventListener('click', () => {
			const target = document.getElementById(btn.dataset.copyTarget);
			if (target) copyText(target.textContent || '', btn);
		});
	});

	const copyOauthBtn = document.getElementById('pmcp-copy-oauth-url');
	if (copyOauthBtn) {
		copyOauthBtn.addEventListener('click', () => copyText(cfg.oauthPrmUrl || '', copyOauthBtn));
	}

	/**
	 * Live tool table search + module filter pills.
	 */
	const filterInput = document.getElementById('pmcp-tool-filter');
	const modPills = Array.from(document.querySelectorAll('[data-module-filter]'));
	const toolRows = Array.from(document.querySelectorAll('[data-tool-row]'));
	let activeModuleFilter = 'all';

	function applyToolFilters() {
		const q = filterInput ? filterInput.value.trim().toLowerCase() : '';
		toolRows.forEach((row) => {
			const matchText = q === '' || (row.dataset.search || '').includes(q);
			const matchMod = activeModuleFilter === 'all' || row.dataset.module === activeModuleFilter;
			row.hidden = !(matchText && matchMod);
		});
	}

	if (filterInput) {
		filterInput.addEventListener('input', applyToolFilters);
	}
	modPills.forEach((pill) => {
		pill.addEventListener('click', () => {
			activeModuleFilter = pill.dataset.moduleFilter;
			modPills.forEach((p) => p.classList.toggle('is-active', p === pill));
			applyToolFilters();
		});
	});

	/**
	 * View JSON Schema modal.
	 */
	document.querySelectorAll('[data-schema-btn]').forEach((btn) => {
		btn.addEventListener('click', () => {
			showModal('Input Schema: ' + (btn.dataset.toolName || 'Tool'), [createCodeBlock(btn.dataset.toolSchema || '{}')], false);
		});
	});

	/**
	 * Create PAT form (Agents tab).
	 */
	const patForm = document.getElementById('pmcp-create-pat-form');
	if (patForm) {
		patForm.addEventListener('submit', async (e) => {
			e.preventDefault();
			const fd = new FormData(patForm);
			const json = await postAjax('praisonai_mcp_create_pat', {
				label: fd.get('label') || 'Agent Token',
				scopes: fd.get('scopes') || 'mcp:read',
				days: fd.get('days') || '90',
			});

			if (!json.success) {
				await showModal('Error', [createTextParagraph((json.data && json.data.message) || 'Failed to generate token.')], false);
				return;
			}

			await showModal(
				'Personal Access Token Created',
				[
					createTextParagraph('Copy this token now. It is SHA-256 hashed in WordPress and cannot be shown again.'),
					createCodeBlock(json.data.token || ''),
				],
				false
			);
			window.location.reload();
		});
	}

	/**
	 * Revoke token / client, HITL approval, Snapshot restore.
	 */
	document.querySelectorAll('[data-revoke-token]').forEach((btn) => {
		btn.addEventListener('click', async () => {
			const ok = await showModal('Revoke Token', [createTextParagraph((cfg.i18n && cfg.i18n.confirmRevoke) || 'Revoke token?')], true);
			if (!ok) return;
			const data = await postAjax('praisonai_mcp_revoke_token', { token_id: btn.dataset.revokeToken });
			if (!data || !data.success) {
				await showModal('Revoke Failed', [createTextParagraph((data && data.data && data.data.message) || 'Failed to revoke token.')], false);
				return;
			}
			window.location.reload();
		});
	});

	document.querySelectorAll('[data-revoke-client]').forEach((btn) => {
		btn.addEventListener('click', async () => {
			const ok = await showModal('Revoke OAuth Client', [createTextParagraph((cfg.i18n && cfg.i18n.confirmRevoke) || 'Revoke client?')], true);
			if (!ok) return;
			const data = await postAjax('praisonai_mcp_revoke_client', { client_id: btn.dataset.revokeClient });
			if (!data || !data.success) {
				await showModal('Revoke Failed', [createTextParagraph((data && data.data && data.data.message) || 'Failed to revoke OAuth client.')], false);
				return;
			}
			window.location.reload();
		});
	});

	document.querySelectorAll('[data-approval-action]').forEach((btn) => {
		btn.addEventListener('click', async () => {
			const decision = btn.dataset.approvalAction;
			const msg = decision === 'approve'
				? (cfg.i18n && cfg.i18n.confirmApprove) || 'Approve and execute?'
				: (cfg.i18n && cfg.i18n.confirmReject) || 'Reject request?';
			const ok = await showModal('Confirm HITL Decision', [createTextParagraph(msg)], true);
			if (!ok) return;

			const json = await postAjax('praisonai_mcp_review_approval', { approval_id: btn.dataset.approvalId, decision });
			if (!json.success) {
				await showModal('Action Failed', [createTextParagraph((json.data && json.data.message) || 'Error processing approval.')], false);
				return;
			}
			window.location.reload();
		});
	});

	document.querySelectorAll('[data-restore-snapshot]').forEach((btn) => {
		btn.addEventListener('click', async () => {
			const ok = await showModal('Restore Rollback Snapshot', [createTextParagraph((cfg.i18n && cfg.i18n.confirmRestore) || 'Restore snapshot?')], true);
			if (!ok) return;
			const json = await postAjax('praisonai_mcp_restore_snapshot', { snapshot_uuid: btn.dataset.restoreSnapshot });
			if (!json.success) {
				await showModal('Restore Failed', [createTextParagraph((json.data && json.data.message) || 'Restore failed.')], false);
				return;
			}
			window.location.reload();
		});
	});

	/**
	 * Verify Cryptographic Hash Chain button (Audit Logs tab).
	 */
	const verifyChainBtn = document.getElementById('pmcp-verify-chain-btn');
	const chainResult = document.getElementById('pmcp-chain-result');
	if (verifyChainBtn && chainResult) {
		verifyChainBtn.addEventListener('click', async () => {
			chainResult.textContent = 'Verifying HMAC-SHA256 hash chain…';
			const json = await postAjax('praisonai_mcp_verify_audit_chain', {});
			if (json.success && json.data && json.data.valid) {
				chainResult.textContent = '✓ Audit chain INTACT (' + json.data.checked + ' entries cryptographically verified).';
			} else if (json.success && json.data) {
				chainResult.textContent = '✗ TAMPER DETECTED at audit entry #' + json.data.broken_id + '!';
			} else {
				chainResult.textContent = 'Verification failed.';
			}
		});
	}

	/**
	 * Interactive MCP Playground with Tool Picker & Dry-Run Toggle.
	 */
	const pgPreset = document.getElementById('pmcp-pg-preset');
	const pgTool = document.getElementById('pmcp-pg-tool');
	const pgDryRun = document.getElementById('pmcp-pg-dryrun');
	const pgRequest = document.getElementById('pmcp-pg-request');
	const pgResponse = document.getElementById('pmcp-pg-response');
	const pgRun = document.getElementById('pmcp-pg-run');

	function loadPlaygroundPreset() {
		if (!pgPreset || !pgRequest) return;
		const method = pgPreset.value;
		let payload;
		if (method === 'initialize') {
			payload = {
				jsonrpc: '2.0',
				id: 1,
				method: 'initialize',
				params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'wp-admin-playground', version: '1.0.0' } },
			};
		} else if (method === 'tools/call') {
			const args = {};
			if (pgDryRun && pgDryRun.checked) {
				args._dry_run = true;
			}
			payload = {
				jsonrpc: '2.0',
				id: 5,
				method: 'tools/call',
				params: { name: (pgTool && pgTool.value) || 'get_site_health', arguments: args },
			};
		} else {
			payload = { jsonrpc: '2.0', id: 2, method, params: {} };
		}
		pgRequest.value = JSON.stringify(payload, null, 2);
	}

	if (pgPreset && pgRequest && pgRun && pgResponse) {
		pgPreset.addEventListener('change', loadPlaygroundPreset);
		if (pgTool) {
			pgTool.addEventListener('change', () => {
				pgPreset.value = 'tools/call';
				loadPlaygroundPreset();
			});
		}
		if (pgDryRun) {
			pgDryRun.addEventListener('change', loadPlaygroundPreset);
		}
		loadPlaygroundPreset();

		pgRun.addEventListener('click', async () => {
			pgResponse.textContent = 'Sending JSON-RPC 2.0 request…';
			try {
				const res = await fetch(cfg.mcpUrl, {
					method: 'POST',
					credentials: 'same-origin',
					headers: {
						'Content-Type': 'application/json',
						'X-WP-Nonce': cfg.restNonce || '',
					},
					body: pgRequest.value,
				});
				const text = await res.text();
				try {
					pgResponse.textContent = JSON.stringify(JSON.parse(text), null, 2);
				} catch (_) {
					pgResponse.textContent = text;
				}
			} catch (err) {
				pgResponse.textContent = 'Request failed: ' + (err && err.message ? err.message : 'Network error');
			}
		});
	}
})();
