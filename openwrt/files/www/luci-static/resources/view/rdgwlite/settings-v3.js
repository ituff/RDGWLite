'use strict';
'require dom';
'require form';
'require rdgwlite.iplocation as iplocation';
'require poll';
'require rpc';
'require ui';
'require view';

function gatewayRPC(method, params) {
	var call = rpc.declare({ object: 'rdgwlite', method: method, params: params, reject: true, nobatch: true });
	return function() {
		return call.apply(null, arguments).then(function(reply) {
			if (!reply || !reply.ok)
				throw new Error(reply && reply.error || _('RDGWLite 未返回有效结果'));
			return reply;
		});
	};
}

var status = gatewayRPC('status');
var users = gatewayRPC('users');
var sessions = gatewayRPC('sessions');
var terminateSession = gatewayRPC('terminate_session', ['session_id']);
var accessEvents = gatewayRPC('events', ['offset', 'limit']);
var checkUpdate = gatewayRPC('update_check');
var updateStatus = gatewayRPC('update_status');
var installUpdate = gatewayRPC('update_install');
var addUser = gatewayRPC('add_user', ['username', 'password']);
var setPassword = gatewayRPC('set_password', ['username', 'password']);
var setEnabled = gatewayRPC('set_enabled', ['username', 'enabled']);
var unlockUser = gatewayRPC('unlock_user', ['username']);
var removeUser = gatewayRPC('remove_user', ['username']);
var importCertificate = gatewayRPC('import_certificate', ['certificate', 'key', 'ca']);
var saveDNSToken = gatewayRPC('save_dns_token', ['token']);
var restart = gatewayRPC('restart');

function button(label, action, kind) {
	return E('button', {
		type: 'button',
		'class': 'btn cbi-button' + (kind ? ' cbi-button-' + kind : ''),
		click: action
	}, label);
}

function field(label, input) {
	return E('p', {}, E('label', {}, [label, E('br'), input]));
}

function notify(error) {
	ui.addNotification(null, E('p', {}, error.message), 'error');
}

function modal(title, fields, label, submit, done) {
	var error = E('p', { 'role': 'alert' });
	var cancel = button(_('取消'), function() { ui.hideModal(); });
	var save = button(label, function() {
		error.textContent = '';
		save.disabled = cancel.disabled = true;
		return Promise.resolve().then(submit).then(function() {
			ui.hideModal();
			return Promise.resolve(done()).catch(notify);
		}).catch(function(err) {
			error.textContent = err.message;
			save.disabled = cancel.disabled = false;
		});
	}, 'apply');
	return ui.showModal(title, fields.concat([
		error, E('div', { 'class': 'right' }, [cancel, ' ', save])
	]));
}

function passwordDialog(username, refresh) {
	var name = E('input', { 'type': 'text', 'maxlength': 32, 'autocomplete': 'off' });
	var attributes = { 'type': 'password', 'maxlength': 32, 'autocomplete': 'new-password' };
	var password = E('input', attributes);
	var confirm = E('input', attributes);
	var fields = [
		field(_('新密码（8–32 个 UTF-16 字符单位）'), password),
		field(_('确认密码'), confirm)
	];
	if (username == null)
		fields.unshift(field(_('用户名'), name));
	else
		fields.unshift(E('p', {}, username));

	modal(username == null ? _('新增网关用户') : _('修改网关密码'), fields, _('保存'), function() {
		var account = username == null ? name.value.trim() : username;
		if (!/^[a-z][a-z0-9._-]{0,31}$/i.test(account))
			throw new Error(_('用户名须以字母开头，最多 32 个字符，可使用字母、数字、点、下划线和短横线。'));
		if (password.value.length < 8 || password.value.length > 32 || /[\x00-\x1f\x7f-\x9f]/.test(password.value))
			throw new Error(_('请输入 8–32 个 UTF-16 字符单位且无控制字符的密码。'));
		if (password.value !== confirm.value)
			throw new Error(_('两次输入的密码不同。'));
		var operation = username == null ? addUser : setPassword;
		return operation(account, password.value).then(function() {
			password.value = confirm.value = '';
		});
	}, refresh);
}

function certificateDialog() {
	function pemInput() {
		return E('textarea', { rows: 4, 'maxlength': 32768, 'style': 'width:100%;font-family:monospace', 'spellcheck': 'false', 'autocomplete': 'off' });
	}
	var chain = pemInput();
	var key = pemInput();
	var ca = pemInput();
	modal(_('导入 TLS 证书'), [
		E('p', {}, _('请先保存并应用网关域名。证书须覆盖该域名，私钥须与证书匹配。')),
		field(_('完整证书链（PEM）'), chain),
		field(_('未加密的私钥（PEM）'), key),
		field(_('自签或私有 CA 的信任证书（可选，PEM）'), ca)
	], _('导入'), function() {
		if (!chain.value.trim() || !key.value.trim())
			throw new Error(_('请填写证书链和私钥。'));
		return importCertificate(chain.value.trim(), key.value.trim(), ca.value.trim()).then(function() {
			chain.value = key.value = ca.value = '';
		});
	}, function() {
		ui.addNotification(null, E('p', {}, _('证书已保存，请重启网关应用。')), 'info');
	});
}

function dnsTokenDialog(done) {
	var token = E('input', { type: 'password', maxlength: 258, autocomplete: 'new-password', spellcheck: 'false' });
	modal(_('Cloudflare API Token'), [
		E('p', {}, _('使用仅对目标区域有 DNS 编辑权限的 API Token。')),
		field(_('API Token'), token)
	], _('保存'), function() {
		var value = token.value.trim();
		if (!value)
			throw new Error(_('请输入 Cloudflare API Token。'));
		return saveDNSToken(value).then(function() { token.value = ''; });
	}, function() {
		ui.addNotification(null, E('p', {}, _('Cloudflare API Token 已保存。')), 'info');
		return done();
	});
}

return view.extend({
	render: function() {
		var map = new form.Map('rdgwlite', _('RDGWLite'), _('配置远程桌面网关及其独立账号。'));
		var gateway = map.section(form.NamedSection, 'main', 'gateway', _('网关设置'));
		var policyMap = new form.Map('rdgwlite');
		var policySection = policyMap.section(form.NamedSection, 'main', 'gateway', _('目标设备访问'));
		var canWrite = L.hasViewPermission() === true;
		var state = E('div', { 'role': 'status' }, _('正在读取网关状态…'));
		var userRows = E('div', { 'aria-live': 'polite' }, _('正在读取用户…'));
		var sessionRows = E('div', { 'aria-live': 'polite' }, _('正在读取会话…'));
		var eventRows = E('div', { 'aria-live': 'polite' }, _('正在读取访问日志…'));
		var updateInfo = E('div', { 'aria-live': 'polite' }, _('正在检查更新…'));
		var eventOffset = 0, eventLimit = 100, eventTotal = 0;
		var updateAction = null;

		var directPolicy = policySection.option(form.ListValue, 'direct_policy', _('内网目标访问范围'),
			_('默认允许网关用户连接任意内网 IP 或 FQDN。启用白名单后，仅允许列表中的主机名或 IP。'));
		directPolicy.value('any', _('任意内网设备（默认）'));
		directPolicy.value('allowlist', _('仅允许白名单设备'));
		directPolicy.default = 'any';
		directPolicy.rmempty = false;

		var allowedDevices = policySection.option(form.DynamicList, 'direct_allowlist', _('允许的设备 IP 或 FQDN'),
			_('填写目标主机地址，不含端口。支持内网 IPv4、IPv6 或完整域名；一行一个地址。'));
		allowedDevices.depends('direct_policy', 'allowlist');
		allowedDevices.rmempty = true;
		allowedDevices.validate = function(section, value) {
			if (!value)
				return true;
			var host = String(value).trim();
			if (!host || /[\s/\\@?#]/.test(host) || host.length > 253)
				return _('请输入 IP 地址或不带端口的主机名。');
			if (/^[0-9.]+$/.test(host)) {
				var octets = host.split('.');
				return octets.length === 4 && octets.every(function(part) {
					return /^\d{1,3}$/.test(part) && Number(part) <= 255;
				}) || _('请输入有效的 IPv4 地址。');
			}
			if (host.indexOf(':') !== -1)
				return /^[0-9a-f:.\[\]]+$/i.test(host) || _('请输入有效的 IPv6 地址。');
			var name = host.replace(/\.$/, '');
			return name.length > 0 && name.split('.').every(function(label) {
				return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label);
			}) || _('请输入有效的主机名或 FQDN。');
		};
		directPolicy.validate = function(section, value) {
			return value !== 'allowlist' || (allowedDevices.formvalue(section) || []).filter(Boolean).length > 0 ||
				_('启用白名单前至少添加一个目标设备。');
		};

		var enabledOption = gateway.option(form.Flag, 'enabled', _('启用网关'));
		enabledOption.rmempty = false;

		var option = gateway.option(form.Value, 'gateway', _('网关域名'));
		option.placeholder = 'rdgw.example.com';
		option.rmempty = false;
		option.validate = function(section, value) {
			var host = (value || '').replace(/\.$/, '');
			var labels = host.split('.');
			if (host.length <= 253 && labels.length >= 2 &&
				labels.every(function(label) { return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label); }) &&
				!labels.every(function(label) { return /^\d+$/.test(label); }))
				return true;
			return _('请输入完整域名，例如 rdgw.example.com。');
		};

		option = gateway.option(form.Value, 'listen_address', _('监听地址（可选）'),
			_('填写路由器的 LAN 或 VPN IP 可限制监听接口。留空时监听所有接口，由现有防火墙控制访问。'));
		option.datatype = 'ipaddr("nomask")';

		var httpsPort = gateway.option(form.Value, 'listen_port', _('HTTPS 监听端口'));
		httpsPort.datatype = 'range(1024,65535)';
		httpsPort.default = '8443';
		httpsPort.rmempty = false;

		option = gateway.option(form.Value, 'public_port', _('客户端端口（可选）'),
			_('端口转发场景下填写客户端实际连接的端口。留空时与监听端口相同。'));
		option.datatype = 'port';

		var udpPort = gateway.option(form.Value, 'udp_listen_port', _('UDP 监听端口（可选）'),
			_('留空时关闭 UDP。启用时可使用 3391 或其他端口。'));
		udpPort.placeholder = '3391';
		udpPort.datatype = 'range(1024,65535)';

		option = gateway.option(form.Value, 'udp_public_port', _('客户端 UDP 端口（可选）'),
			_('网关会把此端口下发给客户端。留空时使用 UDP 监听端口。'));
		option.datatype = 'range(1,65535)';
		option.validate = function(section, value) {
			return !value || !!udpPort.formvalue(section) || _('请先填写 UDP 监听端口。');
		};

		option = gateway.option(form.Value, 'idle_timeout_minutes', _('会话空闲断开时间（分钟）'),
			_('0 表示网关不因空闲自动断开已建立的会话。'));
		option.datatype = 'range(0,1440)';
		option.default = '0';
		option.rmempty = false;

		option = gateway.option(form.ListValue, 'tls', _('TLS 证书模式'));
		option.value('files', _('手动导入 PEM 证书'));
		option.value('acme', _('HTTP-01 自动签发与续期'));
		option.value('acme-dns', _('DNS-01 自动签发（无需 80）'));
		option.default = 'files';
		option.rmempty = false;

		if (canWrite) {
			option = gateway.option(form.Button, '_import', _('手动证书'));
			option.depends('tls', 'files');
			option.inputtitle = _('导入证书和私钥');
			option.inputstyle = 'action';
			option.onclick = certificateDialog;
		}

		option = gateway.option(form.Value, 'acme_email', _('ACME 联系邮箱（可选）'));
		option.depends('tls', 'acme');
		option.depends('tls', 'acme-dns');
		option.retain = true;
		option.validate = function(section, value) {
			return !value || /^[^\s@]+@[^\s@]+$/.test(value) || _('请输入有效的邮箱地址。');
		};

		option = gateway.option(form.Value, 'acme_http_port', _('HTTP-01 本地监听端口'),
			_('公网 TCP 80 必须转发到此端口，且域名的公开 DNS 必须可达。'));
		option.depends('tls', 'acme');
		option.datatype = 'range(1024,65535)';
		option.default = '8080';
		option.rmempty = false;
		option.retain = true;
		option.validate = function(section, value) {
			return Number(value) !== Number(httpsPort.formvalue(section)) || _('HTTP-01 和 HTTPS 须使用不同的监听端口。');
		};

		option = gateway.option(form.Value, 'acme_dns_zone_id', _('Cloudflare 区域 ID'),
			_('在域名的 Cloudflare 概览页查找 Zone ID。DNS-01 通过公开 DNS 的 TXT 记录验证，无需开放验证入站端口。'));
		option.depends('tls', 'acme-dns');
		option.rmempty = false;
		option.retain = true;
		option.validate = function(section, value) {
			return /^[a-f0-9]{32}$/i.test(value || '') || _('请输入 32 位十六进制区域 ID。');
		};

		if (canWrite) {
			option = gateway.option(form.Button, '_dns_token', _('DNS API 凭据'));
			option.depends('tls', 'acme-dns');
			option.inputtitle = _('保存或更换 Cloudflare API Token');
			option.inputstyle = 'action';
			option.onclick = function() { dnsTokenDialog(refreshStatus); };
		}

		option = gateway.option(form.ListValue, 'acme_accept_terms', _('接受 Let’s Encrypt 服务条款'));
		option.depends('tls', 'acme');
		option.depends('tls', 'acme-dns');
		option.value('0', _('未接受'));
		option.value('1', _('已阅读并接受'));
		option.default = '0';
		option.rmempty = false;
		option.retain = true;
		option.validate = function(section, value) {
			var enabled = enabledOption.formvalue(section);
			return enabled !== '1' || value === '1' || _('启用自动签发前须接受服务条款。');
		};

		function refreshStatus() {
			return status().then(function(result) {
				var current = result.status;
				var details = [];
				if (current && current.active != null)
					details.push(E('p', {}, [_('当前启用会话'), ' ', String(current.active)]));
				if (current && current.certificate && current.certificate.expires && current.certificate.ready)
					details.push(E('p', {}, [_('证书到期时间'), ' ', new Date(current.certificate.expires).toLocaleString()]));
				if (current && current.certificate && current.certificate.warning)
					details.push(E('p', {}, current.certificate.warning));
				if (result.dns_token_set)
					details.push(E('p', {}, _('已保存 Cloudflare API Token')));
				var text = current ? (current.ready ? _('运行正常') : _('运行中，等待有效证书')) : _('服务未运行');
				dom.content(state, [E('strong', {}, text)].concat(details));
			}).catch(function(error) {
				dom.content(state, error.message);
			});
		}

		function formatSeconds(seconds) {
			seconds = Math.max(0, Math.floor(seconds));
			var hours = Math.floor(seconds / 3600);
			var minutes = Math.floor((seconds % 3600) / 60);
			seconds %= 60;
			return hours ? hours + _(' 小时 ') + minutes + _(' 分钟') :
				minutes ? minutes + _(' 分钟 ') + seconds + _(' 秒') : seconds + _(' 秒');
		}

		function formatDuration(started) {
			return formatSeconds((Date.now() - new Date(started).getTime()) / 1000);
		}

		function refreshSessions() {
			return sessions().then(function(result) {
				var active = result.sessions || [];
				if (!active.length) {
					dom.content(sessionRows, E('p', {}, _('当前没有启用的会话。')));
					return;
				}
				var headings = [_('发起地址'), _('目标地址'), _('网关用户'), _('持续时间'), _('发起时间')];
				if (canWrite)
					headings.push(_('操作'));
				var rows = [E('tr', { 'class': 'tr table-titles' }, headings.map(function(label) {
					return E('th', { 'class': 'th' }, label);
				}))];
				active.forEach(function(session) {
					var location = E('span');
					iplocation.show(location, session.source_ip);
					var cells = [
						E('td', { 'class': 'td' }, [session.source_ip || '—', ' ', location]),
						E('td', { 'class': 'td' }, session.target || '—'),
						E('td', { 'class': 'td' }, session.user || '—'),
						E('td', { 'class': 'td' }, formatDuration(session.created)),
						E('td', { 'class': 'td' }, session.created ? new Date(session.created).toLocaleString() : '—')
					];
					if (canWrite)
						cells.push(E('td', { 'class': 'td' }, button(_('断开'), function() {
							modal(_('断开远程桌面会话'), [
								E('p', {}, [_('目标设备：'), session.target || '—']),
								E('p', {}, [_('网关用户：'), session.user || '—']),
								E('p', {}, _('此操作将立即关闭该网关隧道。'))
							], _('断开'), function() { return terminateSession(session.id); }, refreshSessions);
						}, 'remove')));
					rows.push(E('tr', { 'class': 'tr' }, cells));
				});
				dom.content(sessionRows, E('table', { 'class': 'table' }, rows));
			}).catch(function(error) {
				dom.content(sessionRows, error.message);
			});
		}

		function refreshEvents() {
			return accessEvents(eventOffset, eventLimit).then(function(result) {
				var events = result.events || [];
				eventTotal = result.total || 0;
				if (!events.length) {
					dom.content(eventRows, E('p', {}, _('还没有网关访问记录。')));
					return;
				}
				var rows = [E('tr', { 'class': 'tr table-titles' }, [
					_('发起时间'), _('事件'), _('发起地址'), _('目标地址'), _('网关用户'), _('结果'), _('持续时间')
				].map(function(label) { return E('th', { 'class': 'th' }, label); }))];
				events.forEach(function(entry) {
					var abnormal = entry.event === 'account_locked' ||
						(entry.event === 'authentication' && /denied/i.test(entry.result || '')) ||
						/denied|failed|error|locked/i.test(entry.result || '');
					var location = E('span');
					iplocation.show(location, entry.source_ip);
					var row = E('tr', { 'class': 'tr', 'style': abnormal ? 'color:#b00020;font-weight:600' : '' }, [
						E('td', { 'class': 'td' }, new Date(entry.occurred_at).toLocaleString()),
						E('td', { 'class': 'td' }, entry.event || '—'),
						E('td', { 'class': 'td' }, [entry.source_ip || '—', ' ', location]),
						E('td', { 'class': 'td' }, entry.resource || '—'),
						E('td', { 'class': 'td' }, entry.username || '—'),
						E('td', { 'class': 'td' }, entry.result || '—'),
						E('td', { 'class': 'td' }, entry.duration_ms ? formatSeconds(entry.duration_ms / 1000) : '—')
					]);
					rows.push(row);
				});
				var previous = button(_('上一页'), function() {
						eventOffset = Math.max(0, eventOffset - eventLimit);
						return refreshEvents();
					});
				var next = button(_('下一页'), function() {
						eventOffset += eventLimit;
						return refreshEvents();
					});
				previous.disabled = eventOffset === 0;
				next.disabled = eventOffset + eventLimit >= eventTotal;
				var pager = E('div', { 'class': 'right' }, [
					_('记录'), ' ', String(eventOffset + 1), '–', String(Math.min(eventOffset + events.length, eventTotal)),
					' / ', String(eventTotal), ' ', previous, ' ', next
				]);
				dom.content(eventRows, [E('table', { 'class': 'table' }, rows), pager]);
			}).catch(function(error) {
				dom.content(eventRows, error.message);
			});
		}

		var latestUpdate = null, updateError = null, currentUpdateStatus = { phase: 'idle' };
		function renderUpdate() {
			var details = [];
			if (updateError)
				details.push(E('p', { 'style': 'color:#b00020' }, updateError));
			if (latestUpdate) {
				details.push(E('p', {}, [_('当前版本：'), latestUpdate.current_version]));
				details.push(E('p', {}, [_('最新版本：'), latestUpdate.version, ' · ', latestUpdate.architecture]));
				var releaseState = latestUpdate.available ? _('有可用更新。') :
					latestUpdate.current_ahead ? _('当前安装版本高于 GitHub 最新发行版本。') : _('当前版本已是最新发布版本。');
				details.push(E('p', {}, releaseState));
				if (latestUpdate.release_notes)
					details.push(E('pre', { 'style': 'white-space:pre-wrap;max-height:18em;overflow:auto' }, latestUpdate.release_notes));
			}
			var phaseLabels = {
				idle: _('尚未升级'), starting: _('正在启动升级…'), checking: _('正在检查版本…'),
				downloading: _('正在下载更新…'), installing: _('正在安装更新…'),
				completed: _('升级完成'), failed: _('升级失败')
			};
			if (currentUpdateStatus && currentUpdateStatus.phase && currentUpdateStatus.phase !== 'idle') {
				details.push(E('p', { 'style': currentUpdateStatus.phase === 'failed' ? 'color:#b00020' : '' },
					[currentUpdateStatus.message || phaseLabels[currentUpdateStatus.phase] || currentUpdateStatus.phase]));
			}
			if (latestUpdate && latestUpdate.available && canWrite && currentUpdateStatus.phase !== 'starting' &&
				currentUpdateStatus.phase !== 'checking' && currentUpdateStatus.phase !== 'downloading' &&
				currentUpdateStatus.phase !== 'installing')
				details.push(button(_('在线升级'), function() {
					modal(_('升级 RDGWLite'), [
						E('p', {}, [_('将安装版本 '), latestUpdate.version, ' (', latestUpdate.architecture, ')。']),
						E('p', {}, _('安装前会核对 GitHub 发布包的 SHA-256。升级会重启 RDGWLite、管理 RPC 服务和当前活动会话。'))
					], _('开始升级'), installUpdate, function() {
						ui.addNotification(null, E('p', {}, _('已开始在线升级。可在本页查看进度。')), 'info');
						poll.add(refreshUpdateStatus, 3);
						return refreshUpdateStatus();
					});
				}, 'action'));
			dom.content(updateInfo, details.length ? details : E('p', {}, _('尚未检查更新。')));
		}

		function refreshUpdateStatus() {
			return updateStatus().then(function(result) {
				currentUpdateStatus = result.update_status || { phase: 'idle' };
				renderUpdate();
			}).catch(function(error) {
				currentUpdateStatus = { phase: 'failed', message: error.message };
				renderUpdate();
			});
		}

		function refreshUpdate() {
			return checkUpdate().then(function(result) {
				latestUpdate = result.update;
				updateError = null;
				return refreshUpdateStatus();
			}).catch(function(error) {
				updateError = error.message;
				return refreshUpdateStatus();
			});
		}

		function refreshUsers() {
			return users().then(function(result) {
				if (!result.users.length) {
					dom.content(userRows, E('p', {}, _('还没有网关用户。')));
					return;
				}
				var headings = [_('用户名'), _('状态'), _('锁定至')];
				if (canWrite)
					headings.push(_('操作'));
				var rows = [E('tr', { 'class': 'tr table-titles' }, headings.map(function(label) {
					return E('th', { 'class': 'th' }, label);
				}))];
				result.users.forEach(function(account) {
					var name = account.username, enabled = !!account.enabled;
					var cells = [
						E('td', { 'class': 'td' }, name),
						E('td', { 'class': 'td' }, enabled ? _('已启用') : _('已停用')),
						E('td', { 'class': 'td' }, account.locked_until ? new Date(account.locked_until).toLocaleString() : '—')
					];
					if (canWrite) {
						var controls = [
							button(_('改密码'), function() { passwordDialog(name, refreshUsers); }),
							' ',
							button(enabled ? _('停用') : _('启用'), function(ev) {
								var trigger = ev.currentTarget;
								trigger.disabled = true;
								return setEnabled(name, !enabled).then(refreshUsers).catch(notify).finally(function() {
									trigger.disabled = false;
								});
							})
						];
						if (account.locked_until)
							controls.push(' ', button(_('解锁'), function() {
								return unlockUser(name).then(refreshUsers).catch(notify);
							}));
						controls.push(' ', button(_('删除'), function() {
							modal(_('删除网关用户'), [
								E('p', {}, name),
								E('p', {}, _('该用户的直接授权和组成员资格也将删除。'))
							], _('删除'), function() { return removeUser(name); }, refreshUsers);
						}, 'remove'));
						cells.push(E('td', { 'class': 'td' }, controls));
					}
					rows.push(E('tr', { 'class': 'tr' }, cells));
				});
				dom.content(userRows, E('table', { 'class': 'table' }, rows));
			}).catch(function(error) {
				dom.content(userRows, error.message);
			});
		}

		return Promise.all([map.render(), policyMap.render()]).then(function(rendered) {
			var settings = rendered[0], policy = rendered[1];
			var tabButtons = [], panels = [];
			function activateTab(index) {
				panels.forEach(function(panel, i) {
					panel.style.display = i === index ? '' : 'none';
					tabButtons[i].setAttribute('class', 'btn cbi-button' + (i === index ? ' cbi-button-action' : ''));
				tabButtons[i].setAttribute('aria-selected', i === index ? 'true' : 'false');
				});
			}
			function addTab(label, content) {
				var index = panels.length;
				var trigger = button(label, function() { activateTab(index); });
				trigger.setAttribute('aria-selected', index === 0 ? 'true' : 'false');
				var panel = E('div', { 'class': 'cbi-section', 'role': 'tabpanel', 'style': index === 0 ? '' : 'display:none' }, content);
				tabButtons.push(trigger);
				panels.push(panel);
				return panel;
			}

			var settingsPanel = addTab(_('网关设置'), [settings,
				E('div', { 'class': 'cbi-section', id: 'rdgwlite-about' }, [
					E('h3', {}, _('关于 RDGWLite')),
					E('p', {}, [
						'© 2026 ituff', ' · ',
						E('a', { href: 'https://github.com/ituff/RDGWLite', target: '_blank', rel: 'noopener noreferrer' }, _('项目地址')),
						' · ',
						E('a', { href: 'https://github.com/ituff/RDGWLite/blob/main/LICENSE', target: '_blank', rel: 'noopener noreferrer' }, 'GPLv3')
					]),
					E('img', {
						src: L.resource('rdgwlite/wechat-one.png'),
						alt: _('作者微信公众号「ONE生产力」二维码'),
						width: 444,
						height: 162,
						style: 'max-width:100%;height:auto'
					})
				])
			]);
			var usersPanel = addTab(_('用户管理'), [
				E('h3', {}, _('网关用户')),
				E('p', {}, _('网关账号用于连接网关，目标 Windows 仍使用独立登录账号。')),
				canWrite ? button(_('新增用户'), function() { passwordDialog(null, refreshUsers); }, 'add') : '',
				userRows
			]);
			var sessionsPanel = addTab(_('运行状态'), [
				E('h3', {}, _('网关状态')), state,
				canWrite ? button(_('重启网关'), function() {
					modal(_('重启网关'), [E('p', {}, _('重启会中断当前远程桌面连接。'))],
						_('重启'), restart, refreshStatus);
				}, 'action') : '',
				E('h3', {}, _('当前会话')),
				E('p', {}, _('公网 IP 来源地由浏览器通过 ipwho.is 查询，IP 地址会发送至该服务；结果仅供参考。')),
				sessionRows
			]);
			var allowlistPanel = addTab(_('设备白名单'), [policy,
				E('p', {}, _('默认策略允许访问网关可达的内网设备。白名单仅匹配用户连接时提供的目标 IP 或主机名。'))
			]);
			var logsPanel = addTab(_('访问日志'), [
				E('p', {}, _('日志持久保存在网关数据库中。认证失败、账号锁定和目标连接异常以红色显示。')),
				E('p', {}, _('公网 IP 来源地由浏览器通过 ipwho.is 查询，IP 地址会发送至该服务；结果仅供参考。')),
				eventRows
			]);
			var checkButton = button(_('检查更新'), function(ev) {
				var trigger = ev.currentTarget;
				trigger.disabled = true;
				return refreshUpdate().finally(function() { trigger.disabled = false; });
			}, 'action');
			var updatesPanel = addTab(_('在线更新'), [
				E('p', {}, _('检查 GitHub 上适配本路由器 opkg 架构的最新版本。安装前会验证 SHA-256；GitHub 直连失败时尝试 jscdn.msone.top 加速。')),
				checkButton, updateInfo
			]);
			var navigation = E('div', { 'class': 'cbi-tabmenu', 'role': 'tablist', 'style': 'display:flex;flex-wrap:wrap;gap:.4em;margin-bottom:1em' }, tabButtons);
			var root = E('div', { 'class': 'rdgwlite-settings' }, [navigation,
				settingsPanel, usersPanel, sessionsPanel, allowlistPanel, logsPanel, updatesPanel]);
			activateTab(0);

			poll.add(refreshStatus, 10);
			poll.add(refreshSessions, 10);
			poll.add(function() { return eventOffset === 0 ? refreshEvents() : null; }, 30);
			poll.add(function() {
				return currentUpdateStatus && ['starting', 'checking', 'downloading', 'installing'].includes(currentUpdateStatus.phase)
					? refreshUpdateStatus() : null;
			}, 3);
			refreshStatus();
			refreshUsers();
			refreshSessions();
			refreshEvents();
			refreshUpdate();
			return root;
		});
	}
});
