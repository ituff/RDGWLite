'use strict';
'require dom';
'require form';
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
		var canWrite = L.hasViewPermission() === true;
		var state = E('div', { 'role': 'status' }, _('正在读取网关状态…'));
		var userRows = E('div', { 'aria-live': 'polite' }, _('正在读取用户…'));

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
				if (current && current.certificate.expires && current.certificate.ready)
					details.push(E('p', {}, [_('证书到期时间'), ' ', new Date(current.certificate.expires).toLocaleString()]));
				if (current && current.certificate.warning)
					details.push(E('p', {}, current.certificate.warning));
				if (result.dns_token_set)
					details.push(E('p', {}, _('已保存 Cloudflare API Token')));
				var text = current ? (current.ready ? _('运行正常') : _('运行中，等待有效证书')) : _('服务未运行');
				dom.content(state, [E('strong', {}, text)].concat(details));
			}).catch(function(error) {
				dom.content(state, error.message);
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

		return map.render().then(function(settings) {
			poll.add(refreshStatus, 10);
			return Promise.all([refreshStatus(), refreshUsers()]).then(function() {
				return E('div', {}, [
					settings,
					E('div', { 'class': 'cbi-section' }, [
						E('h3', {}, _('运行状态')), state,
						canWrite ? button(_('重启网关'), function() {
							modal(_('重启网关'), [E('p', {}, _('重启会中断当前远程桌面连接。'))],
								_('重启'), restart, refreshStatus);
						}, 'action') : ''
					]),
					E('div', { 'class': 'cbi-section' }, [
						E('h3', {}, _('网关用户')),
						E('p', {}, _('网关账号用于连接网关，目标 Windows 仍使用独立登录账号。目标和授权通过 RDGWLite CLI 管理。')),
						canWrite ? button(_('新增用户'), function() { passwordDialog(null, refreshUsers); }, 'add') : '',
						userRows
					]),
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
			});
		});
	}
});
