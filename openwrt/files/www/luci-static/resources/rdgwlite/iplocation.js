'use strict';
'require baseclass';

// This LuCI module is also wrapped as a browser script by the web console.
var cache = Object.create(null);
var queue = [];
var active = 0;

function publicIPv4(ip) {
	var parts = ip.split('.');
	if (parts.length !== 4 || !parts.every(function(part) {
		return /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255;
	})) return false;
	var a = Number(parts[0]), b = Number(parts[1]), c = Number(parts[2]);
	return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
		(a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
		(a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
		(a === 192 && b === 0 && (c === 0 || c === 2)) ||
		(a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
		(a === 203 && b === 0 && c === 113));
}

function publicAddress(ip) {
	if (/^[0-9.]+$/.test(ip)) return publicIPv4(ip);
	if (!/^[0-9a-f:.]+$/i.test(ip) || ip.indexOf(':') < 0) return false;
	try {
		var host = new URL('http://[' + ip + ']/').hostname.slice(1, -1).toLowerCase();
		// IPv4-mapped addresses are classified using the embedded address.
		if (host.indexOf('::ffff:') === 0) {
			var words = host.slice(7).split(':');
			if (words.length !== 2) return false;
			var hi = parseInt(words[0], 16), lo = parseInt(words[1], 16);
			return publicIPv4([hi >> 8, hi & 255, lo >> 8, lo & 255].join('.'));
		}
		var first = parseInt(host.split(':')[0], 16);
		return first >= 0x2000 && first <= 0x3fff && !/^2001:db8(?::|$)/.test(host);
	} catch (e) { return false; }
}

function next() {
	while (active < 4 && queue.length) {
		active++;
		queue.shift()();
	}
}

function query(ip) {
	if (cache[ip]) return cache[ip];
	cache[ip] = new Promise(function(resolve) {
		queue.push(function() {
			var controller = new AbortController();
			var timer = setTimeout(function() { controller.abort(); }, 8000);
			fetch('https://ipwho.is/' + encodeURIComponent(ip) + '?lang=zh', {
				credentials: 'omit', referrerPolicy: 'no-referrer', signal: controller.signal
			}).then(function(response) {
				if (!response.ok) throw new Error('lookup failed');
				return response.json();
			}).then(function(data) {
				if (!data.success) throw new Error('lookup failed');
				var parts = [data.country, data.region, data.city].filter(function(value, index, all) {
					return typeof value === 'string' && value && all.indexOf(value) === index;
				});
				resolve(parts.join(' ') || '来源地未知');
			}).catch(function() { resolve('来源地查询失败'); }).then(function() {
				clearTimeout(timer);
				active--;
				next();
			});
		});
		next();
	});
	return cache[ip];
}

return baseclass.extend({
	show: function(element, ip) {
		if (!ip) return;
		if (!publicAddress(ip)) {
			element.textContent = '（内网或保留地址）';
			return;
		}
		element.textContent = '（查询中…）';
		query(ip).then(function(location) { element.textContent = '（' + location + '）'; });
	}
});
