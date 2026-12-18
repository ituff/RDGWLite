'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const moduleSource = fs.readFileSync('openwrt/files/www/luci-static/resources/rdgwlite/iplocation.js', 'utf8');
assert.equal(moduleSource, fs.readFileSync('cmd/rdgwlite/web/iplocation.js', 'utf8'));

let requests = 0;
const context = {
	URL, AbortController, setTimeout, clearTimeout,
	fetch: async () => {
		requests++;
		return { ok: true, json: async () => ({ success: true, country: '中国', region: '江苏', city: '南京' }) };
	}
};
const baseclass = { extend: methods => {
	function Module() {}
	Object.assign(Module.prototype, methods);
	return Module;
} };
const Factory = vm.runInNewContext('(function(baseclass) {\n' + moduleSource + '\n})', context);
const location = new (Factory(baseclass))();
const publicRow = {}, duplicateRow = {}, privateRow = {};
location.show(publicRow, '8.8.8.8');
location.show(duplicateRow, '8.8.8.8');
location.show(privateRow, '192.168.1.1');
assert.equal(privateRow.textContent, '（内网或保留地址）');
setTimeout(() => {
	assert.equal(publicRow.textContent, '（中国 江苏 南京）');
	assert.equal(duplicateRow.textContent, publicRow.textContent);
	assert.equal(requests, 1);
	console.log('LuCI location module and duplicate-IP lookup passed');
}, 0);
