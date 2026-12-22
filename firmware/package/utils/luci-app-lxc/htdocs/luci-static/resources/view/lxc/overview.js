/*
 * Copyright (c) 2026. All Rights Reserved.
 * Paul Donald <newtwen+github@gmail.com>
 */

'use strict';
'require view';
'require dom';
'require poll';
'require request';
'require form';
'require ui';

var STATE_META = {
	'STOPPED': { icon: '🟥', label: 'STOPPED' },
	'RUNNING': { icon: '🟩', label: 'RUNNING' },
	'FROZEN':  { icon: '🟦', label: 'FROZEN' }
};

function parseActionJson(res) {
	if (!res || !res.ok)
		return Promise.reject(new Error(_('Action failed!')));

	var text = '';
	try {
		text = res.text();
	} catch (e) {
		text = '';
	}
	if (!text || text === '""')
		return Promise.resolve(null);

	try {
		var data = JSON.parse(text);
		if (data && typeof data === 'object' && (data.error || data.code))
			return Promise.reject(new Error(String(data.error || _('Action failed!'))));
		return Promise.resolve(data);
	} catch (e) {
		return Promise.resolve(text);
	}
}

return view.extend({
	busy: false,
	refreshSeq: 0,
	containersCache: {},

	load: function() {
		return Promise.resolve();
	},

	showConfirmModal: function(title, message, confirmLabel, btnClass, onConfirm) {
		var errEl = E('div', { 'class': 'alert-message danger', 'style': 'display:none;margin-bottom:10px;' });
		var cancelBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'click': ui.hideModal
		}, _('Cancel'));
		var confirmBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button ' + (btnClass || 'cbi-button-negative'),
			'click': function() {
				errEl.style.display = 'none';
				confirmBtn.disabled = true;
				cancelBtn.disabled = true;
				Promise.resolve().then(function() {
					return onConfirm();
				}).then(function() {
					ui.hideModal();
				}).catch(function(err) {
					confirmBtn.disabled = false;
					cancelBtn.disabled = false;
					errEl.textContent = (err && err.message) ? err.message : _('Action failed!');
					errEl.style.display = '';
				});
			}
		}, confirmLabel || _('Confirm'));

		ui.showModal(title, [
			errEl,
			E('p', {}, message),
			E('div', { 'class': 'button-row' }, [
				cancelBtn,
				confirmBtn
			])
		], 'cbi-modal');
	},

	openConfigureModal: function(lxcName) {
		request.get(L.url('admin/services/lxc/lxc_configuration_get', lxcName), { timeout: 15000 }).then(function(res) {
			if (!res || !res.ok)
				throw new Error(_('Action failed!'));

			var confText = res.text() || '';
			var errEl = E('div', { 'class': 'alert-message danger', 'style': 'display:none;margin-bottom:10px;' });
			var textarea = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': '18',
				'style': 'width:100%;font-family:monospace;white-space:pre;overflow-wrap:normal;overflow-x:auto;box-sizing:border-box;'
			});
			textarea.value = confText;

			var cancelBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': ui.hideModal
			}, _('Cancel'));
			var saveBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-positive',
				'click': function() {
					errEl.style.display = 'none';
					saveBtn.disabled = true;
					cancelBtn.disabled = true;
					var encoded = 'lxc_conf=' + encodeURIComponent(encodeURIComponent(textarea.value));
					request.post(L.url('admin/services/lxc/lxc_configuration_set', lxcName), encoded, {
						headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
						timeout: 15000
					}).then(function(postRes) {
						saveBtn.disabled = false;
						cancelBtn.disabled = false;
						if (!postRes || !postRes.ok || (postRes.text() || '').trim() !== '0') {
							errEl.textContent = _('Action failed!');
							errEl.style.display = '';
							return;
						}
						ui.hideModal();
						ui.addTimeLimitedNotification(null, E('p', _('LXC configuration updated')), 3000, 'notice');
					}).catch(function(err) {
						saveBtn.disabled = false;
						cancelBtn.disabled = false;
						errEl.textContent = (err && err.message) ? err.message : _('Action failed!');
						errEl.style.display = '';
					});
				}
			}, _('Save'));

			ui.showModal(_('Configure Container') + ' — ' + lxcName, [
				errEl,
				E('div', { 'class': 'cbi-map' }, [
					E('div', { 'class': 'cbi-section' }, [ textarea ])
				]),
				E('div', { 'class': 'button-row' }, [
					cancelBtn,
					saveBtn
				])
			], 'cbi-modal');
		}).catch(function(err) {
			ui.addNotification(null, E('p', (err && err.message) ? err.message : _('Action failed!')), 'danger');
		});
	},

	runContainerAction: function(action, lxcName, uiRefs, successMsg) {
		var self = this;
		self.busy = true;
		return request.get(L.url('admin/services/lxc/lxc_action', action, lxcName), { timeout: 30000 })
			.then(parseActionJson)
			.then(function() {
				self.busy = false;
				if (successMsg)
					ui.addTimeLimitedNotification(null, E('p', successMsg), 3000, 'notice');
				return self.refreshList(uiRefs);
			})
			.catch(function(err) {
				self.busy = false;
				throw err;
			});
	},

	renderContainerRow: function(lxcName, rawState, uiRefs) {
		var self = this;
		var stateKey = String(rawState || 'STOPPED').toUpperCase();
		var meta = STATE_META[stateKey] || { icon: '🟥', label: stateKey };
		var loaderEl = E('span', { 'style': 'display:inline-block;min-width:16px;margin-left:6px;vertical-align:middle;' });

		var setRowLoading = function(active) {
			dom.content(loaderEl, active ? E('em', { 'class': 'spinning' }) : []);
		};

		var startBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-apply',
			'disabled': stateKey === 'RUNNING' ? 'disabled' : null,
			'click': function() {
				startBtn.disabled = true;
				setRowLoading(true);
				self.runContainerAction('start', lxcName, uiRefs, null).catch(function() {
					ui.addTimeLimitedNotification(null, E('p', _('Action failed!')), 3000, 'warning');
				}).finally(function() {
					setRowLoading(false);
					startBtn.disabled = false;
				});
			}
		}, _('Start'));

		var stopBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-reset',
			'disabled': stateKey === 'STOPPED' ? 'disabled' : null,
			'click': function() {
				stopBtn.disabled = true;
				setRowLoading(true);
				self.runContainerAction('stop', lxcName, uiRefs, null).catch(function() {
					ui.addTimeLimitedNotification(null, E('p', _('Action failed!')), 3000, 'warning');
				}).finally(function() {
					setRowLoading(false);
					stopBtn.disabled = false;
				});
			}
		}, _('Stop'));

		var deleteBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-remove',
			'click': function() {
				if (stateKey !== 'STOPPED') {
					ui.addTimeLimitedNotification(null, E('p', _('Container is still running!')), 3000, 'warning');
					return;
				}
				self.showConfirmModal(
					_('Delete Container') + ' — ' + lxcName,
					_('This will completely remove a stopped LXC container from disk. Are you sure?'),
					_('Delete'),
					'cbi-button-remove',
					function() {
						setRowLoading(true);
						return self.runContainerAction('destroy', lxcName, uiRefs, null).finally(function() {
							setRowLoading(false);
						});
					}
				);
			}
		}, _('Delete'));

		var moreSelect = E('select', {
			'class': 'cbi-input-select',
			'style': 'width:10em;margin-left:4px;',
			'change': function() {
				var opt = moreSelect.value;
				moreSelect.value = 'more';
				if (opt === 'configure') {
					self.openConfigureModal(lxcName);
				} else if (opt === 'freeze') {
					if (stateKey !== 'RUNNING') {
						ui.addTimeLimitedNotification(null, E('p', _('Container is not running!')), 3000, 'warning');
						return;
					}
					setRowLoading(true);
					self.runContainerAction('freeze', lxcName, uiRefs, null).catch(function() {
						ui.addTimeLimitedNotification(null, E('p', _('Action failed!')), 3000, 'warning');
					}).finally(function() {
						setRowLoading(false);
					});
				} else if (opt === 'unfreeze') {
					if (stateKey !== 'FROZEN') {
						ui.addTimeLimitedNotification(null, E('p', _('Container is not frozen!')), 3000, 'warning');
						return;
					}
					setRowLoading(true);
					self.runContainerAction('unfreeze', lxcName, uiRefs, null).catch(function() {
						ui.addTimeLimitedNotification(null, E('p', _('Action failed!')), 3000, 'warning');
					}).finally(function() {
						setRowLoading(false);
					});
				} else if (opt === 'reboot') {
					if (stateKey !== 'RUNNING') {
						ui.addTimeLimitedNotification(null, E('p', _('Container is not running!')), 3000, 'warning');
						return;
					}
					self.showConfirmModal(
						_('Reboot Container') + ' — ' + lxcName,
						_('Are you sure?'),
						_('Reboot'),
						'cbi-button-action',
						function() {
							setRowLoading(true);
							return self.runContainerAction('reboot', lxcName, uiRefs, _('LXC container rebooted')).finally(function() {
								setRowLoading(false);
							});
						}
					);
				}
			}
		}, [
			E('option', { 'value': 'more', 'selected': 'selected', 'disabled': 'disabled' }, _('more')),
			E('option', { 'value': 'configure' }, _('configure')),
			E('option', { 'value': 'freeze' }, _('freeze')),
			E('option', { 'value': 'unfreeze' }, _('unfreeze')),
			E('option', { 'value': 'reboot' }, _('reboot'))
		]);

		return E('div', { 'class': 'tr cbi-section-table-row', 'data-id': lxcName }, [
			E('div', { 'class': 'td', 'style': 'width:30%' }, [ E('strong', {}, lxcName) ]),
			E('div', { 'class': 'td statusimg', 'style': 'width:20%' }, [ meta.icon + ' ' + meta.label ]),
			E('div', { 'class': 'td', 'style': 'width:50%;display:flex;gap:6px;align-items:center;flex-wrap:wrap;' }, [
				startBtn,
				stopBtn,
				deleteBtn,
				moreSelect,
				loaderEl
			])
		]);
	},

	renderTableRows: function(data, uiRefs) {
		var self = this;
		var headerRow = E('div', { 'class': 'tr cbi-section-table-titles' }, [
			E('div', { 'class': 'th cbi-section-table-cell' }, [ _('Name') ]),
			E('div', { 'class': 'th cbi-section-table-cell' }, [ _('Status') ]),
			E('div', { 'class': 'th cbi-section-table-cell' }, [ _('Actions') ])
		]);

		var keys = (data && typeof data === 'object') ? Object.keys(data) : [];
		self.containersCache = (data && typeof data === 'object') ? data : {};

		if (!keys.length) {
			dom.content(uiRefs.listOutput, E('em', {}, _('There are no containers available yet.')));
			dom.content(uiRefs.listTable, [ headerRow ]);
			return;
		}

		dom.content(uiRefs.listOutput, []);
		var rows = [ headerRow ];
		keys.sort().forEach(function(name) {
			rows.push(self.renderContainerRow(name, data[name], uiRefs));
		});
		dom.content(uiRefs.listTable, rows);
	},

	refreshList: function(uiRefs) {
		if (this.busy)
			return Promise.resolve();
		var self = this;
		var seq = ++this.refreshSeq;
		return request.get(L.url('admin/services/lxc/lxc_action/list'), { timeout: 10000 }).then(function(res) {
			if (seq !== self.refreshSeq || self.busy || !res || !res.ok)
				return;
			var data = null;
			try {
				data = res.json();
			} catch (e) {
				data = null;
			}
			self.renderTableRows((data && typeof data === 'object') ? data : {}, uiRefs);
		}).catch(function() {});
	},

	loadTemplates: function(uiRefs) {
		uiRefs.createBtn.disabled = true;
		dom.content(uiRefs.addOutput, E('em', {}, _('Template download in progress, please be patient!')));

		return request.get(L.url('admin/services/lxc/lxc_get_downloadable'), { timeout: 60000 }).then(function(res) {
			var list = null;
			try {
				list = res && res.ok ? res.json() : null;
			} catch (e) {
				list = null;
			}
			if (!Array.isArray(list) || !list.length) {
				uiRefs.createBtn.disabled = true;
				dom.content(uiRefs.addOutput, E('em', {},
					_('There are no templates for your architecture available.') + ' ' +
					_('Please select another containers URL.')));
				return;
			}

			var opts = list.map(function(item) {
				return E('option', { 'value': item }, String(item).replace(/[_:]/g, ' '));
			});
			dom.content(uiRefs.templateSelect, opts);
			dom.content(uiRefs.addOutput, []);
			uiRefs.createBtn.disabled = false;
		}).catch(function() {
			uiRefs.createBtn.disabled = true;
			dom.content(uiRefs.addOutput, E('em', {},
				_('There are no templates for your architecture available.') + ' ' +
				_('Please select another containers URL.')));
		});
	},

	handleCreateContainer: function(uiRefs) {
		var self = this;
		var rawName = (uiRefs.nameInput.value || '').replace(/[\s!@#$%^&*()+=[\]{};':'\\|,<>/?]/g, '');
		var tpl = uiRefs.templateSelect.value;

		if (!rawName) {
			ui.addTimeLimitedNotification(null, E('p', _('The Name field must not be empty!')), 3000, 'warning');
			return;
		}
		if (self.containersCache && Object.prototype.hasOwnProperty.call(self.containersCache, rawName)) {
			ui.addTimeLimitedNotification(null, E('p', _('Container with that name already exists!')), 3000, 'warning');
			return;
		}
		if (!tpl) {
			ui.addTimeLimitedNotification(null, E('p', _('There are no templates for your architecture available.')), 3000, 'warning');
			return;
		}

		uiRefs.createBtn.disabled = true;
		dom.content(uiRefs.addLoader, E('em', { 'class': 'spinning', 'style': 'margin-left:8px;' }));
		dom.content(uiRefs.addOutput, E('em', {}, _('Template download in progress, please be patient!')));

		request.get(L.url('admin/services/lxc/lxc_create', rawName, tpl), { timeout: 0 }).then(function(res) {
			uiRefs.createBtn.disabled = false;
			dom.content(uiRefs.addLoader, []);
			dom.content(uiRefs.addOutput, []);
			if (!res || !res.ok || (res.text() || '').trim() !== '0') {
				ui.addNotification(null, E('p', _('Container creation failed!')), 'danger');
				return;
			}
			uiRefs.nameInput.value = '';
			return self.refreshList(uiRefs);
		}).catch(function() {
			uiRefs.createBtn.disabled = false;
			dom.content(uiRefs.addLoader, []);
			dom.content(uiRefs.addOutput, []);
			ui.addNotification(null, E('p', _('Container creation failed!')), 'danger');
		});
	},

	populateBasicOptions: function(s, tab) {
		var o;

		o = s.taboption(tab, form.Value, 'url', _('Containers URL'));
		o.value('images.linuxcontainers.org');
		o.value('repo.turris.cz/lxc', 'repo.turris.cz/lxc (SSL req.)');
		o.default = 'images.linuxcontainers.org';
		o.rmempty = false;

		o = s.taboption(tab, form.Value, 'min_space', _('Free Space Threshold'),
			_('Minimum required free space for LXC Container creation in KB'));
		o.default = '100000';
		o.datatype = 'min(50000)';
		o.rmempty = false;

		o = s.taboption(tab, form.Value, 'min_temp', _('Free Temp Threshold'),
			_('Minimum required free temp space for LXC Container creation in KB'));
		o.default = '100000';
		o.datatype = 'min(50000)';
		o.rmempty = false;

		o = s.taboption(tab, form.Value, 'lxcpath', _('Container Storage Path'),
			_('Where the containers (root file systems and configuration) are kept. It must be on a file system with Unix permissions (ext4, btrfs, f2fs, xfs), not FAT, exFAT or NTFS; a USB disk is the usual place, for example /mnt/sda1/lxc. The directory is created on "Save & Apply"; existing containers are not moved. Refused paths are reported in the system log (luci-lxc-path).'));
		o.default = '/srv/lxc';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			if (!/^\/[A-Za-z0-9._\/-]*$/.test(value) || /(^|\/)\.\.(\/|$)/.test(value))
				return _('An absolute path of letters, digits and . _ - /');
			return true;
		};
	},

	populateOptions: function(s) {
		s.tab('basic', _('Basic Settings'));
		this.populateBasicOptions(s, 'basic');
	},

	render: function() {
		var self = this;
		var m = new form.Map('lxc', _('LXC Containers'),
			_('<b>Please note:</b> LXC Containers require features not available on OpenWrt images for devices with small flash.') + '<br /> ' +
			_("Also you may want to install 'kmod-veth' for optional network support."));

		var s = m.section(form.TypedSection, 'lxc');
		s.addremove = false;
		s.anonymous = true;
		this.populateOptions(s);

		var listTable = E('div', { 'class': 'table cbi-section-table', 'id': 't_lxc_list' }, [
			E('div', { 'class': 'tr cbi-section-table-titles' }, [
				E('div', { 'class': 'th cbi-section-table-cell' }, [ _('Name') ]),
				E('div', { 'class': 'th cbi-section-table-cell' }, [ _('Status') ]),
				E('div', { 'class': 'th cbi-section-table-cell' }, [ _('Actions') ])
			])
		]);
		var listOutput = E('span', { 'id': 'lxc-list-output' }, []);
		var nameInput = E('input', { 'id': 'tx_name', 'class': 'cbi-input-text', 'type': 'text', 'placeholder': _('Enter new name') });
		var templateSelect = E('select', { 'id': 's_template', 'class': 'cbi-input-select' });
		var addLoader = E('span', { 'id': 'lxc-add-loader' }, []);
		var addOutput = E('span', { 'id': 'lxc-add-output' }, []);
		var createBtn = E('button', {
			'id': 'bt_create',
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'disabled': 'disabled'
		}, [ _('Create') ]);

		var uiRefs = {
			listTable: listTable,
			listOutput: listOutput,
			nameInput: nameInput,
			templateSelect: templateSelect,
			addLoader: addLoader,
			addOutput: addOutput,
			createBtn: createBtn
		};

		createBtn.addEventListener('click', function() {
			self.handleCreateContainer(uiRefs);
		});

		var lxcListSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Available Containers') ]),
			E('div', { 'class': 'cbi-section-node' }, [ listTable ])
		]);
		var lxcOutputSection = E('div', { 'class': 'cbi-section' }, [ listOutput ]);
		var createNewSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Create New Container') ]),
			E('div', { 'class': 'cbi-section-node' }, [
				E('table', { 'class': 'table cbi-section-table', 'id': 't_lxc_create' }, [
					E('tr', { 'class': 'tr cbi-section-table-titles' }, [
						E('th', { 'class': 'th cbi-section-table-cell' }, [ _('Name') ]),
						E('th', { 'class': 'th cbi-section-table-cell' }, [ _('Template') ]),
						E('th', { 'class': 'th cbi-section-table-cell' }, [ _('Actions') ])
					]),
					E('tr', { 'class': 'tr cbi-section-table-row', 'id': 'div_create' }, [
						E('td', { 'class': 'td' }, [ nameInput ]),
						E('td', { 'class': 'td' }, [ templateSelect ]),
						E('td', { 'class': 'td' }, [ createBtn, addLoader ])
					])
				])
			])
		]);

		return m.render().then(function(node) {
			self.loadTemplates(uiRefs);
			self.refreshList(uiRefs);
			poll.add(function() {
				return self.refreshList(uiRefs);
			}, 4);
			return E('div', {}, [ node, lxcListSection, lxcOutputSection, createNewSection, addOutput ]);
		});
	}
});
