'use strict';
'require view';
'require dom';
'require uci';
'require ui';
'require form';
'require prism.api as api';

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('prism'),
			api.listProfiles().catch(function() { return { profiles: [] }; }),
			api.status().catch(function() { return {}; })
		]).then(function(res) {
			var profInfo = res[1] || {};
			var st = res[2] || {};
			var coreType = uci.get('prism', 'config', 'core_type') || profInfo.core_type || st.core_type || 'mihomo';
			var isSingbox = (coreType === 'singbox');
			var profOpt = isSingbox ? 'active_profile_singbox' : 'active_profile';
			var defPath = isSingbox ? '/etc/prism/profiles/default.json' : '/etc/prism/profiles/default.yaml';
			var activePath = uci.get('prism', 'config', profOpt) ||
				profInfo.active_profile ||
				defPath;
			return api.loadProfileText(activePath).then(function(loaded) {
				return {
					coreType: coreType,
					profInfo: profInfo,
					status: st,
					activePath: activePath,
					initialText: (loaded && loaded.content) || ''
				};
			});
		});
	},

	render: function(ctx) {
		ctx = ctx || {};
		var coreType = ctx.coreType || uci.get('prism', 'config', 'core_type') || 'mihomo';
		var isSingbox = (coreType === 'singbox');
		var profOpt = isSingbox ? 'active_profile_singbox' : 'active_profile';
		var subUrlOpt = isSingbox ? 'singbox_sub_url' : 'sub_url';
		var subUaOpt = isSingbox ? 'singbox_sub_ua' : 'sub_ua';
		var defPath = isSingbox ? '/etc/prism/profiles/default.json' : '/etc/prism/profiles/default.yaml';
		var fmtLabel = isSingbox ? 'JSON' : 'YAML';
		var coreLabel = isSingbox ? 'sing-box' : 'Mihomo';

		var profInfo = ctx.profInfo || {};
		var profiles = Array.isArray(profInfo.profiles) ? profInfo.profiles : [];
		var curPath = ctx.activePath || defPath;
		var editorArea = null;
		var pathBadgeWrap = E('span', {});
		var fileInput = E('input', {
			'type': 'file',
			'accept': isSingbox ? '.json,.txt' : '.yaml,.yml,.conf,.txt',
			'style': 'display:none;'
		});

		var getSelectedProfilePath = function() {
			var inputEl = document.getElementById('widget.cbid.prism.config.' + profOpt);
			if (inputEl && inputEl.value && inputEl.value.trim())
				return inputEl.value.trim();
			return uci.get('prism', 'config', profOpt) || curPath;
		};

		var updateEditorMeta = function(pathStr, contentStr) {
			curPath = pathStr || curPath;
			var byteLen = new Blob([ contentStr || '' ]).size;
			var isJsonFile = /\.json$/i.test(curPath);
			dom.content(pathBadgeWrap, [
				api.badge('info', coreLabel + ' (' + (isJsonFile ? 'JSON' : 'YAML') + ')'),
				api.badge('notice', curPath),
				api.badge(byteLen > 0 ? 'success' : 'warning',
					byteLen > 0 ? (_('大小：') + api.formatBytes(byteLen)) : _('空文件 / 尚未写入'))
			]);
		};

		var reloadEditorFromDisk = function(targetPath, showDoneModal) {
			var p = targetPath || getSelectedProfilePath();
			if (showDoneModal)
				api.showBusyModal(_('读取配置文件'), _('正在加载 ') + p + ' …');
			return api.loadProfileText(p).then(function(res) {
				var txt = (res && res.content) || '';
				if (editorArea)
					editorArea.value = txt;
				updateEditorMeta(p, txt);
				if (showDoneModal) {
					api.showResultModal(_('配置文件已载入'), true,
						_('已从 ') + p + _(' 读取 ') + api.formatBytes(new Blob([ txt ]).size) + _(' 内容。'));
				}
			}).catch(function(err) {
				if (showDoneModal)
					api.showResultModal(_('读取失败'), false, String(err && err.message || err));
			});
		};

		var m = new form.Map('prism', _('配置文件管理'),
			_('当前激活引擎：') + coreLabel + _('（') + fmtLabel + _(' 格式）。如需管理另一内核的配置文件，请先在“服务与概览”中切换转发引擎内核。'));

		var s = m.section(form.NamedSection, 'config', 'main', _('配置源与激活文件 (') + coreLabel + ')');
		s.addremove = false;
		s.anonymous = true;

		var o;

		o = s.option(form.Value, profOpt, _('当前启用配置文件'),
			isSingbox
				? _('可从已有 JSON 配置文件中选择，或输入 /etc/prism/profiles/ 下的新文件名 (.json)。')
				: _('可从已有 YAML 配置文件中选择，或输入 /etc/prism/profiles/ 下的新文件名 (.yaml)。'));
		o.default = defPath;
		o.rmempty = false;
		var seenPaths = {};
		profiles.forEach(function(item) {
			if (!item || !item.path || seenPaths[item.path])
				return;
			var itemIsJson = (item.format === 'json') || /\.json$/i.test(item.path);
			if (isSingbox !== itemIsJson)
				return;
			seenPaths[item.path] = true;
			o.value(item.path, item.name + ' (' + api.formatBytes(item.bytes || 0) + ')');
		});
		if (!seenPaths[defPath])
			o.value(defPath, defPath.replace(/^.*\//, ''));
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			if (isSingbox) {
				if (!/^\/etc\/prism\/profiles\/[A-Za-z0-9._-]+\.json$/.test(v))
					return _('sing-box 配置文件须位于 /etc/prism/profiles/ 目录下并以 .json 结尾');
			} else {
				if (!/^\/etc\/prism\/profiles\/[A-Za-z0-9._-]+\.(yaml|yml)$/.test(v))
					return _('Mihomo 配置文件须位于 /etc/prism/profiles/ 目录下并以 .yaml 或 .yml 结尾');
			}
			return true;
		};

		o = s.option(form.Value, subUrlOpt, _('远程配置源地址 (URL)'),
			isSingbox
				? _('填写标准 sing-box JSON 格式（含 outbounds 数组）的远程配置源地址；留空则仅使用本地文件管理。')
				: _('填写标准 Mihomo YAML 格式的远程配置地址；留空则仅使用本地文件管理。'));
		o.optional = true;
		o.placeholder = _('填写标准 HTTP 或 HTTPS 远程配置链接');
		o.validate = api.validateHttpUrlOpt;

		o = s.option(form.Value, subUaOpt, _('同步请求标识 (User-Agent)'),
			_('拉取远程配置时发送的客户端标识。'));
		if (isSingbox) {
			o.default = 'sing-box';
			o.value('sing-box', 'sing-box (推荐)');
			o.value('SFA', 'SFA');
			o.value('SFM', 'SFM');
			o.value('Prism/2.0', 'Prism/2.0');
		} else {
			o.default = 'clash.meta';
			o.value('clash.meta', 'clash.meta (推荐)');
			o.value('mihomo/1.19', 'mihomo/1.19');
			o.value('Prism/2.0', 'Prism/2.0');
		}

		o = s.option(form.Flag, 'sub_auto_update', _('每日自动同步远程配置'),
			_('开启后在指定整点自动拉取当前激活引擎的远程配置并平滑重载运行服务。'));
		o.default = '0';

		o = s.option(form.Value, 'sub_update_hour', _('定时同步整点 (0-23 时)'));
		o.datatype = 'range(0,23)';
		o.default = '4';
		o.depends('sub_auto_update', '1');

		o = s.option(form.DummyValue, '_profile_actions', _('快捷同步与导入'));
		o.renderWidget = function() {
			return E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;align-items:center;' }, [
				fileInput,
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'click': function(ev) {
						ev.preventDefault();
						api.showBusyModal(_('正在同步远程配置'), _('正在保存当前地址参数并从远程配置源下载校验，请稍候…'));
						api.savePendingFormToUci(m).then(function() {
							var proxy = uci.get('prism', 'config', 'github_proxy') || '';
							return api.action('update_sub', '', proxy);
						}).then(function(res) {
							if (!res || res.ok === false) {
								api.showResultModal(_('远程配置同步失败'), false,
									(res && res.error) || _('请检查远程配置源地址、返回格式或网络连接。'));
								return;
							}
							var target = res.path || res.profile || getSelectedProfilePath();
							return reloadEditorFromDisk(target, false).then(function() {
								api.showResultModal(_('远程配置同步成功'), true,
									_('已更新配置文件：') + target +
									(res.bytes ? (_('（') + api.formatBytes(res.bytes) + _('）')) : '') +
									(res.reloaded ? _('，运行中服务已自动热重载。') : _('。')));
							});
						}).catch(function(err) {
							api.showResultModal(_('同步异常'), false, String(err && err.message || err));
						});
					}
				}, _('立即拉取远程配置')),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': function(ev) {
						ev.preventDefault();
						fileInput.value = '';
						fileInput.click();
					}
				}, isSingbox ? _('导入本地 JSON 文件') : _('导入本地 YAML 文件')),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': function(ev) {
						ev.preventDefault();
						reloadEditorFromDisk(getSelectedProfilePath(), true);
					}
				}, _('读取选中文件到编辑器')),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-negative',
					'click': function(ev) {
						ev.preventDefault();
						var target = getSelectedProfilePath();
						api.showConfirmModal(
							_('删除配置文件'),
							_('确认永久删除配置文件 ') + target + _(' 吗？（当前激活文件及默认保留文件受系统保护无法删除）'),
							_('确认删除'),
							function() {
								api.showBusyModal(_('正在删除'), _('正在移除配置文件…'));
								api.deleteProfile(target).then(function(res) {
									if (!res || res.ok === false) {
										api.showResultModal(_('删除失败'), false, (res && res.error) || _('无法删除指定配置文件。'));
										return;
									}
									var nextActive = res.active_profile || defPath;
									uci.set('prism', 'config', profOpt, nextActive);
									var inputEl = document.getElementById('widget.cbid.prism.config.' + profOpt);
									if (inputEl)
										inputEl.value = nextActive;
									return reloadEditorFromDisk(nextActive, false).then(function() {
										api.showResultModal(_('已删除配置文件'), true,
											_('文件已移除，当前激活路径为：') + nextActive);
									});
								}).catch(function(err) {
									api.showResultModal(_('删除异常'), false, String(err && err.message || err));
								});
							}
						);
					}
				}, _('删除选中文件'))
			]);
		};

		fileInput.addEventListener('change', function(ev) {
			var file = ev.target.files && ev.target.files[0];
			if (!file)
				return;
			var reader = new FileReader();
			reader.onload = function(loadEv) {
				var content = String((loadEv.target && loadEv.target.result) || '');
				var target = getSelectedProfilePath();
				api.showBusyModal(_('正在导入配置文件'), _('正在上传并写入 ') + target + ' …');
				api.stageAndSaveProfileText(target, content, false).then(function(res) {
					if (!res || res.ok === false) {
						api.showResultModal(_('导入失败'), false, (res && res.error) || _('文件结构校验或写入未通过。'));
						return;
					}
					if (editorArea)
						editorArea.value = content;
					updateEditorMeta(target, content);
					api.showResultModal(_('本地配置导入成功'), true,
						_('已导入 ') + file.name + _(' 至 ') + target + _('（') + api.formatBytes(new Blob([ content ]).size) + _('）。'));
				}).catch(function(err) {
					api.showResultModal(_('导入异常'), false, String(err && err.message || err));
				});
			};
			reader.readAsText(file);
		});

		editorArea = E('textarea', {
			'class': 'cbi-input-textarea',
			'style': 'width:100%;font-family:monospace;font-size:12px;line-height:1.45;min-height:360px;',
			'rows': '20',
			'spellcheck': 'false',
			'placeholder': isSingbox
				? _('在此粘贴或编辑标准 sing-box JSON 配置（包含 outbounds 与 route 段落，入站、DNS 与 Clash API 将由 Prism 自动合成覆写）…')
				: _('在此粘贴或编辑标准 Mihomo YAML 配置内容（包含出站端点、策略组与路由规则段落）…')
		}, ctx.initialText || '');

		editorArea.addEventListener('input', function() {
			updateEditorMeta(getSelectedProfilePath(), editorArea.value);
		});

		updateEditorMeta(curPath, ctx.initialText || '');

		var saveEditorAction = function(reloadAfter) {
			var target = getSelectedProfilePath();
			var content = editorArea ? editorArea.value : '';
			if (!content || !content.trim()) {
				api.showResultModal(_('内容为空'), false, _('编辑器内容为空，请先填写或导入有效的 ') + fmtLabel + _(' 配置。'));
				return;
			}
			api.showBusyModal(
				reloadAfter ? _('保存并重载服务') : _('保存配置文件'),
				_('正在写入 ') + target + (reloadAfter ? _(' 并热重载运行配置…') : ' …')
			);
			api.savePendingFormToUci(m).then(function() {
				return api.stageAndSaveProfileText(target, content, reloadAfter);
			}).then(function(res) {
				if (!res || res.ok === false) {
					api.showResultModal(_('保存失败'), false, (res && res.error) || _('写入配置文件失败。'));
					return;
				}
				updateEditorMeta(target, content);
				api.showResultModal(
					reloadAfter ? _('已保存并生效') : _('配置文件已保存'),
					true,
					_('已成功写入 ') + target + _('（') + api.formatBytes(new Blob([ content ]).size) + _('）') +
					(reloadAfter ? _('，核心配置已完成同步。') : _('。'))
				);
			}).catch(function(err) {
				api.showResultModal(_('保存异常'), false, String(err && err.message || err));
			});
		};

		var editorSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, isSingbox ? _('在线 JSON 配置编辑器 (sing-box)') : _('在线 YAML 配置编辑器 (Mihomo)')),
			E('div', {
				'style': 'display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;'
			}, [
				pathBadgeWrap,
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-save',
						'click': function(ev) {
							ev.preventDefault();
							saveEditorAction(false);
						}
					}, _('仅保存文件')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-apply',
						'click': function(ev) {
							ev.preventDefault();
							saveEditorAction(true);
						}
					}, _('保存并热重载服务')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function(ev) {
							ev.preventDefault();
							var target = getSelectedProfilePath();
							var content = editorArea ? editorArea.value : '';
							if (!content || !content.trim()) {
								api.showResultModal(_('内容为空'), false,
									_('编辑器内容为空，请先输入或读取有效的 ') + fmtLabel + _(' 配置后再执行语法校验。'));
								return;
							}
							api.showBusyModal(_('正在执行语法校验'),
								isSingbox
									? _('正在隔离沙箱中调用 ucode + sing-box check 预校验合成配置（不覆盖当前生产文件）…')
									: _('正在隔离沙箱中调用 Mihomo -t 预校验合成配置（不覆盖当前生产文件）…'));
							api.stageAndValidateProfileText(target, content).then(function(res) {
								var ok = !!(res && res.ok);
								var detail = (res && (res.message || res.output || res.error)) ||
									(ok ? _('配置文件语法与覆写合成校验通过。') : _('校验未通过，请检查节点参数或规则格式。'));
								api.showResultModal(
									ok ? _('配置校验通过') : _('配置校验未通过'),
									ok,
									E('pre', {
										'style': 'max-height:240px;overflow:auto;font-size:12px;white-space:pre-wrap;margin:6px 0 0 0;'
									}, detail)
								);
							}).catch(function(err) {
								api.showResultModal(_('校验异常'), false, String(err && err.message || err));
							});
						}
					}, isSingbox ? _('校验配置语法 (check)') : _('校验配置语法 (-t)'))
				])
			]),
			editorArea
		]);

		return m.render().then(function(formEl) {
			return E('div', {}, [ formEl, editorSection ]);
		});
	}
});
