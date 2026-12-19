/**
 * Risk management workspace: a value changed in a sheet is saved at once (POST with the transaction of the page),
 * then the values computed by iTop (risks, levels) are shown. A refused value is put back and the reason shown.
 *
 * @license http://opensource.org/licenses/AGPL-3.0
 */
(function () {
	'use strict';

	/** A group of choices (data-choices) is one value: the ids of the boxes ticked. */
	function valueOf(element) {
		if (element.hasAttribute('data-choices')) {
			return Array.prototype.map.call(element.querySelectorAll('input:checked'), function (box) {
				return box.value;
			}).join(',');
		}
		return element.type === 'checkbox' ? (element.checked ? '1' : '0') : element.value;
	}

	function restore(element) {
		if (element.hasAttribute('data-choices')) {
			var saved = element.dataset.saved.split(',');
			element.querySelectorAll('input').forEach(function (box) {
				box.checked = saved.indexOf(box.value) >= 0;
			});
		} else if (element.type === 'checkbox') {
			element.checked = element.dataset.saved === '1';
		} else {
			element.value = element.dataset.saved;
		}
	}

	function show(status, text, isError) {
		status.textContent = text;
		status.classList.toggle('rm-bad', isError);
	}

	/**
	 * Computed values sent back by iTop: cells, level colours and, when the values are the saved object's own (not those of
	 * its asset or risk, named like the consequences and impacts), its other inputs.
	 */
	function apply(container, values, owner) {
		var own = owner ? 'select[data-class="' + owner.dataset.class + '"][data-id="' + owner.dataset.id + '"]' : null;
		Object.keys(values).forEach(function (field) {
			var value = values[field];
			container.querySelectorAll('[data-value="' + field + '"]').forEach(function (cell) {
				cell.textContent = (typeof value === 'number' && value < 0) ? '' : String(value);
			});
			container.querySelectorAll('[data-level="' + field + '"]').forEach(function (cell) {
				cell.className = cell.className.replace(/\brm-level-\S*/g, '').trim() + ' rm-level-' + value;
			});
			(own ? container.querySelectorAll(own + '[data-field="' + field + '"]') : []).forEach(function (input) {
				if (typeof value !== 'boolean') {
					input.value = String(value);
					input.dataset.saved = input.value;
				}
			});
		});
	}

	/** A part that the saved value changes elsewhere (the inherited impacts of the asset tree) is read again. */
	var refreshes = 0;
	function refresh(selector) {
		var count = ++refreshes;
		fetch(window.location.href, {credentials: 'same-origin'})
			.then(function (response) {
				return response.text();
			})
			.then(function (html) {
				var fresh = new DOMParser().parseFromString(html, 'text/html').querySelector(selector);
				var current = document.querySelector(selector);
				// An older answer arriving last must not hide a newer one
				if (count === refreshes && fresh && current) {
					current.replaceWith(fresh);
				}
			})
			.catch(function () {
				// The values saved are right, only this view stays as it was until the page is reloaded
			});
	}

	function save(root, status, element) {
		var data = new FormData();
		data.append('transaction_id', root.dataset.transaction);
		data.append('class', element.dataset.class);
		data.append('id', element.dataset.id);
		data.append('field', element.dataset.field);
		data.append('value', valueOf(element));
		data.append('analysis_id', element.dataset.analysisId || root.dataset.analysis || '');
		data.append('threat_id', element.dataset.threatId || '');
		element.classList.add('rm-saving');
		fetch(root.dataset.saveUrl, {method: 'POST', body: data, credentials: 'same-origin', headers: {'X-Requested-With': 'XMLHttpRequest'}})
			.then(function (response) {
				return response.json();
			})
			.then(function (result) {
				element.classList.remove('rm-saving');
				if (!result.ok) {
					restore(element);
					element.classList.add('rm-error-field');
					show(status, (result.errors || [root.dataset.error]).join(' '), true);
					return;
				}
				element.classList.remove('rm-error-field');
				element.dataset.saved = valueOf(element);
				var row = element.closest('[data-row]') || root;
				if (element.dataset.id === '0' && result.id) {
					row.querySelectorAll('[data-id="0"]').forEach(function (other) {
						other.dataset.id = String(result.id);
					});
				}
				apply(row, result.values || {}, result.of === element.dataset.class ? element : null);
				if (row.dataset.refresh) {
					refresh(row.dataset.refresh);
				}
				show(status, root.dataset.saved, false);
			})
			.catch(function () {
				element.classList.remove('rm-saving');
				restore(element);
				show(status, root.dataset.error, true);
			});
	}

	function init() {
		var root = document.querySelector('.rm-ws[data-save-url]');
		if (!root) {
			return;
		}
		var status = root.querySelector('.rm-status');
		root.querySelectorAll('[data-class][data-field]').forEach(function (element) {
			element.dataset.saved = valueOf(element);
		});
		root.addEventListener('change', function (event) {
			var element = event.target.closest('[data-choices]') || event.target;
			if (element.matches('[data-class][data-field]') && !element.disabled) {
				save(root, status, element);
			}
		});
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();
