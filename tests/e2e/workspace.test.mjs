/**
 * The workspace in a real browser: what the HTTP tests cannot see, that is the script of the sheets, the layout and the
 * downloads. Needs Docker access to the iTop container (for the test data) and Chromium or Chrome:
 *
 *   ITOP_AUTH_USER=admin ITOP_AUTH_PWD=... tests/run-e2e.sh
 *
 * ITOP_BROWSER_URL: iTop as the browser reaches it (default http://localhost:8081/). CONTAINER, EXT_DIR: as run-tests.sh.
 * The tests run in order on one analysis, in an organization of their own deleted at the end.
 *
 * @license http://opensource.org/licenses/AGPL-3.0
 */
import {after, before, describe, it} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {findChrome, launch} from './browser.mjs';

const ITOP = (process.env.ITOP_BROWSER_URL ?? 'http://localhost:8081/').replace(/\/*$/, '/');
const CONTAINER = process.env.CONTAINER ?? 'itop-itop-1';
const EXT_DIR = process.env.EXT_DIR ?? '/var/www/html/extensions/itop-risk-management';
const q = JSON.stringify;

/** The test data, made in the container: the credentials go through the environment, not the command line. */
function fixture(...args) {
	return JSON.parse(execFileSync('docker', ['exec', '-u', 'www-data', '-e', 'ITOP_AUTH_USER', '-e', 'ITOP_AUTH_PWD', CONTAINER,
		'php', `${EXT_DIR}/tests/e2e/fixture.php`, ...args], {encoding: 'utf8'}));
}

const skip = !process.env.ITOP_AUTH_USER ? 'set ITOP_AUTH_USER and ITOP_AUTH_PWD' : (findChrome() ? false : 'Chromium or Chrome not found (CHROME_BIN)');

describe('Risk management workspace in a browser', {skip}, () => {
	let browser;
	let page;
	let data;

	const tab = (name, extra = {}) => page.goto(`${ITOP}pages/exec.php?${new URLSearchParams({
		exec_module: 'itop-risk-management', exec_page: 'index.php', 'c[menu]': 'RiskManagement:Workspace', analysis_id: data.analysis, tab: name, ...extra,
	})}`);
	const value = (selector) => page.eval(`document.querySelector(${q(selector)}).value`);
	/** Waits for the end of the save of a field (its class rm-saving is set while the server answers). */
	const saved = (selector) => page.until(`!document.querySelector(${q(selector)}).classList.contains('rm-saving')`);
	/** Changes a field as the user does: the change event, then the save. */
	async function choose(selector, newValue) {
		await page.eval(`(() => {
			const field = document.querySelector(${q(selector)});
			field.value = ${q(newValue)};
			field.dispatchEvent(new Event('change', {bubbles: true}));
		})()`);
		await saved(selector);
	}
	async function click(selector, savedSelector = selector) {
		await page.eval(`document.querySelector(${q(selector)}).click()`);
		await saved(savedSelector);
	}
	const send = (selector) => page.loading(() => page.eval(`document.querySelector(${q(selector)}).form.requestSubmit()`));
	const risk = (field) => `select[data-class="RiskInformationRisk"][data-id="${data.risk}"][data-field="${field}"]`;

	before(async () => {
		data = fixture('create');
		browser = await launch();
		page = browser.page;
		await page.goto(`${ITOP}pages/UI.php`);
		await page.loading(() => page.eval(`(() => {
			const user = document.querySelector('input[name="auth_user"]');
			user.value = ${q(process.env.ITOP_AUTH_USER)};
			user.form.querySelector('input[name="auth_pwd"]').value = ${q(process.env.ITOP_AUTH_PWD ?? '')};
			user.form.requestSubmit();
		})()`));
		assert.equal(await page.eval(`!!document.querySelector('input[name="auth_pwd"]')`), false, 'logged in');
	});

	after(async () => {
		await browser?.close();
		if (data) {
			fixture('delete', String(data.org));
		}
	});

	it('shows every tab without error', async () => {
		for (const name of ['method', 'assets', 'risks', 'oprisks', 'threats', 'cartography', 'plan', 'soa', 'acceptance', 'deliverables', 'snapshots']) {
			page.errors.length = 0;
			await tab(name, {instance_id: data.root});
			assert.ok(await page.eval(`!!document.querySelector('.rm-tab')`), name);
			assert.equal(await page.eval(`document.querySelectorAll('.rm-alert-error').length`), 0, name);
			assert.deepEqual(page.errors, [], name);
		}
	});

	it('changes only the consequence set, then the impact of the asset and the tree', async () => {
		await tab('assets', {instance_id: data.root});
		const selects = `[...document.querySelectorAll('[data-refresh] select')].map((select) => select.value)`;
		const tree = `Object.fromEntries([...document.querySelectorAll('#rm-asset-tree tbody tr')].map((tr) =>
			[tr.cells[0].querySelector('a').textContent.trim(), [tr.cells[1].textContent.trim(), tr.cells[1].classList.contains('rm-inherited')]]))`;
		const before = await page.eval(selects);
		assert.equal(before[0], '2', 'reputation, confidentiality: set by the test data');
		assert.deepEqual((await page.eval(tree))['IT room'], ['2', true], 'inherited from Back Office');

		await choose('[data-refresh] tbody tr:first-child select[data-field="confidentiality"]', '3');
		assert.deepEqual(await page.eval(selects), ['3', ...before.slice(1)], 'the other consequences keep their values');
		assert.equal(await page.eval(`document.querySelector('[data-refresh] tfoot [data-value="confidentiality"]').textContent.trim()`), '3');
		await page.until(`(${tree})['IT room']?.[0] === '3'`);
		assert.deepEqual((await page.eval(tree))['Back Office'], ['3', false]);

		await tab('assets', {instance_id: data.root});
		assert.deepEqual(await page.eval(selects), ['3', ...before.slice(1)], 'kept');
	});

	it('computes a risk in place, leaves the other risks and keeps it', async () => {
		await tab('risks');
		const row = `document.querySelector(${q(risk('threat_rate'))}).closest('tr')`;
		const others = `[...document.querySelectorAll('tr[data-row]')].filter((tr) => tr !== ${row})
			.map((tr) => tr.innerText + [...tr.querySelectorAll('select')].map((select) => select.value).join())`;
		const cells = `Object.fromEntries([...${row}.querySelectorAll('[data-value]')].map((cell) => [cell.dataset.value, cell.textContent.trim()]))`;
		const othersBefore = await page.eval(others);
		assert.ok(await page.eval(`${row}.querySelector('textarea').offsetHeight`) < 80, 'compact rows: the theme minimum height of textareas is overridden');
		const impact = Number(await page.eval(`${row}.cells[1].textContent.trim()`));
		assert.ok(impact >= 2, 'confidentiality impact inherited by the IT room');

		await choose(risk('threat_rate'), '3');
		await choose(risk('vulnerability_rate'), '2');
		const computed = await page.eval(cells);
		assert.equal(computed.risk_confidentiality, String(impact * 3 * 2), 'impact × threat × vulnerability');
		assert.ok(Number(computed.max_risk) >= impact * 6);
		assert.match(await page.eval(`${row}.querySelector('[data-level="current_level"]').className`), /rm-level-(low|medium|high)/);
		await choose(risk('kind_of_measure'), 'reduction');
		await choose(risk('reduction_amount'), '1');
		assert.equal((await page.eval(cells)).targeted_risk, String(Number(computed.max_risk) / 2), 'vulnerability 2 − reduction 1');
		assert.deepEqual(await page.eval(others), othersBefore, 'the other risks are unchanged');

		await tab('risks');
		assert.deepEqual([await value(risk('threat_rate')), await value(risk('vulnerability_rate')), await value(risk('reduction_amount'))], ['3', '2', '1']);
		assert.equal((await page.eval(cells)).risk_confidentiality, computed.risk_confidentiality);
	});

	it('puts back a refused value and shows why', async () => {
		await tab('risks');
		// A value off the scale, as a forged option would send it
		await page.eval(`document.querySelector(${q(risk('vulnerability_rate'))}).add(new Option('99', '99'))`);
		await choose(risk('vulnerability_rate'), '99');
		assert.equal(await value(risk('vulnerability_rate')), '2');
		assert.ok(await page.eval(`document.querySelector(${q(risk('vulnerability_rate'))}).classList.contains('rm-error-field')`));
		assert.ok(await page.eval(`document.querySelector('.rm-status').classList.contains('rm-bad')`));
		assert.notEqual((await page.eval(`document.querySelector('.rm-status').textContent`)).trim(), '');
		await choose(risk('vulnerability_rate'), '3');
		assert.ok(!(await page.eval(`document.querySelector(${q(risk('vulnerability_rate'))}).classList.contains('rm-error-field')`)), 'accepted again');
	});

	it('keeps the steps, texts and multiple choices of the method', async () => {
		await tab('method');
		const step = 'input[data-field="init_anr_context"]';
		const text = 'textarea[data-field="context_analysis"]';
		const choices = '[data-choices]';
		await click(step);
		await page.eval(`(() => {
			const area = document.querySelector(${q(text)});
			area.value = 'Scope: <HQ> & data centre';
			area.dispatchEvent(new Event('change', {bubbles: true}));
		})()`);
		await saved(text);
		await click(`${choices} label:first-of-type input`, choices);
		await click(`${choices} label:last-of-type input`, choices);
		await click(`${choices} label:first-of-type input`, choices);

		await tab('method');
		assert.equal(await page.eval(`document.querySelector(${q(step)}).checked`), true);
		assert.equal(await value(text), 'Scope: <HQ> & data centre');
		const ticked = `[...document.querySelectorAll(${q(`${choices} input`)})].map((box) => box.checked)`;
		const boxes = await page.eval(ticked);
		assert.ok(boxes.length >= 2);
		assert.deepEqual(boxes, boxes.map((_, index) => index === boxes.length - 1), 'only the last choice is kept');
	});

	it('creates a threat assessment on its first change, then updates it', async () => {
		await tab('threats');
		const first = 'tr[data-row] select[data-class="RiskThreatAssessment"][data-field="qualification"]';
		assert.equal(await page.eval(`document.querySelector(${q(first)}).dataset.id`), '0', 'no assessment yet');
		await choose(first, '2');
		const id = await page.eval(`document.querySelector(${q(first)}).dataset.id`);
		assert.match(id, /^[1-9]\d*$/);
		const trend = `select[data-class="RiskThreatAssessment"][data-id="${id}"][data-field="trend"]`;
		assert.equal(await page.eval(`document.querySelector(${q(first)}).closest('tr').querySelector('[data-field="trend"]').dataset.id`), id,
			'the other fields of the row follow');
		await choose(trend, 'increasing');

		await tab('threats');
		assert.deepEqual([await value(first), await value(trend)], ['2', 'increasing']);
	});

	it('computes an operational risk from its impacts without touching them', async () => {
		await tab('oprisks');
		const row = 'tbody tr[data-row]:first-of-type';
		const impacts = `[...document.querySelectorAll(${q(`${row} select[data-class="RiskOperationalRiskImpact"]`)})].map((select) => select.value)`;
		const before = await page.eval(impacts);
		assert.ok(before.length >= 2, 'impacts of the risk');
		await choose(`${row} select[data-field="net_prob"]`, '3');
		await choose(`${row} select[data-class="RiskOperationalRiskImpact"][data-field="net_value"]`, '4');
		assert.equal(await page.eval(`document.querySelector(${q(`${row} [data-value="net_risk"]`)}).textContent.trim()`), '12', 'likelihood × highest impact');
		const after = await page.eval(impacts);
		assert.equal(after.filter((current, index) => current !== before[index]).length, 1, 'only the impact set has changed');
	});

	it('shows the risk maps side by side without overlap', async () => {
		await tab('cartography');
		const maps = await page.eval(`[...document.querySelectorAll('.rm-map')].map((map) => {
			const box = map.getBoundingClientRect();
			return {left: box.left, right: box.right, top: box.top, bottom: box.bottom, fits: map.querySelector('table').getBoundingClientRect().right <= box.right + 1};
		})`);
		assert.equal(maps.length, 4);
		maps.forEach((map, index) => {
			assert.ok(map.fits, `map ${index}: its table is inside`);
			maps.slice(index + 1).forEach((other) => assert.ok(map.right <= other.left || other.right <= map.left || map.bottom <= other.top || other.bottom <= map.top,
				'maps do not overlap'));
		});
		const counted = await page.eval(`[...document.querySelector('.rm-map table').querySelectorAll('td')].reduce((sum, cell) => sum + (Number(cell.textContent) || 0), 0)`);
		assert.ok(counted >= 1, 'the risk assessed is on the current map');
	});

	it('creates a change from a recommendation of the plan', {skip: false}, async (t) => {
		if (!data.changes) {
			t.skip('Change Management bridge not installed');
			return;
		}
		await tab('plan');
		await send('input[name="action"][value="reco_change"]');
		assert.ok(await page.eval(`!!document.querySelector('.rm-alert-ok')`), await page.eval(`document.querySelector('.rm-tab').innerText.slice(0, 300)`));
		assert.ok(await page.eval(`!!document.querySelector('.rm-tab a[href*="class=Change"]')`), 'link to the change');
		assert.equal(await page.eval(`!!document.querySelector('input[name="action"][value="reco_change"]')`), false, 'one change per recommendation');
	});

	it('downloads the analysis export and a generated deliverable', async () => {
		await tab('snapshots');
		const exported = await browser.download(() => page.eval(`document.querySelector('input[name="password"]').form.requestSubmit()`));
		assert.match(exported.name, /\.json$/);
		const content = JSON.parse(readFileSync(exported.path, 'utf8'));
		assert.equal(content.format, 'itop-risk-management');

		await tab('deliverables');
		await send('select[name="doc_type"]');
		assert.ok(await page.eval(`!!document.querySelector('.rm-alert-ok')`));
		const document_ = await browser.download(() => page.eval(`document.querySelector('a[href*="download_document"]').click()`));
		assert.match(document_.name, /\.docx$/);
		assert.equal(readFileSync(document_.path).subarray(0, 2).toString(), 'PK', 'a Word (zip) file');
	});
});
