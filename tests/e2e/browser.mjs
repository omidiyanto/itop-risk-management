/**
 * Headless Chromium driven through the DevTools protocol, for the browser tests. No dependency: Node 22 or later has
 * WebSocket built in. The browser gets a throwaway profile and download folder, removed by close().
 *
 * @license http://opensource.org/licenses/AGPL-3.0
 */
import {execFileSync, spawn} from 'node:child_process';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

export function findChrome() {
	if (process.env.CHROME_BIN) {
		return process.env.CHROME_BIN;
	}
	for (const name of ['chromium', 'chromium-browser', 'google-chrome-stable', 'google-chrome']) {
		try {
			return execFileSync('which', [name], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']}).trim();
		} catch {
			// not this one
		}
	}
	return null;
}

/** One WebSocket to the browser; pages are sessions on it. */
class Connection {
	constructor(socket) {
		this.socket = socket;
		this.lastId = 0;
		this.pending = new Map();
		this.listeners = new Set();
		socket.addEventListener('message', (event) => {
			const message = JSON.parse(event.data);
			if (message.id === undefined) {
				this.listeners.forEach((listener) => listener(message));
				return;
			}
			const call = this.pending.get(message.id);
			this.pending.delete(message.id);
			if (message.error) {
				call.reject(new Error(`${call.method}: ${message.error.message}`));
			} else {
				call.resolve(message.result);
			}
		});
	}

	send(method, params = {}, sessionId = undefined) {
		const id = ++this.lastId;
		this.socket.send(JSON.stringify({id, method, params, sessionId}));
		return new Promise((resolve, reject) => this.pending.set(id, {resolve, reject, method}));
	}

	/** The next event named so, of the session, for which accept() is true. */
	next(method, sessionId, accept = () => true, timeout = 60000) {
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => {
				this.listeners.delete(listener);
				reject(new Error(`No ${method} within ${timeout} ms`));
			}, timeout);
			const listener = (message) => {
				if (message.method === method && message.sessionId === sessionId && accept(message.params)) {
					clearTimeout(timer);
					this.listeners.delete(listener);
					resolve(message.params);
				}
			};
			this.listeners.add(listener);
		});
	}
}

class Page {
	constructor(connection, sessionId) {
		this.connection = connection;
		this.sessionId = sessionId;
		/** Errors of the pages shown: uncaught exceptions, console errors, failed loads. */
		this.errors = [];
		connection.listeners.add(({method, params, sessionId: from}) => {
			if (from !== sessionId) {
				return;
			}
			if (method === 'Runtime.exceptionThrown') {
				this.errors.push(params.exceptionDetails.exception?.description ?? params.exceptionDetails.text);
			} else if (method === 'Runtime.consoleAPICalled' && params.type === 'error') {
				this.errors.push(params.args.map((arg) => arg.value ?? arg.description).join(' '));
			} else if (method === 'Log.entryAdded' && params.entry.level === 'error') {
				this.errors.push(`${params.entry.text} ${params.entry.url ?? ''}`.trim());
			}
		});
	}

	send(method, params = {}) {
		return this.connection.send(method, params, this.sessionId);
	}

	async goto(url) {
		await this.loading(() => this.send('Page.navigate', {url}));
	}

	/** Runs what loads another page (a link followed, a form sent) and waits for that page. */
	async loading(action) {
		const loaded = this.connection.next('Page.loadEventFired', this.sessionId);
		await action();
		await loaded;
	}

	/** The value of a JavaScript expression in the page (promises awaited). */
	async eval(expression) {
		const {result, exceptionDetails} = await this.send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true});
		if (exceptionDetails) {
			throw new Error(`${exceptionDetails.exception?.description ?? exceptionDetails.text}\nin: ${expression}`);
		}
		return result.value;
	}

	/** Waits until the expression is true in the page, then gives its value. */
	async until(expression, timeout = 15000) {
		const end = Date.now() + timeout;
		for (;;) {
			const value = await this.eval(expression);
			if (value) {
				return value;
			}
			if (Date.now() > end) {
				throw new Error(`Still false after ${timeout} ms: ${expression}`);
			}
			await new Promise((resolve) => setTimeout(resolve, 100));
		}
	}

	async screenshot({clip, format = 'png'} = {}) {
		const {data} = await this.send('Page.captureScreenshot', {format, clip: clip && {...clip, scale: 1}, captureBeyondViewport: !!clip});
		return Buffer.from(data, 'base64');
	}
}

export async function launch({width = 1440, height = 900} = {}) {
	const chrome = findChrome();
	if (!chrome) {
		throw new Error('Chromium or Chrome not found: set CHROME_BIN');
	}
	const profile = mkdtempSync(join(tmpdir(), 'riskmgmt-e2e-'));
	const process_ = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
		'--no-default-browser-check', '--disable-extensions', '--disable-gpu', `--window-size=${width},${height}`, 'about:blank'],
	{stdio: ['ignore', 'ignore', 'pipe']});
	const endpoint = await new Promise((resolve, reject) => {
		let output = '';
		const timer = setTimeout(() => reject(new Error(`Chromium did not start: ${output}`)), 30000);
		process_.stderr.on('data', (chunk) => {
			output += chunk;
			const match = /DevTools listening on (ws:\/\/\S+)/.exec(output);
			if (match) {
				clearTimeout(timer);
				resolve(match[1]);
			}
		});
		process_.on('exit', (code) => reject(new Error(`Chromium stopped (${code}): ${output}`)));
	});
	const socket = new WebSocket(endpoint);
	await new Promise((resolve, reject) => {
		socket.addEventListener('open', resolve, {once: true});
		socket.addEventListener('error', reject, {once: true});
	});
	const connection = new Connection(socket);
	const downloads = join(profile, 'downloads');
	await connection.send('Browser.setDownloadBehavior', {behavior: 'allowAndName', downloadPath: downloads, eventsEnabled: true});
	const {targetId} = await connection.send('Target.createTarget', {url: 'about:blank'});
	const {sessionId} = await connection.send('Target.attachToTarget', {targetId, flatten: true});
	const page = new Page(connection, sessionId);
	await Promise.all(['Page.enable', 'Runtime.enable', 'Log.enable'].map((method) => page.send(method)));
	await page.send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile: false});

	return {
		page,
		/** Runs what starts a download and gives the path of the file once it is complete. */
		async download(action) {
			const started = connection.next('Browser.downloadWillBegin', undefined);
			await action();
			const {guid, suggestedFilename} = await started;
			await connection.next('Browser.downloadProgress', undefined, (event) => event.guid === guid && event.state === 'completed');
			return {path: join(downloads, guid), name: suggestedFilename};
		},
		async close() {
			socket.close();
			process_.kill();
			await new Promise((resolve) => process_.once('exit', resolve).once('error', resolve));
			rmSync(profile, {recursive: true, force: true});
		},
	};
}
