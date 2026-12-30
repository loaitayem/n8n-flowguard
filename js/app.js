// Page controller. All user-controlled text (workflow JSON, node names, file names, findings) reaches the DOM through
// textContent only; this file never builds markup from strings.
import { MAX_INPUT_CHARS, RULES, auditText, buildReport, reportToMarkdown, sanitizeWorkflow } from './flowguard-engine.js';
import { PRESETS, DEFAULT_PRESET, presetJson } from './presets.js';

const $ = (id) => document.getElementById(id);
const state = { filter: 'all', run: 0, report: null, sanitized: null, preset: null };

function el(tag, className, text) {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (text !== undefined) node.textContent = text;
	return node;
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function setPreset(id) {
	state.preset = id;
	for (const b of document.querySelectorAll('[data-preset]')) b.setAttribute('aria-pressed', String(b.dataset.preset === id));
	const preset = PRESETS.find((p) => p.id === id);
	$('preset-blurb').textContent = preset ? preset.blurb : '';
}

function verdictText(result) {
	const s = result.summary;
	if (result.verdict === 'PASS') return `PASS. No findings in ${plural(s.nodes, 'node', 'nodes')}. All ${s.rulesChecked} rules are clean.`;
	return `${result.verdict}: ${plural(s.errors, 'error', 'errors')} and ${plural(s.warnings, 'warning', 'warnings')} across ${plural(s.nodes, 'node', 'nodes')}; ${s.rulesPassed} of ${s.rulesChecked} rules are clean.`;
}

function renderFindings() {
	const rows = state.report ? state.report.findings.filter((f) => state.filter === 'all' || f.severity === state.filter) : [];
	$('findings-body').replaceChildren(...rows.map((f) => {
		const tr = el('tr');
		tr.dataset.severity = f.severity;
		tr.dataset.rule = f.rule;
		const issue = el('td', 'issue');
		issue.append(el('span', 'msg', f.message), el('span', 'fix', `Fix: ${f.fix}`));
		tr.append(el('td', `sev ${f.severity}`, f.severity), el('td', 'rule', f.rule), el('td', 'node', f.node === null ? '(workflow)' : f.node), issue);
		return tr;
	}));
	$('findings-empty').hidden = !state.report || rows.length > 0;
}

function renderRules() {
	const source = state.report ? state.report.rules : RULES.map((r) => ({ id: r.id, title: r.title, count: 0, status: 'pass' }));
	$('rule-list').replaceChildren(...source.map((r) => {
		const li = el('li');
		li.dataset.rule = r.id;
		li.dataset.status = state.report ? r.status : 'idle';
		li.append(el('strong', '', `${r.id} `), document.createTextNode(`${r.title}: `), el('span', 'state', !state.report ? 'not run' : r.status === 'pass' ? 'pass' : plural(r.count, 'finding', 'findings')));
		return li;
	}));
}

function renderComparison() {
	const c = state.report?.comparison;
	$('comparison-summary').textContent = '';
	$('compare').hidden = !c || !(c.fixed.length || c.open.length);
	if ($('compare').hidden) {
		$('fixed-list').replaceChildren();
		$('open-list').replaceChildren();
		return;
	}
	const clean = c.rules.filter(r => r.after === 0).length;
	const after = state.report.sanitizer;
	const totals = `In the sanitized copy, ${clean} of ${c.rules.length} rules are clean.`;
	const issues = [
		after.errorsAfter && plural(after.errorsAfter, 'error', 'errors'),
		after.warningsAfter && plural(after.warningsAfter, 'warning', 'warnings'),
	].filter(Boolean);
	const review = issues.length ? `Review ${issues.join(' and ')}.` : '';
	$('comparison-summary').textContent = [c.summary, totals, review].filter(Boolean).join(' ');
	// One remark for several steps stands once, with the steps before it.
	const items = (list, words) => {
		const groups = new Map();
		for (const f of list) {
			const key = JSON.stringify([f.rule, f.message, words(f)]);
			if (!groups.has(key)) groups.set(key, []);
			groups.get(key).push(f);
		}
		return [...groups.values()].map((same) => {
			const li = el('li');
			li.append(el('strong', '', same.map((f) => (f.node === null ? 'Whole workflow' : f.node)).join(' · ')), el('span', 'msg', same[0].message), el('span', 'fix', words(same[0])));
			return li;
		});
	};
	$('fixed-head').textContent = `Settled in the copy: ${c.fixed.length}`;
	$('open-head').textContent = `Needs your decision: ${c.open.length}`;
	$('fixed-list').replaceChildren(...(c.fixed.length ? items(c.fixed, (f) => `Done: ${f.change}`) : [el('li', 'none', 'Nothing could be settled without you.')]));
	$('open-list').replaceChildren(...(c.open.length ? items(c.open, (f) => `To do: ${f.fix}`) : [el('li', 'none', 'Nothing. The copy has no findings under these rules.')]));
}

function renderSanitizer() {
	const s = state.sanitized;
	$('btn-sanitized').disabled = !s;
	$('btn-report-md').disabled = !s;
	$('btn-report-json').disabled = !s;
	if (!s) {
		$('sanitize-summary').textContent = '';
		$('env-list').replaceChildren();
		return;
	}
	const settings = s.changes.filter(c => ['FG-004', 'FG-005', 'FG-014'].includes(c.rule)).length;
	const names = s.changes.filter(c => c.path === 'name');
	const messages = [];
	if (names.some(c => c.node === null)) messages.push('FlowGuard hid a value in the workflow name.');
	const steps = new Set(names.filter(c => c.node !== null).map(c => c.node)).size;
	if (steps) messages.push(`FlowGuard hid values in ${plural(steps, 'step name', 'step names')}.`);
	if (s.envVars.length) messages.push(`The copy needs ${plural(s.envVars.length, 'environment variable', 'environment variables')}.`);
	if (s.changes.some(c => c.path === '*')) messages.push('FlowGuard hid other copies of private values.');
	messages.push(settings ? `FlowGuard changed ${plural(settings, 'setting', 'settings')}.` : 'No settings changed.');
	$('sanitize-summary').textContent = messages.join(' ');
	$('env-list').replaceChildren(...s.envVars.map((name) => el('li', 'env', name)));
}

function renderAll() {
	const r = state.report;
	const s = r ? r.summary : { errors: 0, warnings: 0, nodes: 0, rulesPassed: 0 };
	$('count-errors').textContent = String(s.errors);
	$('count-warnings').textContent = String(s.warnings);
	$('count-nodes').textContent = String(s.nodes);
	$('count-rules').textContent = String(s.rulesPassed);
	$('verdict').textContent = r ? verdictText(r) : '';
	renderFindings();
	renderRules();
	renderSanitizer();
	renderComparison();
}

function runAudit() {
	let out;
	try {
		out = auditText($('workflow-input').value);
		if (out.ok) {
			state.sanitized = sanitizeWorkflow(out.workflow);
			state.report = buildReport(out.workflow, out.result, state.sanitized);
		}
	} catch {
		// Never leave an earlier workflow available for download or echo input from an exception.
		out = { ok: false, error: 'FlowGuard could not prepare the sanitized copy. Check the workflow before sharing it.' };
	}
	if (out.ok) {
		$('parse-error').hidden = true;
		$('parse-error').textContent = '';
	} else {
		state.report = null;
		state.sanitized = null;
		const empty = !$('workflow-input').value.trim();
		$('parse-error').hidden = empty;
		$('parse-error').textContent = empty ? '' : out.error;
	}
	renderAll();
	if (!out.ok) $('verdict').textContent = $('workflow-input').value.trim() ? 'Check the message above before exporting.' : 'Load a workflow to audit it.';
	document.body.dataset.audit = String(++state.run);
}

function download(filename, mime, text) {
	const url = URL.createObjectURL(new Blob([text], { type: mime }));
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	document.body.append(a);
	a.click();
	a.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
	$('export-status').textContent = `Downloaded ${filename} (${text.length} characters). Nothing was uploaded.`;
}

function loadFile(file) {
	if (!file) return;
	if (file.size > MAX_INPUT_CHARS) { $('file-status').textContent = 'This file is larger than 2 MB. Choose a smaller export.'; return; }
	const reader = new FileReader();
	reader.addEventListener('load', () => {
		$('workflow-input').value = String(reader.result);
		setPreset(null);
		$('file-status').textContent = `Loaded ${file.size} bytes in this tab. Nothing was uploaded.`;
		runAudit();
	});
	reader.addEventListener('error', () => { $('file-status').textContent = 'Could not read this file.'; });
	reader.readAsText(file);
}

function wire() {
	for (const b of document.querySelectorAll('[data-preset]')) {
		b.addEventListener('click', () => { $('workflow-input').value = presetJson(b.dataset.preset); setPreset(b.dataset.preset); $('file-status').textContent = ''; runAudit(); });
	}
	for (const b of document.querySelectorAll('[data-filter]')) {
		b.addEventListener('click', () => {
			state.filter = b.dataset.filter;
			for (const o of document.querySelectorAll('[data-filter]')) o.setAttribute('aria-pressed', String(o === b));
			renderFindings();
		});
	}
	$('workflow-input').addEventListener('input', () => { setPreset(null); runAudit(); });
	$('file-input').addEventListener('change', (e) => { loadFile(e.target.files[0]); e.target.value = ''; });
	const zone = $('dropzone');
	zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('over'); });
	zone.addEventListener('dragleave', () => zone.classList.remove('over'));
	zone.addEventListener('drop', (e) => { e.preventDefault(); zone.classList.remove('over'); loadFile(e.dataTransfer && e.dataTransfer.files[0]); });
	$('btn-sanitized').addEventListener('click', () => download('flowguard-sanitized-workflow.json', 'application/json', `${JSON.stringify(state.sanitized.workflow, null, 2)}\n`));
	$('btn-report-md').addEventListener('click', () => download('flowguard-report.md', 'text/markdown', reportToMarkdown(state.report)));
	$('btn-report-json').addEventListener('click', () => download('flowguard-report.json', 'application/json', `${JSON.stringify(state.report, null, 2)}\n`));
	$('btn-egress-test').addEventListener('click', async () => {
		const attempts = [fetch('https:/' + '/example.com/flowguard-probe', { mode: 'no-cors' }), fetch(location.href)];
		const settled = await Promise.allSettled(attempts);
		const blocked = settled.every((s) => s.status === 'rejected');
		$('egress-result').textContent = blocked ? "Blocked by the browser: this page cannot send data out (connect-src 'none')." : 'WARNING: a request was not blocked.';
	});
}

wire();
$('workflow-input').value = presetJson(DEFAULT_PRESET);
setPreset(DEFAULT_PRESET);
runAudit();
