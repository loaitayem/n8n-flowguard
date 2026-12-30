import { groupBy, MAX_INPUT_CHARS, RULES, auditText, buildReport, reportToMarkdown, sanitizeWorkflow } from './flowguard-engine.js';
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
		// The roles stay when a phone shows the rows as blocks (css/styles.css), so a screen reader still finds a table.
		tr.setAttribute('role', 'row');
		for (const td of tr.children) td.setAttribute('role', 'cell');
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
	const items = (list, words) => {
		const groups = groupBy(list, f => JSON.stringify([f.rule, f.message, words(f)]));
		return [...groups.values()].map((same) => {
			const li = el('li');
			li.append(el('strong', '', same.map((f) => (f.node === null ? 'Whole workflow' : f.node)).join(' · ')), el('span', 'msg', same[0].message), el('span', 'fix', words(same[0])));
			return li;
		});
	};
	$('fixed-head').textContent = `Settled in the copy: ${c.fixed.length}`;
	$('open-head').textContent = `Needs your decision: ${c.open.length}`;
	$('fixed-list').replaceChildren(...(c.fixed.length ? items(c.fixed, (f) => `Done: ${f.change}`) : [el('li', 'none', 'No findings settled.')]));
	$('open-list').replaceChildren(...(c.open.length ? items(c.open, (f) => `To do: ${f.fix}`) : [el('li', 'none', 'No findings remain under these rules.')]));
}

function renderSanitizer() {
	const s = state.report?.sanitizer;
	for (const id of ['btn-sanitized','btn-report-md','btn-report-json']) $(id).disabled = !s;
	$('env-heading').hidden = !s?.envVars.length;
	if (!s) {
		$('sanitize-summary').textContent = '';
		$('env-list').replaceChildren();
		return;
	}
	const count = rule => s.changes.filter(c => c.rule === rule).length;
	const settings = [count('FG-004') && `set a timeout in ${plural(count('FG-004'), 'step', 'steps')}`, count('FG-005') && `enabled retries in ${plural(count('FG-005'), 'step', 'steps')}`, count('FG-014') && 'set a time limit for the whole run'].filter(Boolean);
	const names = s.changes.filter(c => c.path === 'name' && !c.env);
	const messages = [];
	if (names.some(c => c.node === null)) messages.push('FlowGuard hid a value in the workflow name.');
	const steps = names.filter(c => c.node !== null).length;
	if (steps) messages.push(`FlowGuard hid values in ${plural(steps, 'step name', 'step names')}.`);
	messages.push(settings.length ? `FlowGuard ${settings.length > 1 ? `${settings.slice(0, -1).join(', ')} and ${settings[settings.length - 1]}` : settings[0]}.` : 'No settings changed.');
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
		out = { ok: false, error: 'Check the workflow. FlowGuard could not prepare a copy.' };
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
