
export const VERSION = '1.1.2';
export const MAX_INPUT_CHARS = 2000000;
export const RULES = Object.freeze([
	{ id: 'FG-001', title: 'Hardcoded secrets, tokens and keys', severity: 'error' },
	{ id: 'FG-002', title: 'Webhook, form or public chat without authentication', severity: 'error' },
	{ id: 'FG-003', title: 'No error workflow configured', severity: 'error' },
	{ id: 'FG-004', title: 'HTTP Request without an explicit timeout', severity: 'warning' },
	{ id: 'FG-005', title: 'HTTP or external write node without retries', severity: 'warning' },
	{ id: 'FG-006', title: 'Errors swallowed without an error branch', severity: 'warning' },
	{ id: 'FG-007', title: 'Plaintext http:// to an external host', severity: 'error' },
	{ id: 'FG-008', title: 'Unsafe or unbounded Code / Function node', severity: 'error' },
	{ id: 'FG-009', title: 'Broken graph: dangling, orphan or unreachable nodes', severity: 'error' },
	{ id: 'FG-010', title: 'Loop without an exit guard', severity: 'error' },
	{ id: 'FG-011', title: 'Duplicate names or missing typeVersion (breaks import)', severity: 'error' },
	{ id: 'FG-012', title: 'Deprecated or community node', severity: 'warning' },
	{ id: 'FG-013', title: 'Possible repeat without idempotency or deduplication', severity: 'warning' },
	{ id: 'FG-014', title: 'Unbounded batch or missing executionTimeout', severity: 'warning' },
]);
const SEVERITY_ORDER = { error: 0, warning: 1, info: 2 };
const T = (name) => `n8n-nodes-base.${name}`;
const CHAT_TRIGGER = '@n8n/n8n-nodes-langchain.chatTrigger';
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export function parseWorkflowText(text) {
	if (typeof text !== 'string' || !text.trim()) return { ok: false, error: 'Paste an exported n8n workflow (JSON) to audit it.' };
	if (text.length > MAX_INPUT_CHARS) return { ok: false, error: `Input is larger than ${MAX_INPUT_CHARS} characters; audit one workflow at a time.` };
	let data;
	try {
		data = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
	} catch {
		return { ok: false, error: 'This is not valid JSON. Check the file and paste the workflow again.' };
	}
	if (Array.isArray(data)) {
		if (data.length !== 1) return { ok: false, error: `The file holds ${data.length} workflows; paste one workflow at a time.` };
		data = data[0];
	}
	if (!isObj(data)) return { ok: false, error: 'The JSON is not an n8n workflow object.' };
	return { ok: true, workflow: data };
}
function nodesOf(wf) {
	return Array.isArray(wf && wf.nodes) ? wf.nodes.filter(isObj) : [];
}
const typeOf = (n) => (typeof n.type === 'string' ? n.type : '');
const nameOf = (n) => (typeof n.name === 'string' ? n.name : '');
const isActive = (n) => n.disabled !== true;
const params = (n) => (isObj(n.parameters) ? n.parameters : {});
// Sanitizing preserves node order. Names and even IDs can repeat or change.
const nodeLabel = (n, index) => ({ index, name: nameOf(n) || `(unnamed node #${index + 1})` });
const locations = new WeakMap();
function located(row, index, occurrence, render) {
	locations.set(row, { index, occurrence, render });
	return row;
}
const CODE_TYPES = new Set([T('code'), T('function'), T('functionItem')]);
const CODE_KEYS = new Set(['jsCode', 'functionCode', 'pythonCode']);
const TRIGGER_TYPES = new Set([T('webhook'), T('cron'), T('start'), T('interval'), T('formTrigger'), T('emailReadImap')]);
const isTriggerType = (type) => TRIGGER_TYPES.has(type) || /Trigger$/.test(type);
const NON_EXTERNAL_TRIGGERS = new Set([T('manualTrigger'), T('scheduleTrigger'), T('errorTrigger'), T('executeWorkflowTrigger'), T('cron'), T('interval'), T('start')]);
const EXTERNAL_WRITE_BASES = ['stripe', 'hubspot', 'salesforce', 'pipedrive', 'zohoCrm', 'postgres', 'mySql', 'microsoftSql', 'mongoDb', 'airtable', 'notion', 'googleSheets', 'supabase', 'shopify', 'wooCommerce', 'quickBooks', 'xero', 'redis', 'awsS3', 's3', 'googleDrive', 'dropbox', 'ftp', 'sftp', 'zendesk', 'freshdesk', 'jira', 'github', 'gitlab', 'asana', 'trello', 'clickUp', 'linear', 'copper', 'activeCampaign', 'mailchimp'];
const NOTIFY_BASES = ['slack', 'emailSend', 'gmail', 'telegram', 'discord', 'twilio', 'sendGrid', 'mattermost', 'microsoftTeams', 'whatsApp', 'mailgun', 'postmark'];
const WRITE_TYPES = new Set(EXTERNAL_WRITE_BASES.map(T));
const NOTIFY_TYPES = new Set(NOTIFY_BASES.map(T));
function httpMethod(node) {
	const p = params(node), m = typeof node.typeVersion === 'number' && node.typeVersion < 3 ? p.requestMethod ?? p.method : p.method; // the older steps call it requestMethod
	return typeof m === 'string' && m ? m.replace(/^=/, '').trim().toUpperCase() : 'GET';
}
const isHttp = (n) => typeOf(n) === T('httpRequest');
const READ_OPERATION = /^(?:get|getAll|getMany|getBy|search|list|select|read|find|lookup)/i;
const CHANGES = /^findOneAnd(?:Update|Replace|Delete)$/; // MongoDB
function isWriteNode(n) {
	if (WRITE_TYPES.has(typeOf(n))) return !(typeof params(n).operation === 'string' && READ_OPERATION.test(params(n).operation) && !CHANGES.test(params(n).operation));
	if (isHttp(n)) return !['GET', 'HEAD', 'OPTIONS'].includes(httpMethod(n));
	return false;
}
// n8n leaves out settings that keep their default. For most of these steps the default sends a message;
// Microsoft Teams and Discord 2 with a bot begin with a channel, SendGrid with a list.
const MESSAGE_RESOURCE = /^(?:message|channelMessage|chatMessage|e?mail|sms|call)$/i;
function sendsMessage(n) {
	if (!NOTIFY_TYPES.has(typeOf(n))) return false;
	const { operation, resource, authentication } = params(n), type = typeOf(n);
	if (/^sendChatAction$|Draft$/.test(String(operation))) return false;
	if (operation) return /^(?:send|reply|post|make|schedule)/i.test(String(operation)) || (/^create$/i.test(String(operation)) && /message$/i.test(String(resource)));
	if (resource) return MESSAGE_RESOURCE.test(String(resource));
	if (type === T('microsoftTeams') || type === T('sendGrid')) return false;
	return !(type === T('discord') && Number(n.typeVersion) >= 2 && authentication !== 'webhook');
}
const MESSAGE_RETRY_FIX = 'Do not simply turn on Retry On Fail here: when the service answers late, the same message can go out twice. Let an error workflow report the failure, so that somebody can send it again.';
function needsRetry(n) {
	return isHttp(n) || WRITE_TYPES.has(typeOf(n)) || NOTIFY_TYPES.has(typeOf(n));
}
function finding(rule, severity, node, path, message, fix, occurrence) {
	const label = isObj(node) ? node.name : node;
	const render = typeof message === 'function' ? message : null;
	return located({ rule, severity, node: label ?? null, path: path || '', message: render ? render(String) : message, fix: fix || '' }, node?.index, occurrence, render);
}
function pathString(segments) {
	let out = '';
	for (const s of segments) out += typeof s === 'number' ? `[${s}]` : out ? `.${s}` : String(s);
	return out;
}
function buildGraph(wf) {
	const nodes = nodesOf(wf);
	const byName = new Map();
	for (const n of nodes) if (nameOf(n) && !byName.has(nameOf(n))) byName.set(nameOf(n), n);
	const edges = [];
	const problems = [];
	const conns = isObj(wf.connections) ? wf.connections : {};
	for (const [src, byType] of Object.entries(conns)) {
		if (!byName.has(src)) problems.push({ kind: 'source', src });
		if (!isObj(byType)) { problems.push({ kind: 'shape', src }); continue; }
		for (const [ctype, outs] of Object.entries(byType)) {
			if (!Array.isArray(outs)) { problems.push({ kind: 'shape', src, ctype }); continue; }
			outs.forEach((list, out) => {
				if (list === null || list === undefined) return;
				if (!Array.isArray(list)) { problems.push({ kind: 'shape', src, ctype }); return; }
				for (const c of list) {
					if (!isObj(c) || typeof c.node !== 'string') { problems.push({ kind: 'shape', src, ctype }); continue; }
					edges.push({ from: src, to: c.node, type: ctype, out });
					if (!byName.has(c.node)) problems.push({ kind: 'target', src, target: c.node });
				}
			});
		}
	}
	const mainOut = new Map();
	const incoming = new Set();
	const outgoing = new Set();
	const attached = new Set();
	const aux = new Map();
	for (const e of edges) {
		if (!byName.has(e.from) || !byName.has(e.to)) continue;
		outgoing.add(e.from);
		incoming.add(e.to);
		if (e.type !== 'main') {
			attached.add(e.from);
			if (!aux.has(e.from)) aux.set(e.from, []);
			aux.get(e.from).push(e.to);
			continue;
		}
		if (!mainOut.has(e.from)) mainOut.set(e.from, new Map());
		const slots = mainOut.get(e.from);
		if (!slots.has(e.out)) slots.set(e.out, new Set());
		slots.get(e.out).add(e.to);
	}
	return { nodes, byName, edges, problems, mainOut, incoming, outgoing, attached, aux };
}
function successors(graph, name) {
	const slots = graph.mainOut.get(name);
	if (!slots) return [];
	const all = new Set();
	for (const set of slots.values()) for (const t of set) all.add(t);
	return [...all];
}
function ancestorsOf(graph, name) {
	const preds = new Map();
	for (const [from, slots] of graph.mainOut) for (const set of slots.values()) for (const to of set) {
		if (!preds.has(to)) preds.set(to, []);
		preds.get(to).push(from);
	}
	const seen = new Set();
	const stack = [name];
	while (stack.length) {
		for (const p of preds.get(stack.pop()) || []) if (!seen.has(p)) { seen.add(p); stack.push(p); }
	}
	return seen;
}
function stronglyConnected(names, succ) {
	let index = 0;
	const idx = new Map();
	const low = new Map();
	const onStack = new Set();
	const stack = [];
	const out = [];
	for (const root of names) {
		if (idx.has(root)) continue;
		idx.set(root, index); low.set(root, index); index += 1; stack.push(root); onStack.add(root);
		const work = [[root, 0]];
		while (work.length) {
			const frame = work[work.length - 1];
			const v = frame[0];
			const kids = succ.get(v) || [];
			if (frame[1] < kids.length) {
				const w = kids[frame[1]]; frame[1] += 1;
				if (!idx.has(w)) { idx.set(w, index); low.set(w, index); index += 1; stack.push(w); onStack.add(w); work.push([w, 0]); }
				else if (onStack.has(w)) low.set(v, Math.min(low.get(v), idx.get(w)));
			} else {
				if (low.get(v) === idx.get(v)) {
					const comp = [];
					let w;
					do { w = stack.pop(); onStack.delete(w); comp.push(w); } while (w !== v);
					out.push(comp);
				}
				work.pop();
				if (work.length) { const u = work[work.length - 1][0]; low.set(u, Math.min(low.get(u), low.get(v))); }
			}
		}
	}
	return out;
}
const SECRET_PATTERNS = [
  ['bearer token', /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/gd],
  ['basic auth header', /\bBasic\s+([A-Za-z0-9+/=]{16,})/gd],
  ['payment provider secret key', /\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|polar_(?:oat|it|whs)_[A-Za-z0-9_-]{20,})/gd],
  ['source host token', /\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|dckr_pat_[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{40,})/gd],
  ['chat service token', /\b(xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[0-9A-Za-z-]{20,})/gd],
  ['chat webhook URL', /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{16,})/gd],
  ['chat webhook URL', /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,})/gd],
  ['cloud access key id', /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/gd],
  ['cloud API key', /\b(AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b/gd],
  ['cloud connection string key', /endpoint=https:\/\/[^;\s'"]+\.communication\.azure\.com\/?;accesskey=([A-Za-z0-9+/=]{24,})/gid],
  ['signed token (JWT)', /\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/gd],
  ['API key (sk- style)', /\b(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,})/gd],
  ['private key block', /(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)/gd],
  ['password inside a URL', /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s/:@"'{}]+:([^\s/@"'{}]{3,})@/gd],
  ['secret in a URL query', /[?&](?:x-[\w-]+-token|\w*api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|signature|key)=([^&\s"'{}#]{6,})/gid],
];
const PRIVATE_PATTERNS = SECRET_PATTERNS.map(([kind, re]) => [kind, new RegExp(re.source, 'gid')]);
const SECRET_KEY = /(secret|passw(?:or)?d|pwd|token|api[-_ ]?key|apikey|authorization|bearer|private[-_ ]?key|client[-_ ]?secret|access[-_ ]?key|signing[-_ ]?key)/i;
const NOT_A_SECRET_KEY = /(url|uri|type|name|field|path|label|mode|source|expiry|expires|ttl|location|header|param|parameter|enabled|required|use|send|tokens)s?$/i;
const SECRET_PAIR_NAME = /^(?:proxy-)?authorization$|^x-(?:api|auth|access|webhook)[-_a-z]*(?:key|token|secret|signature)$|^(?:api[-_]?key|apikey|access[-_]?token|auth[-_]?token|token)$|^(?:.+[-_])?(?:secret|password|passwd)$/i;
const CODE_CREDENTIAL = /["']?([A-Za-z_]*(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key))["']?\s*[:=]\s*(["'`])([^"'`\n$]{8,})\2/gid;
const SKIP_KEYS = new Set(['id', 'type', 'typeVersion', 'position', 'webhookId', ...UNSAFE_KEYS]);
const PURE_REF = /^\$(?:json|node|input|binary|workflow|execution|prevNode|env|vars|item|itemIndex|runIndex|parameter|now|today)(?:[.[]\S*)?$|^\$\(\s*['"][^'"]+['"]\s*\)(?:[.[]\S*)?$/;
const isExprValue = (v) => typeof v === 'string' && /^=\s*\{\{\s*[^\s}][\s\S]*\}\}\s*$/.test(v);
function literalValueSpan(str) {
	if (PURE_REF.test(str.trim())) return null;
	if (str.startsWith('=')) {
		const m = /^=\s*(?:\{\{\s*)?(["'`])([^"'`\n]{6,})\1\s*(?:\}\})?$/.exec(str);
		if (!m && /^=[\w.:-]{20,}$/.test(str)) return { start: 1, end: str.length, kind: 'literal secret', whole: false };
		return m ? { start: 0, end: str.length, kind: 'literal secret', whole: true } : null;
	}
	if (str.includes('{{')) return null;
	const pm = /^(Bearer|Basic|Token)\s+(\S+)$/i.exec(str);
	if (pm && PURE_REF.test(pm[2])) return null;
	if (pm) return { start: str.length - pm[2].length, end: str.length, kind: 'literal secret', whole: false };
	return { start: 0, end: str.length, kind: 'literal secret', whole: true };
}
function spansForString(str, ctx, auditOnly = false) {
	const spans = [];
	for (const [kind, re] of (auditOnly ? PRIVATE_PATTERNS : SECRET_PATTERNS)) {
		re.lastIndex = 0;
		for (const m of str.matchAll(re)) {
			const [start, end] = m.indices[1];
			spans.push({ rule: 'FG-001', kind, start, end });
		}
	}
	if (ctx.inCode) {
		CODE_CREDENTIAL.lastIndex = 0;
		for (const m of str.matchAll(CODE_CREDENTIAL)) {
			const [start, end] = m.indices[3];
			spans.push({ rule: 'FG-008', kind: 'hardcoded credential assignment', start, end, hint: m[1] });
		}
	} else if (!spans.length && str.length >= 6) {
		const keyHit = ctx.key && SECRET_KEY.test(ctx.key) && !NOT_A_SECRET_KEY.test(ctx.key);
		const pairHit = ctx.pairName && SECRET_PAIR_NAME.test(ctx.pairName);
		const nameHit = /^(?!idempotency|session).*(?:key|token)$/i.test(ctx.pairName || (ctx.key !== 'key' && ctx.key) || '') && /^=?(?=.*\d)(?=.*[a-z])[\w.:-]{20,}$/i.test(str);
		if (keyHit || pairHit || nameHit) {
			const lit = literalValueSpan(str);
			if (lit) spans.push({ rule: 'FG-001', kind: lit.kind, start: lit.start, end: lit.end, whole: lit.whole });
		}
	}
	spans.sort((a, b) => a.start - b.start || b.end - a.end);
	const kept = [];
	let edge = -1;
	for (const s of spans) { if (s.start >= edge) { kept.push(s); edge = s.end; } }
	return kept.filter((s) => { const v = str.slice(s.start, s.end); return !isPlaceholder(s.kind === 'basic auth header' ? unBasic(v) : v); });
}
const unBasic = (t) => { try { const d = atob(t); return /^[\x20-\x7e]+$/.test(d) ? d : t; } catch { return t; } };
function isPlaceholder(v) {
	const t = v.replace(/^=?\s*(?:bearer|basic|token|apikey)\b\s*/i, '');
	if (/\d/.test(t)) return false;
	return /^\W*$|^(?:undefined|null)$|^<[^<>]+>$|^\[[^[\]]+\]$|^\{[^{}]+\}$|[xX*]{6}|^\$?[A-Z]+(?:_[A-Z]+)*_(?:KEY|TOKEN|SECRET|PASSWORD)$|^(?:YOUR)?(?:API|ACCESS|AUTH)?(?:KEY|TOKEN|SECRET)?HERE$|^YOUR(?:API|ACCESS|AUTH)?(?:KEY|TOKEN|SECRET)?$/.test(t)
		|| (/(?:^|[^a-z])(?:your?|here|enter|insert|replace|put)(?![a-z])/i.test(t) && /key|token|secret|pass|api|credential|client/i.test(t));
}
const tryJson = (t) => { try { return JSON.parse(t); } catch { return null; } };
function walkLeaves(owner, key, path, ctx, visit, depth) {
	if (depth > 80) return;
	const value = owner[key];
	if (typeof value === 'string') {
		const parsed = !ctx.inCode && !ctx.jsonHost && value.length < 200000 && /^\s*[{[]/.test(value) ? tryJson(value) : null;
		if (isObj(parsed) || Array.isArray(parsed)) {
			const host = { owner, key, parsed, pretty: value.includes('\n') };
			for (const k of Object.keys(parsed)) if (!UNSAFE_KEYS.has(k)) walkLeaves(parsed, k, path.concat(Array.isArray(parsed) ? Number(k) : k), { ...ctx, jsonHost: host, key: Array.isArray(parsed) ? ctx.key : k, pairName: null, hint: Array.isArray(parsed) ? ctx.hint : k }, visit, depth + 1);
			return;
		}
		visit(owner, key, path, ctx);
		return;
	}
	if (value === null || typeof value !== 'object') return;
	const pairName = isObj(value) && typeof value.name === 'string' && typeof value.value === 'string' ? value.name : null;
	for (const k of Object.keys(value)) {
		if (UNSAFE_KEYS.has(k)) continue;
		const child = { ...ctx, key: Array.isArray(value) ? ctx.key : k, pairName: k === 'value' ? pairName : null, hint: Array.isArray(value) ? ctx.hint : k === 'value' && pairName ? pairName : k };
		walkLeaves(value, k, path.concat(Array.isArray(value) ? Number(k) : k), child, visit, depth + 1);
	}
}
const TOP_SKIP = new Set(['nodes', 'connections', 'pinData', 'staticData', 'id', 'versionId', 'active', 'createdAt', 'updatedAt', 'tags']);
export function collectSecretHits(wf, auditOnly = false) {
	const hits = [];
	const visit = (owner, key, path, ctx) => {
		const str = owner[key];
		const spans = spansForString(str, { key: ctx.key, pairName: ctx.pairName, inCode: ctx.inCode }, auditOnly);
		if (spans.length) hits.push({ index: ctx.node?.index, node: ctx.node?.name ?? null, path: pathString(path), owner, key, str, spans, inCode: ctx.inCode, hint: ctx.hint || ctx.key || '', python: ctx.python, jsonHost: ctx.jsonHost });
	};
	nodesOf(wf).forEach((n, i) => {
		const label = nodeLabel(n, i);
		for (const k of Object.keys(n)) {
			if (SKIP_KEYS.has(k)) continue;
			if (k === 'parameters' && isObj(n.parameters)) {
				for (const pk of Object.keys(n.parameters)) {
					if (UNSAFE_KEYS.has(pk)) continue;
					const inCode = CODE_TYPES.has(typeOf(n)) && CODE_KEYS.has(pk);
					walkLeaves(n.parameters, pk, ['parameters', pk], { node: label, key: pk, inCode, python: pk === 'pythonCode', hint: pk }, visit, 0);
				}
			} else {
				walkLeaves(n, k, [k], { node: label, key: k, inCode: false, hint: k }, visit, 0);
			}
		}
	});
	for (const top of ['pinData', 'staticData']) {
		if (wf[top] && typeof wf[top] === 'object') {
			for (const k of Object.keys(wf[top])) {
				if (!UNSAFE_KEYS.has(k)) walkLeaves(wf[top], k, [top, k], { node: null, key: k, inCode: false, hint: k }, visit, 0);
			}
		}
	}
	for (const k of Object.keys(wf)) {
		if (UNSAFE_KEYS.has(k) || TOP_SKIP.has(k)) continue;
		walkLeaves(wf, k, [k], { node: null, key: k, inCode: false, hint: k }, visit, 0);
	}
	return hits;
}
function ruleSecrets(wf, out) {
	for (const hit of collectSecretHits(wf, true)) {
		const step = hit.index === undefined ? null : { index: hit.index, name: hit.node };
		for (const [occurrence, span] of hit.spans.entries()) {
			const len = span.end - span.start;
			if (span.rule === 'FG-001') {
				out.push(finding('FG-001', 'error', step, hit.path, `Hardcoded ${span.kind} (${len} characters).`, 'Move it to an n8n credential or an environment variable and reference it as {{ $env.NAME }}; rotate the leaked value.', occurrence));
			} else {
				out.push(finding('FG-008', 'error', step, hit.path, `Code contains a hardcoded credential assignment (${len} characters).`, 'Read it from {{ $env.NAME }} or an n8n credential instead of writing it in code; rotate the leaked value.', occurrence));
			}
		}
	}
}
function ruleWebhookAuth(wf, out) {
	nodesOf(wf).forEach((n, i) => {
		const type = typeOf(n), form = type === T('formTrigger'), chat = type === CHAT_TRIGGER && params(n).public === true;
		if (!(type === T('webhook') || form || chat) || !isActive(n)) return;
		const raw = params(n).authentication;
		const auth = typeof raw === 'string' ? raw.trim().toLowerCase() : raw;
		if (auth && auth !== 'none') return;
		if (form) {
			// n8n: a form's Authentication is "none" unless somebody sets it. Many forms are meant for the public, so this asks instead of calling it an error.
			const fields = isObj(params(n).formFields) && Array.isArray(params(n).formFields.values) ? params(n).formFields.values : [];
			const files = fields.some((f) => isObj(f) && f.fieldType === 'file');
			out.push(finding('FG-002', 'warning', nodeLabel(n, i), 'parameters.authentication', `Anyone with the link can use this form${files ? ', upload files' : ''} and start runs of this workflow (no authentication).`, 'If it is not meant for the public, set Authentication on the form. If it is, tell the client in writing that it is open to everyone.'));
		} else if (chat) {
			out.push(finding('FG-002', 'warning', nodeLabel(n, i), 'parameters.authentication', 'This chat is public: anyone with the link can write to it, start runs and perhaps use up AI credit (no authentication).', 'If it is not meant for the public, set Authentication on the chat or switch off its public address. If it is, tell the client in writing that it is open to everyone.'));
		} else {
			out.push(finding('FG-002', 'error', nodeLabel(n, i), 'parameters.authentication', 'This webhook accepts requests from anyone who finds its URL (authentication is "none").', 'Set Authentication to Header Auth (or Basic/JWT) and send the shared secret from the caller.'));
		}
	});
}
function ruleErrorWorkflow(wf, out) {
	const hasErrorTrigger = nodesOf(wf).some((n) => typeOf(n) === T('errorTrigger') && isActive(n));
	if (hasErrorTrigger) return;
	const target = isObj(wf.settings) ? wf.settings.errorWorkflow : undefined;
	if (typeof target !== 'string' || !target.trim()) {
		out.push(finding('FG-003', 'error', null, 'settings.errorWorkflow', 'No error workflow is set, so a failed production run can stay silent.', 'Create a workflow that starts with an Error Trigger and choose it under Settings > Error workflow.'));
	}
}
const hasTimeout = (v) => (typeof v === 'number' || typeof v === 'string') && (Number(v) > 0 || isExprValue(v));
function ruleHttpTimeout(wf, out) {
	nodesOf(wf).forEach((n, i) => {
		if (!isHttp(n) || !isActive(n)) return;
		const opts = isObj(params(n).options) ? params(n).options : {};
		if (!hasTimeout(opts.timeout)) {
			out.push(finding('FG-004', 'warning', nodeLabel(n, i), 'parameters.options.timeout', 'No explicit timeout: a hung server can hold this execution open.', 'Add Options > Timeout (for example 30000 ms).'));
		}
	});
}
function ruleRetries(wf, out) {
	nodesOf(wf).forEach((n, i) => {
		if (!needsRetry(n) || !isActive(n)) return;
		const tries = n.maxTries === undefined ? 3 : Number(n.maxTries);
		if (n.retryOnFail !== true || tries < 2) {
			out.push(sendsMessage(n)
				? finding('FG-005', 'warning', nodeLabel(n, i), 'retryOnFail', 'No retry on failure: if the service does not answer, this message may be lost.', MESSAGE_RETRY_FIX)
				: finding('FG-005', 'warning', nodeLabel(n, i), 'retryOnFail', 'No retry on failure: one network blip loses this call.', 'Enable Settings > Retry On Fail (3 tries, 2000 ms wait). For POST/PATCH also send an idempotency key so a retry cannot double-write.'));
		}
	});
}
const DOWNSTREAM_ERROR_CHECK = /error/i;
function ruleSwallowedErrors(wf, out, graph) {
	graph.nodes.forEach((n, i) => {
		if (!isActive(n)) return;
		const label = nodeLabel(n, i);
		const swallow = n.continueOnFail === true || n.onError === 'continueRegularOutput';
		if (swallow) {
			const checked = successors(graph, nameOf(n)).some((s) => {
				const next = graph.byName.get(s);
				return next && [T('if'), T('switch'), T('filter')].includes(typeOf(next)) && DOWNSTREAM_ERROR_CHECK.test(JSON.stringify(params(next)));
			});
			if (!checked) out.push(finding('FG-006', 'warning', label, n.onError ? 'onError' : 'continueOnFail', 'Errors are swallowed and the run continues as if the call worked.', 'Use On Error > "Continue (using error output)" and wire the error output to an alert, or check $json.error in an IF right after this node.'));
		}
		if (n.onError === 'continueErrorOutput') {
			const slots = graph.mainOut.get(nameOf(n));
			const errTargets = slots ? slots.get(1) : undefined;
			if (!errTargets || !errTargets.size) out.push(finding('FG-006', 'warning', label, 'onError', 'The error output is enabled but nothing is connected to it, so failures vanish.', 'Connect the error output (second output) to an alert or dead-letter step.'));
		}
	});
}
const METADATA_HOST = /^(?:metadata(?:\.google\.internal|\.goog)?|instance-data(?:\.ec2\.internal)?|169\.254(?:\.\d+){2}|100\.100\.100\.200|\[fd00:ec2::254\])$/i;
function internalHost(host) {
	if (METADATA_HOST.test(host)) return false;
	return /^(?:localhost|127(?:\.\d+){3}|\[(?:::1?|f[cd][0-9a-f:]*|fe[89ab][0-9a-f:]*)(?:%[^\]]*)?\]|0\.0\.0\.0|host\.docker\.internal|[^.[]+|.+\.(?:local|internal|localhost|lan|home\.arpa)|10(?:\.\d+){3}|192\.168(?:\.\d+){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d+){2})$/i.test(host);
}
function hostOf(authority) {
	const h = authority.slice(authority.lastIndexOf('@') + 1);
	if (h.startsWith('[')) { const e = h.indexOf(']'); return e < 0 ? h : h.slice(0, e + 1); }
	const c = h.indexOf(':');
	return c < 0 ? h : h.slice(0, c);
}
function rulePlainHttp(wf, out) {
	nodesOf(wf).forEach((n, i) => {
		if (!isActive(n) || typeOf(n) === T('stickyNote')) return;
		const visit = (owner, key, path, ctx) => {
			let text = owner[key];
			if (ctx.inCode) text = scanCode(text, ctx.python).code;
			// A variable in the user information must not truncate the authority before @.
			text = text.replace(/\{\{\s*\$env\.\w+\s*\}\}/g, 'variable');
			for (const m of text.matchAll(/\bhttp:\/\/([^\s/?#"'{}\\]+)/gi)) {
				const host = hostOf(m[1]);
				if (host && !internalHost(host)) {
					out.push(finding('FG-007', 'error', nodeLabel(n, i), pathString(path), show => `Plain http:// to ${show(host)} sends data (and any token) unencrypted.`, 'Use https:// for every external host.'));
				}
			}
		};
		for (const k of Object.keys(params(n))) {
			if (UNSAFE_KEYS.has(k)) continue;
			const inCode = CODE_TYPES.has(typeOf(n)) && CODE_KEYS.has(k);
			walkLeaves(params(n), k, ['parameters', k], { key: k, hint: k, inCode, python: k === 'pythonCode' }, visit, 0);
		}
	});
}
function scanCode(code, py) {
	const out = code.split('');
	const strings = [];
	const n = code.length;
	let i = 0;
	const blank = (from) => { for (let k = from; k < Math.min(i, n); k += 1) if (out[k] !== '\n') out[k] = ' '; };
	const run = (inBrace) => {
		let depth = 0;
		while (i < n) {
			const c = code[i];
			const start = i;
			if (c === '"' || c === "'" || (c === '`' && !py)) {
				const close = py && code.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
				i += close.length;
				let from = start;
				while (i < n && !code.startsWith(close, i) && (close.length > 1 || c === '`' || code[i] !== '\n')) {
					if (c === '`' && code[i] === '$' && code[i + 1] === '{') { strings.push([from, i]); i += 2; run(true); from = i - 1; } else i += code[i] === '\\' ? 2 : 1;
				}
				i += close.length;
				strings.push([from, Math.min(i, n)]);
			} else if (py ? c === '#' : c === '/' && code[i + 1] === '/') { while (i < n && code[i] !== '\n') i += 1; blank(start); }
			else if (!py && c === '/' && code[i + 1] === '*') { i += 2; while (i < n && !(code[i] === '*' && code[i + 1] === '/')) i += 1; i += 2; blank(start); }
			else if (c === '{') { depth += 1; i += 1; }
			else if (c === '}') { i += 1; if (inBrace && depth === 0) return; depth -= 1; }
			else i += 1;
		}
	};
	run(false);
	return { code: out.join(''), strings };
}
const MODULE_POSITION = /(?:\brequire\s*\(\s*|\bfrom\s*|\bimport\s*\(?\s*)$/;
function codeMatches(re, { code, strings }) {
	for (const m of code.matchAll(new RegExp(re.source, 'g'))) {
		const s = strings.find(([x, y]) => m.index >= x && m.index < y);
		if (!s || MODULE_POSITION.test(code.slice(0, s[0]))) return true;
	}
	return false;
}
const UNSAFE_CODE = [
	[/(?<![\w$.])eval\b(?!\s*:)|\b(?:globalThis|window|self|global)\s*\.\s*eval\b/, 'dynamic eval'],
	[/\bnew\s+Function\b|\bFunction\s*\(/, 'the Function constructor'],
	[/child_process|\bexecSync\b|\bspawnSync\b/, 'child_process'],
	[/require\s*\(\s*['"]vm['"]\s*\)/, 'the vm module'],
	[/\bsubprocess\b|\bos\.system\b|\b__import__\b/, 'a shell/subprocess call'],
];
const UNBOUNDED_LOOP = [/\bwhile\s*\(\s*(?:true|1)\s*\)/, /\bfor\s*\(\s*;\s*;\s*\)/];
function ruleCode(wf, out) {
	nodesOf(wf).forEach((n, i) => {
		if (!isActive(n)) return;
		const label = nodeLabel(n, i);
		if (typeOf(n) === T('executeCommand')) {
			out.push(finding('FG-008', 'error', label, 'type', 'Execute Command runs shell commands on the n8n host.', 'Replace it with an HTTP Request to a controlled service, or disable the node on shared instances.'));
			return;
		}
		if (!CODE_TYPES.has(typeOf(n))) return;
		for (const key of CODE_KEYS) {
			const raw = params(n)[key];
			if (typeof raw !== 'string') continue;
			const scanned = scanCode(raw, key === 'pythonCode');
			for (const [re, what] of UNSAFE_CODE) {
				if (codeMatches(re, scanned)) out.push(finding('FG-008', 'error', label, `parameters.${key}`, `Code uses ${what}, which can run arbitrary code or commands.`, 'Remove it; use built-in nodes or plain data transforms.'));
			}
			for (const re of UNBOUNDED_LOOP) {
				if (codeMatches(re, scanned)) out.push(finding('FG-008', 'warning', label, `parameters.${key}`, 'Code contains an unbounded loop that can hang the execution.', 'Bound the loop with a counter or iterate over the input items.'));
			}
		}
	});
}
function ruleGraph(wf, out, graph) {
	for (const p of graph.problems) {
		const src = graph.byName.get(p.src);
		const label = src ? nodeLabel(src, graph.nodes.indexOf(src)) : p.src;
		if (p.kind === 'target') out.push(finding('FG-009', 'error', label, `connections["${p.src}"]`, show => `Connection points to "${show(p.target)}", which is not a node in this workflow.`, 'Delete the stale connection or restore the missing node.'));
		else if (p.kind === 'source') out.push(finding('FG-009', 'error', label, `connections["${p.src}"]`, show => `Connections exist for "${show(p.src)}", which is not a node in this workflow.`, 'Delete the stale connection entry.'));
		else out.push(finding('FG-009', 'error', label, `connections["${p.src}"]`, 'A connection entry is malformed and n8n cannot import it.', 'Re-export the workflow from n8n.'));
	}
	const live = graph.nodes.filter((n) => typeOf(n) !== T('stickyNote') && isActive(n));
	const triggers = live.filter((n) => isTriggerType(typeOf(n)));
	if (live.length && !triggers.length) out.push(finding('FG-009', 'warning', null, 'nodes', 'The workflow has no trigger node, so nothing will start it.', 'Add a Webhook, Schedule or other trigger (or Execute Workflow Trigger for sub-workflows).'));
	const reach = new Set(triggers.map(nameOf));
	const queue = [...reach];
	while (queue.length) { const cur = queue.pop(); for (const s of [...successors(graph, cur), ...(graph.aux.get(cur) || [])]) if (!reach.has(s)) { reach.add(s); queue.push(s); } }
	live.forEach((n, i) => {
		const name = nameOf(n);
		if (!name || reach.has(name) || graph.attached.has(name)) return;
		const connected = graph.incoming.has(name) || graph.outgoing.has(name);
		out.push(finding('FG-009', 'warning', nodeLabel(n, graph.nodes.indexOf(n)), 'connections', connected ? 'This node cannot be reached from any trigger.' : 'Orphan node: it is not connected to anything.', 'Connect it, or delete it if it is left over.'));
	});
}
const GUARD_TYPES = new Set([T('if'), T('switch'), T('splitInBatches')]);
function guardHasExit(graph, node, component) {
	const type = typeOf(node);
	const slots = graph.mainOut.get(nameOf(node)) || new Map();
	let possible = 2;
	if (type === T('switch')) {
		const rules = params(node).rules;
		const count = rules && Array.isArray(rules.values) ? rules.values.length : rules && Array.isArray(rules.rules) ? rules.rules.length : 0;
		possible = Math.max(2, count + (params(node).options && params(node).options.fallbackOutput === 'extra' ? 1 : 0));
	}
	for (let slot = 0; slot < possible; slot += 1) {
		const targets = slots.get(slot);
		if (!targets || !targets.size) return true;
		for (const t of targets) if (!component.has(t)) return true;
	}
	return false;
}
function ruleLoops(wf, out, graph) {
	const names = [...graph.byName.keys()];
	const succ = new Map(names.map((nm) => [nm, successors(graph, nm)]));
	for (const comp of stronglyConnected(names, succ)) {
		const set = new Set(comp);
		const selfLoop = comp.length === 1 && (succ.get(comp[0]) || []).includes(comp[0]);
		if (comp.length < 2 && !selfLoop) continue;
		const guarded = comp.some((nm) => GUARD_TYPES.has(typeOf(graph.byName.get(nm))) && guardHasExit(graph, graph.byName.get(nm), set));
		if (!guarded) {
			const members = comp.sort().map(name => graph.nodes.indexOf(graph.byName.get(name)));
			const first = { name: comp[0], index: members[0] };
			out.push(finding('FG-010', 'error', first, 'connections', show => `Loop through ${comp.map((c, i) => `"${show(c, members[i])}"`).join(' > ')} has no IF/Switch/Split In Batches exit, so it can run forever.`, 'Route one branch of an IF or Switch out of the loop, or use Split In Batches.', members.slice().sort((a,b) => a-b)));
		}
	}
}
function ruleIdentity(wf, out, graph) {
	const seenNames = new Set();
	const seenIds = new Set();
	graph.nodes.forEach((n, i) => {
		const label = nodeLabel(n, i);
		if (typeof n.name !== 'string' || !n.name) out.push(finding('FG-011', 'error', label, 'name', 'A node has no name, so connections cannot refer to it.', 'Give every node a unique name.'));
		else if (seenNames.has(n.name)) out.push(finding('FG-011', 'error', label, 'name', show => `Duplicate node name "${show(n.name)}": expressions and connections become ambiguous.`, 'Rename one of the nodes.'));
		else seenNames.add(n.name);
		if (typeof n.id !== 'string' || !n.id) out.push(finding('FG-011', 'warning', label, 'id', 'The node has no id; n8n will invent one on import.', 'Keep exported ids so re-imports update the same node.'));
		else if (seenIds.has(n.id)) out.push(finding('FG-011', 'error', label, 'id', show => `Duplicate node id "${show(n.id)}".`, 'Give every node a unique id.'));
		else seenIds.add(n.id);
		if (!typeOf(n)) out.push(finding('FG-011', 'error', label, 'type', 'The node has no type.', 'Re-export the workflow from n8n.'));
		if (typeof n.typeVersion !== 'number' || !(n.typeVersion > 0)) out.push(finding('FG-011', 'error', label, 'typeVersion', 'typeVersion is missing or not a number, which breaks import.', 'Set typeVersion to the version your n8n shows for this node.'));
		const pos = n.position;
		if (!Array.isArray(pos) || pos.length !== 2 || !pos.every((v) => typeof v === 'number' && Number.isFinite(v))) out.push(finding('FG-011', 'error', label, 'position', 'position must be [x, y] numbers.', 'Set position to two numbers.'));
	});
}
const DEPRECATED = new Map([[T('function'), 'Function'], [T('functionItem'), 'Function Item'], [T('cron'), 'Cron'], [T('start'), 'Start']]);
const REPLACEMENT = new Map([[T('function'), 'Code'], [T('functionItem'), 'Code'], [T('cron'), 'Schedule Trigger'], [T('start'), 'Manual Trigger']]);
function ruleNodeKinds(wf, out) {
	nodesOf(wf).forEach((n, i) => {
		const type = typeOf(n);
		if (!type) return;
		if (DEPRECATED.has(type)) {
			out.push(finding('FG-012', 'warning', nodeLabel(n, i), 'type', `${DEPRECATED.get(type)} is a legacy node.`, `Replace it with the ${REPLACEMENT.get(type)} node.`));
		} else if (!type.startsWith('n8n-nodes-base.') && !type.startsWith('@n8n/n8n-nodes-langchain.')) {
			out.push(finding('FG-012', 'warning', nodeLabel(n, i), 'type', show => `Community node "${show(type)}": the package version is not recorded in the workflow file, so it cannot be pinned from here.`, 'Pin the package version on your n8n instance and review its source before use.'));
		}
	});
}
// FG-013 asks whether the file SHOWS that a repeat is stopped. A name, a note or a comment is no proof:
// it only changes the wording, so that somebody looks at that step.
const REPEAT_HINT = /idempoten|dedup|de-dup|duplicate|already[ _-]?(?:processed|seen|exists|handled)|seen[ _-]?before|processed[ _-]?(?:ids?|events?)/i;
const REPEAT_KEY = /^idempotency-key$/i;
// Is this value visibly read from the event? Only then does the same event give the same value again. Each {{ }}
// has to be one plain path into the data, such as $json.body.id or $('Webhook').item.json["id"]. Everything else,
// also when it is right, is left for somebody to check.
const TEXT = String.raw`(?:"[^"\\\r\n]*"|'[^'\\\r\n]*')`, STEP = String.raw`(?:\??\.[\p{L}_][\p{L}\p{N}_$]*|\[(?:${TEXT}|\d+)\])`;
const EVENT_PATH = new RegExp(String.raw`^ *(?:\$json|\$input\.(?:item|first\(\)|last\(\))\.json|\$\(${TEXT}\)\.(?:item|first\(\)|last\(\))\.json|\$node\[${TEXT}\]\.json)${STEP}+(?:\.toString\(\))? *$`, 'u');
// A name such as attempt or sentAt says that the value is new in each delivery.
const NEW_EACH_TIME = /(?:attempt|retry|retries|nonce|timestamp|sent_?(?:at|on)|delivered_?(?:at|on)|received_?(?:at|on)|delivery_?(?:id|time)|request_?id|execution_?id|run_?id|^now)["'\]]*(?:\.toString\(\))? *$/i;
const lastName = (path) => path.slice(Math.max(path.lastIndexOf('.', path.replace(/\.toString\(\) *$/, '').length - 1), path.lastIndexOf('[')) + 1).replace(/^["']/, '');
function isEventValue(value) {
	if (typeof value !== 'string' || value[0] !== '=') return false;
	let rest = value, found = false;
	for (;;) {
		const from = rest.indexOf('{{'), to = rest.indexOf('}}');
		if (from < 0 && to < 0) return found;
		if (from < 0 || to < from || !EVENT_PATH.test(rest.slice(from + 2, to)) || NEW_EACH_TIME.test(lastName(rest.slice(from + 2, to)))) return false;
		found = true; rest = rest.slice(to + 2);
	}
}
const isEmptyValue = (value) => value === undefined || value === null || (typeof value === 'string' && value.replace(/^=/, '').trim() === '');
const isFixedText = (value) => typeof value === 'number' || typeof value === 'boolean' || (typeof value === 'string' && (value[0] !== '=' || !value.includes('{{')));
function comparedValue(p) {
	if (p.logic === 'removeItemsUpToStoredIncrementalKey') return p.incrementalDedupeValue;
	if (p.logic === 'removeItemsUpToStoredDate') return p.dateDedupeValue;
	return p.logic === undefined || p.logic === 'removeItemsWithAlreadySeenKeyValues' ? p.dedupeValue : null;
}
// Only "previous executions" looks back. n8n's own default compares the items of one run with each other.
const looksBack = (n) => typeOf(n) === T('removeDuplicates') && params(n).operation === 'removeItemsSeenInPreviousExecutions';
const stopsRepeats = (n) => isObj(n) && isActive(n) && looksBack(n) && isEventValue(comparedValue(params(n)));
// n8n names the same step "...Tool" when an agent uses it.
const asStep = (n) => (/^n8n-nodes-base\..+Tool$/.test(typeOf(n)) ? { ...n, type: typeOf(n).slice(0, -4) } : n);
// Known reads: a few operations, and one complete SELECT of plain names, spelled out below. SQL Server takes a second
// statement without a semicolon, so each word has to fit in. A query that is neither that nor an open change may do
// either, and the finding says so.
const NAME = String.raw`[a-z_]\w*(?:\.[a-z_]\w*)*`, VALUE = String.raw`(?:${NAME}|\d+|'[\w .-]*')`, SORT = String.raw`(?:${NAME}|\d+)(?:\s+(?:asc|desc))?`, TEST = String.raw`${NAME}\s*(?:=|<>|<=|>=|<|>)\s*${VALUE}`, COLUMN = String.raw`(?:(?:${NAME}\.)?\*|${VALUE}(?:\s+as\s+${NAME})?)`;
const READ_ONLY = /^(?:download|info|keys|llen)$/, PLAIN_SELECT = new RegExp(String.raw`^=?\s*select\s+(?:distinct\s+)?${COLUMN}(?:\s*,\s*${COLUMN})*(?:\s+from\s+${NAME}(?:\s+(?:as\s+)?${NAME})?(?:\s+where\s+${TEST}(?:\s+(?:and|or)\s+${TEST})*)?(?:\s+order\s+by\s+${SORT}(?:\s*,\s*${SORT})*)?(?:\s+limit\s+\d+)?)?\s*;?\s*$`, 'i');
const HIDDEN_CHANGE = /\b(?:into|nextval|next|for|insert|update|delete|merge|replace|truncate|drop|alter|create|exec|execute|call|do|set|grant|revoke|begin|commit|rollback|kill|shutdown|backup|restore|dbcc|waitfor|output)\b/i;
const OPEN_CHANGE = /^=?\s*(?:insert|update|delete|merge|replace|truncate|drop|alter|create)\b/i;
const rawQuery = (n) => params(n).operation === 'executeQuery';
const onlyReads = (n) => (rawQuery(n) ? typeof params(n).query === 'string' && params(n).query.length < 4000 && PLAIN_SELECT.test(params(n).query) && !HIDDEN_CHANGE.test(params(n).query.replace(/'[^']*'/g, '0')) : typeof params(n).operation === 'string' && READ_ONLY.test(params(n).operation));
const OPEN_WRITE = /^(?:create|insert|update|upsert|append|add|delete|remove|clear|set|push|incr|publish|upload|copy|move|rename|replace|put|send|reply|post|share|charge|refund|pay|void|cancel|close|merge|convert|enable|disable|findOneAnd)|OrUpdate$/i;
const mayOnlyRead = (n) => (rawQuery(n) ? !(typeof params(n).query === 'string' && OPEN_CHANGE.test(params(n).query)) : isHttp(asStep(n)) ? !/^(?:POST|PUT|PATCH|DELETE)$/.test(httpMethod(asStep(n))) : !(typeof params(n).operation === 'string' && OPEN_WRITE.test(params(n).operation)));
const writesOutside = (n) => isWriteNode(asStep(n)) && !onlyReads(n);
// The headers of a JSON setting: a text in expression mode whose top level names them.
function jsonHeaders(text) {
	if (typeof text !== 'string' || text[0] !== '=' || /\u0001|\\u0001/.test(text)) return [];
	const parts = [], marked = text.slice(1).replace(/\{\{[\s\S]*?\}\}/g, (m) => `\\u0001${parts.push(m) - 1}\\u0001`);
	for (const s of [marked, marked.replace(/([:,[]\s*)((?:\\u0001)\d+(?:\\u0001))(?=\s*[,}\]])/g, '$1"$2"')]) {
		try {
			const v = JSON.parse(s);
			return isObj(v) ? Object.entries(v).map(([k, x]) => [k, typeof x === 'string' && !/\{\{|\}\}/.test(x) ? '=' + x.replace(/\u0001(\d+)\u0001/g, (_, d) => parts[d]) : null]) : [];
		} catch { /* the second try puts quotes around bare expressions */ }
	}
	return [];
}
// Only a header that this request really sends counts. A field in the body helps with some services and is
// ignored by others, so it is named for a look.
function sendsRepeatKey(node) {
	const n = asStep(node);
	if (!isHttp(n)) return false;
	const p = params(n), rows = (list) => (Array.isArray(list) ? list.filter(isObj).map((r) => [r.name, r.value]) : []), older = typeof n.typeVersion === 'number' && n.typeVersion < 3;
	const headers = older ? (p.jsonParameters === true ? jsonHeaders(p.headerParametersJson) : rows(p.headerParametersUi?.parameter))
		: p.sendHeaders !== true ? [] : p.specifyHeaders === 'json' ? jsonHeaders(p.jsonHeaders) : p.specifyHeaders === undefined || p.specifyHeaders === 'keypair' ? rows(p.headerParameters?.parameters) : [];
	// A computed name could turn out to be the same header and replace the value.
	if (headers.some(([name]) => typeof name !== 'string' || name[0] === '=' || /\{\{|\u0001/.test(name))) return false;
	const keys = headers.filter(([name]) => REPEAT_KEY.test(name));
	return keys.length > 0 && keys.every(([, value]) => isEventValue(value));
}
// Every step that an inbound event can reach. A guard closes its first output ("Kept") when closed is 'kept',
// and all of them when it is 'all'. Tools and models hang on the step that uses them.
function reachedFrom(graph, starts, closed) {
	const seen = new Set(starts), stack = [...starts], users = [...graph.aux];
	const add = (name) => { if (!seen.has(name)) { seen.add(name); stack.push(name); } };
	while (stack.length) {
		const name = stack.pop(), guard = closed && stopsRepeats(graph.byName.get(name));
		for (const [slot, set] of graph.mainOut.get(name) || []) if (!guard || (closed === 'kept' && slot !== 0)) set.forEach(add);
		for (const [tool, by] of users) if (by.includes(name)) add(tool);
	}
	return seen;
}
// Each sentence says what the connections and settings show, never what a step in between does.
// A web request may only read, whatever its method: it is called a request, and what repeats is the sending.
const TWICE = 'If the same event or mail arrives twice, it could be written twice.';
function ruleIdempotency(wf, out, graph) {
	const starts = graph.nodes.filter((n) => isActive(n) && graph.byName.has(nameOf(n)) && isTriggerType(typeOf(n)) && !NON_EXTERNAL_TRIGGERS.has(typeOf(n))).map(nameOf);
	if (!starts.length) return;
	const open = reachedFrom(graph, starts, 'kept'), around = reachedFrom(graph, starts, 'all');
	graph.nodes.forEach((n, i) => {
		if (!isActive(n) || !writesOutside(n) || !open.has(nameOf(n)) || sendsRepeatKey(n)) return;
		// The steps before it; for a tool these are the agent that uses it and the steps before that agent.
		const users = new Set(), from = [nameOf(n)];
		for (const name of from) for (const by of graph.aux.get(name) || []) if (!users.has(by)) { users.add(by); from.push(by); }
		const before = [...new Set([...users, ...from.flatMap((name) => [...ancestorsOf(graph, name)])])].map((a) => graph.byName.get(a)).filter((a) => isObj(a) && a !== n);
		const guards = before.filter(stopsRepeats);
		// The guard whose own repeats run on to this write, and by which output: 1 is Discarded, errors come after it.
		let leak = null, by = 0;
		for (const g of guards) if (!leak && open.has(nameOf(g))) for (const [slot, set] of graph.mainOut.get(nameOf(g)) || []) if (!leak && slot > 0 && reachedFrom(graph, set, 'kept').has(nameOf(n))) { leak = g; by = slot; }
		const weak = before.find((a) => isActive(a) && looksBack(a) && !stopsRepeats(a));
		const oneRun = before.find((a) => isActive(a) && typeOf(a) === T('removeDuplicates') && !looksBack(a) && params(a).operation !== 'clearDeduplicationHistory');
		const hint = [n, ...before].find((a) => typeOf(a) !== T('removeDuplicates') && (REPEAT_HINT.test(nameOf(a)) || REPEAT_HINT.test(JSON.stringify(params(a)))));
		const it = isHttp(asStep(n)) ? 'request' : 'write', again = it === 'request' ? 'If the same event or mail arrives twice, this request could be sent twice.' : TWICE;
		let message = `An inbound event can reach this ${it}, and this file shows no Remove Duplicates step or Idempotency-Key that stops a repeat. ${again}`;
		if (leak && !around.has(nameOf(n))) message = (show) => `This ${it} is connected behind the ${by > 1 ? 'error' : 'Discarded'} output of "${show(nameOf(leak))}". ${by > 1 ? 'An event that this step could not check comes out there.' : 'Repeats come out there.'} Check whether one can get this far.`;
		else if (leak) message = (show) => `This ${it} is connected behind the ${by > 1 ? 'error' : 'Discarded'} output of "${show(nameOf(leak))}", and also on a path around that step. Check whether a repeat can get this far on either of them.`;
		else if (guards.length) message = (show) => `There is a path to this ${it} that skips the check in "${show(nameOf(guards[0]))}". Put such a step on every path and go on from its Kept output. ${again}`;
		else if (weak) message = isEmptyValue(comparedValue(params(weak)))
			? (show) => `"${show(nameOf(weak))}" has no value to compare, so it does not recognise a repeat. ${again}`
			: isFixedText(comparedValue(params(weak))) ? (show) => `"${show(nameOf(weak))}" compares the same text for every event. Compare the event or message ID, as an expression.`
			: (show) => `"${show(nameOf(weak))}" looks at previous runs. Check that the value it compares stays the same when the same event arrives again and differs for each new event.`;
		else if (oneRun) message = (show) => `"${show(nameOf(oneRun))}" compares only the items of one run. The same event or mail arriving again starts a new run, and this step does not look back at the old one.`;
		else if (hint) message = (show) => `Check "${show(nameOf(hint))}". Could a second delivery of the same event trigger this ${it} again?`;
		if (mayOnlyRead(n)) { const say = message; message = (show) => `If this step changes data: ${typeof say === 'function' ? say(show) : say}`; }
		out.push(finding('FG-013', 'warning', nodeLabel(n, i), 'connections', message, `On every path to this ${it}, add Remove Duplicates with the operation "Remove Items Processed in Previous Executions". Compare the event or message ID, so that the same event always gives the same value. For a web request you can send that ID as an Idempotency-Key header instead, if the service supports it.`));
	});
}
function ruleBatches(wf, out, graph) {
	const st = isObj(wf.settings) ? wf.settings : {};
	if (!(Number(st.executionTimeout) > 0)) out.push(finding('FG-014', 'warning', null, 'settings.executionTimeout', 'No executionTimeout: a stuck run is never stopped.', 'Set Settings > Timeout Workflow (for example 300 seconds).'));
	graph.nodes.forEach((n, i) => {
		if (!isActive(n)) return;
		const label = nodeLabel(n, i);
		const p = params(n);
		const opts = isObj(p.options) ? p.options : {};
		const batch = isObj(opts.batching) && isObj(opts.batching.batch) ? Number(opts.batching.batch.batchSize) : NaN;
		if (batch > 100) out.push(finding('FG-014', 'warning', label, 'parameters.options.batching.batch.batchSize', `Batch size ${batch} sends too many requests at once.`, 'Keep HTTP batches at 100 or fewer and add a batch interval.'));
		if (p.returnAll === true) out.push(finding('FG-014', 'warning', label, 'parameters.returnAll', 'Return All pulls an unbounded result set into memory.', 'Set a limit or paginate with a page cap.'));
		if (typeOf(n) === T('splitInBatches') && Number(p.batchSize) > 1000) out.push(finding('FG-014', 'warning', label, 'parameters.batchSize', `Batch size ${p.batchSize} is oversized.`, 'Use 1000 or fewer items per batch.'));
		const pg = isObj(opts.pagination) ? (isObj(opts.pagination.pagination) ? opts.pagination.pagination : opts.pagination) : null;
		if (pg && Object.keys(pg).length && pg.paginationMode !== 'off' && !(pg.limitPagesFetched === true && Number(pg.maxRequests) > 0)) {
			out.push(finding('FG-014', 'warning', label, 'parameters.options.pagination', 'Pagination has no page cap, so a bad cursor can loop for ever.', 'Enable "Limit Pages Fetched" and set Max Pages.'));
		}
	});
}
export function audit(workflow) {
	const findings = [];
	if (!isObj(workflow) || !Array.isArray(workflow.nodes)) {
		findings.push(finding('FG-011', 'error', null, 'nodes', 'This is not an n8n workflow export: there is no "nodes" array.', 'Export the workflow from n8n (Download) and paste that JSON.'));
		return finishAudit(findings, 0);
	}
	const graph = buildGraph(workflow);
	ruleSecrets(workflow, findings);
	ruleWebhookAuth(workflow, findings);
	ruleErrorWorkflow(workflow, findings);
	ruleHttpTimeout(workflow, findings);
	ruleRetries(workflow, findings);
	ruleSwallowedErrors(workflow, findings, graph);
	rulePlainHttp(workflow, findings);
	ruleCode(workflow, findings);
	ruleGraph(workflow, findings, graph);
	ruleLoops(workflow, findings, graph);
	ruleIdentity(workflow, findings, graph);
	ruleNodeKinds(workflow, findings);
	ruleIdempotency(workflow, findings, graph);
	ruleBatches(workflow, findings, graph);
	return finishAudit(findings, graph.nodes.length);
}
function finishAudit(findings, nodeCount) {
	findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.rule.localeCompare(b.rule) || String(a.node).localeCompare(String(b.node)) || a.path.localeCompare(b.path));
	const counts = { errors: 0, warnings: 0, infos: 0 };
	for (const f of findings) counts[f.severity === 'error' ? 'errors' : f.severity === 'warning' ? 'warnings' : 'infos'] += 1;
	const rules = RULES.map((r) => {
		const n = findings.filter((f) => f.rule === r.id).length;
		return { id: r.id, title: r.title, count: n, status: n ? (findings.some((f) => f.rule === r.id && f.severity === 'error') ? 'fail' : 'warn') : 'pass' };
	});
	const verdict = counts.errors ? 'FAIL' : counts.warnings ? 'REVIEW' : 'PASS';
	return { findings, summary: { ...counts, nodes: nodeCount, rulesPassed: rules.filter((r) => r.status === 'pass').length, rulesChecked: RULES.length }, rules, verdict };
}
export function auditText(text) {
	const parsed = parseWorkflowText(text);
	if (!parsed.ok) return { ok: false, error: parsed.error };
	return { ok: true, workflow: parsed.workflow, result: audit(parsed.workflow) };
}
function envToken(s) {
	const t = String(s || '').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
	return /^[0-9]/.test(t) ? `V_${t}` : t;
}
function openQuote(text) {
	let q = '';
	for (let i = 0; i < text.length; i += 1) {
		const c = text[i];
		if (q) { if (c === '\\') i += 1; else if (c === q) q = ''; }
		else if (c === '"' || c === "'" || c === '`') q = c;
	}
	return q;
}
function redactInExpression(str, span, name) {
	const before = str.slice(0, span.start);
	const open = before.lastIndexOf('{{');
	if (open > before.lastIndexOf('}}')) {
		const q = str[span.start - 1];
		if ((q === '"' || q === "'" || q === '`') && str[span.end] === q) return str.slice(0, span.start - 1) + `$env.${name}` + str.slice(span.end + 1);
		const inQuote = openQuote(before.slice(open + 2));
		const ref = inQuote === '`' ? `\${$env.${name}}` : inQuote ? `${inQuote} + $env.${name} + ${inQuote}` : `$env.${name}`;
		return str.slice(0, span.start) + ref + str.slice(span.end);
	}
	return `${str.slice(0, span.start)}{{ $env.${name} }}${str.slice(span.end)}`;
}
function redactInCode(str, span, name, python) {
	if (python) return `${str.slice(0, span.start)}REDACTED_SET_${name}${str.slice(span.end)}`;
	const q = str[span.start - 1];
	const isQuote = q === '"' || q === "'" || q === '`';
	if (isQuote && str[span.end] === q) return `${str.slice(0, span.start - 1)}$env.${name}${str.slice(span.end + 1)}`;
	if (isQuote && q === '`') return `${str.slice(0, span.start)}\${$env.${name}}${str.slice(span.end)}`;
	if (isQuote) return `${str.slice(0, span.start)}${q} + $env.${name} + ${q}${str.slice(span.end)}`;
	return `${str.slice(0, span.start)}$env.${name}${str.slice(span.end)}`;
}
function scrubNames(wf, changes) {
	const used = new Set(nodesOf(wf).map(nameOf));
	const pairs = [];
	let seq = 0;
	const scrub = (t) => spansForString(t, { key: 'name' }).reverse().reduce((o, sp) => `${o.slice(0, sp.start)}REDACTED_SECRET_${++seq}${o.slice(sp.end)}`, t);
	const rename = (old, stem, node, index) => {
		let next = stem;
		for (let k = 2; used.has(next); k += 1) next = `${stem}_${k}`;
		used.add(next); pairs.push([old, next]);
		changes.push({ rule: 'FG-001', node: node ? next : null, path: 'name', action: 'renamed to remove a secret; connections follow' });
		located(changes[changes.length - 1], index, 0);
	};
	for (const [i, n] of nodesOf(wf).entries()) if (scrub(nameOf(n)) !== nameOf(n)) rename(n.name, scrub(n.name), true, i);
	if (typeof wf.name === 'string' && scrub(wf.name) !== wf.name) rename(wf.name, scrub(wf.name), false);
	const esc = (t) => JSON.stringify(t).slice(1, -1);
	return pairs.sort((x, y) => y[0].length - x[0].length).reduce((text, [o, nn]) => text.split(esc(o)).join(esc(nn)), JSON.stringify(wf));
}
export function sanitizeWorkflow(workflow) {
	const changes = [];
	const wf = JSON.parse(scrubNames(JSON.parse(JSON.stringify(workflow)), changes));
	const envVars = [];
	const byValue = new Map();
	const taken = new Set();
	const nameFor = (value, node, hint) => {
		if (byValue.has(value)) return byValue.get(value);
		const stem = [envToken(node) || 'WORKFLOW', envToken(hint)].filter(Boolean).join('_').slice(0, 56) || 'FLOWGUARD_SECRET';
		let name = stem;
		for (let n = 2; taken.has(name); n += 1) name = `${stem}_${n}`;
		taken.add(name);
		byValue.set(value, name);
		envVars.push(name);
		return name;
	};
	const jsonHosts = new Set();
	for (const hit of collectSecretHits(wf)) {
		let str = hit.owner[hit.key];
		if (hit.jsonHost) jsonHosts.add(hit.jsonHost);
		for (const span of [...hit.spans].sort((a, b) => b.start - a.start)) {
			const before = str, value = str.slice(span.start, span.end);
			const name = nameFor(value, hit.node, span.hint || hit.hint);
			const whole = span.start === 0 && span.end === str.length;
			let next;
			if (hit.inCode) next = redactInCode(str, span, name, hit.python);
			else if (str.startsWith('=') && !whole) next = redactInExpression(str, span, name);
			else next = `${hit.jsonHost ? '' : '='}${str.slice(0, span.start)}{{ $env.${name} }}${str.slice(span.end)}`;
			str = next;
			changes.push({ rule: span.rule, node: hit.node, path: hit.path, action: 'redacted to an environment variable', env: name });
			const edit = located(changes[changes.length - 1], hit.index, hit.spans.indexOf(span));
			if (hit.inCode) {
				// Settled only where the reference took the place of a value right behind its quote; anywhere else it may still stand inside a text.
				const at = next.indexOf('$env.' + name, span.start - 1);
				locations.get(edit).kept = value === `REDACTED_SET_${name}`;
				locations.get(edit).placeholder = hit.python || !/["'`]/.test(before[span.start - 1] || '') || scanCode(next, false).strings.some(([a,b]) => a <= at && at < b);
			}
		}
		hit.owner[hit.key] = str;
	}
	for (const h of jsonHosts) h.owner[h.key] = `=${JSON.stringify(h.parsed, null, h.pretty ? 2 : 0)}`;
	let c = 0;
	const found = [...byValue.keys()].filter((v) => v.length > 7).sort((x, y) => y.length - x.length);
	if (found.length) {
		const esc = (v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
		// Longest key first, in one pass, so no part of a key stays and our own names are never read again.
		const rx = (list) => new RegExp(`((?:\\$env\\.|REDACTED_SET_)(?:${envVars.join('|')})(?!\\w))|${list.join('|')}`, 'g');
		const word = (v) => v.length < 25 && /^[a-z_]+$/i.test(v) && !/[A-Z][a-z][A-Z]|[a-z][A-Z]{2,}[a-z]/.test(v);
		// A password can be a plain word such as "password". If the workflow also uses that word as a name (a field,
		// $json.password, password=, { password }), only copies that stand where a value stands are removed.
		const src = JSON.stringify(workflow);
		const Q = '\\\\{0,9}["\'`]';
		const isName = (v) => word(v) && new RegExp([`[\\w)\\]]\\??\\.${v}`, `[\\w)\\]]\\[\\s*${Q}${v}${Q}`, `${Q}\\w*${v}\\w*${Q}\\s*:`, `(?:[{,]|\\\\n)\\s*\\w*${v}\\w*\\s*:`,
			`[&?;\\s"]\\w*${v}\\w*\\s?=(?!=)`, `\\{\\s*${v}\\s*[,}]`, `"(?:name|key|node|\\w*[fF]ield\\w*)":"${v}"`].join('|')).test(src);
		const names = new Set(found.filter(isName));
		const atValue = (v) => `(?<=(?<![=!<>])[:=]\\s*${Q})(?<!name${Q}\\s*:\\s*${Q})${v}(?=${Q})|(?<=(?<![=!<>])[:=])${v}(?=[&@\\s]|$)`;
		const any = rx(found.map((v) => (names.has(v) ? atValue(v) : esc(v))));
		const keys = found.filter((v) => !word(v)).map(esc);
		const hard = keys.length ? rx(keys) : null;
		const swap = (s, r) => (r ? s.replace(r, (m, own) => own || (c += 1, `REDACTED_${byValue.get(m)}`)) : s);
		const go = (x, all, at = '') => {
			if (typeof x === 'string') return names.has(x) && !/^(?:name|key|node|type)$|field/i.test(at) ? (c += 1, `REDACTED_${byValue.get(x)}`) : swap(x, any);
			if (Array.isArray(x)) return x.map((y) => go(y, false, at));
			if (!isObj(x)) return x;
			const kind = 'typeVersion' in x || 'index' in x;
			return Object.fromEntries(Object.entries(x).map(([f, y]) => [swap(f, all ? any : hard), kind && f === 'type' && typeof y === 'string' ? swap(y, hard) : go(y, x === wf && (f === 'connections' || f === 'pinData'), f)]));
		};
		const clean = go(wf);
		for (const f of Object.keys(wf)) delete wf[f];
		Object.assign(wf, clean);
	}
	if (c) changes.push({ rule: 'FG-SECRET-COPY', node: null, path: '*', action: `removed ${c} key copies` });
	for (const [index, n] of nodesOf(wf).entries()) {
		if (!isHttp(n) || !isActive(n)) continue;
		if (!isObj(n.parameters)) n.parameters = {};
		if (!isObj(n.parameters.options)) n.parameters.options = {};
		if (!hasTimeout(n.parameters.options.timeout)) {
			n.parameters.options.timeout = 30000;
			changes.push({ rule: 'FG-004', node: nameOf(n), path: 'parameters.options.timeout', action: 'set timeout to 30000 ms' });
			located(changes[changes.length - 1], index);
		}
		if (['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE'].includes(httpMethod(n)) && n.retryOnFail === undefined) {
			n.retryOnFail = true;
			if (n.maxTries === undefined) n.maxTries = 3;
			if (n.waitBetweenTries === undefined) n.waitBetweenTries = 2000;
			changes.push({ rule: 'FG-005', node: nameOf(n), path: 'retryOnFail', action: 'enabled 3 retries (safe methods only)' });
			located(changes[changes.length - 1], index);
		}
	}
	if (!isObj(wf.settings)) wf.settings = {};
	if (!(Number(wf.settings.executionTimeout) > 0)) {
		wf.settings.executionTimeout = 300;
		changes.push({ rule: 'FG-014', node: null, path: 'settings.executionTimeout', action: 'set executionTimeout to 300 seconds' });
	}
	return { workflow: wf, changes, envVars, after: audit(wf) };
}
export function escapeMarkdownCell(value) {
	return String(value === null || value === undefined ? '' : value).replace(/\r\n|\r|\n/g, ' ').replace(/[\\`*_[\]<>|~]/g, '\\$&');
}
// Only workflow text goes through show. The copy, rule data and prose stay separate.
function outputGuard(workflow, sanitized) {
	const words = new Set();
	for (const h of collectSecretHits(workflow, true)) for (const span of h.spans) {
		const value = h.str.slice(span.start, span.end);
		const inner = /^=\s*(?:\{\{\s*)?(["'`])(.+)\1\s*(?:\}\})?$/.exec(value)?.[2] || value;
		words.add(inner.toUpperCase());
		if (envToken(inner)) words.add(envToken(inner));
	}
	function show(text) {
		if (!text) return text;
		const upper = text.toUpperCase();
		for (const word of words) if (upper.includes(word)) return '(hidden)';
		return spansForString(text, { inCode: true }, true).length ? '(hidden)' : text;
	}
	const nodes = nodesOf(workflow), copy = nodesOf(sanitized?.workflow);
	const names = groupBy(nodes, nameOf);
	const used = new Set(names.keys());
	const labels = nodes.map((n, i) => {
		const name = nameOf(n), hidden = show(name) !== name, method = httpMethod(n);
		const suffix = isHttp(n) && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(method) ? ', ' + method : '';
		if (name && !hidden && names.get(name).length === 1) return name;
		const stem = hidden ? `Step ${i+1} (name hidden)` :
			name ? `${name} (step ${i+1}${suffix})` : nodeLabel(n, i).name;
		let label = stem;
		for (let k = 2; used.has(label); k++) label = `${stem} #${k}`;
		used.add(label);
		return label;
	});
	const row = entry => {
		const { index, render, placeholder, kept } = locations.get(entry) || {};
		const safe = { ...entry, node: labels[index] ?? show(entry.node), path: show(entry.path) };
		if (render) safe.message = render((text, i) => labels[i] ?? show(text));
		if (entry.env) safe.env = show(entry.env);
		if (placeholder) safe.action = kept ? 'Left the placeholder that was already there.' : 'Inserted a placeholder.';
		if (entry.path === 'name' && entry.action && !entry.env) safe.action = 'Changed the name.';
		if (entry.rule === 'FG-005' && entry.fix && entry.fix !== MESSAGE_RETRY_FIX) safe.fix = 'Check the attempt limit and prevent duplicate writes before enabling retries.';
		if (entry.rule === 'FG-005' && entry.action) {
			const n = Number(copy[index]?.maxTries);
			safe.action = !Number.isSafeInteger(n) || n < 1 ? 'Check the attempt limit before running this step.' :
				n === 1 ? 'This step allows only 1 attempt.' : `This step can make up to ${n} attempts in total.`;
		}
		return safe;
	};
	return { show, row, attempts: edit => copy[locations.get(edit)?.index]?.maxTries };
}
export function groupBy(list, key) {
	const groups = new Map();
	for (const x of list) { const k = key(x); if (groups.has(k)) groups.get(k).push(x); else groups.set(k, [x]); }
	return groups;
}
// Compare raw locations before preparing any text for display.
export function compareWithCopy(workflow, result, sanitized, guard = outputGuard(workflow, sanitized)) {
	const { row, show } = guard;
	const key = f => {
		const { index, occurrence } = locations.get(f) || {};
		if (f.rule === 'FG-010') return JSON.stringify([f.rule, occurrence]);
		const path = f.rule === 'FG-009' && index !== undefined && f.path.startsWith('connections[') ? 'edge' : f.path;
		const kind = f.rule === 'FG-008' && occurrence === undefined ? f.message : '';
		return JSON.stringify([f.rule, index ?? f.node, path, occurrence, kind]);
	};
	const edits = groupBy(sanitized.changes, key);
	const remaining = groupBy(result.findings, key);
	const fixed = [], open = [];
	for (const f of sanitized.after.findings) {
		const k = key(f), original = remaining.get(k)?.shift();
		const item = row(f);
		if (locations.get(edits.get(k)?.[0])?.placeholder) {
			item.message = `${item.node} still contains a placeholder. Connect it to the new value before running the workflow.`;
			item.fix = 'Update the code to read the new value.';
		}
		if (f.rule === 'FG-005' && edits.has(k)) {
			item.message = row(edits.get(k)[0]).action;
			item.fix = 'Set the attempt limit to at least 2 if it is safe to repeat the request.';
		}
		if (f.rule === 'FG-007') {
			item.fix = `${item.node} still uses plain HTTP. Switch to HTTPS before sending data.`;
		}
		if (!original) {
			item.firstSeen = true;
			item.message = 'First seen in the copy. ' + item.message;
		}
		open.push(item);
	}
	for (const [k, originals] of remaining) {
		for (const f of originals) {
			const edit = edits.get(k)?.shift();
			const item = row(f);
			if (locations.get(edit)?.placeholder) {
				item.message = `${item.node} still contains a placeholder. Connect it to the new value before running the workflow.`;
				item.fix = 'Update the code to read the new value.';
			} else if (edit?.env && show(edit.env) !== edit.env) {
				item.message = 'The variable name may contain private information.';
				item.fix = 'Choose a new variable name and update its references in the copy.';
			} else if (edit?.rule === 'FG-005' && !(Number.isSafeInteger(guard.attempts(edit)) && guard.attempts(edit) >= 2)) {
				item.message = 'Retries are on, but the attempt limit is not a whole number of 2 or more.';
				item.fix = 'Set Max Tries to a whole number, for example 3.';
			} else if (edit) {
				const change = edit.env ? `FlowGuard replaced the value with a reference to ${edit.env}.` :
					edit.rule === 'FG-004' ? 'This request times out after 30 seconds.' :
					edit.rule === 'FG-014' ? 'A run stops after 5 minutes.' : row(edit).action;
				fixed.push({ ...item, change });
				continue;
			} else {
				item.message = f.rule === 'FG-013'
					? 'FlowGuard no longer detects this issue. Check that the step stops a repeated event.'
					: 'FlowGuard no longer detects this issue. Check the original finding before running the copy.';
			}
			item.review = true;
			open.push(item);
		}
	}
	const rules = result.rules.map(r => ({ id: r.id, before: r.count, after: open.filter(f => f.rule === r.id).length }));
	let summary = '';
	if (fixed.length === 1 && result.findings.length === 1 && open.length === 1 && open[0].firstSeen && open[0].rule === 'FG-013') {
		summary = `The copy resolved the original finding. One new warning appeared on ${open[0].node}. Check what a repeated event does there.`;
	}
	return { fixed, open, rules, summary };
}
export function buildReport(workflow, result, sanitized) {
	const guard = outputGuard(workflow, sanitized);
	const name = typeof workflow.name === 'string' ? workflow.name : '(unnamed workflow)';
	const comparison = sanitized ? compareWithCopy(workflow, result, sanitized, guard) : null;
	const count = severity => comparison.open.filter(f => f.severity === severity).length;
	return {
		tool: 'FlowGuard for n8n',
		version: VERSION,
		note: 'FlowGuard checked the file locally without running it. Check the report and the copy for private information before sharing them.',
		workflow: { name: guard.show(name) === name ? name : 'Workflow name hidden', nodes: result.summary.nodes },
		verdict: result.verdict,
		summary: result.summary,
		rules: result.rules,
		findings: result.findings.map(guard.row),
		sanitizer: sanitized ? { envVars: sanitized.envVars.filter(v => guard.show(v) === v), changes: sanitized.changes.map(guard.row), errorsAfter: count('error'), warningsAfter: count('warning') } : null,
		comparison,
	};
}
export function reportToMarkdown(report) {
	const e = escapeMarkdownCell;
	const c = report.comparison;
	const lines = [];
	const table = (head, rows) => { lines.push(`| ${head.join(' | ')} |`, `|${' --- |'.repeat(head.length)}`, ...rows.map((r) => `| ${r.join(' | ')} |`), ''); };
	const step = (f) => e(f.node === null ? '(whole workflow)' : f.node);
	const times = (n) => (n ? `${n} finding${n === 1 ? '' : 's'}` : 'clean');
	lines.push(`# FlowGuard report: ${e(report.workflow.name)}`, '');
	const nodes = `${report.workflow.nodes} node${report.workflow.nodes === 1 ? '' : 's'}`;
	lines.push(`Original verdict: **${report.verdict}**`, '');
	if (!report.findings.length && !c?.open.length) lines.push(`No findings in ${nodes}. All ${report.summary.rulesChecked} rules are clean.`, '');
	else if (!c) lines.push(`**${report.summary.errors} errors and ${report.summary.warnings} warnings in ${nodes}.**`, '');
	else {
		lines.push(`**${e(c.summary) || `The original had ${report.findings.length} finding${report.findings.length === 1 ? '' : 's'}. The sanitized copy settles ${c.fixed.length}. ${c.open.length} finding${c.open.length === 1 ? '' : 's'} need${c.open.length === 1 ? 's' : ''} a decision.`}**`, '');
		table(['', 'Original', 'Sanitized copy'], [['Errors', report.summary.errors, report.sanitizer.errorsAfter], ['Warnings', report.summary.warnings, report.sanitizer.warningsAfter], [`Rules clean, of ${c.rules.length}`, c.rules.filter((r) => !r.before).length, c.rules.filter((r) => !r.after).length]]);
	}
	lines.push(`> ${e(report.note)}`, '');
	if (c && report.findings.length) {
		lines.push('## Settled in the sanitized copy', '');
		if (c.fixed.length) table(['Level', 'Rule', 'Step', 'Found in the original', 'Changed in the copy'], c.fixed.map((f) => [f.severity, f.rule, step(f), e(f.message), e(f.change)]));
		else lines.push('Nothing. Every finding below needs a decision.', '');
	}
	const open = c ? c.open : report.findings;
	if (report.findings.length || open.length) {
		lines.push('## Needs your decision', '');
		if (open.length) table(['Level', 'Rule', 'Step', 'What is open', 'How to settle it'], open.map((f) => [f.severity, f.rule, step(f), e(f.message), e(f.fix)]));
		else lines.push('Nothing. The copy has no findings under these rules.', '');
	}
	if (report.sanitizer && report.sanitizer.envVars.length) {
		lines.push('## Environment variables to set', '', 'FlowGuard created these names. Replace any exposed values at the source, then set the new values under these names in n8n.', '');
		for (const v of report.sanitizer.envVars) lines.push(`- \`${v}\``);
		lines.push('');
	}
	lines.push('## All rules', '');
	table(c ? ['Rule', 'Check', 'Original', 'Sanitized copy'] : ['Rule', 'Check', 'Result'], report.rules.map((r, i) => [r.id, e(r.title), times(r.count), ...(c ? [times(c.rules[i].after)] : [])]));
	lines.push('## Limits of this check', '', '- FlowGuard cannot see credentials or settings stored in n8n.', '- Check for duplicate writes and test error branches before going live.', '');
	return lines.join('\n');
}
