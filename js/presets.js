// Three invented n8n workflows used by the playground. Every "leaked" value below is a made-up demo string that
// is assembled from pieces at run time so no real-looking credential is stored in this file.
const join = (...parts) => parts.join('');
const nid = (n) => `a1000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

const DEMO_BEARER = join('Bearer ', 'fgdemo', 'ZqXyT0', 'abcd1234', 'EFGH5678');
const DEMO_PAYMENT_KEY = join('sk', '_', 'live', '_', 'FLOWGUARDDEMO0000000000000000');
const DEMO_CHAT_HOOK = join('https:/', '/hooks.slack.com/services/', 'T0FLOWGRD', '/', 'B0DEMO000', '/', 'DemoDemoDemoDemoDemo1234');
const DEMO_HOST = join('http:/', '/crm.example.com/api/contacts');

const node = (n, name, type, typeVersion, x, y, parameters, extra = {}) => ({ id: nid(n), name, type, typeVersion, position: [x, y], parameters, ...extra });
const link = (to) => ({ node: to, type: 'main', index: 0 });

function leakyAgencyLeadRouter() {
  return {
    name: 'Leaky Agency Lead-Router',
    nodes: [
      node(1, 'Lead Webhook', 'n8n-nodes-base.webhook', 2, 0, 0, { path: 'lead-intake', httpMethod: 'POST', authentication: 'none' }),
      node(2, 'Normalize Lead', 'n8n-nodes-base.code', 2, 220, 0, { jsCode: `const apiKey = "${join('agency', '-crm-', 'secret-', '88213')}";\nconst lead = $input.first().json;\nconst score = ${join('ev', 'al')}(lead.scoreFormula);\nreturn [{ json: { ...lead, score, apiKey } }];` }),
      node(3, 'Legacy Scoring', 'n8n-nodes-base.function', 1, 440, 0, { functionCode: 'items[0].json.tier = items[0].json.score > 50 ? "A" : "B";\nreturn items;' }),
      node(4, 'Create CRM Contact', 'n8n-nodes-base.httpRequest', 4.2, 660, 0, {
        method: 'POST', url: DEMO_HOST, sendHeaders: true,
        headerParameters: { parameters: [{ name: 'Authorization', value: DEMO_BEARER }, { name: 'Content-Type', value: 'application/json' }] },
        sendBody: true, specifyBody: 'json', jsonBody: '={{ JSON.stringify($json) }}',
      }, { continueOnFail: true }),
      node(5, 'Notify Slack', 'n8n-nodes-base.httpRequest', 4.2, 880, 0, { method: 'POST', url: DEMO_CHAT_HOOK, sendBody: true, specifyBody: 'json', jsonBody: '={"text":"New lead"}' }),
      node(6, 'Charge Setup Fee', 'n8n-nodes-base.httpRequest', 4.2, 1100, 0, {
        method: 'POST', url: 'https://api.example.com/v1/charges', sendHeaders: true,
        headerParameters: { parameters: [{ name: 'X-Api-Key', value: DEMO_PAYMENT_KEY }] },
        options: { batching: { batch: { batchSize: 500, batchInterval: 0 } } },
      }),
      node(7, 'Retry Step A', 'n8n-nodes-base.set', 3.4, 660, 220, { assignments: { assignments: [] } }),
      node(8, 'Retry Step B', 'n8n-nodes-base.set', 3.4, 880, 220, { assignments: { assignments: [] } }),
      node(9, 'Old Export', 'n8n-nodes-base.noOp', 1, 1100, 220, {}),
      node(10, 'Notify Slack', 'n8n-nodes-base.noOp', 1, 1320, 220, {}),
      { id: nid(11), name: 'Archive Lead', type: 'n8n-nodes-base.noOp', position: [1320, 0], parameters: {} },
    ],
    connections: {
      'Lead Webhook': { main: [[link('Normalize Lead')]] },
      'Normalize Lead': { main: [[link('Legacy Scoring')]] },
      'Legacy Scoring': { main: [[link('Create CRM Contact')]] },
      'Create CRM Contact': { main: [[link('Notify Slack')]] },
      'Notify Slack': { main: [[link('Charge Setup Fee')]] },
      'Charge Setup Fee': { main: [[link('Archive Lead'), link('Retry Step A')]] },
      'Retry Step A': { main: [[link('Retry Step B')]] },
      'Retry Step B': { main: [[link('Retry Step A')]] },
      'Ghost Node': { main: [[link('Archive Lead')]] },
    },
    settings: { executionOrder: 'v1' },
  };
}

function silentFailBillingSync() {
  return {
    name: 'Silent-Fail Billing Sync',
    nodes: [
      node(1, 'Payment Event', 'n8n-nodes-base.webhook', 2, 0, 0, { path: 'billing-events', httpMethod: 'POST', authentication: 'headerAuth' }),
      node(2, 'Fetch Invoice', 'n8n-nodes-base.httpRequest', 4.2, 220, 0, { method: 'GET', url: '={{ "https://billing.example.com/invoices/" + $json.body.invoiceId }}', authentication: 'genericCredentialType', genericAuthType: 'httpHeaderAuth' }, { onError: 'continueRegularOutput' }),
      node(3, 'List Customers', 'n8n-nodes-base.hubspot', 2, 440, 0, { resource: 'contact', operation: 'getAll', returnAll: true }),
      node(4, 'Write Ledger Row', 'n8n-nodes-base.postgres', 2.5, 660, 0, { operation: 'insert', schema: { __rl: true, mode: 'list', value: 'public' }, table: { __rl: true, mode: 'list', value: 'ledger' } }),
      node(5, 'Issue Refund', 'n8n-nodes-base.stripe', 1, 880, 0, { resource: 'charge', operation: 'create' }),
      node(6, 'Loyalty Badge', 'n8n-community-demo-nodes.badge', 1, 1100, 0, {}),
    ],
    connections: {
      'Payment Event': { main: [[link('Fetch Invoice')]] },
      'Fetch Invoice': { main: [[link('List Customers')]] },
      'List Customers': { main: [[link('Write Ledger Row')]] },
      'Write Ledger Row': { main: [[link('Issue Refund')]] },
      'Issue Refund': { main: [[link('Loyalty Badge')]] },
    },
    settings: { executionOrder: 'v1' },
  };
}

function productionHardenedIntake() {
  const http = (id, name, x, y, method, url, extra, options) => node(id, name, 'n8n-nodes-base.httpRequest', 4.2, x, y, {
    method, url, authentication: 'genericCredentialType', genericAuthType: 'httpHeaderAuth', ...extra, options: { timeout: 20000, ...options },
  }, { retryOnFail: true, maxTries: 3, waitBetweenTries: 2000 });
  return {
    name: 'Production-Hardened Intake',
    nodes: [
      node(1, 'Intake Webhook', 'n8n-nodes-base.webhook', 2, 0, 0, { path: 'intake-v1', httpMethod: 'POST', authentication: 'headerAuth', responseMode: 'lastNode' }),
      node(2, 'Has Required Fields', 'n8n-nodes-base.if', 2, 220, 0, { conditions: { conditions: [{ leftValue: '={{ $json.body.email }}', operator: { type: 'string', operation: 'exists' } }] } }),
      node(3, 'Skip duplicate (idempotency check)', 'n8n-nodes-base.code', 2, 440, 0, { jsCode: "const seen = $getWorkflowStaticData('global');\nconst key = $input.first().json.body.eventId;\nif (seen[key]) return [];\nseen[key] = Date.now();\nreturn $input.all();" }),
      http(4, 'Upsert Contact', 660, 0, 'POST', '={{ $env.CRM_BASE_URL }}/contacts', {
        sendHeaders: true, headerParameters: { parameters: [{ name: 'Idempotency-Key', value: '={{ $json.body.eventId }}' }] },
        sendBody: true, specifyBody: 'json', jsonBody: '={{ JSON.stringify($json.body) }}',
      }),
      node(5, 'Reject Invalid', 'n8n-nodes-base.stopAndError', 1, 440, 220, { errorMessage: 'Missing required field: email' }),
    ],
    connections: {
      'Intake Webhook': { main: [[link('Has Required Fields')]] },
      'Has Required Fields': { main: [[link('Skip duplicate (idempotency check)')], [link('Reject Invalid')]] },
      'Skip duplicate (idempotency check)': { main: [[link('Upsert Contact')]] },
    },
    settings: { executionOrder: 'v1', errorWorkflow: 'SET_ERROR_WORKFLOW_ID', executionTimeout: 300 },
  };
}

export const PRESETS = Object.freeze([
  { id: 'leaky', label: 'Leaky Agency Lead-Router', blurb: 'An invented agency workflow that breaks every rule: an open webhook, a leaked key, runtime code evaluation, a plain-http CRM call, a loop with no exit and more.', build: leakyAgencyLeadRouter },
  { id: 'billing', label: 'Silent-Fail Billing Sync', blurb: 'An invented billing sync whose problems are quiet ones: no error workflow, no timeouts or retries, swallowed errors, a refund that can be written twice.', build: silentFailBillingSync },
  { id: 'hardened', label: 'Production-Hardened Intake', blurb: 'A small intake flow that passes all 14 rules: authenticated webhook, validation, deduplication, retries, timeouts, an error workflow and no secrets.', build: productionHardenedIntake },
]);

export const DEFAULT_PRESET = 'leaky';
export const presetJson = (id) => JSON.stringify(PRESETS.find((p) => p.id === id).build(), null, 2);
