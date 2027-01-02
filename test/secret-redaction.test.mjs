import test from 'node:test';
import assert from 'node:assert/strict';
import { audit, sanitizeWorkflow } from '../js/flowguard-engine.js';

function wfWithParam(value, key = 'note') {
  return {
    name: 'secret-check',
    nodes: [
      { id: '1', name: 'Set', type: 'n8n-nodes-base.set', typeVersion: 3, position: [0, 0], parameters: { [key]: value } },
    ],
    connections: {},
    settings: { errorWorkflow: 'err-wf', executionTimeout: 60 },
  };
}

test('FG-001 flags and redacts database/broker URIs, whsec_, ASIA, xapp-, PGP, SendGrid, Polar, Docker/npm/PyPI, and Azure ACS', () => {
  const cases = [
    ['postgres://admin:SuperSecretPass123@db.prod.example:5432/app', 'SuperSecretPass123'],
    ['rediss://default:RedisSecret456@cache.prod.example:6380/0', 'RedisSecret456'],
    ['amqps://worker:BrokerPass789@mq.prod.example:5671/vhost', 'BrokerPass789'],
    ['whsec_' + 'A1b2C3d4E5f6G7h8I9j0K1l2', 'whsec_A1b2C3'],
    ['ASIA' + '0123456789ABCDEF', 'ASIA0123456789ABCDEF'],
    ['xapp-1-A0123456789-9876543210123-abcdef0123456789abcdef', 'xapp-1-A0123456789'],
    ['-----BEGIN PGP PRIVATE KEY BLOCK-----', 'BEGIN PGP PRIVATE KEY BLOCK'],
    ['SG.' + 'AbCdEfGhIjKlMnOpQr.StUvWxYz0123456789Ab', 'SG.AbCdEfGh'],
    ['polar_oat_' + 'A1b2C3d4E5f6G7h8I9j0K1l2', 'polar_oat_A1b2'],
    ['dckr_pat_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123', 'dckr_pat_AbCd'],
    ['npm_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8', 'npm_A1b2C3d4'],
    ['pypi-' + 'AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2', 'pypi-AgEIcHlwa'],
    ['endpoint=https://mail.unitedstates.communication.azure.com/;accesskey=' + 'A'.repeat(44), 'A'.repeat(44)],
  ];

  for (const [sample, needle] of cases) {
    const wf = wfWithParam(sample);
    const res = audit(wf);
    const fg1 = res.findings.filter((f) => f.rule === 'FG-001');
    assert.ok(fg1.length >= 1, `expected FG-001 for ${sample.slice(0, 24)}`);
    const clean = JSON.stringify(sanitizeWorkflow(wf));
    assert.ok(!clean.includes(needle), `expected secret redacted from sanitized JSON for ${sample.slice(0, 24)}`);
  }
});

test('FG-001 does not falsely flag env expressions or PGP public keys', () => {
  for (const safe of ['={{ $env.DATABASE_URL }}', '-----BEGIN PGP PUBLIC KEY BLOCK-----']) {
    const res = audit(wfWithParam(safe));
    const fg1 = res.findings.filter((f) => f.rule === 'FG-001');
    assert.equal(fg1.length, 0, `unexpected FG-001 for ${safe}`);
  }
});
