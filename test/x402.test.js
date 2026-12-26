import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker/index.js';

describe('gha-guard x402 /batch paywall', () => {
  it('serves /.well-known/x402 discovery manifest', async () => {
    const res = await worker.fetch(new Request('https://gha-guard.example/.well-known/x402'));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.x402Version, 2);
    assert.equal(data.routes[0].path, '/batch');
    assert.equal(data.routes[0].priceUsd, 0.005);
  });

  it('returns HTTP 402 + PAYMENT-REQUIRED on unpaid POST /batch', async () => {
    const res = await worker.fetch(new Request('https://gha-guard.example/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workflows: [{ filename: 'ci.yml', yaml: 'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4' }] })
    }));
    assert.equal(res.status, 402);
    const hdr = res.headers.get('PAYMENT-REQUIRED');
    assert.ok(hdr);
    const decoded = JSON.parse(Buffer.from(hdr, 'base64').toString('utf8'));
    assert.equal(decoded.accepts[0].amount, '5000');
  });

  it('processes POST /batch with valid sandbox payment header', async () => {
    const sig = Buffer.from(JSON.stringify({ x402Version: 2, scheme: 'exact', network: 'eip155:84532', payload: { sig: '0xmock' } })).toString('base64');
    const res = await worker.fetch(new Request('https://gha-guard.example/batch', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': sig,
        'X-Sandbox-Test': 'valid-mock'
      },
      body: JSON.stringify({ workflows: [{ filename: 'ci.yml', yaml: 'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4' }] })
    }));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.count, 1);
  });
});
