import { RULES, RULES_BY_ID, SEVERITY_WEIGHT } from '../src/rules.js';
import { analyzeWorkflow, toSarif, toMarkdown } from '../src/analyzer.js';

export { RULES, RULES_BY_ID, SEVERITY_WEIGHT, analyzeWorkflow, toSarif, toMarkdown };

const MAX_BODY_BYTES = 128 * 1024; // 128 KiB limit
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, X-Sandbox-Test'
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS }
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === 'GET' && (pathname === '/' || pathname === '/health')) {
      return jsonResponse({
        ok: true,
        service: 'gha-guard',
        version: '2.0.0',
        rules_count: RULES.length,
        endpoints: ['GET /health', 'GET /rules', 'GET /.well-known/x402', 'POST /analyze', 'POST /batch'],
        repo: 'https://github.com/TheMoonlightLabs/gha-guard'
      });
    }

    if (request.method === 'GET' && pathname === '/.well-known/x402') {
      const manifest = {
        x402Version: 2,
        service: 'gha-guard',
        version: '2.0.0',
        baseUrl: 'https://an-devon-gha-guard.moonlightlabs.workers.dev',
        network: 'eip155:84532',
        asset: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
        currency: 'USDC',
        payTo: '0x000000000000000000000000000000000000dEaD',
        freeEndpoints: ['GET /health', 'GET /rules', 'POST /analyze'],
        paidEndpoints: [
          {
            method: 'POST',
            path: '/batch',
            priceUsd: 0.005,
            amountAtomic: '5000',
            asset: 'USDC',
            network: 'base',
            description: 'Batch-audit up to 25 GitHub Actions workflows in one call with aggregate score & SARIF export'
          }
        ],
        routes: [
          {
            method: 'POST',
            path: '/batch',
            priceUsd: 0.005,
            amountAtomic: '5000',
            scheme: 'exact',
            description: 'Batch-audit up to 25 GitHub Actions workflows in one call with aggregate score & SARIF export'
          }
        ]
      };
      return jsonResponse(manifest);
    }

    if (request.method === 'POST' && pathname === '/batch') {
      const paymentHeader = request.headers.get('x-payment') || request.headers.get('payment-signature');
      if (!paymentHeader) {
        const body402 = {
          ok: false,
          error: 'Payment Required',
          x402Version: 2,
          accepts: [{
            scheme: 'exact',
            network: 'eip155:84532',
            asset: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
            amount: '5000',
            maxAmountRequired: '5000',
            resource: '/batch',
            description: 'Batch-audit up to 25 GitHub Actions workflows ($0.005 USDC)'
          }],
          note: 'Single-file POST /analyze is free. Provide PAYMENT-SIGNATURE or X-PAYMENT header for multi-file POST /batch ($0.005 USDC).'
        };
        const b64Hdr = Buffer.from(JSON.stringify(body402)).toString('base64');
        return new Response(JSON.stringify(body402, null, 2), {
          status: 402,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'X-402-Version': '2',
            'PAYMENT-REQUIRED': b64Hdr,
            ...CORS_HEADERS
          }
        });
      }
      let body;
      try {
        body = JSON.parse(await request.text());
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON body. Expected { "workflows": [{ "filename", "yaml" }] }' }, 400);
      }
      const list = Array.isArray(body.workflows) ? body.workflows.slice(0, 25) : [];
      if (!list.length) {
        return jsonResponse({ ok: false, error: 'Missing non-empty "workflows" array' }, 400);
      }
      const results = list.map((w, idx) => analyzeWorkflow(String(w?.yaml || ''), String(w?.filename || `workflow-${idx + 1}.yml`)));
      const avgScore = Math.round(results.reduce((a, r) => a + r.score, 0) / results.length);
      return jsonResponse({ ok: true, count: results.length, average_score: avgScore, results }, 200);
    }

    if (request.method === 'GET' && pathname === '/rules') {
      return jsonResponse({ ok: true, count: RULES.length, rules: RULES });
    }

    if (request.method === 'POST' && pathname === '/analyze') {
      const contentLen = Number(request.headers.get('content-length') || 0);
      if (contentLen > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: 'Payload too large (max 128 KiB)' }, 413);
      }
      let raw;
      try {
        raw = await request.text();
      } catch {
        return jsonResponse({ ok: false, error: 'Failed to read request body' }, 400);
      }
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: 'Payload too large (max 128 KiB)' }, 413);
      }

      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON body. Expected { "yaml": "...", "filename": "...", "format": "json|sarif|markdown" }' }, 400);
      }

      const yaml = typeof body.yaml === 'string' ? body.yaml : '';
      const filename = typeof body.filename === 'string' && body.filename.trim()
        ? body.filename.trim().slice(0, 200)
        : '.github/workflows/ci.yml';
      const format = typeof body.format === 'string' ? body.format.toLowerCase() : 'json';

      const analysis = analyzeWorkflow(yaml, filename);

      if (format === 'sarif') {
        const sarif = toSarif(analysis);
        return new Response(JSON.stringify(sarif, null, 2), {
          status: 200,
          headers: { 'Content-Type': 'application/sarif+json; charset=utf-8', ...CORS_HEADERS }
        });
      }

      if (format === 'markdown') {
        const md = toMarkdown(analysis);
        return new Response(md, {
          status: 200,
          headers: { 'Content-Type': 'text/markdown; charset=utf-8', ...CORS_HEADERS }
        });
      }

      return jsonResponse({ ok: true, filename, analysis });
    }

    return jsonResponse({ ok: false, error: 'Not found', endpoints: ['GET /health', 'GET /rules', 'GET /.well-known/x402', 'POST /analyze', 'POST /batch'] }, 404);
  }
};
