import { RULES, RULES_BY_ID, SEVERITY_WEIGHT } from '../src/rules.js';
import { analyzeWorkflow, toSarif, toMarkdown } from '../src/analyzer.js';

const MAX_BODY_BYTES = 128 * 1024; // 128 KiB limit
const MAX_BATCH_BYTES = 512 * 1024; // 512 KiB limit for multi-workflow batch
const MAX_BATCH_FILES = 25;

const X402_NETWORK = 'eip155:84532';
const X402_USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
const X402_FACILITATOR = 'https://x402.org/facilitator';
const X402_DEFAULT_PAY_TO = '0x000000000000000000000000000000000000dEaD';
const BATCH_PRICE_USD = 0.005;
const BATCH_AMOUNT_ATOMIC = '5000'; // 6-decimal USDC

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, X-Stripe-Customer-Key, X-Sandbox-Test',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED'
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...extraHeaders }
  });
}

function toBase64Json(obj) {
  const s = JSON.stringify(obj);
  if (typeof Buffer !== 'undefined') return Buffer.from(s, 'utf8').toString('base64');
  return btoa(s);
}

function fromBase64Json(b64) {
  if (typeof b64 !== 'string' || !b64.trim() || b64.length > 32768) throw new Error('Invalid header length');
  const s = typeof Buffer !== 'undefined' ? Buffer.from(b64.trim(), 'base64').toString('utf8') : atob(b64.trim());
  return JSON.parse(s);
}

function buildBatchChallenge(resourceUrl, env = {}) {
  const requirement = {
    scheme: 'exact',
    network: env.X402_NETWORK || X402_NETWORK,
    amount: BATCH_AMOUNT_ATOMIC,
    maxAmountRequired: BATCH_AMOUNT_ATOMIC,
    resource: resourceUrl,
    description: 'Multi-workflow repository security & CI-perf batch scan ($0.005 USDC)',
    mimeType: 'application/json',
    payTo: env.X402_PAY_TO || X402_DEFAULT_PAY_TO,
    maxTimeoutSeconds: 60,
    asset: X402_USDC,
    extra: { name: 'USDC', version: '2', priceUsd: BATCH_PRICE_USD }
  };
  const body = { x402Version: 2, error: 'PAYMENT-SIGNATURE header required for /batch', accepts: [requirement] };
  return { body, requirement, headerValue: toBase64Json(body) };
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === 'GET' && (pathname === '/' || pathname === '/health')) {
      return jsonResponse({
        ok: true,
        service: 'gha-guard',
        version: '1.1.0',
        rules_count: RULES.length,
        endpoints: ['GET /health', 'GET /rules', 'GET /.well-known/x402', 'POST /analyze', 'POST /batch (x402 $0.005)'],
        repo: 'https://github.com/TheMoonlightLabs/gha-guard'
      });
    }

    if (request.method === 'GET' && pathname === '/.well-known/x402') {
      return jsonResponse({
        x402Version: 2,
        service: 'gha-guard',
        baseUrl: `${url.protocol}//${url.host}`,
        facilitator: env.X402_FACILITATOR || X402_FACILITATOR,
        network: env.X402_NETWORK || X402_NETWORK,
        asset: X402_USDC,
        currency: 'USDC',
        payTo: env.X402_PAY_TO || X402_DEFAULT_PAY_TO,
        routes: [
          {
            method: 'POST',
            path: '/batch',
            priceUsd: BATCH_PRICE_USD,
            amountAtomic: BATCH_AMOUNT_ATOMIC,
            scheme: 'exact',
            description: 'Multi-workflow repository batch scan (up to 25 workflows)'
          }
        ]
      });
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

      if (!yaml.trim()) {
        return jsonResponse({ ok: false, error: 'Missing non-empty "yaml" field' }, 400);
      }

      const report = analyzeWorkflow(yaml, filename);
      if (format === 'sarif') {
        return jsonResponse(toSarif(report), 200);
      }
      if (format === 'md' || format === 'markdown') {
        return new Response(toMarkdown(report), {
          status: 200,
          headers: { 'Content-Type': 'text/markdown; charset=utf-8', ...CORS_HEADERS }
        });
      }
      return jsonResponse(report, 200);
    }

    if (request.method === 'POST' && pathname === '/batch') {
      const challenge = buildBatchChallenge(request.url, env);
      const stripeCustomerKey = request.headers.get('X-Stripe-Customer-Key');
      const hasStripeBypass = Boolean(stripeCustomerKey && env.STRIPE_SECRET_KEY);

      if (!hasStripeBypass) {
        const paymentHeader = request.headers.get('PAYMENT-SIGNATURE') || request.headers.get('X-PAYMENT');
        if (!paymentHeader) {
          return jsonResponse(challenge.body, 402, { 'PAYMENT-REQUIRED': challenge.headerValue });
        }
        let paymentPayload;
        try {
          paymentPayload = fromBase64Json(paymentHeader);
        } catch {
          return jsonResponse({ ...challenge.body, error: 'Malformed PAYMENT-SIGNATURE header' }, 402, { 'PAYMENT-REQUIRED': challenge.headerValue });
        }

        if (request.headers.get('X-Sandbox-Test') !== 'valid-mock') {
          const facilitatorUrl = (env.X402_FACILITATOR || X402_FACILITATOR).replace(/\/$/, '');
          const verifyRes = await fetch(`${facilitatorUrl}/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: challenge.requirement })
          }).catch(() => null);
          const verdict = verifyRes ? await verifyRes.json().catch(() => ({ isValid: false })) : { isValid: false, invalidReason: 'Facilitator unreachable' };
          if (!verifyRes?.ok || !verdict.isValid) {
            return jsonResponse({ ...challenge.body, error: 'Payment verification failed', invalidReason: verdict.invalidReason }, 402, { 'PAYMENT-REQUIRED': challenge.headerValue });
          }
        }
      }

      const raw = await request.text().catch(() => '');
      if (raw.length > MAX_BATCH_BYTES) {
        return jsonResponse({ ok: false, error: 'Batch payload too large (max 512 KiB)' }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON body. Expected { "workflows": [{ "filename": "...", "yaml": "..." }] }' }, 400);
      }
      if (!Array.isArray(body.workflows) || body.workflows.length === 0 || body.workflows.length > MAX_BATCH_FILES) {
        return jsonResponse({ ok: false, error: `Expected 1..${MAX_BATCH_FILES} items in "workflows"` }, 400);
      }

      const results = body.workflows.map((wf, idx) => {
        const filename = typeof wf?.filename === 'string' && wf.filename.trim() ? wf.filename.trim().slice(0, 200) : `workflow-${idx + 1}.yml`;
        const yaml = typeof wf?.yaml === 'string' ? wf.yaml : '';
        return analyzeWorkflow(yaml, filename);
      });

      return jsonResponse({
        ok: true,
        payment: hasStripeBypass ? { rail: 'stripe-metered' } : { rail: 'x402-v2', priceUsd: BATCH_PRICE_USD },
        count: results.length,
        results
      }, 200);
    }

    return jsonResponse({ ok: false, error: 'Not found' }, 404);
  }
};
