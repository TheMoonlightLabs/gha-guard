import { RULES, RULES_BY_ID, SEVERITY_WEIGHT } from '../src/rules.js';
import { analyzeWorkflow, toSarif, toMarkdown } from '../src/analyzer.js';

const MAX_BODY_BYTES = 128 * 1024; // 128 KiB limit
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization'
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
        version: '1.0.0',
        rules_count: RULES.length,
        endpoints: ['GET /health', 'GET /rules', 'POST /analyze'],
        repo: 'https://github.com/TheMoonlightLabs/gha-guard'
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

    return jsonResponse({ ok: false, error: 'Not found' }, 404);
  }
};
