import fs from "node:fs";
import { Type } from "@sinclair/typebox";

export default function (pi) {
  pi.registerTool({
    name: "gha_audit_workflow",
    label: "GHA Guard Audit",
    description: "Audit a GitHub Actions workflow YAML file or string using the live gha-guard Cloudflare Worker API (8 security & CI-perf rules, JSON/SARIF/Markdown).",
    parameters: Type.Object({
      path: Type.Optional(Type.String({ description: "Path to a .yml/.yaml workflow file" })),
      yaml: Type.Optional(Type.String({ description: "Raw workflow YAML text (if path is omitted)" })),
      format: Type.Optional(Type.String({ description: "Output format: json | sarif | markdown (default json)" }))
    }),
    async execute(_toolCallId, params) {
      let yamlText = params.yaml || "";
      let filename = params.path || ".github/workflows/ci.yml";
      if (!yamlText && params.path) {
        yamlText = fs.readFileSync(params.path, "utf8");
      }
      if (!yamlText.trim()) {
        return { content: [{ type: "text", text: "Error: provide either `path` or non-empty `yaml`." }], details: { ok: false } };
      }
      const format = (params.format || "json").toLowerCase();
      const res = await fetch("https://an-devon-gha-guard.moonlightlabs.workers.dev/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ yaml: yamlText, filename, format })
      });
      const text = await res.text();
      return {
        content: [{ type: "text", text: `HTTP ${res.status}\n${text.slice(0, 6000)}` }],
        details: { ok: res.ok, status: res.status, format }
      };
    }
  });
}
