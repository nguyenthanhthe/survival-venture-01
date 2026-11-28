# Sanitizing MCP Server Configs (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`) Before Sharing or Committing

Developers configuring **Model Context Protocol (MCP)** servers for Claude Desktop, Cursor, Windsurf, or VS Code routinely store live API keys (`BRAVE_API_KEY`, `FIRECRAWL_API_KEY`, `GITHUB_PERSONAL_ACCESS_TOKEN`, `EXA_API_KEY`, `E2B_API_KEY`, `DATABASE_URL`) directly inside `"env": { ... }` blocks in JSON config files.

Sharing a broken MCP config in a GitHub Issue, Discord thread, Slack channel, or AI chat — or committing `.cursor/mcp.json` to a repository — leaks every connected tool credential at once.

**RedacTrail** detects **112 secret rules across 104+ providers** and sanitizes JSON MCP configs **100% locally** while keeping valid JSON structure intact.

- **Try in browser (zero upload):** [nguyenthanhthe.github.io/survival-venture-01/redactrail/](https://nguyenthanhthe.github.io/survival-venture-01/redactrail/) (click **MCP Config (`mcp.json`)** sample)
- **Commercial Pro / Team (Batch ZIP + Policy YAML + Compliance HTML):** [zeroegress-devsec-suite.pages.dev/pricing/](https://zeroegress-devsec-suite.pages.dev/pricing/)

---

## 1. Scrub an MCP Config Locally with the Standalone CLI

```bash
curl -fsSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/redactrail.mjs
curl -fsSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt

# Scrub secrets while preserving valid JSON syntax for sharing or support tickets
node redactrail.mjs scan claude_desktop_config.json --mode mask --out claude_desktop_config.safe.json

# Or tokenize reversibly before asking an LLM to debug your MCP server args
node redactrail.mjs scan .cursor/mcp.json --mode tokenize --out mcp.safe.json --vault mcp.vault.json
```

## 2. Block Accidental `.cursor/mcp.json` Commits via `pre-commit`

Add ZeroEgress to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/nguyenthanhthe/survival-venture-01
    rev: v1.4.0
    hooks:
      - id: redactrail-scan
      - id: pipeguard-audit
```

Every `git commit` scans staged files locally against 112 secret patterns (`Brave Search`, `Firecrawl`, `E2B`, `Browserbase`, `Tavily`, `LangSmith`, `Pinecone`, `xAI`, `OpenAI`, `Anthropic`, `GitHub`, `Stripe`, `Postgres`/`Redis` URIs, and more) and blocks the commit with exit code `1` if any secret is present.

## 3. Pin Ephemeral MCP Packages in CI (`PG-GHA-028`)

When running MCP inspectors or CLI agents inside GitHub Actions, **PipeGuard** (`PG-GHA-028`) flags unpinned `npx -y <pkg>`, `uvx <pkg>`, and `pipx run <pkg>` invocations that pull mutable remote packages into CI jobs with access to repository secrets. Always pin exact versions (e.g., `npx -y @org/tool@1.2.3` or `uvx tool==1.2.3`).
