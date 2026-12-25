# `vscode-lexgraph-lah`

Zero-bloat VS Code / Cursor extension launching the `lexgraph-lah` Contract-as-Code JSON-RPC 2.0 LSP server (`lexgraph-lah lsp --stdio`).

## Features
- Real-time diagnostics for `Act 709` (72h), `Act 854` (6h), BNM's incident notice (2h, where the contract concerns a financial institution), `Act 378` (stamping within 30 days), `Act 53` (MyInvois > RM 10k), `Act 873` and related rules (Rule of 78), and Cap Illusion witnesses.
- `textDocument/codeLens` top summary & per-clause compliance lens.
- `textDocument/definition` jump-to-definition for defined terms and Clause/Schedule cross-references.
- Zero LLM tokens (`$0.00 USD`), zero Node build pipeline.

## Quickstart
1. Open `editors/vscode-lexgraph-lah` in VS Code or symlink into `~/.vscode/extensions/`.
2. Configure `lexgraphLah.asOfDate`, `lexgraphLah.territory`, and `lexgraphLah.tcvMyr` in Workspace Settings.
