// Zero-bloat stdio LSP launcher for lexgraph-lah (no build step required).
"use strict";

const { spawn } = require("child_process");
const vscode = require("vscode");

let clientProc = null;

function readConfig() {
  const cfg = vscode.workspace.getConfiguration("lexgraphLah");
  return {
    command: cfg.get("command", "uv run lexgraph-lah lsp --stdio"),
    initializationOptions: {
      asOfDate: cfg.get("asOfDate", "2026-09-15"),
      territory: cfg.get("territory", "All Malaysia"),
      tcvMyr: cfg.get("tcvMyr", "500000.00"),
    },
  };
}

function sendJsonRpc(proc, payload) {
  if (!proc || proc.killed || !proc.stdin.writable) return;
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  proc.stdin.write(`Content-Length: ${body.length}\r\n\r\n`);
  proc.stdin.write(body);
}

function activate(context) {
  const cfg = readConfig();
  const parts = cfg.command.split(/\s+/).filter(Boolean);
  clientProc = spawn(parts[0], parts.slice(1), { stdio: ["pipe", "pipe", "pipe"] });
  sendJsonRpc(clientProc, {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      processId: process.pid,
      rootUri: null,
      initializationOptions: cfg.initializationOptions,
    },
  });
  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((ev) => {
      if (ev.affectsConfiguration("lexgraphLah")) {
        const next = readConfig();
        sendJsonRpc(clientProc, {
          jsonrpc: "2.0",
          method: "workspace/didChangeConfiguration",
          params: { settings: { lexgraphLah: next.initializationOptions } },
        });
      }
    }),
    { dispose: () => deactivate() }
  );
}

function deactivate() {
  if (clientProc && !clientProc.killed) {
    sendJsonRpc(clientProc, { jsonrpc: "2.0", id: 99, method: "shutdown" });
    sendJsonRpc(clientProc, { jsonrpc: "2.0", method: "exit" });
    clientProc.kill();
    clientProc = null;
  }
}

module.exports = { activate, deactivate };
