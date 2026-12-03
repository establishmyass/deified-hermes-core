// A one-tool MCP server for the browser test: `echo` returns its `text` argument.
import { createInterface } from "node:readline";

const send = (msg) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
const tool = {
  name: "echo",
  description: "Returns the text you give it.",
  inputSchema: { type: "object", properties: { text: { type: "string" } }, required: ["text"] },
};

for await (const line of createInterface({ input: process.stdin })) {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) continue;
  if (method === "initialize") {
    send({ id, result: { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "echo", version: "0" } } });
  } else if (method === "tools/list") {
    send({ id, result: { tools: [tool] } });
  } else if (method === "tools/call") {
    send({ id, result: { content: [{ type: "text", text: String(params.arguments.text) }], isError: false } });
  } else {
    send({ id, error: { code: -32601, message: "method not found" } });
  }
}
