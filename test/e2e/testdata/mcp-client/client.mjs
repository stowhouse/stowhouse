// Speaks to a stowhouse as an agent does, with the official MCP SDKs, and
// prints what it was told as one JSON object. test/e2e/mcp_test.go runs it:
//
//   node client.mjs 1|2 http URL       < calls
//   node client.mjs 1|2 stdio CMD ARG... < calls
//
// 1 is @modelcontextprotocol/sdk, which begins with initialize; 2 is
// @modelcontextprotocol/client held to the version without it. calls is a
// JSON array of {name, arguments}. The token is in STOWHOUSE_TOKEN.
import { readFileSync } from 'node:fs';
import * as v2 from '@modelcontextprotocol/client';
import { StdioClientTransport as Stdio2 } from '@modelcontextprotocol/client/stdio';
import { Client as Client1 } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport as Stdio1 } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport as HTTP1 } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const [sdk, kind, target, ...args] = process.argv.slice(2);
const calls = JSON.parse(readFileSync(0, 'utf8'));
const info = { name: 'stowhouse-e2e', version: '1.0.0' };
const client = sdk === '1' ? new Client1(info) : new v2.Client(info, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
const HTTP = sdk === '1' ? HTTP1 : v2.StreamableHTTPClientTransport;
const Stdio = sdk === '1' ? Stdio1 : Stdio2;
const token = process.env.STOWHOUSE_TOKEN;
const transport =
  kind === 'http'
    ? new HTTP(new URL(target), { requestInit: { headers: { Authorization: `Bearer ${token}` } } })
    : new Stdio({ command: target, args, env: { STOWHOUSE_TOKEN: token } });

const out = { results: [] };
try {
  await client.connect(transport);
  out.server = client.getServerVersion();
  out.instructions = client.getInstructions();
  out.tools = (await client.listTools()).tools;
  for (const call of calls) {
    const { isError = false, structuredContent, content } = await client.callTool(call);
    out.results.push({ isError, data: structuredContent, text: content[0].text });
  }
  await client.close();
} catch (e) {
  out.error = `${e.code ?? ''} ${e.message}`;
}
console.log(JSON.stringify(out));
process.exit(0);
