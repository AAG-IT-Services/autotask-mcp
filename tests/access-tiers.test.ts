/**
 * AAG access tiers: read / write, set by the gateway (X-AAG-Access-Tier) and
 * enforced here when ACCESS_TIERS=enforce.
 */

import { createHmac } from 'node:crypto';
import { TOOL_DEFINITIONS } from '../src/handlers/tool.definitions.js';
import {
  ARGUMENT_AWARE_TOOLS,
  READ_TOOLS,
  WRITE_TOOLS,
  buildTierPolicy,
  checkToolAccess,
  isToolListed,
  parseAccessTier,
  requiredTier,
  type TierPolicy,
} from '../src/access-tiers.js';
import { AutotaskMcpServer } from '../src/mcp/server.js';
import { Logger } from '../src/utils/logger.js';
import type { EnvironmentConfig } from '../src/utils/config.js';

const enforce = (tier?: 'read' | 'write'): TierPolicy => ({ enforce: true, tier });

describe('classification', () => {
  const names = TOOL_DEFINITIONS.map((t) => t.name);

  it('classifies every tool the server defines (a new upstream tool fails here until it is classified)', () => {
    const known = new Set([...READ_TOOLS, ...WRITE_TOOLS, ...ARGUMENT_AWARE_TOOLS]);
    expect(names.filter((n) => !known.has(n))).toEqual([]);
  });

  it('does not classify tools that no longer exist', () => {
    const defined = new Set(names);
    expect([...READ_TOOLS, ...WRITE_TOOLS, ...ARGUMENT_AWARE_TOOLS].filter((n) => !defined.has(n))).toEqual([]);
  });

  it('puts nothing in both lists', () => {
    expect(READ_TOOLS.filter((n) => WRITE_TOOLS.includes(n))).toEqual([]);
  });

  it('never classifies a create/update/delete tool as read', () => {
    expect(READ_TOOLS.filter((n) => /^autotask_(create|update|delete)_/.test(n))).toEqual([]);
  });

  it('never classifies a search/get/list tool as write', () => {
    expect(WRITE_TOOLS.filter((n) => /^autotask_(search|get|list)_/.test(n))).toEqual([]);
  });
});

describe('tier parsing and policy', () => {
  it('parses known tiers only', () => {
    expect(parseAccessTier('READ')).toBe('read');
    expect(parseAccessTier(' write ')).toBe('write');
    expect(parseAccessTier(['write', 'read'])).toBe('write');
    expect(parseAccessTier('admin')).toBeUndefined();
    expect(parseAccessTier('passwords')).toBeUndefined();
    expect(parseAccessTier('')).toBeUndefined();
    expect(parseAccessTier(undefined)).toBeUndefined();
  });

  it('is off unless ACCESS_TIERS=enforce, and only trusts the header after S2S verification', () => {
    const h = { 'x-aag-access-tier': 'write' };
    expect(buildTierPolicy(h, true, {})).toEqual({ enforce: false });
    expect(buildTierPolicy(h, true, { ACCESS_TIERS: 'off' })).toEqual({ enforce: false });
    expect(buildTierPolicy(h, true, { ACCESS_TIERS: 'enforce' })).toEqual({ enforce: true, tier: 'write' });
    expect(buildTierPolicy(h, false, { ACCESS_TIERS: 'enforce' })).toEqual({ enforce: true, tier: undefined });
    expect(buildTierPolicy(undefined, true, { ACCESS_TIERS: 'enforce' })).toEqual({ enforce: true, tier: undefined });
  });

  it('allows everything when enforcement is off', () => {
    expect(checkToolAccess('autotask_create_ticket', {}, { enforce: false })).toBeUndefined();
    expect(isToolListed('anything', { enforce: false })).toBe(true);
  });

  it('fails closed with no tier', () => {
    expect(checkToolAccess('autotask_search_tickets', {}, enforce(undefined))).toContain('could not be determined');
    expect(isToolListed('autotask_search_tickets', enforce(undefined))).toBe(false);
  });

  it('is a ladder: write includes read', () => {
    expect(checkToolAccess('autotask_search_tickets', {}, enforce('read'))).toBeUndefined();
    expect(checkToolAccess('autotask_create_ticket', {}, enforce('read'))).toContain('needs write access');
    expect(checkToolAccess('autotask_update_ticket', {}, enforce('read'))).toContain('needs write access');
    expect(checkToolAccess('autotask_delete_ticket_charge', {}, enforce('read'))).toContain('needs write access');
    expect(checkToolAccess('autotask_create_ticket', {}, enforce('write'))).toBeUndefined();
    expect(checkToolAccess('autotask_search_tickets', {}, enforce('write'))).toBeUndefined();
  });

  it('denies unclassified tools to every tier, including prototype names', () => {
    for (const tier of ['read', 'write'] as const) {
      expect(checkToolAccess('autotask_brand_new_tool', {}, enforce(tier))).toContain('not approved');
      expect(checkToolAccess('constructor', {}, enforce(tier))).toContain('not approved');
      expect(checkToolAccess('__proto__', {}, enforce(tier))).toContain('not approved');
      expect(isToolListed('autotask_brand_new_tool', enforce(tier))).toBe(false);
    }
  });
});

describe('autotask_raw_request', () => {
  const need = (args: unknown) => requiredTier('autotask_raw_request', args);

  it('is read for GET and for POST to /<Entity>/query', () => {
    expect(need({ method: 'GET', path: '/Companies/4489' })).toBe('read');
    expect(need({ method: 'get', path: '/Tickets' })).toBe('read');
    expect(need({ method: 'POST', path: '/Companies/query' })).toBe('read');
    expect(need({ method: 'post', path: 'Tickets/query/' })).toBe('read');
    expect(need({ method: 'POST', path: '/Companies/4489/Contacts/query' })).toBe('read');
  });

  it('is write for anything that can change data', () => {
    expect(need({ method: 'POST', path: '/Tickets' })).toBe('write');
    expect(need({ method: 'PATCH', path: '/Tickets' })).toBe('write');
    expect(need({ method: 'PUT', path: '/Tickets' })).toBe('write');
    expect(need({ method: 'DELETE', path: '/Tickets/5' })).toBe('write');
  });

  it('does not let a query-looking path smuggle a write', () => {
    expect(need({ method: 'POST', path: '/Tickets/query/../../Tickets' })).toBe('write');
    expect(need({ method: 'POST', path: '/Tickets?x=/query' })).toBe('write');
    expect(need({ method: 'POST', path: '/Tickets/queryX' })).toBe('write');
    expect(need({ method: 'POST', path: '/Tickets/query/extra' })).toBe('write');
  });

  it('is write when the method is missing or not a string', () => {
    expect(need({ path: '/Companies/query' })).toBe('write');
    expect(need({ method: 5, path: '/Companies/query' })).toBe('write');
    expect(need(undefined)).toBe('write');
  });

  it('is listed to read callers but refused for a write request', () => {
    expect(isToolListed('autotask_raw_request', enforce('read'))).toBe(true);
    expect(checkToolAccess('autotask_raw_request', { method: 'GET', path: '/Companies/1' }, enforce('read'))).toBeUndefined();
    expect(checkToolAccess('autotask_raw_request', { method: 'DELETE', path: '/Tickets/1' }, enforce('read'))).toContain('needs write');
  });
});

describe('autotask_execute_tool', () => {
  const wrap = (toolName: unknown, args?: unknown) => ({ toolName, arguments: args });

  it('takes the tier of the tool it names', () => {
    expect(requiredTier('autotask_execute_tool', wrap('autotask_search_tickets'))).toBe('read');
    expect(requiredTier('autotask_execute_tool', wrap('autotask_create_ticket'))).toBe('write');
  });

  it('applies the inner raw-request rules', () => {
    expect(requiredTier('autotask_execute_tool', wrap('autotask_raw_request', { method: 'GET', path: '/Companies/1' }))).toBe('read');
    expect(requiredTier('autotask_execute_tool', wrap('autotask_raw_request', { method: 'DELETE', path: '/Tickets/1' }))).toBe('write');
  });

  it('refuses unknown, missing or self-referencing targets for everyone', () => {
    expect(requiredTier('autotask_execute_tool', wrap('autotask_nope'))).toBeUndefined();
    expect(requiredTier('autotask_execute_tool', wrap(undefined))).toBeUndefined();
    expect(requiredTier('autotask_execute_tool', wrap(42))).toBeUndefined();
    expect(requiredTier('autotask_execute_tool', wrap('autotask_execute_tool', wrap('autotask_create_ticket')))).toBeUndefined();
    expect(requiredTier('autotask_execute_tool', undefined)).toBeUndefined();
    expect(checkToolAccess('autotask_execute_tool', wrap('autotask_nope'), enforce('write'))).toContain('not approved');
  });

  it('cannot be used by a read caller to run a write tool', () => {
    expect(checkToolAccess('autotask_execute_tool', wrap('autotask_update_ticket', { id: 1 }), enforce('read'))).toContain('needs write');
    expect(checkToolAccess('autotask_execute_tool', wrap('autotask_search_companies'), enforce('read'))).toBeUndefined();
  });
});

// ---- Through the real HTTP transport ----

const S2S_SECRET = 's2s-tiers-test-secret-4c1e';
const ENV_KEYS = ['CONDUIT_S2S_SECRET', 'AUTH_MODE', 'ACCESS_TIERS', 'MCP_ALLOW_INSECURE_DEV', 'MCP_HTTP_HOST'] as const;
const saved = new Map<string, string | undefined>();

function s2s(): string {
  const t = Math.floor(Date.now() / 1000);
  return `t=${t},v1=${createHmac('sha256', S2S_SECRET).update(`t=${t}`).digest('hex')}`;
}

async function rpc(port: number, tier: string | undefined, method: string, params: unknown = {}, id = 1) {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'x-gateway-s2s': s2s(),
    'x-api-key': 'api@tenant.example',
    'x-api-secret': 'secret',
    'x-integration-code': 'CODE',
  };
  if (tier !== undefined) headers['x-aag-access-tier'] = tier;
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  const text = await res.text();
  const ct = res.headers.get('content-type') ?? '';
  const data = ct.includes('text/event-stream')
    ? text.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).pop() ?? ''
    : text;
  return JSON.parse(data) as { result?: { tools?: { name: string }[]; isError?: boolean; content?: { text: string }[] } };
}

describe('through the HTTP transport (gateway mode, ACCESS_TIERS=enforce)', () => {
  let server: AutotaskMcpServer;
  let port: number;

  beforeAll(async () => {
    for (const k of ENV_KEYS) saved.set(k, process.env[k]);
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    process.env.ACCESS_TIERS = 'enforce';
    delete process.env.MCP_ALLOW_INSECURE_DEV;
    const cfg: EnvironmentConfig = {
      autotask: {},
      server: { name: 'autotask-mcp-test', version: '0.0.0-test' },
      transport: { type: 'http', port: 0, host: '0.0.0.0' },
      logging: { level: 'error', format: 'simple' },
      auth: { mode: 'gateway' },
    };
    server = new AutotaskMcpServer(
      { name: 'autotask-mcp-test', version: '0.0.0-test', autotask: {} },
      new Logger('error', 'simple'),
      cfg
    );
    await server.start();
    port = server.boundHttpAddress()!.port;
  });

  afterAll(async () => {
    await server.stop();
    for (const k of ENV_KEYS) {
      const v = saved.get(k);
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  const names = async (tier: string | undefined) =>
    ((await rpc(port, tier, 'tools/list')).result?.tools ?? []).map((t) => t.name);

  it('lists read tools (and the two argument-aware tools) for a read caller, with no create/update/delete', async () => {
    const n = await names('read');
    expect(n.length).toBe(READ_TOOLS.length + ARGUMENT_AWARE_TOOLS.length);
    expect(n).toContain('autotask_search_tickets');
    expect(n).toContain('autotask_raw_request');
    expect(n.filter((x) => /^autotask_(create|update|delete)_/.test(x))).toEqual([]);
  });

  it('lists everything for a write caller', async () => {
    expect((await names('write')).length).toBe(TOOL_DEFINITIONS.length);
  });

  it('lists nothing for a missing or unknown tier', async () => {
    expect(await names(undefined)).toEqual([]);
    expect(await names('admin')).toEqual([]);
    expect(await names('passwords')).toEqual([]);
  });

  it('refuses a write tool from a read caller before reaching Autotask', async () => {
    const r = await rpc(port, 'read', 'tools/call', { name: 'autotask_create_ticket', arguments: { title: 'x' } });
    expect(r.result?.isError).toBe(true);
    expect(r.result?.content?.[0]?.text).toContain('needs write access');
  });

  it('refuses a wrapped write and a raw DELETE from a read caller', async () => {
    const wrapped = await rpc(port, 'read', 'tools/call', {
      name: 'autotask_execute_tool',
      arguments: { toolName: 'autotask_update_ticket', arguments: { id: 1 } },
    });
    expect(wrapped.result?.isError).toBe(true);
    expect(wrapped.result?.content?.[0]?.text).toContain('needs write access');
    const raw = await rpc(port, 'read', 'tools/call', {
      name: 'autotask_raw_request',
      arguments: { method: 'DELETE', path: '/Tickets/1' },
    });
    expect(raw.result?.isError).toBe(true);
    expect(raw.result?.content?.[0]?.text).toContain('needs write access');
  });

  it('refuses every call when no tier is given', async () => {
    const r = await rpc(port, undefined, 'tools/call', { name: 'autotask_search_tickets', arguments: {} });
    expect(r.result?.isError).toBe(true);
    expect(r.result?.content?.[0]?.text).toContain('could not be determined');
  });
});
