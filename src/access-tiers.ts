/**
 * AAG access tiers (AAG addition, not part of the upstream project).
 *
 * The gateway decides what a person may do and tells this server through the
 * X-AAG-Access-Tier header (read | write). The header is only trusted when the
 * request carried a valid X-Gateway-S2S signature, and the gateway removes any
 * copy of the header a caller sends. Autotask impersonation (a separate gateway
 * feature) limits what a person can do to what their own security level allows;
 * tiers add a simple read-only versus read-write switch on top of it.
 *
 * Tiers form a ladder: write includes read.
 *
 * Enforcement is switched on with ACCESS_TIERS=enforce. When it is on:
 *  - a missing or unrecognised tier means NO access (fail closed),
 *  - a tool missing from the lists below is denied to everyone, so a tool added
 *    by a sync from upstream stays blocked until it is classified here.
 * When it is off (the default, including stdio/local use) nothing changes.
 *
 * Two escape-hatch tools need their arguments looked at:
 *  - autotask_raw_request is read only for GET, or POST to /<Entity>/query;
 *    anything else (POST, PATCH, PUT, DELETE) needs write.
 *  - autotask_execute_tool runs another tool by name, so the tier of the tool
 *    it names (and that tool's arguments) applies. It may not run itself.
 */

export type AccessTier = 'read' | 'write';

export const ACCESS_TIER_HEADER = 'x-aag-access-tier';

const RANK: Record<AccessTier, number> = { read: 1, write: 2 };

export const READ_TOOLS: readonly string[] = [
  'autotask_get_billing_item',
  'autotask_get_company_note',
  'autotask_get_company_site_configuration',
  'autotask_get_contract',
  'autotask_get_contract_recurring_lines',
  'autotask_get_expense_report',
  'autotask_get_field_info',
  'autotask_get_invoice_details',
  'autotask_get_opportunity',
  'autotask_get_product',
  'autotask_get_project_note',
  'autotask_get_quote',
  'autotask_get_quote_item',
  'autotask_get_service',
  'autotask_get_service_bundle',
  'autotask_get_service_call',
  'autotask_get_ticket_attachment',
  'autotask_get_ticket_charge',
  'autotask_get_ticket_details',
  'autotask_get_ticket_history',
  'autotask_get_ticket_note',
  'autotask_get_ticket_note_attachment',
  'autotask_list_categories',
  'autotask_list_category_tools',
  'autotask_list_expiring_contracts',
  'autotask_list_phases',
  'autotask_list_queues',
  'autotask_list_ticket_priorities',
  'autotask_list_ticket_statuses',
  'autotask_router',
  'autotask_search_billing_item_approval_levels',
  'autotask_search_billing_items',
  'autotask_search_companies',
  'autotask_search_company_notes',
  'autotask_search_configuration_items',
  'autotask_search_contacts',
  'autotask_search_contract_service_bundle_units',
  'autotask_search_contract_service_bundles',
  'autotask_search_contract_service_units',
  'autotask_search_contract_services',
  'autotask_search_contracts',
  'autotask_search_expense_reports',
  'autotask_search_invoices',
  'autotask_search_opportunities',
  'autotask_search_products',
  'autotask_search_project_notes',
  'autotask_search_projects',
  'autotask_search_quote_items',
  'autotask_search_quotes',
  'autotask_search_resource_roles',
  'autotask_search_resources',
  'autotask_search_service_bundles',
  'autotask_search_service_call_ticket_resources',
  'autotask_search_service_call_tickets',
  'autotask_search_service_calls',
  'autotask_search_services',
  'autotask_search_tasks',
  'autotask_search_ticket_attachments',
  'autotask_search_ticket_charges',
  'autotask_search_ticket_checklist_items',
  'autotask_search_ticket_history',
  'autotask_search_ticket_note_attachments',
  'autotask_search_ticket_notes',
  'autotask_search_tickets',
  'autotask_search_time_entries',
  'autotask_test_connection',
];

export const WRITE_TOOLS: readonly string[] = [
  'autotask_create_company',
  'autotask_create_company_note',
  'autotask_create_contact',
  'autotask_create_contract',
  'autotask_create_contract_service',
  'autotask_create_contracts_bulk',
  'autotask_create_expense_item',
  'autotask_create_expense_report',
  'autotask_create_opportunity',
  'autotask_create_phase',
  'autotask_create_project',
  'autotask_create_project_note',
  'autotask_create_quote',
  'autotask_create_quote_item',
  'autotask_create_service_call',
  'autotask_create_service_call_ticket',
  'autotask_create_service_call_ticket_resource',
  'autotask_create_task',
  'autotask_create_ticket',
  'autotask_create_ticket_attachment',
  'autotask_create_ticket_charge',
  'autotask_create_ticket_checklist_item',
  'autotask_create_ticket_note',
  'autotask_create_time_entry',
  'autotask_delete_quote_item',
  'autotask_delete_service_call',
  'autotask_delete_service_call_ticket',
  'autotask_delete_service_call_ticket_resource',
  'autotask_delete_ticket_charge',
  'autotask_delete_ticket_checklist_item',
  'autotask_update_company',
  'autotask_update_company_site_configuration',
  'autotask_update_contact',
  'autotask_update_contract',
  'autotask_update_contract_service',
  'autotask_update_opportunity',
  'autotask_update_project',
  'autotask_update_quote_item',
  'autotask_update_service_call',
  'autotask_update_ticket',
  'autotask_update_ticket_charge',
  'autotask_update_ticket_checklist_item',
];

/** Tools whose tier depends on their arguments; they are listed to read callers too. */
export const ARGUMENT_AWARE_TOOLS: readonly string[] = ['autotask_raw_request', 'autotask_execute_tool'];

const READ_SET = new Set(READ_TOOLS);
const WRITE_SET = new Set(WRITE_TOOLS);

export interface TierPolicy {
  /** When false, every tool is permitted (upstream behaviour). */
  enforce: boolean;
  /** The caller's tier, as stated by the gateway. */
  tier?: AccessTier | undefined;
}

export const NO_TIER_POLICY: TierPolicy = { enforce: false };

/** Parse a header value; anything that is not exactly a known tier is undefined. */
export function parseAccessTier(value: string | string[] | undefined): AccessTier | undefined {
  const v = Array.isArray(value) ? value[0] : value;
  const t = v?.trim().toLowerCase();
  return t === 'read' || t === 'write' ? t : undefined;
}

/**
 * Build the policy for one request. The tier header is honoured only when the
 * transport verified the gateway's signature first (`trusted`).
 */
export function buildTierPolicy(
  headers: Record<string, string | string[] | undefined> | undefined,
  trusted: boolean,
  env: NodeJS.ProcessEnv = process.env
): TierPolicy {
  const enforce = env.ACCESS_TIERS === 'enforce';
  if (!enforce) return NO_TIER_POLICY;
  return { enforce: true, tier: trusted ? parseAccessTier(headers?.[ACCESS_TIER_HEADER]) : undefined };
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The lowest tier allowed to run this call, or undefined when it must be refused for everyone. */
export function requiredTier(toolName: string, args: unknown, depth = 0): AccessTier | undefined {
  if (READ_SET.has(toolName)) return 'read';
  if (WRITE_SET.has(toolName)) return 'write';
  const a = isRecord(args) ? args : {};
  if (toolName === 'autotask_raw_request') {
    const method = typeof a.method === 'string' ? a.method.trim().toUpperCase() : '';
    const path = typeof a.path === 'string' ? a.path.trim() : '';
    if (method === 'GET') return 'read';
    if (method === 'POST' && /^\/?[A-Za-z0-9_]+(\/[A-Za-z0-9_]+)*\/query\/?$/.test(path)) return 'read';
    return 'write';
  }
  if (toolName === 'autotask_execute_tool') {
    const inner = a.toolName;
    if (typeof inner !== 'string' || depth > 0 || inner === 'autotask_execute_tool') return undefined;
    return requiredTier(inner, a.arguments, depth + 1);
  }
  return undefined;
}

/** Whether this tool should appear in the tool list for the caller. */
export function isToolListed(toolName: string, policy: TierPolicy): boolean {
  if (!policy.enforce) return true;
  if (!policy.tier) return false;
  if (ARGUMENT_AWARE_TOOLS.includes(toolName)) return true;
  const required = READ_SET.has(toolName) ? 'read' : WRITE_SET.has(toolName) ? 'write' : undefined;
  return required !== undefined && RANK[policy.tier] >= RANK[required];
}

/** Returns an error message when the call must be refused, otherwise undefined. */
export function checkToolAccess(toolName: string, args: unknown, policy: TierPolicy): string | undefined {
  if (!policy.enforce) return undefined;
  if (!policy.tier) {
    return 'Not permitted: your access level could not be determined, so nothing was run.';
  }
  const required = requiredTier(toolName, args);
  if (!required) {
    return `Not permitted: the tool "${toolName}" is not approved for use as requested, so nothing was run.`;
  }
  if (RANK[policy.tier] >= RANK[required]) return undefined;
  return `Not permitted: this needs ${required} access and you have ${policy.tier} access, so nothing was run. Ask for the matching Autotask access group if you need it.`;
}
