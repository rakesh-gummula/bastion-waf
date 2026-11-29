import { BlockList, isIP } from 'node:net';
import { readFileSync } from 'node:fs';
export const defaults = JSON.parse(readFileSync(new URL('../config/policy.json', import.meta.url)));
export const fields = ['path', 'query', 'body', 'header'];
// Fixed, reviewed patterns; operator-supplied rules use literal matching.
const signatures = [
  ['SQL-101', 'SQL injection', 'SQL keywords in an injection-shaped sequence', 5, /\bunion\s+(?:all\s+)?select\b|\bsleep\s*\(\s*\d+\s*\)/i],
  ['XSS-201', 'Cross-site scripting', 'Executable markup or script URI', 5, /<\s*script\b|javascript\s*:|\bon(?:error|load)\s*=/i],
  ['PATH-301', 'Path traversal', 'Parent path segment or sensitive system path', 5, /(?:^|[\\/])\.\.(?:[\\/]|$)|\/etc\/(?:passwd|shadow)\b/i],
  ['FILE-302', 'Sensitive files', 'Repository metadata or environment file path', 5, /(?:^|\/)(?:\.git(?:\/|$)|\.env(?:[./]|$))/i],
  ['CMD-401', 'Shell invocation', 'Shell command markers in request data', 5, /(?:[;|]\s*|\$\(\s*)(?:bash|sh|curl|wget|whoami)\b/i],
  ['XML-501', 'XML declarations', 'DTD or external entity declaration', 5, /<!\s*(?:doctype\s+[\w:-]+\s+(?:system|public|\[)|entity\s)/i],
  ['SCAN-601', 'Scanner signature', 'Known automated scanner user agent marker', 3, /\b(?:sqlmap|nikto|acunetix)\b/i]
];
export const catalog = signatures.map(([id, name, description, score]) => ({
  id,
  name,
  description,
  score
}));
const known = new Set(catalog.map(r => r.id));
const supportedMethods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const plain = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const insist = (condition, message) => {
  if (!condition) throw new Error(message);
};
const integer = (n, min, max) => Number.isInteger(n) && n >= min && n <= max;
function array(value, max, name) {
  insist(Array.isArray(value) && value.length <= max, name + ' must be an array of at most ' + max + ' items');
  return value;
}
function networks(list, name) {
  const block = new BlockList();
  for (const value of array(list, 128, name)) {
    insist(typeof value === 'string', name + ' requires CIDR strings');
    const [addr, prefix, ...extra] = value.split('/');
    const version = isIP(addr),
      max = version === 4 ? 32 : 128;
    insist(version && !addr.includes('%') && !extra.length && (prefix === undefined || /^\d+$/.test(prefix) && integer(Number(prefix), 0, max)), 'Invalid network in ' + name);
    block.addSubnet(addr, prefix === undefined ? max : Number(prefix), version === 4 ? 'ipv4' : 'ipv6');
  }
  return block;
}
export function compile(policy) {
  insist(plain(policy) && Object.keys(policy).length === Object.keys(defaults).length && Object.keys(defaults).every(k => Object.hasOwn(policy, k)), 'Supply all and only the documented policy fields');
  insist(['monitor', 'block'].includes(policy.mode), 'mode must be monitor or block');
  for (const [key, min, max] of [['threshold', 1, 100], ['bodyLimit', 1, 1048576], ['ratePerMinute', 1, 60000], ['burst', 1, 1000]]) {
    insist(integer(policy[key], min, max), key + ' must be an integer from ' + min + ' to ' + max);
  }
  insist(array(policy.methods, 7, 'methods').length && policy.methods.every(m => supportedMethods.has(m)), 'Choose at least one supported HTTP method');
  const allow = networks(policy.allowNetworks, 'allowNetworks'),
    deny = networks(policy.denyNetworks, 'denyNetworks');
  const ids = new Set(known);
  for (const r of array(policy.customRules, 32, 'customRules')) {
    insist(plain(r) && Object.keys(r).sort().join() === 'field,id,literal,name,score' &&
      /^USR-[A-Z0-9-]{1,24}$/.test(r.id) && typeof r.id === 'string' && !ids.has(r.id) &&
      typeof r.name === 'string' && r.name.trim().length && r.name.length <= 64 &&
      fields.includes(r.field) && typeof r.literal === 'string' && r.literal.length >= 2 && r.literal.length <= 128 &&
      integer(r.score, 1, 25), 'Invalid or duplicate custom rule');
    ids.add(r.id);
  }
  insist(array(policy.disabledRules, 64, 'disabledRules').every(id => ids.has(id)), 'Unknown disabled rule');
  for (const e of array(policy.exclusions, 100, 'exclusions')) {
    insist(plain(e) && Object.keys(e).sort().join() === 'field,path,ruleId' && ids.has(e.ruleId) && fields.includes(e.field) && typeof e.path === 'string' && /^\/[A-Za-z0-9_./~-]{0,250}$/.test(e.path) && !e.path.split('/').includes('..'), 'Invalid exclusion');
  }
  const rules = [...signatures.map(([id,,, score, re]) => ({
    id,
    score,
    scopes: id === 'SCAN-601' ? ['header'] : id === 'FILE-302' ? ['path'] : fields,
    test: s => re.test(s)
  })), ...policy.customRules.map(r => ({
    id: r.id,
    score: r.score,
    scopes: [r.field],
    test: s => s.toLowerCase().includes(r.literal.toLowerCase())
  }))].filter(r => !policy.disabledRules.includes(r.id));
  return {
    policy,
    networkOK(ip) {
      const kind = isIP(ip) === 4 ? 'ipv4' : 'ipv6';
      return !deny.check(ip, kind) && (!policy.allowNetworks.length || allow.check(ip, kind));
    },
    inspect(input) {
      const hits = [];
      let score = 0;
      for (const rule of rules) {
        const hit = rule.scopes.some(field => {
          if (policy.exclusions.some(e => e.ruleId === rule.id && e.path === input.route && e.field === field)) return false;
          return input[field].some(rule.test);
        });
        if (hit) {
          hits.push(rule.id);
          score += rule.score;
        }
      }
      return {
        hits,
        score
      };
    }
  };
}
