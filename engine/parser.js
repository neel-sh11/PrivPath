// engine/parser.js: IAM parser, wildcard & Allow/Deny evaluator, AWS-export converter, graph builder
const Engine = {};

Engine.match = (pat, val) => {
  if (typeof pat !== 'string' || typeof val !== 'string') return false;
  if (pat === '*') return true;
  const rx = '^' + pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$';
  return new RegExp(rx, 'i').test(val);
};

const list = v => Array.isArray(v) ? v : (v ? [v] : []);
const noAcct = s => typeof s === 'string' ? s.replace(/^(arn:aws[a-z-]*:[a-z0-9-]+::)\d{12}:/i, '$1*:') : s;
const acctOf = s => (/:(\d{12}):/.exec(String(s || '')) || [])[1] || '';

// Evaluate whether `node` can perform `action` on `resource` (explicit Deny always wins).
Engine.eval = (node, action, resource = '*', any = false) => {
  let allowed = false, conditional = false;
  for (const p of list(node && node.policies)) {
    if (!p || typeof p !== 'object') continue;
    if (!list(p.actions).some(a => Engine.match(a, action))) continue;
    const res = list(p.resources).length ? list(p.resources) : ['*'];
    const deny = String(p.effect || 'Allow').toLowerCase() === 'deny';
    const q = noAcct(resource);
    const hit = (any && resource === '*' && !deny) || res.some(r => Engine.match(noAcct(r), q));
    if (!hit) continue;
    if (deny) {
      // A Deny with a Condition (e.g. "deny unless MFA") only applies in some situations, so it must
      // not erase the risk. Keep the finding and mark it Conditional instead.
      if (p.conditional || p.condition || p.Condition) { conditional = true; continue; }
      return { allowed: false, conditional: false };
    }
    allowed = true;
    if (p.conditional || p.condition || p.Condition) conditional = true;
  }
  return { allowed, conditional };
};

Engine.allows = (node, action, resource = '*', any = false) => Engine.eval(node, action, resource, any).allowed;

const hasExplicitDeny = (node, action) => list(node && node.policies).some(p =>
  p && String(p.effect || 'Allow').toLowerCase() === 'deny' &&
  list(p.actions).some(a => Engine.match(a, action)) && !(p.conditional || p.condition || p.Condition) &&
  (!list(p.resources).length || list(p.resources).includes('*')));

Engine.isAdmin = node => {
  if (hasExplicitDeny(node, '*:*') || hasExplicitDeny(node, 'iam:*')) return false;
  return Engine.allows(node, '*:*', '*') || Engine.allows(node, 'iam:*', '*') ||
    list(node && node.managedPolicies).some(m => /AdministratorAccess$/i.test(String(m)));
};

// ---- Real AWS export: `aws iam get-account-authorization-details` ----
const stmts = doc => {
  if (typeof doc === 'string') { try { doc = JSON.parse(decodeURIComponent(doc)); } catch { return []; } }
  return list(doc && doc.Statement);
};
const toPol = s => ({
  effect: s.Effect || 'Allow', actions: list(s.Action), resources: list(s.Resource),
  conditional: Boolean(s.Condition && Object.keys(s.Condition).length)
});
const polsOf = l => list(l).flatMap(p => stmts(p.PolicyDocument).filter(s => s.Action).map(toPol));
const names = l => list(l).map(m => m.PolicyName);

const trusts = (doc, roleArn) => {
  const myAcct = acctOf(roleArn);
  return stmts(doc).filter(s => s.Effect === 'Allow').flatMap(s => {
    const pr = s.Principal && typeof s.Principal === 'object' ? s.Principal : { AWS: s.Principal };
    return [...list(pr.AWS), ...list(pr.Service)];
  }).map(x => {
    if (typeof x !== 'string' || x === '*') return null;
    if (/:root$/.test(x) || /^\d{12}$/.test(x)) {
      const pAcct = /^\d{12}$/.test(x) ? x : acctOf(x);
      return (!myAcct || pAcct === myAcct) ? '*account' : null; // same-account root trust delegates to IAM policies
    }
    const m = /:(user|role)\/(?:.*\/)?([^/]+)$/.exec(x);
    return m ? `${m[1]}:${m[2]}` : x;
  }).filter(Boolean);
};

Engine.fromAWS = d => {
  const managed = {};
  list(d.Policies).forEach(p => {
    const v = list(p.PolicyVersionList).find(x => x.IsDefaultVersion) || {};
    managed[p.Arn] = stmts(v.Document).filter(s => s.Action).map(toPol);
  });
  const attached = l => list(l).flatMap(m => managed[m.PolicyArn] || []);
  const groups = Object.fromEntries(list(d.GroupDetailList).map(g => [g.GroupName,
    { pol: [...polsOf(g.GroupPolicyList), ...attached(g.AttachedManagedPolicies)], man: names(g.AttachedManagedPolicies) }]));
  return {
    users: list(d.UserDetailList).map(u => {
      const gs = list(u.GroupList).map(n => groups[n]).filter(Boolean);
      return { name: u.UserName, arn: u.Arn,
        policies: [...polsOf(u.UserPolicyList), ...attached(u.AttachedManagedPolicies), ...gs.flatMap(g => g.pol)],
        managedPolicies: [...names(u.AttachedManagedPolicies), ...gs.flatMap(g => g.man)] };
    }),
    roles: list(d.RoleDetailList).map(r => ({ name: r.RoleName, arn: r.Arn, trust: trusts(r.AssumeRolePolicyDocument, r.Arn),
      policies: [...polsOf(r.RolePolicyList), ...attached(r.AttachedManagedPolicies)], managedPolicies: names(r.AttachedManagedPolicies) }))
  };
};

Engine.build = data => {
  if (!data || typeof data !== 'object') throw new Error('IAM JSON must be an object with "users" or "roles".');
  if (data.UserDetailList || data.RoleDetailList || data.GroupDetailList) data = Engine.fromAWS(data);
  const users = list(data.users).filter(u => u && u.name).map(u => ({
    ...u, id: `user:${u.name}`, name: String(u.name), type: 'user', policies: list(u.policies), trust: []
  }));
  const roles = list(data.roles).filter(r => r && r.name).map(r => ({
    ...r, id: `role:${r.name}`, name: String(r.name), type: 'role', policies: list(r.policies), trust: list(r.trust)
  }));
  const nodes = [...users, ...roles];
  const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
  const byName = name => byId[name] || byId[`user:${name}`] || byId[`role:${name}`];
  const edges = [], seen = new Set();

  const tryEdge = (src, role, arn) => {
    if (!src || src.id === role.id || seen.has(`${src.id}>${role.id}`)) return;
    const ev1 = Engine.eval(src, 'sts:AssumeRole', arn);
    const ev2 = ev1.allowed ? ev1 : Engine.eval(src, 'sts:AssumeRole', role.name);
    if (!ev2.allowed) return;
    seen.add(`${src.id}>${role.id}`);
    edges.push({ from: src.id, to: role.id, kind: 'assume', label: 'sts:AssumeRole', conditional: ev2.conditional });
  };

  for (const role of roles) {
    const arn = role.arn || `arn:aws:iam::*:role/${role.name}`;
    for (const t of role.trust) {
      if (t === '*account') nodes.forEach(src => tryEdge(src, role, arn));
      else tryEdge(byName(t), role, arn);
    }
  }
  return { nodes, edges, byId };
};

if (typeof module !== 'undefined') module.exports = Engine;
