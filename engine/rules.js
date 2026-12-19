// engine/rules.js — Data-driven AWS IAM privilege escalation rules + hybrid multi-hop BFS
const MITRE = {
  CREATE_POLICY_VERSION: 'T1098 Account Manipulation', ATTACH_ADMIN_POLICY: 'T1098.003 Additional Cloud Roles',
  UPDATE_TRUST_POLICY: 'T1098 Account Manipulation', CREATE_ACCESS_KEY: 'T1098.001 Additional Cloud Credentials',
  UPDATE_LOGIN_PROFILE: 'T1098 Account Manipulation', PASSROLE_EC2: 'T1078.004 Cloud Accounts',
  PASSROLE_LAMBDA: 'T1078.004 Cloud Accounts', ASSUME_CHAIN: 'T1078.004 Cloud Accounts', HYBRID_CHAIN: 'T1078.004 Cloud Accounts'
};

const passRoleHits = (n, g, service, reqActions) => {
  const evs = reqActions.map(a => Engine.eval(n, a, '*', true));
  if (!evs.every(e => e.allowed)) return [];
  return g.nodes.filter(r => r.type === 'role' && Engine.isAdmin(r) && r.trust.includes(service)).flatMap(t => {
    const p1 = Engine.eval(n, 'iam:PassRole', t.arn || `arn:aws:iam::*:role/${t.name}`);
    const p2 = p1.allowed ? p1 : Engine.eval(n, 'iam:PassRole', t.name);
    if (!p2.allowed) return [];
    return [{ target: t, conditional: p2.conditional || evs.some(e => e.conditional) }];
  });
};

const listNames = (label, names) => (names.length > 1 ? label + 's ' : label + ' ') + names.join(', ');

const userTakeoverHits = (n, g, action, sevIfAdmin, whyAdmin, whyAny, fix) => {
  const ev = Engine.eval(n, action, '*');
  if (!ev.allowed) return [];
  const admUsers = g.nodes.filter(u => u.type === 'user' && u.id !== n.id && Engine.isAdmin(u));
  if (admUsers.length) {
    return [{
      severity: sevIfAdmin, path: [n.id, admUsers[0].id], targets: admUsers.map(u => u.id), edgeKind: 'privesc',
      conditional: ev.conditional, why: whyAdmin(listNames('admin user', admUsers.map(u => u.name))), fix
    }];
  }
  return [{ severity: 'High', path: [n.id], edgeKind: 'privesc', conditional: ev.conditional, why: whyAny, fix }];
};

const DIRECT_RULES = [
  {
    id: 'CREATE_POLICY_VERSION', severity: 'Critical',
    title: 'Can rewrite policy to grant admin',
    check: n => {
      const ev = Engine.eval(n, 'iam:CreatePolicyVersion', '*');
      return ev.allowed ? [{
        path: [n.id], edgeKind: 'privesc', conditional: ev.conditional,
        why: 'iam:CreatePolicyVersion allows publishing a new default policy version with *:* permissions.',
        fix: 'Remove iam:CreatePolicyVersion or scope it strictly to unused policy ARNs.'
      }] : [];
    }
  },
  {
    id: 'ATTACH_ADMIN_POLICY', severity: 'Critical',
    title: 'Can attach or inline an admin policy',
    check: n => {
      const hit = ['iam:AttachUserPolicy', 'iam:AttachRolePolicy', 'iam:PutUserPolicy', 'iam:PutRolePolicy']
        .map(a => Engine.eval(n, a, '*')).find(e => e.allowed);
      return hit ? [{
        path: [n.id], edgeKind: 'privesc', conditional: hit.conditional,
        why: 'Policy attachment/inline write permissions let this identity grant itself AdministratorAccess directly.',
        fix: 'Restrict policy write actions and enforce an IAM permission boundary.'
      }] : [];
    }
  },
  {
    id: 'UPDATE_TRUST_POLICY', severity: 'Critical',
    title: 'Can hijack an admin role trust policy',
    check: (n, g) => {
      const ev = Engine.eval(n, 'iam:UpdateAssumeRolePolicy', '*');
      const ts = g.nodes.filter(r => r.type === 'role' && Engine.isAdmin(r));
      return ev.allowed && ts.length ? [{
        path: [n.id, ts[0].id], targets: ts.map(t => t.id), edgeKind: 'privesc', conditional: ev.conditional,
        why: `iam:UpdateAssumeRolePolicy lets ${n.name} add itself to the trust policy of ${listNames('admin role', ts.map(t => t.name))} and assume it.`,
        fix: 'Restrict iam:UpdateAssumeRolePolicy to non-privileged role ARNs.'
      }] : [];
    }
  },
  {
    id: 'CREATE_ACCESS_KEY', severity: 'Critical',
    title: 'Can create access keys for other users',
    check: (n, g) => userTakeoverHits(n, g, 'iam:CreateAccessKey', 'Critical',
      t => `iam:CreateAccessKey on * lets ${n.name} mint API keys for ${t}.`,
      'iam:CreateAccessKey on * allows minting keys for any IAM user (no admin IAM user in snapshot, but high lateral risk).',
      'Limit iam:CreateAccessKey to the identity\'s own user using the ${aws:username} policy variable.')
  },
  {
    id: 'UPDATE_LOGIN_PROFILE', severity: 'High',
    title: 'Can reset other users\' console passwords',
    check: (n, g) => userTakeoverHits(n, g, 'iam:UpdateLoginProfile', 'High',
      t => `iam:UpdateLoginProfile on * lets ${n.name} reset the console password of ${t}.`,
      'iam:UpdateLoginProfile on * lets this identity reset console passwords for any IAM user.',
      'Remove iam:UpdateLoginProfile, or scope it strictly to the identity\'s own user.')
  },
  {
    id: 'PASSROLE_EC2', severity: 'High',
    title: 'Can launch EC2 with an admin role',
    check: (n, g) => {
      const hits = passRoleHits(n, g, 'ec2.amazonaws.com', ['ec2:RunInstances']);
      if (!hits.length) return [];
      const ts = hits.map(h => h.target);
      return [{
        path: [n.id, ts[0].id], targets: ts.map(t => t.id), edgeKind: 'passrole',
        conditional: hits.every(h => h.conditional),
        why: `Combines iam:PassRole + ec2:RunInstances to boot an instance with ${listNames('admin role', ts.map(t => t.name))} and read IMDS credentials.`,
        fix: `Scope iam:PassRole away from ${listNames('admin role', ts.map(t => t.name))} and require iam:PassedToService conditions.`
      }];
    }
  },
  {
    id: 'PASSROLE_LAMBDA', severity: 'High',
    title: 'Can deploy Lambda with an admin role',
    check: (n, g) => {
      const hits = passRoleHits(n, g, 'lambda.amazonaws.com', ['lambda:CreateFunction', 'lambda:InvokeFunction']);
      if (!hits.length) return [];
      const ts = hits.map(h => h.target);
      return [{
        path: [n.id, ts[0].id], targets: ts.map(t => t.id), edgeKind: 'passrole',
        conditional: hits.every(h => h.conditional),
        why: `Can create and invoke a Lambda function executing as ${listNames('admin role', ts.map(t => t.name))} to run arbitrary admin API calls.`,
        fix: `Deny iam:PassRole on ${listNames('admin role', ts.map(t => t.name))} for developer identities.`
      }];
    }
  }
];

function findAssumeChain(start, g, directMap) {
  const q = [{ path: [start.id], cond: false }], seen = new Set([start.id]);
  while (q.length) {
    const { path, cond } = q.shift(), last = path[path.length - 1];
    for (const e of g.edges) {
      if (e.from !== last || seen.has(e.to)) continue;
      seen.add(e.to);
      const next = [...path, e.to], target = g.byId[e.to], c = cond || Boolean(e.conditional);
      if (Engine.isAdmin(target)) {
        const names = next.map(id => g.byId[id].name).join(' → ');
        return {
          rule: 'ASSUME_CHAIN', severity: 'High', title: 'Can reach admin by chaining roles',
          path: next, edgeKind: 'assume', conditional: c,
          why: `Multi-hop trust chain (${names}) reaches full admin role ${target.name}.`,
          fix: 'Break unnecessary role-chaining hops and scope sts:AssumeRole to exact role ARNs.'
        };
      }
      const pivot = directMap.get(e.to);
      if (pivot) {
        const full = [...next, ...pivot.path.slice(1)];
        const names = full.map(id => g.byId[id].name).join(' → ');
        return {
          rule: 'HYBRID_CHAIN', severity: 'Critical', title: `Role chain reaches ${pivot.rule}`,
          path: full, targets: pivot.targets, edgeKind: pivot.edgeKind || 'privesc', conditional: c || Boolean(pivot.conditional),
          why: `Assumes ${target.name} (${names}), which can escalate via ${pivot.rule}: ${pivot.title}.`,
          fix: `Remove sts:AssumeRole to ${target.name} or remediate ${pivot.rule} on ${target.name}.`
        };
      }
      q.push({ path: next, cond: c });
    }
  }
  return null;
}

Engine.analyze = data => {
  const g = Engine.build(data), findings = [], directMap = new Map();
  const nonAdmins = g.nodes.filter(n => !Engine.isAdmin(n));

  for (const n of nonAdmins) {
    for (const r of DIRECT_RULES) {
      for (const hit of r.check(n, g)) {
        const f = { rule: r.id, severity: hit.severity || r.severity, title: r.title, identity: n.name, identityId: n.id, ...hit };
        findings.push(f);
        if (!directMap.has(n.id)) directMap.set(n.id, f);
      }
    }
  }
  for (const n of nonAdmins) {
    const chain = findAssumeChain(n, g, directMap);
    if (chain) findings.push({ identity: n.name, identityId: n.id, ...chain });
  }
  findings.forEach(f => { f.mitre = MITRE[f.rule]; });
  findings.sort((a, b) => (a.severity === 'Critical' ? 0 : 1) - (b.severity === 'Critical' ? 0 : 1));
  return { graph: g, findings };
};

if (typeof module !== 'undefined') module.exports = Engine;
