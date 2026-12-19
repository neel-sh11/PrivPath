// ui/app.js — Compact UI controller linking IAM engine, 3D scene, search/risky filters, and exports
const $ = id => document.getElementById(id);
let state = null, activeIdx = -1, sevFilter = 'All', riskyOnly = false, query = '';

const FALLBACK_SIMPLE = {
  users: [
    { name: 'bob-ops', policies: [{ effect: 'Allow', actions: ['sts:AssumeRole', 's3:ListBucket'], resources: ['*'] }] },
    { name: 'alice-dev', policies: [{ effect: 'Allow', actions: ['iam:PassRole', 'ec2:RunInstances', 'lambda:CreateFunction', 'lambda:InvokeFunction'], resources: ['*'] }] },
    { name: 'intern-sam', policies: [{ effect: 'Allow', actions: ['iam:CreatePolicyVersion', 's3:GetObject'], resources: ['*'] }] },
    { name: 'dave-ci', policies: [{ effect: 'Allow', actions: ['sts:AssumeRole'], resources: ['arn:aws:iam::*:role/build-role'] }] },
    { name: 'carol-audit', policies: [
      { effect: 'Allow', actions: ['s3:GetObject', 'iam:PassRole', 'ec2:RunInstances'], resources: ['*'] },
      { effect: 'Deny', actions: ['iam:PassRole'], resources: ['*'] }
    ] }
  ],
  roles: [
    { name: 'deploy-role', trust: ['bob-ops'], policies: [{ effect: 'Allow', actions: ['sts:AssumeRole'], resources: ['*'] }] },
    { name: 'build-role', trust: ['dave-ci'], policies: [{ effect: 'Allow', actions: ['iam:AttachRolePolicy'], resources: ['*'] }] },
    { name: 'admin-role', trust: ['deploy-role'], policies: [{ effect: 'Allow', actions: ['*'], resources: ['*'] }] },
    { name: 'ec2-admin-role', trust: ['ec2.amazonaws.com'], policies: [{ effect: 'Allow', actions: ['*'], resources: ['*'] }] },
    { name: 'lambda-admin-role', trust: ['lambda.amazonaws.com'], policies: [{ effect: 'Allow', actions: ['iam:*'], resources: ['*'] }] }
  ]
};

const FALLBACK_AWS = {
  UserDetailList: [
    { UserName: 'dev-priya', Arn: 'arn:aws:iam::123456789012:user/dev-priya', GroupList: [], UserPolicyList: [],
      AttachedManagedPolicies: [{ PolicyName: 'DevTools', PolicyArn: 'arn:aws:iam::123456789012:policy/DevTools' }] },
    { UserName: 'ops-ravi', Arn: 'arn:aws:iam::123456789012:user/ops-ravi', GroupList: ['Ops'], UserPolicyList: [], AttachedManagedPolicies: [] }
  ],
  GroupDetailList: [
    { GroupName: 'Ops', AttachedManagedPolicies: [], GroupPolicyList: [{ PolicyName: 'assume-admin', PolicyDocument: { Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::123456789012:role/AdminOps' }] } }] }
  ],
  RoleDetailList: [
    { RoleName: 'AdminOps', Arn: 'arn:aws:iam::123456789012:role/AdminOps', RolePolicyList: [],
      AssumeRolePolicyDocument: { Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::123456789012:root' }, Action: 'sts:AssumeRole' }] },
      AttachedManagedPolicies: [{ PolicyName: 'AdministratorAccess', PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' }] }
  ],
  Policies: [
    { PolicyName: 'DevTools', Arn: 'arn:aws:iam::123456789012:policy/DevTools',
      PolicyVersionList: [{ IsDefaultVersion: true, Document: { Statement: [{ Effect: 'Allow', Action: ['s3:GetObject', 'iam:CreatePolicyVersion'], Resource: '*' }] } }] }
  ]
};

const setMsg = t => { $('msg').textContent = t || ''; };

function visibleSet() {
  if (!state) return null;
  let ids = new Set(state.graph.nodes.map(n => n.id));
  if (riskyOnly) {
    const risky = new Set();
    state.findings.forEach(f => { f.path.forEach(id => risky.add(id)); (f.targets || []).forEach(id => risky.add(id)); });
    ids = risky;
  }
  const q = query.trim().toLowerCase();
  if (q) {
    const match = new Set();
    state.graph.nodes.forEach(n => { if (ids.has(n.id) && n.name.toLowerCase().includes(q)) match.add(n.id); });
    state.findings.forEach(f => {
      if (f.path.some(id => match.has(id)) || (f.targets || []).some(id => match.has(id))) { f.path.forEach(id => match.add(id)); (f.targets || []).forEach(id => match.add(id)); }
    });
    ids = match;
  }
  return (riskyOnly || q) ? ids : null;
}

function redraw3D() {
  if (!state) return;
  const sel = activeIdx >= 0 ? state.findings[activeIdx] : null;
  Scene3D.renderGraph(state.graph, sel ? sel.path : [], sel ? sel.edgeKind : 'assume', visibleSet(), sel ? (sel.targets || []).slice(1) : []);
}

function analyze(raw) {
  let data;
  try { data = JSON.parse(raw); } catch { return setMsg('Invalid JSON syntax.'); }
  if (!data || typeof data !== 'object' || (!data.users && !data.roles && !data.UserDetailList && !data.RoleDetailList)) {
    return setMsg('JSON must include "users"/"roles" or AWS "UserDetailList"/"RoleDetailList".');
  }
  try { state = Engine.analyze(data); } catch (e) { return setMsg(e.message || 'Could not analyze IAM data.'); }
  setMsg(''); activeIdx = -1;
  renderStats(); renderFindings(); inspectNode(null); redraw3D();
}

function renderStats() {
  const f = state.findings;
  $('st-nodes').textContent = state.graph.nodes.length;
  $('st-edges').textContent = state.graph.edges.length;
  $('st-crit').textContent = f.filter(x => x.severity === 'Critical').length;
  $('st-high').textContent = f.filter(x => x.severity === 'High').length;
}

function renderFindings() {
  const box = $('findings'); box.textContent = '';
  const q = query.trim().toLowerCase();
  const list = state.findings.filter(f =>
    (sevFilter === 'All' || f.severity === sevFilter) &&
    (!q || f.identity.toLowerCase().includes(q) || f.title.toLowerCase().includes(q) || f.rule.toLowerCase().includes(q))
  );
  $('count').textContent = `${list.length} Finding${list.length === 1 ? '' : 's'}`;
  if (!list.length) {
    const empty = document.createElement('p'); empty.className = 'empty';
    empty.textContent = 'No privilege escalation paths match this filter.';
    return box.appendChild(empty);
  }
  list.forEach(f => {
    const idx = state.findings.indexOf(f);
    const btn = document.createElement('button');
    btn.className = `finding ${f.severity.toLowerCase()}${idx === activeIdx ? ' on' : ''}`;
    const top = document.createElement('div'); top.className = 'f-head';
    const title = document.createElement('strong'); title.textContent = `${f.identity} — ${f.title}`;
    const badges = document.createElement('div'); badges.className = 'badges';
    if (f.conditional) { const c = document.createElement('span'); c.className = 'badge cond'; c.textContent = 'Conditional'; badges.appendChild(c); }
    const badge = document.createElement('span'); badge.className = 'badge'; badge.textContent = f.severity; badges.appendChild(badge);
    top.append(title, badges);
    const why = document.createElement('p'); why.textContent = f.why;
    const fix = document.createElement('p'); fix.className = 'fix'; fix.textContent = `Fix: ${f.fix}`;
    btn.append(top, why, fix);
    if (f.mitre) { const m = document.createElement('p'); m.className = 'mitre'; m.textContent = 'MITRE ATT&CK: ' + f.mitre; btn.append(m); }
    btn.addEventListener('click', () => {
      activeIdx = activeIdx === idx ? -1 : idx;
      renderFindings(); redraw3D();
      inspectNode(activeIdx >= 0 ? state.findings[activeIdx].identityId : null);
    });
    box.appendChild(btn);
  });
}

function inspectNode(id) {
  const el = $('inspector');
  if (!id || !state || !state.graph.byId[id]) {
    el.textContent = 'Click any 3D node to inspect its policies and trust.';
    return;
  }
  const n = state.graph.byId[id];
  const acts = n.policies.map(p => `${p.effect || 'Allow'}${p.conditional ? ' [Cond]' : ''}: ${(p.actions || []).join(', ')}`).join(' | ') || 'None';
  el.textContent = '';
  const head = document.createElement('strong');
  head.textContent = `${n.name} (${Engine.isAdmin(n) ? 'ADMIN ' : ''}${n.type.toUpperCase()})`;
  const detail = document.createElement('div'); detail.className = 'ins-sub';
  detail.textContent = `Policies: ${acts}` + (n.trust.length ? ` • Trusts: ${n.trust.join(', ')}` : '');
  el.append(head, detail);
}

async function loadPreset(path, fallback) {
  let txt;
  try {
    const r = await fetch(path);
    if (!r.ok) throw 0;
    txt = await r.text();
  } catch { txt = JSON.stringify(fallback, null, 2); }
  $('input').value = txt; analyze(txt);
}

function download(name, text, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click(); URL.revokeObjectURL(a.href);
}

function exportReport() {
  if (!state) return;
  download('iam-findings-report.json', JSON.stringify({ generatedAt: new Date().toISOString(), findings: state.findings }, null, 2), 'application/json');
}

function exportMd() {
  if (!state) return;
  const L = ['# PrivPath Report', '', `Generated: ${new Date().toISOString()}`, `Identities: ${state.graph.nodes.length} | Findings: ${state.findings.length}`, ''];
  state.findings.forEach((f, i) => L.push(
    `## ${i + 1}. [${f.severity}${f.conditional ? ' · Conditional' : ''}] ${f.identity}: ${f.title}`, '',
    `- Path: ${f.path.map(id => state.graph.byId[id] ? state.graph.byId[id].name : id).join(' -> ')}`,
    `- Why: ${f.why}`, `- Fix: ${f.fix}`, `- MITRE ATT&CK: ${f.mitre || 'n/a'}`, ''
  ));
  download('iam-findings-report.md', L.join('\n'), 'text/markdown');
}

window.addEventListener('DOMContentLoaded', () => {
  Scene3D.init($('viewport'), $('labels'), id => {
    inspectNode(id);
    if (!id || !state) return;
    const hit = state.findings.findIndex(f => f.identityId === id || f.path.includes(id));
    if (hit >= 0) { activeIdx = hit; renderFindings(); redraw3D(); }
  });
  $('sample').addEventListener('click', () => loadPreset('samples/sample-iam.json', FALLBACK_SIMPLE));
  $('aws-sample').addEventListener('click', () => loadPreset('samples/aws-authorization-details.json', FALLBACK_AWS));
  $('analyze').addEventListener('click', () => analyze($('input').value));
  $('export').addEventListener('click', exportReport);
  $('export-md').addEventListener('click', exportMd);
  $('toggle-json').addEventListener('click', () => $('json-wrap').classList.toggle('open'));
  $('file').addEventListener('change', async e => {
    const f = e.target.files && e.target.files[0]; if (!f) return;
    const t = await f.text(); $('input').value = t; analyze(t); e.target.value = '';
  });
  $('search').addEventListener('input', e => { query = e.target.value; renderFindings(); redraw3D(); });
  $('btn-risky').addEventListener('click', e => { riskyOnly = !riskyOnly; e.target.classList.toggle('active', riskyOnly); redraw3D(); });
  $('btn-reset').addEventListener('click', () => Scene3D.setView('reset'));
  $('btn-top').addEventListener('click', () => Scene3D.setView('top'));
  $('btn-spin').addEventListener('click', e => e.target.classList.toggle('active', Scene3D.toggleSpin()));
  $('btn-labels').addEventListener('click', e => e.target.classList.toggle('active', Scene3D.toggleLabels()));
  document.querySelectorAll('.pill').forEach(p => p.addEventListener('click', () => {
    sevFilter = p.dataset.sev;
    document.querySelectorAll('.pill').forEach(x => x.classList.toggle('active', x === p));
    renderFindings();
  }));
  loadPreset('samples/sample-iam.json', FALLBACK_SIMPLE);
});
