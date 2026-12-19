// Run: node tests/engine.test.js
const assert = require('assert');
global.Engine = require('../engine/parser.js'); require('../engine/rules.js');
const sample = require('../samples/sample-iam.json'), aws = require('../samples/aws-authorization-details.json');
const found = d => Engine.analyze(d).findings.map(f => `${f.identity}:${f.rule}`);
const has = (d, x) => assert(found(d).includes(x), `missing ${x}; got ${found(d)}`);
const test = (name, fn) => { fn(); console.log('ok  ', name); };

test('sample: direct, chain and hybrid findings', () => {
  ['intern-sam:CREATE_POLICY_VERSION', 'alice-dev:PASSROLE_EC2', 'alice-dev:PASSROLE_LAMBDA',
   'bob-ops:ASSUME_CHAIN', 'dave-ci:HYBRID_CHAIN'].forEach(x => has(sample, x));
});
test('explicit Deny wins (carol-audit is safe)', () => {
  assert(!found(sample).some(x => x.startsWith('carol-audit')));
});
test('explicit Deny overrides isAdmin even with Allow *', () => {
  const n = { policies: [{ effect: 'Allow', actions: ['*'], resources: ['*'] }, { effect: 'Deny', actions: ['*'], resources: ['*'] }] };
  assert.strictEqual(Engine.isAdmin(n), false);
});
test('*:* on * is recognized as admin', () => {
  assert.strictEqual(Engine.isAdmin({ policies: [{ effect: 'Allow', actions: ['*:*'], resources: ['*'] }] }), true);
});
test('admin identities produce no findings', () => {
  assert(!found(sample).some(x => x.startsWith('admin-role') || x.startsWith('ec2-admin-role')));
});
test('PassRole scoped to an exact real ARN is still detected', () => {
  const d = { users: [{ name: 'u', policies: [{ actions: ['iam:PassRole', 'ec2:RunInstances'], resources: ['arn:aws:iam::123456789012:role/ec2-admin-role'] }] }],
    roles: [{ name: 'ec2-admin-role', arn: 'arn:aws:iam::123456789012:role/ec2-admin-role', trust: ['ec2.amazonaws.com'], policies: [{ actions: ['*'], resources: ['*'] }] }] };
  has(d, 'u:PASSROLE_EC2');
});
test('scoped (non-wildcard) CreateAccessKey is not flagged', () => {
  const d = { users: [{ name: 'u', policies: [{ actions: ['iam:CreateAccessKey'], resources: ['arn:aws:iam::123456789012:user/u'] }] }] };
  assert.strictEqual(found(d).length, 0);
});
test('new rules fire and target admin users when present', () => {
  const d = { users: [
    { name: 'a', policies: [{ actions: ['iam:CreateAccessKey', 'iam:UpdateLoginProfile'], resources: ['*'] }] },
    { name: 'boss', policies: [{ actions: ['*'], resources: ['*'] }] }
  ] };
  const res = Engine.analyze(d).findings;
  assert(res.some(f => f.rule === 'CREATE_ACCESS_KEY' && f.path.includes('user:boss')));
  assert(res.some(f => f.rule === 'UPDATE_LOGIN_PROFILE' && f.path.includes('user:boss')));
});
test('real AWS export: managed policy and group-based chain', () => {
  has(aws, 'dev-priya:CREATE_POLICY_VERSION'); has(aws, 'ops-ravi:ASSUME_CHAIN');
});
test('same-account :root trust delegates to sts:AssumeRole policies', () => {
  const d = {
    UserDetailList: [{ UserName: 'ops', Arn: 'arn:aws:iam::111122223333:user/ops', UserPolicyList: [{ PolicyDocument: {
      Statement: [{ Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::111122223333:role/RootTrustedAdmin' }] } }] }],
    RoleDetailList: [{ RoleName: 'RootTrustedAdmin', Arn: 'arn:aws:iam::111122223333:role/RootTrustedAdmin',
      AssumeRolePolicyDocument: { Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::111122223333:root' }, Action: 'sts:AssumeRole' }] },
      AttachedManagedPolicies: [{ PolicyName: 'AdministratorAccess', PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' }] }]
  };
  has(d, 'ops:ASSUME_CHAIN');
});
test('Condition blocks flag findings as conditional', () => {
  const d = { users: [{ name: 'mfa-dev', policies: [{ effect: 'Allow', actions: ['iam:CreatePolicyVersion'], resources: ['*'], Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } }] }] };
  const f = Engine.analyze(d).findings[0];
  assert.strictEqual(f.conditional, true);
});
test('findings carry a MITRE mapping', () => {
  assert(Engine.analyze(sample).findings.every(f => f.mitre));
});

test('safe account has zero findings', () => {
  assert.strictEqual(found({ users: [{ name: 'r', policies: [{ actions: ['s3:GetObject'], resources: ['*'] }] }] }).length, 0);
});
test('MFA-conditional Deny keeps the finding and marks it Conditional', () => {
  const d = { users: [{ name: 'dev', policies: [
    { effect: 'Allow', actions: ['iam:CreatePolicyVersion'], resources: ['*'] },
    { effect: 'Deny', actions: ['iam:*'], resources: ['*'], conditional: true }] }] };
  const f = Engine.analyze(d).findings.find(x => x.rule === 'CREATE_POLICY_VERSION');
  assert(f && f.conditional === true);
});
test('conditional Deny does not stop an admin being detected as admin', () => {
  assert.strictEqual(Engine.isAdmin({ policies: [{ effect: 'Allow', actions: ['*'], resources: ['*'] },
    { effect: 'Deny', actions: ['*'], resources: ['*'], conditional: true }] }), true);
});
test('many admin users produce ONE access-key finding listing all of them', () => {
  const d = { users: [{ name: 'a', policies: [{ actions: ['iam:CreateAccessKey'], resources: ['*'] }] },
    ...[1, 2, 3, 4, 5].map(i => ({ name: 'adm' + i, policies: [{ actions: ['*'], resources: ['*'] }] }))] };
  const fs = Engine.analyze(d).findings.filter(x => x.rule === 'CREATE_ACCESS_KEY');
  assert.strictEqual(fs.length, 1); assert.strictEqual(fs[0].targets.length, 5);
});
test('many admin roles produce ONE trust-policy finding', () => {
  const d = { users: [{ name: 'a', policies: [{ actions: ['iam:UpdateAssumeRolePolicy'], resources: ['*'] }] }],
    roles: [1, 2, 3].map(i => ({ name: 'r' + i, trust: [], policies: [{ actions: ['*'], resources: ['*'] }] })) };
  assert.strictEqual(Engine.analyze(d).findings.filter(x => x.rule === 'UPDATE_TRUST_POLICY').length, 1);
});
test('many EC2 admin roles produce ONE PASSROLE_EC2 finding listing all targets', () => {
  const d = {
    users: [{ name: 'dev', policies: [{ actions: ['iam:PassRole', 'ec2:RunInstances'], resources: ['*'] }] }],
    roles: [1, 2, 3].map(i => ({ name: 'ec2-adm-' + i, trust: ['ec2.amazonaws.com'], policies: [{ actions: ['*'], resources: ['*'] }] }))
  };
  const fs = Engine.analyze(d).findings.filter(x => x.rule === 'PASSROLE_EC2');
  assert.strictEqual(fs.length, 1); assert.strictEqual(fs[0].targets.length, 3);
});
test('HYBRID_CHAIN propagates multi-target pivots', () => {
  const d = {
    users: [{ name: 'ci', policies: [{ actions: ['sts:AssumeRole'], resources: ['*'] }] }],
    roles: [
      { name: 'pivot', trust: ['ci'], policies: [{ actions: ['iam:UpdateAssumeRolePolicy'], resources: ['*'] }] },
      { name: 'adm1', trust: [], policies: [{ actions: ['*'], resources: ['*'] }] },
      { name: 'adm2', trust: [], policies: [{ actions: ['*'], resources: ['*'] }] }
    ]
  };
  const f = Engine.analyze(d).findings.find(x => x.identity === 'ci' && x.rule === 'HYBRID_CHAIN');
  assert(f && f.targets && f.targets.length === 2);
});
console.log('\nAll tests passed.');
