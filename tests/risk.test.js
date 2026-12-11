const test = require('node:test');
const assert = require('node:assert/strict');
const { getRiskLevel, toPriority } = require('../server/core/risk');
test('risk labels at documented boundaries', () => {
  for (const [score, label] of [[0,'Low'],[119,'Low'],[120,'Medium'],[259,'Medium'],[260,'High'],[419,'High'],[420,'Critical']]) assert.equal(getRiskLevel(score), label);
});
test('priority presentation is consistent', () => {
  assert.deepEqual(toPriority('Low'), {riskLevel:'Low',color:'green'});
  assert.deepEqual(toPriority('Critical'), {riskLevel:'Critical',color:'red'});
});
