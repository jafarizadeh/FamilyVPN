"""Execute the actual bandwidth UI functions with a small offline DOM boundary."""
from pathlib import Path
import shutil
import subprocess
import unittest


class BandwidthUI(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'Node unavailable')
    def test_confirmed_status_fallback_and_no_write_retry(self):
        source = (Path(__file__).resolve().parents[1] / 'backend/static/bynet.js').read_text()
        feature = source[source.index('  let bandwidthState ='):source.index('  function endSession(reason)')]
        harness = r'''
const assert = require('node:assert/strict');
const elements = new Map();
const $ = id => {
  if (!elements.has(id)) elements.set(id, {value:'', addEventListener(event, fn) { this[event] = fn; }});
  return elements.get(id);
};
let secret = 'synthetic', generation = 1, writes = 0, reads = 0, mode = 'missing';
const t = key => key, date = value => String(value), failure = key => ({key});
const setTimeout = () => 1, clearTimeout = () => {};
const endSession = () => { generation++; secret = ''; };
const request = async (_url, options = {}) => {
  if (options.method === 'POST') writes++; else reads++;
  if (mode === 'missing' || mode === 'lost') throw failure('server');
  if (mode === 'malformed') return {mode:'capped',mbps:true,remaining_seconds:60};
  if (mode === 'stale') { generation++; return {mode:'unlimited',mbps:null,remaining_seconds:null}; }
  if (mode === 'unlimited') return {mode:'unlimited',mbps:null,remaining_seconds:null};
  return {mode:'capped',mbps:7,remaining_seconds:180};
};
'''
        assertions = r'''
(async () => {
  await bandwidthRequest();
  assert.equal($('bandwidthStatus').textContent, 'bandwidthUnavailable');
  assert.equal($('bandwidthApply').disabled, true);
  mode = 'unlimited'; await bandwidthRequest();
  assert.match($('bandwidthStatus').textContent, /unlimited/);
  assert.equal($('bandwidthApply').disabled, false);
  mode = 'capped'; await bandwidthRequest({mode:'capped',mbps:7,minutes:3});
  assert.match($('bandwidthStatus').textContent, /7 Mbps/);
  assert.match($('bandwidthStatus').textContent, /bandwidthExpiry/);
  mode = 'lost'; await bandwidthRequest({mode:'unlimited'});
  assert.equal($('bandwidthStatus').textContent, 'bandwidthUncertain');
  assert.equal($('bandwidthRestore').disabled, true);
  assert.equal(writes, 2);
  $('bandwidthRestore').click();
  assert.equal(writes, 2);
  mode = 'unlimited'; await bandwidthRequest();
  assert.equal(bandwidthUnknown, false);
  assert.equal(writes, 2);
  mode = 'malformed'; await bandwidthRequest();
  assert.equal($('bandwidthStatus').textContent, 'bandwidthUnavailable');
  mode = 'stale'; await bandwidthRequest();
  assert.equal(bandwidthState, null);
})().catch(() => { process.exitCode = 1; });
'''
        result = subprocess.run(['node', '-'], input=harness + feature + assertions,
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, 'Offline bandwidth UI behavior failed')
