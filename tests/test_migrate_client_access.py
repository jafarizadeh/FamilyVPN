"""Synthetic continuation/rollback tests; every host or network operation is mocked."""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import migrate_client_access as migration

rotation=migration.rotation
pilot=migration.pilot
session=migration.session
runtime=migration.runtime
bundle=migration.bundle
ROOT=Path(__file__).resolve().parents[1]
OLD_RELEASE='/usr/local/lib/familyvpn-ops/release-0000000000000001'
NEW_RELEASE='/usr/local/lib/familyvpn-ops/release-0000000000000002'
IDENT='11111111-2222-4333-8444-555555555555'
STAGE_IDENT='aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
NOW=2000000000
CA='synthetic certificate fixture, not an operational CA\n'
REQUEST={'listen':'192.168.50.2','lan':'192.168.50.0/24','wan':'8.8.4.4',
         'source':'9.9.9.9','platform':'ios'}


def local_write(path,data,mode,gid=0):
    if isinstance(data,str):data=data.encode()
    with path.open('xb') as handle:handle.write(data)
    path.chmod(mode)


def local_protected(path,mode):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=mode:
        raise RuntimeError('Unsafe synthetic file')
    return path.read_bytes()


class FingerprintTests(unittest.TestCase):
    def test_only_one_digest_changes_and_every_other_byte_is_preserved(self):
        old='a'*64;new='b'*64
        raw=(' { "ends_unix" : 99,\n "fingerprint" : "'+old+'", "started_unix": 11 }\n').encode()
        expected=json.loads(raw)
        result=migration.rebind_fingerprint(raw,expected,new)
        self.assertEqual(result.replace(new.encode(),old.encode()),raw)
        self.assertEqual(json.loads(result),dict(expected,fingerprint=new))

    def test_duplicate_missing_changed_or_invalid_fingerprint_is_rejected(self):
        old='a'*64;new='b'*64;expected={'fingerprint':old,'started_unix':11}
        cases=[b'{"started_unix":12,"fingerprint":"'+old.encode()+b'"}',
               b'{"started_unix":11,"fingerprint":"'+old.encode()+b'","fingerprint":"'+old.encode()+b'"}',
               b'{"started_unix":11,"finger\\u0070rint":"'+old.encode()+b'"}']
        for raw in cases:
            with self.subTest(raw_length=len(raw)),self.assertRaises(RuntimeError):
                migration.rebind_fingerprint(raw,expected,new)
        with self.assertRaises(RuntimeError):migration.rebind_fingerprint(json.dumps(expected).encode(),expected,'not-a-digest')


class ContinuationTests(unittest.TestCase):
    def patch(self,target,**kwargs):
        patch=mock.patch(target,**kwargs);value=patch.start();self.addCleanup(patch.stop);return value

    def setUp(self):
        for target in ('subprocess.run','subprocess.Popen','socket.socket','socket.create_connection',
                       'pwd.getpwnam','pwd.getpwall','grp.getgrnam','grp.getgrall','os.chown'):
            self.patch(target,side_effect=AssertionError('unmocked host operation'))
        temporary=tempfile.TemporaryDirectory(prefix='.roaming-migration-test-',dir=ROOT)
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)
        self.base=self.root/'pilot';self.base.mkdir(mode=0o750)
        self.units=self.root/'units';self.units.mkdir()
        self.stage=self.root/'stage';self.stage.mkdir()
        self.patch('scripts.prepare_external_pilot.BASE',new=self.base)
        self.patch('scripts.prepare_external_pilot.UNIT',new=self.units)
        self.patch(rotation.stage.__name__+'.P',new=self.stage)
        self.patch('scripts.external_client_profile._trust_anchor',side_effect=lambda value:value.strip())
        self.patch('scripts.prepare_external_pilot.protected',side_effect=local_protected)
        self.patch('scripts.prepare_external_pilot.write',side_effect=local_write)
        self.account=self.patch('scripts.rotate_external_pilot.account',return_value=SimpleNamespace(pw_uid=12345,pw_gid=os.getegid()))
        self.patch('scripts.rotate_external_pilot.safe_directory')
        self.patch('scripts.rotate_external_pilot.make_directory',side_effect=lambda path,mode,gid:(path.mkdir(),path.chmod(mode)))
        self.patch('scripts.rotate_external_pilot.durable_directory')
        self.inactive=self.patch('scripts.rotate_external_pilot.require_inactive')
        self.guard=self.patch('scripts.rotate_external_pilot.require_guard_inactive')
        self.patch('scripts.migrate_client_access.__file__',new=NEW_RELEASE+'/migrate_client_access.py')
        self.clock=self.patch('scripts.migrate_client_access.time.time',return_value=NOW)
        self.patch('scripts.pilot_runtime.trusted_runtime_directory')
        self.baseline={'version':1,'stage_state':'inactive'}
        self.patch('scripts.pilot_runtime.capture_baseline',return_value=self.baseline)
        self.patch('scripts.pilot_runtime.check_baseline_state',side_effect=lambda value:self.assertEqual(value,self.baseline))
        self.patch('scripts.pilot_runtime.properties',side_effect=self.properties)
        self.patch('scripts.rotate_external_pilot.compare_firewall',side_effect=self.compare_firewall)
        self.cmd=self.patch('scripts.pilot_runtime.cmd',side_effect=self.command)
        self.checked=self.patch('scripts.pilot_runtime.check',side_effect=self.canonical_check)
        self.candidate_checked=self.patch('scripts.rotate_external_pilot.validate_candidate',side_effect=self.validate_candidate)
        self.histories=[]
        self.history=self.patch('scripts.rotate_external_pilot.history_operation',side_effect=self.new_history)
        data=bundle.render(REQUEST['listen'],REQUEST['lan'],REQUEST['wan'],REQUEST['source'],12345,
                           IDENT,CA,platform='ios',previous_ids=[STAGE_IDENT],runtime_seconds=604800,runtime_dir=OLD_RELEASE)
        self.live_rules=data['isolation']
        values={'marker':migration.V3,'admission.json':json.dumps(data['admission'],indent=3)+'\n',
                'config.json':json.dumps(data['config'],indent=3)+'\n',
                'device.json':json.dumps(data['profile'],indent=3)+'\n','isolation.nft':data['isolation'],
                'ca.crt':CA,'server.crt':'synthetic leaf bytes\n','server.key':'synthetic key bytes\n',
                'baseline.json':json.dumps(self.baseline,indent=3)+'\n'}
        for name,mode in session.MATERIALS:local_write(self.base/name,values[name],mode)
        unitdata={pilot.SERVICE:data['service_unit'],pilot.FIREWALL:data['firewall_unit'],**data['support_units']}
        for name,value in unitdata.items():local_write(self.units/name,value,0o644)
        local_write(self.stage/'config.json',json.dumps({'inbounds':[{'settings':{'clients':[{'id':STAGE_IDENT}]}}]}),0o640)
        digest=session.fingerprint(self.base,self.units)
        self.record=session.create_record(digest,NOW-2000,runtime_seconds=604800)
        self.claim={'version':2,'started_unix':NOW-1900,'ends_unix':NOW-1900+604800,
                    'runtime_seconds':604800,'fingerprint':digest}
        local_write(self.base/'session.json',json.dumps(self.record,indent=3)+'\n',0o600)
        local_write(self.base/'consumed',json.dumps(self.claim,separators=(',',':'))+'\n',0o640)
        self.original={path.name:path.read_bytes() for path in self.base.iterdir()}
        self.original_units={path.name:path.read_bytes() for path in self.units.iterdir()}
        self.create_record=self.patch('scripts.family_trial_session.create_record',side_effect=AssertionError('lease must not be reissued'))
        self.claim_new=self.patch('scripts.family_trial_session.claim',side_effect=AssertionError('lease must not be re-admitted'))
        self.patch('scripts.rotate_external_pilot.trial_identifier',side_effect=AssertionError('client identity must not be regenerated'))
        self.patch('scripts.rotate_external_pilot.prepare_certificates',side_effect=AssertionError('CA must not be rotated'))

    def properties(self,unit,*keys):
        if keys==('ActiveState',):return {'ActiveState':'active'}
        return {'FragmentPath':str(self.units/unit),'DropInPaths':'','NeedDaemonReload':'no'}

    def command(self,*args,**kwargs):
        if args==('systemctl','daemon-reload'):return ''
        if args[:2]==('nft','-f'):
            transaction=Path(args[2]).read_text()
            prefix='delete table inet '+pilot.TABLE+'\n'
            self.assertTrue(transaction.startswith(prefix));self.live_rules=transaction[len(prefix):];return ''
        raise AssertionError('unexpected command in synthetic migration')

    def compare_firewall(self,admission,uid):
        access=admission.get('access_policy','single_ipv4')
        expected=pilot.make_policy(admission['listen'],admission['wan'],admission.get('source'),uid,access_policy=access)[0]
        self.assertEqual(self.live_rules,expected)

    def canonical_check(self,**kwargs):
        admission=session.read_json(self.base/'admission.json')
        config=json.loads(local_protected(self.base/'config.json',0o640))
        ident=config['inbounds'][0]['settings']['clients'][0]['id']
        expected=bundle.render(admission['listen'],admission['lan'],admission['wan'],admission.get('source'),
                               12345,ident,local_protected(self.base/'ca.crt',0o640).decode(),
                               platform=admission['platform'],previous_ids=[STAGE_IDENT],runtime_seconds=604800,
                               runtime_dir=admission['runtime_dir'],access_policy=admission.get('access_policy','single_ipv4'))
        self.assertEqual(config,expected['config'])
        self.assertEqual(json.loads(local_protected(self.base/'device.json',0o600)),expected['profile'])
        self.assertEqual(admission,expected['admission'])
        session.verify(self.base,self.units)
        self.compare_firewall(admission,12345)

    def validate_candidate(self,candidate,operation,admission,baseline):
        self.assertEqual(baseline,self.baseline)
        for name in migration.PRESERVED:self.assertEqual((candidate/name).read_bytes(),self.original[name])
        local_write(operation/'apply.nft',rotation.transaction((candidate/'isolation.nft').read_text()),0o600)

    def new_history(self):
        path=self.root/('history-'+str(len(self.histories)));path.mkdir(mode=0o700)
        self.histories.append(path);return path

    def migrate(self):
        return migration.migrate(authenticated_roaming=True,routers_closed=True)

    def assert_original(self):
        self.assertEqual({p.name:p.read_bytes() for p in self.base.iterdir()},self.original)
        self.assertEqual({p.name:p.read_bytes() for p in self.units.iterdir()},self.original_units)

    def assert_no_activation(self):
        self.create_record.assert_not_called();self.claim_new.assert_not_called()
        self.assertFalse(any(c.args[:2] in (('systemctl','start'),('systemctl','restart'),('systemctl','enable'))
                             for c in self.cmd.call_args_list))

    def test_migration_preserves_exact_profile_keys_original_times_and_archives_claim(self):
        self.assertEqual(self.migrate(),'migrated')
        operation=self.histories[0]
        self.assertEqual({p.name:p.read_bytes() for p in (operation/'previous').iterdir()},self.original)
        for name in migration.PRESERVED:self.assertEqual((self.base/name).read_bytes(),self.original[name])
        admission=session.read_json(self.base/'admission.json')
        self.assertNotIn('source',admission);self.assertEqual(admission['access_policy'],migration.ACCESS)
        self.assertEqual(admission['runtime_dir'],NEW_RELEASE)
        self.assertEqual((self.base/'marker').read_bytes(),migration.V4)
        digest=session.fingerprint(self.base,self.units)
        for name,old in (('session.json',self.record),('consumed',self.claim)):
            raw=(self.base/name).read_bytes()
            self.assertEqual(json.loads(raw),dict(old,fingerprint=digest))
            self.assertEqual(raw.replace(digest.encode(),old['fingerprint'].encode()),self.original[name])
        self.assertEqual((self.base/'consumed').stat().st_mode&0o777,0o640)
        self.assert_no_activation()

    def test_migration_after_activation_deadline_keeps_existing_live_lease(self):
        self.clock.return_value=NOW+6000
        self.assertGreater(self.clock.return_value,self.record['admit_before_unix'])
        self.assertEqual(self.migrate(),'migrated')
        claim=session.read_run_claim(self.base)
        self.assertEqual(claim['started_unix'],self.claim['started_unix'])
        self.assertEqual(claim['ends_unix'],self.claim['ends_unix']);self.assert_no_activation()

    def test_verified_same_contract_retry_is_noop_and_never_renews(self):
        self.migrate();snapshot={p.name:p.read_bytes() for p in self.base.iterdir()}
        units={p.name:p.read_bytes() for p in self.units.iterdir()}
        self.clock.return_value=NOW+6000;commands=len(self.cmd.call_args_list)
        self.assertEqual(self.migrate(),'already-migrated')
        self.assertEqual(len(self.histories),1);self.assertEqual(len(self.cmd.call_args_list),commands)
        self.assertEqual({p.name:p.read_bytes() for p in self.base.iterdir()},snapshot)
        self.assertEqual({p.name:p.read_bytes() for p in self.units.iterdir()},units)
        self.assert_no_activation()

    def test_explicit_authorization_and_closed_forward_flags_are_required_before_host_work(self):
        for args in ({},{'authenticated_roaming':True},{'routers_closed':True}):
            with self.subTest(args=args),self.assertRaises(RuntimeError):migration.migrate(**args)
        self.account.assert_not_called();self.history.assert_not_called();self.cmd.assert_not_called()

    def test_active_guard_or_main_blocks_before_any_migration(self):
        for guard in (False,True):
            target=self.guard if guard else self.inactive
            target.side_effect=RuntimeError('synthetic process still active')
            with self.assertRaises(RuntimeError):self.migrate()
            target.side_effect=None
        self.history.assert_not_called();self.checked.assert_not_called();self.assert_original()

    def test_unconsumed_expired_or_reset_lease_is_never_reissued(self):
        (self.base/'consumed').unlink()
        with self.assertRaises(RuntimeError):self.migrate()
        local_write(self.base/'consumed',self.original['consumed'],0o640)
        self.clock.return_value=self.claim['ends_unix']
        with self.assertRaises(RuntimeError):self.migrate()
        self.clock.return_value=NOW
        changed=dict(self.claim,ends_unix=self.claim['ends_unix']+1)
        (self.base/'consumed').write_text(json.dumps(changed))
        with self.assertRaises(RuntimeError):self.migrate()
        self.history.assert_not_called();self.assert_no_activation()

    def test_existing_profile_or_fingerprint_tampering_is_rejected_before_clone(self):
        (self.base/'device.json').write_bytes(self.original['device.json']+b'\n')
        with self.assertRaises(RuntimeError):self.migrate()
        self.history.assert_not_called();self.assert_no_activation()

    def test_new_renderer_cannot_change_uuid_config_or_phone_payload(self):
        original=bundle.render
        for field in ('config','profile'):
            def wrong(*args,**kwargs):
                data=original(*args,**kwargs)
                if kwargs.get('access_policy')==migration.ACCESS:data[field]=dict(data[field],unexpected=True)
                return data
            with mock.patch.object(bundle,'render',side_effect=wrong),self.assertRaises(RuntimeError):self.migrate()
        self.history.assert_not_called();self.assert_original();self.assert_no_activation()

    def test_postcheck_failure_rolls_back_original_consumed_bytes_and_is_retryable(self):
        def fail_new(**kwargs):
            if (self.base/'marker').read_bytes()==migration.V4:raise RuntimeError('synthetic failed postcheck')
            self.canonical_check(**kwargs)
        self.checked.side_effect=fail_new
        with self.assertRaisesRegex(RuntimeError,'ROTATION_ROLLED_BACK_INACTIVE'):self.migrate()
        self.assert_original()
        self.assertTrue((self.histories[0]/'failed-candidate'/'consumed').is_file())
        self.checked.side_effect=self.canonical_check
        self.assertEqual(self.migrate(),'migrated')
        self.assertEqual(session.read_run_claim(self.base)['started_unix'],self.claim['started_unix'])
        self.assert_no_activation()

    def test_byte_preservation_postcheck_is_inside_the_rollback_boundary(self):
        def changed_after_check(**kwargs):
            self.canonical_check(**kwargs)
            if (self.base/'marker').read_bytes()==migration.V4:
                (self.base/'device.json').write_bytes((self.base/'device.json').read_bytes()+b'\n')
        self.checked.side_effect=changed_after_check
        with self.assertRaisesRegex(RuntimeError,'ROTATION_ROLLED_BACK_INACTIVE'):self.migrate()
        self.assert_original();self.assert_no_activation()

    def test_changed_old_claim_aborts_before_swap_and_preserves_external_change(self):
        changed=self.original['consumed']+b'\n'
        def changed_during_validation(*args):
            self.validate_candidate(*args);(self.base/'consumed').write_bytes(changed)
        self.candidate_checked.side_effect=changed_during_validation
        with self.assertRaisesRegex(RuntimeError,'ROTATION_ROLLED_BACK_INACTIVE'):self.migrate()
        self.assertEqual((self.base/'consumed').read_bytes(),changed)
        self.assertEqual((self.base/'marker').read_bytes(),migration.V3)
        self.cmd.assert_not_called();self.assert_no_activation()

    def test_nft_timeout_after_commit_restores_original_policy_and_claim(self):
        original=self.command
        def timeout(*args,**kw):
            result=original(*args,**kw)
            if args[:2]==('nft','-f') and Path(args[2]).name=='apply.nft':raise TimeoutError('synthetic timeout after commit')
            return result
        self.cmd.side_effect=timeout
        with self.assertRaisesRegex(RuntimeError,'ROTATION_ROLLED_BACK_INACTIVE'):self.migrate()
        self.assert_original();self.compare_firewall(json.loads(self.original['admission.json']),12345)
        self.assert_no_activation()

    def test_v4_different_release_is_not_silently_remigrated(self):
        self.migrate()
        with mock.patch.object(migration,'__file__','/usr/local/lib/familyvpn-ops/release-0000000000000003/migrate_client_access.py'), \
             self.assertRaises(RuntimeError):self.migrate()
        self.assertEqual(len(self.histories),1);self.assert_no_activation()

    def test_expired_v4_remains_retirable_without_reopening_lease(self):
        self.migrate();self.clock.return_value=self.claim['ends_unix']+100
        result=rotation.inspect_existing(self.account.return_value)
        self.assertEqual(result['admission']['access_policy'],migration.ACCESS)
        self.assertEqual(result['file_hashes']['consumed'][0],0o640)
        self.assertEqual(set(result['units']),{pilot.SERVICE,pilot.FIREWALL,pilot.GUARD})
        self.assert_no_activation()


class CLITests(unittest.TestCase):
    def test_cli_prints_only_fixed_outcome_and_never_sensitive_exceptions(self):
        flags=['--authenticated-roaming-public-ipv4','--routers-verified-closed']
        for outcome in ('migrated','already-migrated'):
            out=io.StringIO()
            with mock.patch.object(session,'operation_lock',return_value=contextlib.nullcontext()), \
                 mock.patch('os.umask',return_value=0o077),mock.patch.object(migration,'migrate',return_value=outcome) as migrate, \
                 contextlib.redirect_stdout(out):self.assertEqual(migration.main(flags),0)
            migrate.assert_called_once_with(authenticated_roaming=True,routers_closed=True)
            self.assertIn('LEASE_PRESERVED_INACTIVE',out.getvalue());self.assertNotIn(IDENT,out.getvalue())
        with mock.patch.object(session,'operation_lock',return_value=contextlib.nullcontext()), \
             mock.patch('os.umask',return_value=0o077), \
             mock.patch.object(migration,'migrate',side_effect=RuntimeError('synthetic secret '+IDENT)):
            with self.assertRaises(SystemExit) as result:migration.main(flags)
        self.assertIn('PILOT_ACCESS_MIGRATION_FAILED',str(result.exception));self.assertNotIn(IDENT,str(result.exception))


if __name__=='__main__':unittest.main()
