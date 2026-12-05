"""Synthetic filesystem/mocked-command tests. Never run on operational data."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import rotate_external_pilot as rotate

ROOT=Path(__file__).resolve().parents[1]
REQUEST={"listen":"192.168.50.2","lan":"192.168.50.0/24",
         "wan":"8.8.4.4","source":"9.9.9.9","platform":"android"}


def local_write(path,data,mode,gid=0):
    if isinstance(data,str):data=data.encode()
    with path.open("xb") as f:f.write(data)
    path.chmod(mode)


class Offline(unittest.TestCase):
    def patch(self,target,**kwargs):
        p=mock.patch(target,**kwargs); result=p.start(); self.addCleanup(p.stop); return result

    def setUp(self):
        for target in ("subprocess.run","subprocess.Popen","socket.socket","socket.create_connection",
                       "pwd.getpwnam","pwd.getpwall","grp.getgrnam","grp.getgrall","os.chown"):
            self.patch(target,side_effect=AssertionError("unmocked host operation"))
        temp=tempfile.TemporaryDirectory(prefix=".pilot-rotation-test-",dir=ROOT)
        self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.cmd=self.patch("scripts.pilot_runtime.cmd",return_value="")
        self.patch("scripts.prepare_external_pilot.protected",side_effect=lambda p,m:p.read_bytes())
        self.patch("scripts.prepare_external_pilot.write",side_effect=local_write)
        self.patch("scripts.rotate_external_pilot.durable_directory")
        self.output=io.StringIO()
        redirect=contextlib.redirect_stdout(self.output);redirect.__enter__()
        self.addCleanup(redirect.__exit__,None,None,None)


class RequestTests(Offline):
    def test_exact_phone_source_and_platform_are_mandatory(self):
        self.assertEqual(rotate.validate_request(REQUEST),REQUEST)
        for key in REQUEST:
            wrong=dict(REQUEST);wrong.pop(key)
            with self.subTest(key=key),self.assertRaises(RuntimeError):rotate.validate_request(wrong)
        for change in ({"platform":"auto"},{"source":REQUEST["wan"]},{"source":"192.168.240.1"},
                       {"source":""},{"uuid":"not-an-input"}):
            with self.subTest(change=change),self.assertRaises((RuntimeError,ValueError)):
                rotate.validate_request(dict(REQUEST,**change))
        self.cmd.assert_not_called()

    def test_rotation_requires_explicit_closed_router_coordination_before_host_work(self):
        with mock.patch.object(rotate,"account") as account:
            with self.assertRaises(RuntimeError):rotate.rotate(REQUEST)
            account.assert_not_called()
        self.cmd.assert_not_called()

    def test_transaction_replaces_owned_table_in_one_batch(self):
        rules="table inet familyvpn_pilot {\n}\n"
        self.assertEqual(rotate.transaction(rules),"delete table inet familyvpn_pilot\n"+rules)
        with self.assertRaises(RuntimeError):rotate.transaction("flush ruleset\n")
        self.cmd.assert_not_called()

    def test_explicit_trial_duration_is_bounded_and_runtime_path_is_not_operator_input(self):
        for duration in (1200,604800):
            value=dict(REQUEST,runtime_seconds=duration)
            self.assertEqual(rotate.validate_request(value),value)
        for changes in ({'runtime_seconds':True},{'runtime_seconds':0},{'runtime_seconds':86400},
                        {'runtime_seconds':604801},{'runtime_dir':'/tmp/untrusted-code'}):
            with self.subTest(changes=changes),self.assertRaises(RuntimeError):
                rotate.validate_request(dict(REQUEST,**changes))
        self.cmd.assert_not_called()


class CertificateTests(Offline):
    def test_kit_creates_no_credential_profile_authorization_or_network_command(self):
        kit=self.root/"kit"
        self.patch("scripts.rotate_external_pilot.KIT",new=kit)
        self.patch("scripts.rotate_external_pilot.account",return_value=SimpleNamespace(pw_gid=12345))
        self.patch("scripts.rotate_external_pilot.make_directory",
                   side_effect=lambda p,m,g:(p.mkdir(),p.chmod(m)))
        self.patch("scripts.rotate_external_pilot.validate_kit",
                   side_effect=lambda p,g,**kw:json.loads((p/"certificate-kit.json").read_text()))
        self.patch("os.chown",return_value=None)
        def command(*args,**kwargs):
            self.assertEqual(args[0],"openssl")
            if "-keyout" in args:(Path(args[args.index("-keyout")+1])).write_text("synthetic private key")
            if "-out" in args:(Path(args[args.index("-out")+1])).write_text("synthetic certificate")
            if "-enddate" in args:return "notAfter=May 20 12:00:00 2033 GMT\n"
            return ""
        self.cmd.side_effect=command
        meta=rotate.prepare_certificates()
        self.assertEqual({p.name for p in kit.iterdir()},rotate.KIT_FILES)
        self.assertEqual(meta["validity_hours"],48)
        self.assertNotIn("ca.key",{p.name for p in kit.iterdir()})
        self.assertNotIn("session.json",{p.name for p in kit.iterdir()})
        self.assertNotIn("device.json",{p.name for p in kit.iterdir()})
        self.assertNotIn("synthetic",self.output.getvalue())

    def test_existing_kit_not_overwritten_without_explicit_retirement(self):
        kit=self.root/"kit";kit.mkdir();(kit/"server.key").write_bytes(b"synthetic old bytes")
        self.patch("scripts.rotate_external_pilot.KIT",new=kit)
        self.patch("scripts.rotate_external_pilot.account",return_value=SimpleNamespace(pw_gid=12345))
        with self.assertRaises(RuntimeError):rotate.prepare_certificates()
        self.assertEqual((kit/"server.key").read_bytes(),b"synthetic old bytes")
        self.cmd.assert_not_called()

    def test_partial_generation_failure_preserves_root_only_evidence(self):
        kit=self.root/"kit"
        self.patch("scripts.rotate_external_pilot.KIT",new=kit)
        self.patch("scripts.rotate_external_pilot.account",return_value=SimpleNamespace(pw_gid=12345))
        self.patch("scripts.rotate_external_pilot.make_directory",
                   side_effect=lambda p,m,g:(p.mkdir(),p.chmod(m)))
        self.patch("os.chown",return_value=None)
        self.cmd.side_effect=RuntimeError("synthetic openssl error")
        with self.assertRaises(RuntimeError):rotate.prepare_certificates()
        self.assertTrue(kit.is_dir())
        self.assertEqual(kit.stat().st_mode&0o777,0o700)


class PublicationTests(Offline):
    def setUp(self):
        super().setUp()
        self.base=self.root/"pilot";self.base.mkdir()
        self.candidate=self.root/"candidate";self.candidate.mkdir()
        self.operation=self.root/"operation";self.operation.mkdir()
        self.units=self.root/"units";self.units.mkdir()
        self.patch("scripts.prepare_external_pilot.BASE",new=self.base)
        self.patch("scripts.prepare_external_pilot.UNIT",new=self.units)
        self.inactive=self.patch("scripts.rotate_external_pilot.require_inactive")
        self.patch("scripts.pilot_runtime.check_baseline_state")
        self.compare=self.patch("scripts.rotate_external_pilot.compare_firewall")
        self.checked=self.patch("scripts.pilot_runtime.check")
        self.stop=self.patch("scripts.pilot_runtime.stop")
        self.oldfiles={"consumed":b"familyvpn-trial-consumed-v1\n",
                       "session.json":b"synthetic expired authorization",
                       "config.json":b"synthetic retired credential"}
        for n,b in self.oldfiles.items():(self.base/n).write_bytes(b)
        (self.candidate/"config.json").write_bytes(b"synthetic fresh credential")
        (self.candidate/"session.json").write_bytes(b"synthetic new authorization")
        self.old={"baseline":{"version":1,"stage_state":"inactive"},
                  "admission":{"synthetic":"old"},"rules":"table inet familyvpn_pilot {\n}\n",
                  "units":{},"file_hashes":{}}
        for n,b in self.oldfiles.items():
            self.old["file_hashes"][n]=(0o600,hashlib.sha256(b).hexdigest())
        for name in rotate.UNIT_NAMES:
            old=("old "+name).encode();new=("new "+name).encode()
            (self.units/name).write_bytes(old);(self.operation/name).write_bytes(new)
            self.old["units"][name]=old
        (self.operation/"apply.nft").write_text("synthetic apply")
        (self.operation/"rollback.nft").write_text("synthetic rollback")
        def replacement(path,data,mode):
            path.write_bytes(data);path.chmod(mode)
        self.patch("scripts.rotate_external_pilot.replace_file",side_effect=replacement)

    def publish(self):
        rotate.publish(self.candidate,self.operation,self.old,{"synthetic":"new"},12345)

    def assert_old_preserved(self,path):
        for name,value in self.oldfiles.items():self.assertEqual((path/name).read_bytes(),value)

    def assert_no_start(self):
        self.assertFalse(any(c.args[:2] in (("systemctl","start"),("systemctl","restart"),
                                          ("systemctl","enable")) for c in self.cmd.call_args_list))

    def test_success_archives_consumed_and_installs_unconsumed_fresh_state(self):
        self.publish()
        self.assert_old_preserved(self.operation/"previous")
        self.assertEqual((self.base/"config.json").read_bytes(),b"synthetic fresh credential")
        self.assertFalse((self.base/"consumed").exists())
        self.checked.assert_called_once_with();self.stop.assert_not_called()
        self.assert_no_start()

    def test_postcheck_failure_restores_old_consumed_and_preserves_failed_new_state(self):
        self.checked.side_effect=RuntimeError("synthetic private failure")
        with self.assertRaisesRegex(RuntimeError,"ROTATION_ROLLED_BACK_INACTIVE"):self.publish()
        self.assert_old_preserved(self.base)
        self.assertEqual((self.operation/"failed-candidate"/"config.json").read_bytes(),b"synthetic fresh credential")
        self.assertIn(mock.call("nft","-f",str(self.operation/"rollback.nft")),self.cmd.call_args_list)
        for name,data in self.old["units"].items():self.assertEqual((self.units/name).read_bytes(),data)
        self.assert_no_start()

    def test_nft_timeout_after_possible_commit_also_attempts_rollback(self):
        def command(*args,**kwargs):
            if args==("nft","-f",str(self.operation/"apply.nft")):
                raise TimeoutError("synthetic timeout after commit")
            return ""
        self.cmd.side_effect=command
        with self.assertRaisesRegex(RuntimeError,"ROTATION_ROLLED_BACK_INACTIVE"):self.publish()
        self.assert_old_preserved(self.base)
        self.assertIn(mock.call("nft","-f",str(self.operation/"rollback.nft")),self.cmd.call_args_list)
        self.assert_no_start()

    def test_unconfirmed_stop_retains_both_material_sets_without_unsafe_restore(self):
        self.inactive.side_effect=[None,RuntimeError("unexpected listener"),RuntimeError("unexpected listener")]
        self.stop.side_effect=RuntimeError("cannot confirm stop")
        with self.assertRaisesRegex(RuntimeError,"ROTATION_RECOVERY_UNCONFIRMED"):self.publish()
        self.assert_old_preserved(self.operation/"previous")
        self.assertEqual((self.base/"config.json").read_bytes(),b"synthetic fresh credential")
        self.assert_no_start()

    def test_changed_material_aborts_before_swap_and_preserves_changed_consumed(self):
        (self.base/"consumed").write_bytes(b"synthetic changed state")
        with self.assertRaisesRegex(RuntimeError,"ROTATION_ROLLED_BACK_INACTIVE"):self.publish()
        self.assertEqual((self.base/"consumed").read_bytes(),b"synthetic changed state")
        self.assertFalse((self.operation/"previous").exists())
        self.assertEqual((self.operation/"failed-candidate"/"config.json").read_bytes(),b"synthetic fresh credential")
        self.cmd.assert_not_called()


class OutputTests(Offline):
    def test_cli_retains_only_whitelisted_recovery_outcomes(self):
        self.patch("os.umask",return_value=0o077)
        self.patch("scripts.family_trial_session.operation_lock",
                   side_effect=lambda **kw:contextlib.nullcontext())
        for message in ("ROTATION_RECOVERY_UNCONFIRMED; keep both forwards closed",
                        "ROTATION_ROLLED_BACK_INACTIVE; retired and candidate materials preserved",
                        "synthetic private details"):
            with mock.patch("sys.argv",["rotate","prepare-certificates"]), \
                 mock.patch.object(rotate,"prepare_certificates",side_effect=RuntimeError(message)):
                with self.assertRaises(SystemExit) as result:rotate.main()
            if message.startswith("ROTATION_"):self.assertEqual(str(result.exception),message)
            else:
                self.assertNotIn(message,str(result.exception))
                self.assertIn("PILOT_PREPARATION_FAILED",str(result.exception))


class ExtendedCertificateTests(Offline):
    def fixture(self,duration=604800):
        path=self.root/'kit';path.mkdir()
        expiry=int(rotate.ssl.cert_time_to_seconds('May 20 12:00:00 2033 GMT'))
        hours=192 if duration==604800 else 48
        meta={'version':1,'created_unix':expiry-hours*3600,'expires_unix':expiry,
              'validity_hours':hours,'server_name':rotate.pilot.CERT_NAME}
        if duration==604800:meta.update(version=2,runtime_seconds=duration)
        for name in ('ca.crt','server.crt','server.key'):local_write(path/name,'synthetic material',0o640)
        local_write(path/'certificate-kit.json',json.dumps(meta),0o600)
        self.patch('scripts.rotate_external_pilot.safe_directory')
        def command(*args,**kw):
            self.assertEqual(args[0],'openssl')
            if '-enddate' in args:return 'notAfter=May 20 12:00:00 2033 GMT\n'
            if '-pubout' in args or '-pubkey' in args:return 'synthetic public key\n'
            return ''
        self.command=command;self.cmd.side_effect=command
        return path,meta

    def test_both_certificates_cover_seven_days_activation_and_margin(self):
        path,meta=self.fixture()
        self.assertEqual(rotate.validate_kit(path,path.stat().st_gid,runtime_seconds=604800),meta)
        checks=[c.args for c in self.cmd.call_args_list if '-checkend' in c.args]
        self.assertEqual(len(checks),2)
        self.assertEqual({Path(c[c.index('-in')+1]).name for c in checks},{'ca.crt','server.crt'})
        self.assertEqual({c[c.index('-checkend')+1] for c in checks},{'615600'})
        verify=[c.args for c in self.cmd.call_args_list if c.args[:2]==('openssl','verify')]
        self.assertEqual(len(verify),1)
        self.assertIn('-verify_hostname',verify[0]);self.assertIn(rotate.pilot.CERT_NAME,verify[0])

    def test_legacy_kit_cannot_back_extended_trial_and_horizon_cannot_be_lowered(self):
        path,meta=self.fixture(1200)
        with self.assertRaises(RuntimeError):rotate.validate_kit(path,path.stat().st_gid,runtime_seconds=604800)
        self.cmd.assert_not_called()
        with self.assertRaises(RuntimeError):rotate.validate_kit(path,path.stat().st_gid,remaining=0)
        self.cmd.assert_not_called()
        self.assertEqual(rotate.validate_kit(path,path.stat().st_gid,runtime_seconds=1200),meta)
        self.assertEqual({c.args[c.args.index('-checkend')+1] for c in self.cmd.call_args_list if '-checkend' in c.args},{'10800'})

    def test_invalid_duration_or_192_hour_metadata_never_reaches_openssl(self):
        path,meta=self.fixture()
        for changes in ({'runtime_seconds':True},{'runtime_seconds':604801},{'runtime_seconds':1200},
                        {'validity_hours':48},{'version':1},{'server_name':'wrong.invalid'}):
            with self.subTest(changes=changes),self.assertRaises(RuntimeError):
                rotate.validate_kit_metadata(dict(meta,**changes))
        self.cmd.assert_not_called()

    def test_expired_short_or_wrong_name_certificates_and_mismatched_key_are_rejected(self):
        path,meta=self.fixture()
        for failure in ('verify','ca.crt','server.crt','key'):
            def command(*args,**kw):
                if failure=='verify' and args[1]=='verify':raise RuntimeError('synthetic hostname or date failure')
                if failure in ('ca.crt','server.crt') and '-checkend' in args and Path(args[args.index('-in')+1]).name==failure:
                    raise RuntimeError('synthetic certificate horizon failure')
                if failure=='key' and '-pubout' in args:return 'different synthetic public key\n'
                return self.command(*args,**kw)
            self.cmd.side_effect=command
            with self.subTest(failure=failure),self.assertRaises(RuntimeError):
                rotate.validate_kit(path,path.stat().st_gid,runtime_seconds=604800)

    def test_certificate_expiry_metadata_must_match_actual_certificates(self):
        path,meta=self.fixture();meta['expires_unix']-=1
        (path/'certificate-kit.json').write_text(json.dumps(meta))
        with self.assertRaisesRegex(RuntimeError,'expiry metadata'):
            rotate.validate_kit(path,path.stat().st_gid,runtime_seconds=604800)

    def test_eight_day_issuance_preserves_default_and_deletes_ca_private_key(self):
        self.patch('scripts.rotate_external_pilot.account',return_value=SimpleNamespace(pw_gid=12345))
        self.patch('scripts.rotate_external_pilot.make_directory',side_effect=lambda p,m,g:(p.mkdir(),p.chmod(m)))
        self.patch('scripts.rotate_external_pilot.validate_kit',side_effect=lambda p,g,**kw:json.loads((p/'certificate-kit.json').read_text()))
        self.patch('os.chown',return_value=None)
        for duration,days,hours,version in ((1200,'2',48,1),(604800,'8',192,2)):
            path=self.root/('kit-'+str(duration));self.patch('scripts.rotate_external_pilot.KIT',new=path)
            def command(*args,**kw):
                self.assertEqual(args[0],'openssl')
                if '-keyout' in args:Path(args[args.index('-keyout')+1]).write_text('synthetic private key')
                if '-out' in args:Path(args[args.index('-out')+1]).write_text('synthetic certificate')
                if '-enddate' in args:return 'notAfter=May 20 12:00:00 2033 GMT\n'
                return ''
            self.cmd.reset_mock();self.cmd.side_effect=command
            meta=rotate.prepare_certificates(runtime_seconds=duration)
            self.assertEqual(meta['version'],version);self.assertEqual(meta['validity_hours'],hours)
            self.assertEqual(meta.get('runtime_seconds',1200),duration)
            issuance=[c.args for c in self.cmd.call_args_list if '-days' in c.args]
            self.assertEqual(len(issuance),2);self.assertTrue(all(c[c.index('-days')+1]==days for c in issuance))
            self.assertEqual({p.name for p in path.iterdir()},rotate.KIT_FILES)
            self.assertFalse((path/'ca.key').exists());self.assertNotIn('private key',self.output.getvalue())

    def test_unsupported_duration_fails_before_account_or_files(self):
        with mock.patch.object(rotate,'account') as account:
            for duration in (True,0,1201,604799,604801):
                with self.subTest(duration=duration),self.assertRaises(RuntimeError):rotate.prepare_certificates(runtime_seconds=duration)
            account.assert_not_called()
        self.cmd.assert_not_called()


class ManagedUnitStateTests(Offline):
    def setUp(self):
        super().setUp();self.units=self.root/'units';self.units.mkdir()
        self.patch('scripts.prepare_external_pilot.UNIT',new=self.units)

    def test_absence_requires_both_filesystem_and_effective_unit_absence(self):
        self.cmd.return_value='LoadState=not-found\nFragmentPath=\nDropInPaths=\n'
        rotate.require_absent_unit(rotate.pilot.GUARD)
        for output in ('LoadState=loaded\nFragmentPath=/synthetic/unit\nDropInPaths=\n',
                       'LoadState=not-found\nFragmentPath=\nDropInPaths=/synthetic/override\n',
                       'LoadState=not-found\nFragmentPath=\n','LoadState=not-found\nLoadState=not-found\nFragmentPath=\nDropInPaths=\n'):
            self.cmd.return_value=output
            with self.assertRaises(RuntimeError):rotate.require_absent_unit(rotate.pilot.GUARD)
        (self.units/rotate.pilot.GUARD).write_text('unrelated synthetic unit')
        self.cmd.reset_mock()
        with self.assertRaises(RuntimeError):rotate.require_absent_unit(rotate.pilot.GUARD)
        self.cmd.assert_not_called()

    def test_guard_must_be_inactive_with_no_main_or_control_pid(self):
        self.cmd.return_value='ActiveState=inactive\nMainPID=0\nControlPID=0\n'
        rotate.require_guard_inactive()
        for output in ('ActiveState=active\nMainPID=10\nControlPID=0\n',
                       'ActiveState=inactive\nMainPID=0\nControlPID=10\n',
                       'ActiveState=inactive\nMainPID=10\nControlPID=0\n'):
            self.cmd.return_value=output
            with self.assertRaises(RuntimeError):rotate.require_guard_inactive()


class ExtendedPublicationTests(PublicationTests):
    def setUp(self):
        super().setUp()
        (self.operation/rotate.pilot.GUARD).write_bytes(b'synthetic new guard')
        self.patch('scripts.rotate_external_pilot.require_absent_unit')
        self.patch('scripts.rotate_external_pilot.require_guard_inactive')

    def publish(self):
        rotate.publish(self.candidate,self.operation,self.old,{'runtime_seconds':604800},12345)

    def test_new_guard_is_installed_without_start_or_enable(self):
        self.publish()
        self.assertEqual((self.units/rotate.pilot.GUARD).read_bytes(),b'synthetic new guard')
        self.assertEqual((self.units/rotate.pilot.GUARD).stat().st_mode&0o777,0o644)
        self.assert_no_start()

    def test_failure_removes_only_the_guard_this_rotation_created(self):
        self.checked.side_effect=RuntimeError('synthetic postcheck failure')
        with self.assertRaisesRegex(RuntimeError,'ROTATION_ROLLED_BACK_INACTIVE'):self.publish()
        self.assertFalse((self.units/rotate.pilot.GUARD).exists())
        self.assert_old_preserved(self.base)

    def test_competing_guard_creation_is_preserved_and_existing_state_restored(self):
        (self.units/rotate.pilot.GUARD).write_bytes(b'synthetic competing unit')
        with self.assertRaisesRegex(RuntimeError,'ROTATION_ROLLED_BACK_INACTIVE'):self.publish()
        self.assertEqual((self.units/rotate.pilot.GUARD).read_bytes(),b'synthetic competing unit')
        self.assert_old_preserved(self.base)

    def test_replaced_guard_inode_is_never_deleted_during_rollback(self):
        def failure():
            replacement=self.units/'replacement';replacement.write_bytes(b'synthetic replacement unit')
            replacement.replace(self.units/rotate.pilot.GUARD)
            raise RuntimeError('synthetic postcheck failure')
        self.checked.side_effect=failure
        with self.assertRaisesRegex(RuntimeError,'ROTATION_RECOVERY_UNCONFIRMED'):self.publish()
        self.assertEqual((self.units/rotate.pilot.GUARD).read_bytes(),b'synthetic replacement unit')

    def test_retiring_extended_to_legacy_removes_guard_and_failure_restores_it(self):
        old_guard=b'synthetic retired guard';self.old['units'][rotate.pilot.GUARD]=old_guard
        (self.units/rotate.pilot.GUARD).write_bytes(old_guard)
        self.checked.side_effect=RuntimeError('synthetic postcheck failure')
        with self.assertRaisesRegex(RuntimeError,'ROTATION_ROLLED_BACK_INACTIVE'):
            rotate.publish(self.candidate,self.operation,self.old,{},12345)
        self.assertEqual((self.units/rotate.pilot.GUARD).read_bytes(),old_guard)
        self.assert_old_preserved(self.base)


class RetiredInspectionTests(Offline):
    def make_retired(self,version,consumed=False):
        suffix=str(version)+('-consumed' if consumed else '-unused')
        base=self.root/('pilot-'+suffix);base.mkdir()
        units=self.root/('units-'+suffix);units.mkdir()
        stage=self.root/('stage-'+suffix);stage.mkdir()
        self.patch('scripts.prepare_external_pilot.BASE',new=base)
        self.patch('scripts.prepare_external_pilot.UNIT',new=units)
        self.patch(rotate.stage.__name__+'.P',new=stage)
        self.patch('scripts.rotate_external_pilot.require_inactive')
        self.patch('scripts.rotate_external_pilot.safe_directory')
        self.patch('scripts.rotate_external_pilot.compare_firewall')
        self.guard=self.patch('scripts.rotate_external_pilot.require_guard_inactive')
        self.patch('scripts.pilot_runtime.capture_baseline',return_value={'version':1,'stage_state':'inactive'})
        def properties(name,*keys):
            if keys==('ActiveState',):return {'ActiveState':'active'}
            return {'FragmentPath':str(units/name),'DropInPaths':'','NeedDaemonReload':'no'}
        self.patch('scripts.pilot_runtime.properties',side_effect=properties)
        admission=dict(REQUEST,port=rotate.pilot.PORT)
        if version==1:admission.pop('platform')
        if version==3:admission.update(runtime_seconds=604800,runtime_dir='/usr/local/lib/familyvpn-ops/release-0123456789abcdef')
        addr,_,wan,source=rotate.pilot.validate_endpoints(admission['listen'],admission['lan'],admission['wan'],admission['source'])
        rules,blocked=rotate.pilot.make_policy(addr,wan,source,12345)
        options={'runtime_seconds':604800,'runtime_dir':admission['runtime_dir']} if version==3 else {}
        fw,main=rotate.pilot.render_units(blocked,**options)
        unitdata={rotate.pilot.FIREWALL:fw,rotate.pilot.SERVICE:main}
        if version==3:unitdata.update(rotate.pilot.render_support_units(admission['runtime_dir']))
        for name,data in unitdata.items():local_write(units/name,data,0o644)
        cfg={'inbounds':[{'settings':{'clients':[{'id':'11111111-2222-4333-8444-555555555555'}]}}]}
        local_write(stage/'config.json',json.dumps(cfg),0o640)
        files={'marker':'familyvpn-pilot-prepared-v'+str(version)+'\n','admission.json':json.dumps(admission),
               'config.json':json.dumps(cfg),'isolation.nft':rules,'ca.crt':'expired synthetic CA',
               'server.crt':'expired synthetic leaf','server.key':'synthetic server key',
               'owner-ios.json' if version==1 else 'device.json':'synthetic retired profile'}
        for name,data in files.items():local_write(base/name,data,0o640 if name in ('config.json','ca.crt','server.crt','server.key') else 0o600)
        if consumed:
            if version==3:
                authorization=rotate.session.create_record('f'*64,99900,runtime_seconds=604800)
                claim={'version':2,'started_unix':100000,'ends_unix':704800,'runtime_seconds':604800,'fingerprint':'f'*64}
                local_write(base/'session.json',json.dumps(authorization),0o600)
                local_write(base/'consumed',json.dumps(claim),0o640)
            else:local_write(base/'consumed',rotate.session.CONSUMED,0o600)
        return base,units,admission

    def test_legacy_unused_current_and_expired_extended_trials_remain_retirable(self):
        for version,consumed in ((1,False),(2,False),(2,True),(3,False),(3,True)):
            with self.subTest(version=version,consumed=consumed):
                base,units,admission=self.make_retired(version,consumed)
                result=rotate.inspect_existing(SimpleNamespace(pw_uid=12345,pw_gid=12345))
                self.assertEqual(result['admission'],admission)
                self.assertEqual(set(result['units']),set(rotate.UNIT_NAMES)|({rotate.pilot.GUARD} if version==3 else set()))
                if consumed:self.assertEqual(result['file_hashes']['consumed'][0],0o640 if version==3 else 0o600)
                if version==3:self.guard.assert_called_once_with()
        self.cmd.assert_not_called()

    def test_extended_retirement_rejects_short_runtime_unit_or_active_guard(self):
        base,units,admission=self.make_retired(3)
        (units/rotate.pilot.SERVICE).write_text('synthetic incorrect 20-minute service')
        with self.assertRaisesRegex(RuntimeError,'Retired unit differs'):
            rotate.inspect_existing(SimpleNamespace(pw_uid=12345,pw_gid=12345))
        self.guard.side_effect=RuntimeError('guard still active')
        with self.assertRaisesRegex(RuntimeError,'guard still active'):
            rotate.inspect_existing(SimpleNamespace(pw_uid=12345,pw_gid=12345))


@unittest.skipUnless(shutil.which('openssl'),'OpenSSL is needed for offline synthetic certificate validation')
class RealSyntheticCertificateTests(unittest.TestCase):
    def test_real_eight_day_chain_short_chain_and_wrong_key(self):
        def write(path,data,mode,gid=0):
            if isinstance(data,str):data=data.encode()
            with path.open('xb') as handle:handle.write(data)
            path.chmod(mode)
        def directory(path,mode,gid):
            path.mkdir(mode=mode);path.chmod(mode)
        def safe(path,mode,gid):
            info=path.lstat()
            self.assertTrue(stat.S_ISDIR(info.st_mode));self.assertEqual(stat.S_IMODE(info.st_mode),mode)
            self.assertEqual(info.st_uid,os.geteuid());self.assertEqual(info.st_gid,gid)
        def protected(path,mode):
            info=path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode));self.assertEqual(info.st_nlink,1)
            self.assertEqual(stat.S_IMODE(info.st_mode),mode);self.assertEqual(info.st_uid,os.geteuid())
            return path.read_bytes()
        def command(*args,**kw):
            self.assertEqual(args[0],'openssl','Only local cryptographic operations are permitted')
            result=subprocess.run(args,capture_output=True,text=True,timeout=kw.get('timeout',20))
            if result.returncode:raise RuntimeError('Synthetic OpenSSL validation rejected material')
            return result.stdout
        with tempfile.TemporaryDirectory(prefix='.seven-day-crypto-',dir=ROOT) as td, \
             mock.patch.object(rotate,'account',return_value=SimpleNamespace(pw_gid=os.getegid())), \
             mock.patch.object(rotate,'make_directory',side_effect=directory), \
             mock.patch.object(rotate,'safe_directory',side_effect=safe), \
             mock.patch.object(rotate.pilot,'write',side_effect=write), \
             mock.patch.object(rotate.pilot,'protected',side_effect=protected), \
             mock.patch.object(rotate.os,'chown',return_value=None), \
             mock.patch.object(rotate.runtime,'cmd',side_effect=command):
            root=Path(td)
            kits={}
            for duration,hours in ((1200,48),(604800,192)):
                kit=root/str(duration)
                with mock.patch.object(rotate,'KIT',new=kit):meta=rotate.prepare_certificates(runtime_seconds=duration)
                self.assertEqual(meta['validity_hours'],hours)
                self.assertEqual({p.name for p in kit.iterdir()},rotate.KIT_FILES)
                self.assertFalse((kit/'ca.key').exists());kits[duration]=kit
            full=kits[604800]
            self.assertEqual(rotate.validate_kit(full,os.getegid(),runtime_seconds=604800)['version'],2)
            with self.assertRaises(RuntimeError):rotate.validate_kit(full,os.getegid(),runtime_seconds=604800,remaining=8*86400+3600)
            with self.assertRaises(RuntimeError):
                command('openssl','verify','-CAfile',str(full/'ca.crt'),'-verify_hostname','wrong.invalid',str(full/'server.crt'))
            short=kits[1200]
            forged=json.loads((short/'certificate-kit.json').read_text())
            forged.update(version=2,runtime_seconds=604800,validity_hours=192)
            (short/'certificate-kit.json').write_text(json.dumps(forged))
            with self.assertRaises(RuntimeError):rotate.validate_kit(short,os.getegid(),runtime_seconds=604800)
            original=(full/'server.key').read_bytes()
            (full/'server.key').write_bytes((short/'server.key').read_bytes())
            with self.assertRaisesRegex(RuntimeError,'Certificate key mismatch'):
                rotate.validate_kit(full,os.getegid(),runtime_seconds=604800)
            (full/'server.key').write_bytes(original)
            rotate.validate_kit(full,os.getegid(),runtime_seconds=604800)


if __name__=="__main__":unittest.main()
