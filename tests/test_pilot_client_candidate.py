"""Synthetic-only client reservation: no live data, device or network access."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from scripts import rotate_external_pilot as rotate

ROOT=Path(__file__).resolve().parents[1]
IDENT="11111111-2222-4333-8444-555555555555"
OTHER="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
PATH_ID="12345678-1234-4234-8234-123456789012"
WAN="8.8.4.4"
CA=b"synthetic CA, not a certificate"
RUNTIME_DIR="/usr/local/lib/familyvpn-ops/release-0123456789abcdef"
REQUEST={"listen":"192.168.50.2","lan":"192.168.50.0/24",
         "wan":WAN,"source":"9.9.9.9","platform":"ios"}


def protected_local(path,mode):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=mode:
        raise RuntimeError("synthetic unsafe protected file")
    return path.read_bytes()


def local_write(path,data,mode,gid=0):
    if isinstance(data,str):data=data.encode()
    with path.open("xb") as handle:handle.write(data)
    path.chmod(mode)


def kit_metadata(runtime_seconds=1200):
    value={"version":1,"created_unix":1999999000,"expires_unix":2000700000,
           "validity_hours":48,"server_name":rotate.pilot.CERT_NAME}
    if runtime_seconds==604800:value.update(version=2,runtime_seconds=604800,validity_hours=192)
    return value


def record(**changes):
    value={"version":1,"uuid":IDENT,"platform":"ios","core_version":"1.14.7",
           "wan":WAN,"port":rotate.pilot.PORT,"server_name":rotate.pilot.CERT_NAME,
           "ca_sha256":hashlib.sha256(CA).hexdigest()}
    value.update(changes)
    return value


class Offline(unittest.TestCase):
    def patch(self,target,**kwargs):
        p=mock.patch(target,**kwargs); result=p.start(); self.addCleanup(p.stop); return result

    def setUp(self):
        for target in ("subprocess.run","subprocess.Popen","socket.socket","socket.create_connection",
                       "pwd.getpwnam","pwd.getpwall","grp.getgrnam","grp.getgrall","os.chown"):
            self.patch(target,side_effect=AssertionError("unmocked host operation"))
        temp=tempfile.TemporaryDirectory(prefix=".client-candidate-test-",dir=ROOT)
        self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.kit=self.root/"kit";self.kit.mkdir()
        self.wan_file=self.root/"wan.txt";self.wan_file.write_text(WAN+"\n");self.wan_file.chmod(0o600)
        for name in rotate.KIT_FILES:
            data=CA if name=="ca.crt" else (json.dumps(kit_metadata()).encode() if name=="certificate-kit.json" else b"synthetic material")
            local_write(self.kit/name,data,0o600 if name.endswith(".json") else 0o640)
        self.patch("scripts.rotate_external_pilot.KIT",new=self.kit)
        self.patch("scripts.rotate_external_pilot.account",
                   return_value=SimpleNamespace(pw_uid=12345,pw_gid=12345))
        def validate_kit(path,gid,**kw):
            value=rotate.validate_kit_metadata(json.loads((path/"certificate-kit.json").read_text()))
            if kw.get("runtime_seconds",1200)!=value.get("runtime_seconds",1200):
                raise RuntimeError("Certificate kit trial duration differs")
            return value
        self.kit_validation=self.patch("scripts.rotate_external_pilot.validate_kit",side_effect=validate_kit)
        self.patch("scripts.rotate_external_pilot.durable_directory")
        self.patch("scripts.prepare_external_pilot.protected",side_effect=protected_local)
        self.patch("scripts.prepare_external_pilot.write",side_effect=local_write)
        self.cmd=self.patch("scripts.pilot_runtime.cmd",side_effect=AssertionError("unmocked command"))

    def write_record(self,value=None):
        value=record() if value is None else value
        local_write(self.kit/rotate.CLIENT_RECORD,json.dumps(value),0o600)
        return value

    def prepare(self,**changes):
        args={"platform":"ios","target_core":"1.14.7","wan_file":self.wan_file}
        args.update(changes)
        return rotate.prepare_client(**args)


class ReservationTests(Offline):
    def test_create_once_and_same_contract_reuses_bytes_without_new_uuid(self):
        with mock.patch.object(rotate.uuid,"uuid4",return_value=uuid.UUID(IDENT)) as generated:
            first=self.prepare()
        generated.assert_called_once_with()
        self.assertEqual(first,record())
        path=self.kit/rotate.CLIENT_RECORD
        original=path.read_bytes()
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        with mock.patch.object(rotate.uuid,"uuid4",side_effect=AssertionError("must reuse UUID")):
            second=self.prepare(target_core="v1.14.7+build42")
        self.assertEqual(first,second);self.assertEqual(original,path.read_bytes())
        self.assertEqual({p.name for p in self.kit.iterdir()},rotate.KIT_FILES|{rotate.CLIENT_RECORD})
        self.cmd.assert_not_called()

    def test_different_platform_core_or_wan_is_rejected_without_overwrite(self):
        self.write_record();original=(self.kit/rotate.CLIENT_RECORD).read_bytes()
        for changes in ({"platform":"android"},{"target_core":"1.14.8"}):
            with self.subTest(changes=changes),self.assertRaises(RuntimeError):self.prepare(**changes)
        self.wan_file.write_text("8.8.8.8\n")
        with self.assertRaises(RuntimeError):self.prepare()
        self.assertEqual((self.kit/rotate.CLIENT_RECORD).read_bytes(),original)

    def test_changed_ca_does_not_silently_rebind_existing_record(self):
        self.write_record()
        (self.kit/"ca.crt").write_bytes(b"different synthetic CA")
        with self.assertRaisesRegex(RuntimeError,"Reserved CA changed"):self.prepare()

    def test_record_schema_port_sni_uuid_and_hash_tampering_are_rejected(self):
        bad=({"version":True},{"uuid":"not-a-uuid"},{"port":443},{"server_name":"different.invalid"},
             {"ca_sha256":"0"*64},{"core_version":"v1.14.7"},{"platform":"lab"},{"source":"9.9.9.9"})
        for changes in bad:
            with self.subTest(changes=changes),self.assertRaises((RuntimeError,ValueError)):
                rotate.validate_client_record(record(**changes),hashlib.sha256(CA).hexdigest())

    def test_record_must_be_private_regular_single_link_and_unique_json(self):
        path=self.kit/rotate.CLIENT_RECORD
        self.write_record();path.chmod(0o644)
        with self.assertRaises(RuntimeError):self.prepare()
        path.chmod(0o600)
        link=self.root/"record-link";link.hardlink_to(path)
        with self.assertRaises(RuntimeError):self.prepare()
        link.unlink();path.unlink();path.symlink_to(self.root/"missing")
        with self.assertRaises(RuntimeError):self.prepare()
        path.unlink();local_write(path,'{"version":1,"version":1}',0o600)
        with self.assertRaises(RuntimeError):self.prepare()

    def test_discovered_wan_uses_eth0_and_no_source(self):
        self.cmd.side_effect=None;self.cmd.return_value="ip="+WAN+"\n"
        with mock.patch.object(rotate.uuid,"uuid4",return_value=uuid.UUID(IDENT)):
            result=self.prepare(wan_file=None)
        self.assertEqual(result["wan"],WAN)
        self.cmd.assert_called_once_with("curl","--noproxy","*","--interface","eth0","-4",
                                        "-fsS","--max-time","8","https://www.cloudflare.com/cdn-cgi/trace")
        self.assertNotIn("source",result)

    def test_kit_inventory_accepts_only_four_files_or_valid_reservation_slot(self):
        self.assertEqual(rotate.kit_file_names(self.kit),rotate.KIT_FILES)
        self.write_record()
        self.assertEqual(rotate.kit_file_names(self.kit),rotate.KIT_FILES|{rotate.CLIENT_RECORD})
        (self.kit/"admitted").touch()
        with self.assertRaises(RuntimeError):rotate.kit_file_names(self.kit)

    def test_existing_registered_uuid_is_refused_at_rotation_selection(self):
        with mock.patch.object(rotate.uuid,"uuid4",side_effect=AssertionError("reserved UUID must be kept")):
            self.assertEqual(rotate.trial_identifier(record(),[OTHER]),IDENT)
            with self.assertRaises(RuntimeError):rotate.trial_identifier(record(),[IDENT])

    def test_cli_prints_only_selected_metadata_not_record_or_endpoint(self):
        out=io.StringIO()
        with mock.patch.object(rotate.session,"operation_lock",return_value=contextlib.nullcontext()), \
             mock.patch.object(rotate,"prepare_client",return_value=record()) as prepare, \
             mock.patch.object(rotate.os,"umask",return_value=0o077), \
             mock.patch("sys.argv",["rotate","prepare-client","--platform","ios","--core-version","1.14.7"]), \
             contextlib.redirect_stdout(out):
            rotate.main()
        prepare.assert_called_once_with(platform="ios",target_core="1.14.7",wan_file=None,runtime_seconds=1200)
        self.assertIn("platform=ios",out.getvalue());self.assertIn("target_core=1.14.7",out.getvalue())
        self.assertIn("NO_SERVER_REGISTRATION_OR_ADMISSION_PERFORMED",out.getvalue())
        for forbidden in (IDENT,WAN,record()["ca_sha256"],"synthetic CA"):
            self.assertNotIn(forbidden,out.getvalue())


class RotationTests(Offline):
    def setUp(self):
        super().setUp()
        self.operation=self.root/"history";self.operation.mkdir()
        self.base=self.root/"pilot";self.base.mkdir()
        (self.base/"consumed").write_bytes(b"synthetic old consumed")
        self.patch("scripts.prepare_external_pilot.BASE",new=self.base)
        self.old={"previous_ids":[OTHER],"baseline":{"version":1,"stage_state":"inactive"},
                  "units":{name:b"synthetic old unit" for name in rotate.UNIT_NAMES},
                  "rules":"table inet familyvpn_pilot {\n}\n"}
        self.patch("scripts.rotate_external_pilot.inspect_existing",return_value=self.old)
        self.history=self.patch("scripts.rotate_external_pilot.history_operation",return_value=self.operation)
        self.validate=self.patch("scripts.rotate_external_pilot.validate_candidate")
        self.publish=self.patch("scripts.rotate_external_pilot.publish")
        self.render=self.patch("scripts.family_trial_bundle.render",side_effect=self.render_bundle)
        self.patch("scripts.rotate_external_pilot.time.time",return_value=2000000000)

    def render_bundle(self,listen,lan,wan,source,uid,identifier,ca,*,platform,previous_ids,
                      runtime_seconds=1200,runtime_dir=None):
        admission=dict(REQUEST,port=rotate.pilot.PORT)
        support={}
        if runtime_seconds==604800:
            admission.update(runtime_seconds=runtime_seconds,runtime_dir=runtime_dir)
            support[rotate.pilot.GUARD]="synthetic new guard"
        return {"admission":admission,"config":{"identity":identifier},
                "profile":{"identity":identifier},"isolation":"table inet familyvpn_pilot {\n}\n",
                "service_unit":"synthetic new service","firewall_unit":"synthetic new firewall",
                "support_units":support}

    def test_rotation_uses_reserved_uuid_and_archives_record_outside_runtime_files(self):
        self.write_record();original=(self.kit/rotate.CLIENT_RECORD).read_bytes()
        with mock.patch.object(rotate.uuid,"uuid4",return_value=uuid.UUID(PATH_ID)) as generated:
            rotate.rotate(REQUEST,routers_closed=True)
        self.assertEqual(generated.call_count,1)  # candidate directory name, never a new credential
        self.assertEqual(self.render.call_args.args[5],IDENT)
        candidate=self.publish.call_args.args[0]
        self.assertEqual((self.operation/rotate.CLIENT_RECORD).read_bytes(),original)
        self.assertFalse((candidate/rotate.CLIENT_RECORD).exists())
        self.assertFalse((candidate/"certificate-kit.json").exists())
        self.assertEqual({p.name for p in candidate.iterdir()},
                         {name for name,_ in rotate.session.MATERIALS}|{"session.json"})
        self.assertEqual((self.base/"consumed").read_bytes(),b"synthetic old consumed")
        self.assertFalse((candidate/"consumed").exists())
        self.cmd.assert_not_called()

    def test_unreserved_kit_preserves_previous_fresh_identity_behavior(self):
        with mock.patch.object(rotate.uuid,"uuid4",side_effect=[uuid.UUID(PATH_ID),uuid.UUID(IDENT)]) as generated:
            rotate.rotate(REQUEST,routers_closed=True)
        self.assertEqual(generated.call_count,2)
        self.assertEqual(self.render.call_args.args[5],IDENT)
        self.assertFalse((self.operation/rotate.CLIENT_RECORD).exists())

    def test_platform_or_wan_mismatch_keeps_kit_unconsumed(self):
        self.write_record()
        for change in ({"platform":"android"},{"wan":"8.8.8.8"}):
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                rotate.rotate(dict(REQUEST,**change),routers_closed=True)
            self.assertTrue(self.kit.is_dir())
            self.history.assert_not_called();self.publish.assert_not_called()

    def test_reused_identity_preserves_failed_reservation_and_old_consumed(self):
        self.write_record();self.old["previous_ids"].append(IDENT)
        with self.assertRaises(RuntimeError):
            rotate.rotate(REQUEST,routers_closed=True)
        self.assertTrue((self.operation/"uninstalled-candidate"/rotate.CLIENT_RECORD).is_file())
        self.assertEqual((self.base/"consumed").read_bytes(),b"synthetic old consumed")
        self.render.assert_not_called();self.publish.assert_not_called()

    def prepare_extended_fixture(self):
        (self.kit/'certificate-kit.json').write_text(json.dumps(kit_metadata(604800)))
        self.write_record(record(version=2,runtime_seconds=604800))
        return dict(REQUEST,runtime_seconds=604800)

    def test_extended_rotation_binds_stable_uuid_duration_release_units_and_session(self):
        request=self.prepare_extended_fixture()
        original=(self.kit/rotate.CLIENT_RECORD).read_bytes()
        with mock.patch.object(rotate,'__file__',RUNTIME_DIR+'/rotate_external_pilot.py'):
            rotate.rotate(request,routers_closed=True)
        self.assertEqual(self.render.call_args.args[5],IDENT)
        self.assertEqual(self.render.call_args.kwargs['runtime_seconds'],604800)
        self.assertEqual(self.render.call_args.kwargs['runtime_dir'],RUNTIME_DIR)
        candidate=self.publish.call_args.args[0]
        self.assertEqual((candidate/'marker').read_bytes(),b'familyvpn-pilot-prepared-v3\n')
        admission=json.loads((candidate/'admission.json').read_text())
        self.assertEqual(admission['runtime_seconds'],604800);self.assertEqual(admission['runtime_dir'],RUNTIME_DIR)
        authorization=json.loads((candidate/'session.json').read_text())
        self.assertEqual(authorization['version'],2);self.assertEqual(authorization['runtime_seconds'],604800)
        self.assertEqual(authorization['admit_before_unix']-authorization['issued_unix'],7200)
        self.assertTrue((self.operation/rotate.pilot.GUARD).is_file())
        self.assertEqual((self.operation/rotate.CLIENT_RECORD).read_bytes(),original)
        self.assertFalse((candidate/'consumed').exists())
        rotate.session.verify(candidate,self.operation,admission=True)
        self.cmd.assert_not_called()

    def test_short_kit_or_different_reserved_duration_is_rejected_before_consumption(self):
        self.write_record()
        with self.assertRaises(RuntimeError):rotate.rotate(dict(REQUEST,runtime_seconds=604800),routers_closed=True)
        self.assertTrue(self.kit.is_dir());self.history.assert_not_called()
        (self.kit/'certificate-kit.json').write_text(json.dumps(kit_metadata(604800)))
        with self.assertRaises(RuntimeError):rotate.rotate(dict(REQUEST,runtime_seconds=604800),routers_closed=True)
        self.assertTrue(self.kit.is_dir());self.history.assert_not_called();self.publish.assert_not_called()

    def test_extended_certificates_are_rechecked_before_issuing_authorization(self):
        request=self.prepare_extended_fixture()
        meta=kit_metadata(604800);meta['expires_unix']=2000000000+615599
        (self.kit/'certificate-kit.json').write_text(json.dumps(meta))
        with self.assertRaisesRegex(RuntimeError,'Certificates no longer cover'):
            rotate.rotate(request,routers_closed=True)
        failed=self.operation/'uninstalled-candidate'
        self.assertTrue(failed.is_dir());self.assertFalse((failed/'session.json').exists())
        self.publish.assert_not_called()
        self.assertEqual((self.base/'consumed').read_bytes(),b'synthetic old consumed')

    def test_missing_extended_guard_material_fails_before_authorization(self):
        request=self.prepare_extended_fixture()
        original=self.render.side_effect
        def incomplete(*args,**kwargs):
            value=original(*args,**kwargs);value['support_units']={};return value
        self.render.side_effect=incomplete
        with self.assertRaisesRegex(RuntimeError,'Unexpected candidate units'):
            rotate.rotate(request,routers_closed=True)
        self.assertFalse((self.operation/'uninstalled-candidate'/'session.json').exists())
        self.publish.assert_not_called()


class RetirementTests(Offline):
    def test_bound_kit_requires_flag_and_is_archived_whole(self):
        self.write_record();original=(self.kit/rotate.CLIENT_RECORD).read_bytes()
        history=self.root/"history";history.mkdir()
        self.patch("scripts.rotate_external_pilot.safe_directory")
        self.patch("scripts.rotate_external_pilot.history_operation",return_value=history)
        self.patch("scripts.rotate_external_pilot.make_directory",
                   side_effect=lambda path,mode,gid:(path.mkdir(),path.chmod(mode)))
        self.patch("os.chown",return_value=None)
        with self.assertRaises(RuntimeError):rotate.prepare_certificates()
        self.assertEqual((self.kit/rotate.CLIENT_RECORD).read_bytes(),original)
        self.cmd.side_effect=RuntimeError("stop after preserved retirement")
        with self.assertRaises(RuntimeError):rotate.prepare_certificates(retire_existing=True)
        archived=history/"retired-certificate-kit"
        self.assertEqual((archived/rotate.CLIENT_RECORD).read_bytes(),original)
        self.assertEqual({p.name for p in archived.iterdir()},rotate.KIT_FILES|{rotate.CLIENT_RECORD})
        self.assertEqual((archived/"ca.crt").read_bytes(),CA)


class ExtendedReservationTests(Offline):
    def extended_kit(self):
        (self.kit/'certificate-kit.json').write_text(json.dumps(kit_metadata(604800)))

    def test_seven_day_reservation_is_explicit_stable_and_duration_bound(self):
        self.extended_kit()
        with mock.patch.object(rotate.uuid,'uuid4',return_value=uuid.UUID(IDENT)) as generated:
            first=self.prepare(runtime_seconds=604800)
        self.assertEqual(first,record(version=2,runtime_seconds=604800));generated.assert_called_once_with()
        original=(self.kit/rotate.CLIENT_RECORD).read_bytes()
        with mock.patch.object(rotate.uuid,'uuid4',side_effect=AssertionError('must reuse UUID')):
            self.assertEqual(self.prepare(runtime_seconds=604800),first)
            with self.assertRaises(RuntimeError):self.prepare()
        self.assertEqual((self.kit/rotate.CLIENT_RECORD).read_bytes(),original)
        self.assertEqual((self.kit/rotate.CLIENT_RECORD).stat().st_mode&0o777,0o600)
        self.cmd.assert_not_called()

    def test_seven_day_record_rejects_duration_schema_ca_and_endpoint_changes(self):
        good=record(version=2,runtime_seconds=604800)
        digest=hashlib.sha256(CA).hexdigest()
        self.assertEqual(rotate.validate_client_record(good,digest,request=dict(REQUEST,runtime_seconds=604800)),good)
        for changes in ({'version':1},{'runtime_seconds':True},{'runtime_seconds':1200},
                        {'runtime_seconds':604801},{'ca_sha256':'0'*64},{'wan':'8.8.8.8'}):
            with self.subTest(changes=changes),self.assertRaises((RuntimeError,ValueError)):
                rotate.validate_client_record(dict(good,**changes),digest,request=dict(REQUEST,runtime_seconds=604800))
        with self.assertRaises(RuntimeError):rotate.validate_client_record(good,digest,request=REQUEST)
        missing=dict(good);missing.pop('runtime_seconds')
        with self.assertRaises(RuntimeError):rotate.validate_client_record(missing,digest)

    def test_legacy_kit_cannot_reserve_a_seven_day_export(self):
        with self.assertRaises(RuntimeError):self.prepare(runtime_seconds=604800)
        self.assertFalse((self.kit/rotate.CLIENT_RECORD).exists());self.cmd.assert_not_called()

    def test_cli_seven_day_reservation_prints_duration_without_private_record(self):
        out=io.StringIO();reserved=record(version=2,runtime_seconds=604800)
        with mock.patch.object(rotate.session,'operation_lock',return_value=contextlib.nullcontext()), \
             mock.patch.object(rotate,'prepare_client',return_value=reserved) as prepare, \
             mock.patch.object(rotate.os,'umask',return_value=0o077), \
             mock.patch('sys.argv',['rotate','prepare-client','--platform','ios','--core-version','1.14.7','--runtime-seconds','604800']), \
             contextlib.redirect_stdout(out):rotate.main()
        prepare.assert_called_once_with(platform='ios',target_core='1.14.7',wan_file=None,runtime_seconds=604800)
        self.assertIn('runtime_seconds=604800',out.getvalue())
        for forbidden in (IDENT,WAN,reserved['ca_sha256'],'synthetic CA'):self.assertNotIn(forbidden,out.getvalue())


if __name__=="__main__":unittest.main()
