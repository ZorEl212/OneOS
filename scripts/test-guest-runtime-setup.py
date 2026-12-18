#!/usr/bin/env python3
"""Run the actual guest-su and file-bind setup snippets in isolated fixtures."""
from pathlib import Path
import os, subprocess, tempfile, unittest, sys
ROOT=Path(__file__).resolve().parents[1]
class SetupTest(unittest.TestCase):
 def test_native_broker_is_copied_without_a_host_su_file(self):
  script=(ROOT/'switcher/assets/guest_prepare.sh').read_text()
  snippet=script.split('Setting up /system/xbin/su (KernelSU Bridge) ==="',1)[1].split('echo "=== 7.',1)[0]
  with tempfile.TemporaryDirectory() as d:
   stage=Path(d); (stage/'data/oneos_root').mkdir(parents=True);(stage/'data/oneos_root/enabled').touch();(stage/'rootfs/system/xbin').mkdir(parents=True)
   broker=stage/'guest_root';broker.write_bytes(b'guest broker fixture')
   bb=stage/'busybox';bb.write_text('#!/bin/sh\n[ "$1" = mount ] && exit 0\nexit 1\n');bb.chmod(0o755)
   subprocess.run(['sh','-c',snippet],env={**os.environ,'STAGE':d,'ROOTFS':str(stage/'rootfs'),'BB':str(bb)},check=True)
   actual=stage/'rootfs/system/xbin/su';self.assertEqual(actual.read_bytes(),broker.read_bytes());self.assertTrue(actual.stat().st_mode & 0o111)
 def test_missing_xbin_is_added_only_to_enabled_guests_overlay(self):
  script=(ROOT/'switcher/assets/guest_prepare.sh').read_text()
  helper=script[script.index('guest_root_mountpoint() {'):script.index('if [ -d "$SAMCAM_SRC" ] && [ $SAMCAM_IMAGE = 0 ]; then')]
  with tempfile.TemporaryDirectory() as d:
   stage=Path(d);(stage/'rootfs/system').mkdir(parents=True);(stage/'data/oneos_root').mkdir(parents=True);up=stage/'overlay';up.mkdir()
   env={**os.environ,'STAGE':d,'ROOTFS':str(stage/'rootfs')}
   subprocess.run(['sh','-ec',helper+'\nguest_root_mountpoint "'+str(up)+'"'],env=env,check=True)
   self.assertFalse((up/'xbin').exists())
   (stage/'data/oneos_root/enabled').touch()
   subprocess.run(['sh','-ec',helper+'\nguest_root_mountpoint "'+str(up)+'"'],env=env,check=True)
   self.assertTrue((up/'xbin').is_dir());self.assertFalse((stage/'rootfs/system/xbin').exists())
 def test_bind_remount_has_explicit_source_and_target(self):
  script=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  snippet=script.split('    if [ -f /data/adb/ksu/.allowlist ]',1)[1].split('\n    fi',1)[0]
  # Run only the real remount/cleanup branch, substituting a fixture target.
  snippet=snippet[snippet.index('        if ! "$busy" mount -o remount,bind,ro'):]
  with tempfile.TemporaryDirectory() as d:
   base=Path(d);(base/'allowlist.saved').write_text('preserved grants')
   busy=base/'busybox';busy.write_text('#!/bin/sh\n[ "$#" = 5 ] && [ "$1" = mount ] && [ "$2" = -o ] && [ "$3" = remount,bind,ro ]\n');busy.chmod(0o755)
   subprocess.run(['sh','-ec',snippet.replace('/data/adb/ksu/.allowlist',str(base/'target'))],env={**os.environ,'B':d,'busy':str(busy)},check=True)
   self.assertTrue((base/'allowlist.protected').exists())
class PrivateBindTest(unittest.TestCase):
 def check_bind(self,kind):
  script=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  start=script.index('verify_private_adb_bind() {')
  function=script[start:script.index('\n}',start)+2]
  with tempfile.TemporaryDirectory() as d:
   base=Path(d);private=base/'private';(private/'modules').mkdir(parents=True)
   root=base/'rootfs';(root/'data').mkdir(parents=True)
   if kind=='wrong-root':(root/'data/adb').mkdir()
   else:(root/'data/adb').symlink_to(private)
   foreign=base/'foreign';foreign.mkdir()
   busy=base/'busybox'
   busy.write_text('#!'+sys.executable+'\nimport os,sys\nassert sys.argv[1:5]==["stat","-L","-c","%d:%i"]\np=sys.argv[-1]\nif os.getenv("BAD_MODULE_BIND") and p.endswith("/rootfs/data/adb/modules"):p=os.environ["FOREIGN"]\ns=os.stat(p)\nprint(str(s.st_dev)+":"+str(s.st_ino))\n');busy.chmod(0o755)
   env={**os.environ,'B':str(busy),'A':str(private),'R':str(root),'FOREIGN':str(foreign)}
   if kind=='wrong-modules':env['BAD_MODULE_BIND']='1'
   result=subprocess.run(['sh','-ec',function+'\nverify_private_adb_bind'],env=env,capture_output=True,text=True)
   self.assertEqual(kind=='valid',result.returncode==0,result.stderr)
 def test_private_root_and_modules_match(self):self.check_bind('valid')
 def test_host_adb_view_is_rejected(self):self.check_bind('wrong-root')
 def test_nested_modules_overmount_is_rejected(self):self.check_bind('wrong-modules')
class HostIsolationLifecycleTest(unittest.TestCase):
 def test_verify_return_does_not_resume_host_early_and_resume_host_cleans_stacked_mounts(self):
  script=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  with tempfile.TemporaryDirectory() as d:
   stage=Path(d)
   base=stage/'tmp/guest_runtime_baseline';base.mkdir(parents=True)
   (stage/'data/oneos_root').mkdir(parents=True);(stage/'data/oneos_root/enabled').touch()
   (base/'ready').touch();(base/'boot').write_text('boot-1\n');(base/'root').write_text('manager 10001\n')
   (base/'allowlist.protected').touch()
   proc_dir=stage/'proc';(proc_dir/'4242').mkdir(parents=True);(proc_dir/'5252').mkdir(parents=True)
   (proc_dir/'4242/stat').write_text('4242 (vectord) T ' + ' '.join(['0']*18) + ' 987654 0\n')
   (proc_dir/'5252/stat').write_text('5252 (reused) S ' + ' '.join(['0']*18) + ' 111111 0\n')
   (base/'host-frameworks').write_text('4242 987654\n5252 222222\n')
   # Stacked mountinfo fixture: two mounts on /data/adb/ksu/.allowlist
   mountinfo=stage/'mountinfo'
   mountinfo.write_text('10 1 0:1 / /data/adb/ksu/.allowlist ro - tmpfs tmpfs rw\n11 1 0:1 / /data/adb/ksu/.allowlist ro - tmpfs tmpfs rw\n')
   umount_log=stage/'umount.log';kill_log=stage/'kill.log'
   busy=stage/'busybox'
   busy.write_text(f'''#!/bin/sh
if [ "$1" = umount ]; then
  echo "$*" >> "{umount_log}"
  tail -n +2 "{mountinfo}" > "{mountinfo}.new" && mv "{mountinfo}.new" "{mountinfo}"
  exit 0
fi
exit 1
''');busy.chmod(0o755)
   patched=script.replace('/proc/self/mountinfo',str(mountinfo)).replace('/proc/$pid/stat',str(proc_dir)+'/$pid/stat').replace('/data/adb/ksu/bin/busybox',str(busy))
   # Verify verify-return snippet has no kill -CONT and no umount
   vr=script[script.index('\nverify-return)'):script.index('\nresume-host)')]
   self.assertNotIn('kill -CONT',vr)
   self.assertNotIn('umount',vr)
   # Run resume-host against stacked mountinfo + one matching PID + one reused PID
   rh=patched[patched.index('\nresume-host)'):patched.index('\nprepare)')]
   runner=f'set -eu\nS="{stage}"\nkill() {{ echo "$@" >> "{kill_log}"; }}\ncase "$1" in\n{rh}\nesac\n'
   res=subprocess.run(['sh','-c',runner,'test','resume-host'],capture_output=True,text=True)
   self.assertEqual(0,res.returncode,res.stderr)
   self.assertFalse((base/'allowlist.protected').exists())
   self.assertFalse((base/'host-frameworks').exists())
   self.assertEqual(2,len(umount_log.read_text().splitlines()))
   self.assertEqual(['-CONT 4242'],kill_log.read_text().splitlines())
 def test_non_vector_framework_starts_cleanly_under_set_eu(self):
  script=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  pre=script[script.index('    selected=$(cat "$A/oneos/framework")',script.index('\npre)')):script.index('    "$A/oneos/bin/zygiskd"',script.index('\npre)'))]
  with tempfile.TemporaryDirectory() as d:
   a=Path(d)
   for p in ['oneos/bin','oneos/run','modules/lsp/zygisk']: (a/p).mkdir(parents=True)
   (a/'oneos/framework').write_text('lsp\n');(a/'modules/lsp/.oneos-framework').write_text('lsposed\n')
   (a/'modules/lsp/zygisk/arm64-v8a.so').touch()
   su=a/'oneos/bin/su';su.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$ARGS_OUT"\n');su.chmod(0o755)
   res=subprocess.run(['sh','-eu','-c',pre+'\nwait\n'],env={**os.environ,'A':str(a),'ARGS_OUT':str(a/'args')},capture_output=True,text=True)
   self.assertEqual(0,res.returncode,res.stderr)
   self.assertNotIn('--system-server-max-retry', (a/'args').read_text())
   # Vector gets --system-server-max-retry=3
   (a/'modules/lsp/.oneos-framework').write_text('vector\n')
   res=subprocess.run(['sh','-eu','-c',pre+'\nwait\n'],env={**os.environ,'A':str(a),'ARGS_OUT':str(a/'args')},capture_output=True,text=True)
   self.assertEqual(0,res.returncode,res.stderr)
   self.assertIn('--system-server-max-retry=3', (a/'args').read_text())
 def test_guard_exec_isolates_mount_namespace_before_seccomp(self):
  src=(ROOT/'switcher/native/guest_root.c').read_text()
  start=src.index('static int guard_exec(')
  body=src[start:src.index('\n}',start)+2]
  self.assertIn('unshare(CLONE_NEWNS)',body)
  self.assertIn('MS_REC|MS_SLAVE',body)
  self.assertLess(body.index('unshare(CLONE_NEWNS)'),body.index('PR_SET_SECCOMP'))
if __name__=='__main__': unittest.main()
