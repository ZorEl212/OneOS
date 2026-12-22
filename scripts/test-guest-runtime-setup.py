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
 def test_unrooted_guest_does_not_stage_host_su_or_adb(self):
  script=(ROOT/'switcher/assets/guest_prepare.sh').read_text()
  self.assertIn('if [ ! -f "$STAGE/data/oneos_root/enabled" ] && [ "${ONEOS_GUEST_KSU_MANAGER:-0}" = 1 ]; then',script)
  self.assertIn('if [ ! -f "$STAGE/data/oneos_root/enabled" ] && [ "${ONEOS_GUEST_KSU_MANAGER:-0}" = 1 ] && [ -f /data/adb/ksud ]',script)
  snippet=script.split('Setting up /system/xbin/su (KernelSU Bridge) ==="',1)[1].split('echo "=== 7.',1)[0]
  with tempfile.TemporaryDirectory() as d:
   stage=Path(d); (stage/'rootfs/system/xbin').mkdir(parents=True)
   bb=stage/'busybox';bb.write_text('#!/bin/sh\necho "UNEXPECTED_BB $*" >&2\nexit 1\n');bb.chmod(0o755)
   res=subprocess.run(['sh','-c',snippet],env={**os.environ,'STAGE':d,'ROOTFS':str(stage/'rootfs'),'BB':str(bb)},capture_output=True,text=True,check=True)
   self.assertFalse((stage/'rootfs/system/xbin/su').exists())
   self.assertIn('Guest root off: /system/xbin/su not staged',res.stdout)
   # Opting into ONEOS_GUEST_KSU_MANAGER=1 preserves the legacy bridge path.
   (stage/'data/oneos_ksu').mkdir(parents=True)
   ksud=stage/'data/oneos_ksu/ksud.guest';ksud.write_bytes(b'legacy ksud fixture')
   bb.write_text('#!/bin/sh\n[ "$1" = mount ] && exit 0\nexit 1\n')
   subprocess.run(['sh','-c',snippet],env={**os.environ,'STAGE':d,'ROOTFS':str(stage/'rootfs'),'BB':str(bb),'ONEOS_GUEST_KSU_MANAGER':'1'},check=True)
   self.assertEqual((stage/'rootfs/system/xbin/su').read_bytes(),ksud.read_bytes())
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
 def test_prepare_hardens_guest_adb_permissions_even_under_umask_0000(self):
  script=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  start=script.index('\nprepare)')+len('\nprepare)\n')
  end=script.index('\n    # /system/xbin/su is the copied passthrough binary',start)
  body=script[start:end]
  with tempfile.TemporaryDirectory() as d:
   stage=Path(d)
   state=stage/'data/oneos_root';a=state/'adb';(state/'adb/modules/zygisk_vector').mkdir(parents=True)
   (stage/'rootfs/data/adb/ksu').mkdir(parents=True)
   (stage/'rootfs/data/adb/oneos/bin').mkdir(parents=True)
   (stage/'rootfs/data/adb/oneos/run/stale_dir').mkdir(parents=True)
   (state/'enabled').touch()
   for p in [a/'ksu/bin',a/'service.d',a/'post-fs-data.d',a/'oneos/bin',a/'oneos/run/zygisk/lib64',
             a/'oneos/framework-state/zygisk_vector/lspd/config',a/'modules_update']:
    p.mkdir(parents=True,exist_ok=True);os.chmod(p,0o777)
   os.chmod(a/'modules/zygisk_vector',0o777)
   (a/'modules/zygisk_vector/.oneos-framework').write_text('vector\n')
   (a/'oneos/grants').write_text('pkg 15000\n');os.chmod(a/'oneos/grants',0o666)
   (a/'oneos/run/late.log').write_text('old\n');os.chmod(a/'oneos/run/late.log',0o666)
   outside=stage/'outside_target';outside.write_text('keep\n');os.chmod(outside,0o666)
   (a/'modules/zygisk_vector/escape_link').symlink_to(outside)
   for name in ['guest_root','guest_zygiskd','guest_zygisk_ptrace','guest_zygisk.so','guest_runtime.sh']:
    (stage/name).write_text('#!/bin/sh\n');(stage/name).chmod(0o755)
   bb=stage/'busybox'
   bb.write_text('#!/bin/sh\ncmd="$1"; shift; exec "$cmd" "$@"\n');bb.chmod(0o755)
   # Run under umask 0000 to reproduce permissive root-shell inheritance
   runner=(
    'set -eu\numask 0000\n'
    + ('umask 022\n' if '\numask 022\n' in script else '')
    + f'S="{stage}"\nR="{stage}/rootfs"\nSTATE="{state}"\nB="{bb}"\n'
    + 'getprop() { echo arm64-v8a; }\n'
    + body.replace('/data/adb/ksu/bin/busybox',str(bb))
   )
   res=subprocess.run(['sh','-c',runner],capture_output=True,text=True)
   self.assertEqual(0,res.returncode,res.stderr)
   self.assertEqual(0o711,(stage/'data/oneos_run').stat().st_mode & 0o777)
   self.assertEqual(0o700,state.stat().st_mode & 0o777)
   mode=lambda rel: (a/rel).stat().st_mode & 0o777
   for rel in ['.','oneos','oneos/run','ksu','ksu/bin','modules','modules_update',
               'service.d','post-fs-data.d','oneos/bin','oneos/framework-state',
               'oneos/framework-state/zygisk_vector','oneos/framework-state/zygisk_vector/lspd','lspd']:
    self.assertEqual(0o700,mode(rel),rel)
   for rel in ['oneos/run/zygisk','oneos/run/zygisk/lib64']:
    self.assertEqual(0o750,mode(rel),rel)
   for rel in ['oneos/framework','oneos/run/session.log','oneos/run/late.log','oneos/grants']:
    self.assertEqual(0o600,mode(rel),rel)
   self.assertEqual(0,mode('modules/zygisk_vector') & 0o022)
   self.assertEqual(0,mode('oneos/framework-state/zygisk_vector/lspd/config') & 0o022)
   # Unmounted guest /data/adb holds only the root:system (0710/0750) zygisk bridge
   gadb=stage/'rootfs/data/adb'
   self.assertFalse((gadb/'ksu').exists())
   self.assertFalse((gadb/'oneos/bin').exists())
   self.assertFalse((gadb/'oneos/run/stale_dir').exists())
   for rel in ['.','oneos','oneos/run']:
    self.assertEqual(0o710,(gadb/rel).stat().st_mode & 0o777,rel)
   for rel in ['oneos/run/zygisk','oneos/run/zygisk/lib64','oneos/run/zygisk/lib64/libzygisk.so']:
    self.assertEqual(0o750,(gadb/rel).stat().st_mode & 0o777,rel)
   # Symlink target outside /data/adb was not modified
   self.assertEqual(0o666,outside.stat().st_mode & 0o777)
 def test_guest_root_ns_isolation_and_local_tmp_hardened(self):
  src=(ROOT/'switcher/native/guest_root.c').read_text()
  self.assertIn('#define SOCK RUN_DIR "/su.sock"',src)
  self.assertIn('enter_root_ns(',src)
  self.assertIn('unshare(CLONE_NEWNS)',src)
  prep=(ROOT/'switcher/assets/guest_prepare.sh').read_text()
  self.assertIn('$BB chown 0:0 "$STAGE/data/local"',prep)
  self.assertIn('$BB chmod 0751 "$STAGE/data/local"',prep)
  self.assertIn('$BB chown 2000:2000 "$STAGE/data/local/tmp"',prep)
  self.assertIn('$BB chmod 0771 "$STAGE/data/local/tmp"',prep)
  for f in ['fix_app_dirs.sh','ensure_app_storage.sh','net_fix.sh','app_storage_loop.sh']:
   self.assertIn(f'chmod 0700 "$STAGE/data/local/tmp/{f}"',prep)
  start=(ROOT/'switcher/assets/guest_start.sh').read_text()
  self.assertIn('( umask 077; exec /system/bin/sh /data/oneos_runtime.sh late > /data/oneos_root/adb/oneos/run/late.log 2>&1 ) &',start)
  self.assertIn('exec /system/xbin/su --launch',start)
  rt=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  self.assertIn('"$A/oneos/bin/su" --clear-service serial',rt)
 def test_resume_host_restarts_stopped_host_framework_with_saved_env(self):
  script=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  vr=script[script.index('\nverify-return)'):script.index('\nresume-host)')]
  self.assertIn('[ "$pid" = stop ] && continue',vr)
  with tempfile.TemporaryDirectory() as d:
   stage=Path(d)
   base=stage/'tmp/guest_runtime_baseline';base.mkdir(parents=True)
   fw=stage/'fw';fw.mkdir()
   (fw/'daemon.apk').write_text('apk')
   out_file=stage/'restarted.txt'
   (fw/'daemon').write_text(f'#!/bin/sh\n# org.matrix.vector.daemon.VectorDaemon\nprintf "%s|%s|%s\\n" "$(pwd)" "$BOOTCLASSPATH" "$*" > "{out_file}"\n')
   (fw/'daemon').chmod(0o755)
   (base/'host-frameworks').write_text(f'stop {fw}\n')
   (base/'host-frameworks.env').write_text('BOOTCLASSPATH=/host/framework.jar\nIGNORED=evil\n')
   busy=stage/'busybox'
   busy.write_text('#!/bin/sh\ncase "$1" in setsid) shift; exec "$@";; unshare) shift; shift; exec "$@";; mount) exit 0;; esac\nexit 1\n')
   busy.chmod(0o755)
   patched=script.replace('/data/adb/ksu/bin/busybox',str(busy)).replace('/system/bin/sh','/bin/sh')
   rh=patched[patched.index('\nresume-host)'):patched.index('\nprepare)')]
   runner=f'set -eu\nS="{stage}"\npidof() {{ return 1; }}\ncase "$1" in\n{rh}\nesac\nwait\n'
   res=subprocess.run(['sh','-c',runner,'test','resume-host'],capture_output=True,text=True)
   self.assertEqual(0,res.returncode,res.stderr)
   self.assertFalse((base/'host-frameworks').exists())
   self.assertFalse((base/'host-frameworks.env').exists())
   for _ in range(30):
    if out_file.exists() and out_file.read_text().strip(): break
    import time; time.sleep(0.05)
   self.assertEqual(f'{fw}|/host/framework.jar|--system-server-max-retry=3',out_file.read_text().strip())
 def test_prepare_does_not_follow_rootfs_system_ext_symlink_onto_host_su(self):
  script=(ROOT/'switcher/assets/guest_runtime.sh').read_text()
  with tempfile.TemporaryDirectory() as d:
   stage=Path(d)
   host_se=stage/'host_system_ext'; (host_se/'bin').mkdir(parents=True)
   (host_se/'bin/su').write_text('host-pathsu')
   state=stage/'data/oneos_root'; state.mkdir(parents=True)
   (state/'enabled').write_text('')
   (stage/'guest_root').write_text('#!/bin/sh\nexit 0\n'); (stage/'guest_root').chmod(0o755)
   for f in ['guest_zygiskd','guest_zygisk_ptrace','guest_zygisk.so','guest_vector.bundle','guest_runtime.sh']:
    (stage/f).write_text('stub')
   (stage/'rootfs/system/xbin').mkdir(parents=True)
   (stage/'rootfs/system/xbin/su').write_text('xbin-su')
   (stage/'rootfs/system/system_ext/bin').mkdir(parents=True)
   (stage/'rootfs/system_ext').symlink_to(host_se)
   (stage/'rootfs/data/adb').mkdir(parents=True)
   mount_log=stage/'mounts.log'
   busy=stage/'busybox'
   busy.write_text(f'#!/bin/sh\ncase "$1" in\n  mount) shift; printf "%s\\n" "$*" >> "{mount_log}"; exit 0;;\n  awk) exit 1;;\n  stat) shift; exec stat "$@";;\n  find) shift; exec find "$@";;\n  chmod) shift; exec chmod "$@";;\n  chown) exit 0;;\n  cmp) shift; exec cmp "$@";;\nesac\nexit 0\n')
   busy.chmod(0o755)
   patched=script.replace('/data/adb/ksu/bin/busybox',str(busy)).replace('/system/bin/sh','/bin/sh')
   prep=patched[patched.index('\nprepare)'):patched.index('\nrestore-props)')]
   runner=f'set -eu\nS="{stage}"\nR="{stage}/rootfs"\nSTATE="{state}"\ngetprop() {{ echo arm64-v8a; }}\ncase "$1" in\n{prep}\nesac\n'
   res=subprocess.run(['sh','-c',runner,'test','prepare'],capture_output=True,text=True)
   self.assertEqual(0,res.returncode,res.stderr)
   mounts=mount_log.read_text()
   self.assertIn(f'{stage}/rootfs/system/xbin/su',mounts)
   self.assertNotIn('system_ext/bin/su',mounts)
if __name__=='__main__': unittest.main()
