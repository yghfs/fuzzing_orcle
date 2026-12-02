"""QEMU guest for the fresh-mount experiment: boot, tooling, image, rounds."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path('/home/ikun/fuzzing-orcle')
HERE = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'experiments/ext4-counter-trace-fault-injection/build/linux-error-site-trace/arch/x86/boot/bzImage'
ROOTFS = ROOT / 'work/debian-normal.img'
KEY = ROOT / 'work/debian.id_rsa'
GUEST_ROOT = '/tmp/fm'

# Trace events needed by the counter-trace analyzers and by EFI itself.
SETUP = '''set -eu
mkdir -p /sys/kernel/debug /sys/kernel/tracing /mnt/fuzz /tmp/fm/workloads
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true
echo 0 > /sys/kernel/tracing/tracing_on
echo global > /sys/kernel/tracing/trace_clock
echo 65536 > /sys/kernel/tracing/buffer_size_kb
echo 1 > /sys/kernel/tracing/events/ext4_counter/ext4_counter_event/enable
echo 1 > /sys/kernel/tracing/events/ext4_efi/efi_site/enable
echo 1 > /sys/kernel/tracing/events/ext4_efi/efi_formula/enable
echo 1 > /sys/kernel/tracing/events/raw_syscalls/sys_enter/enable
echo 1 > /sys/kernel/tracing/events/raw_syscalls/sys_exit/enable
rm -rf /tmp/fm/round-* /tmp/fm/*.ext4
cat /proc/sys/kernel/random/boot_id
uname -r
which losetup mkfs.ext4 e2fsck


'''

BASE_IMAGE = '''set -eu
# mke2fs stamps s_mkfs_time / s_wtime / inode times, so without a fixed clock
# two formats of the same parameters differ. E2FSPROGS_FAKE_TIME (e2fsprogs
# >= 1.46) pins that clock and makes the image bit-reproducible.
export E2FSPROGS_FAKE_TIME=1700000000
# Fixed uuid and dir hash seed make mke2fs bit-reproducible, so every fresh
# mount starts from the same on-disk state. The feature list is a parameter so
# the quota / inline_data / ea_inode variants stay reproducible the same way;
# with no extra features it is exactly the counter-trace image (^orphan_file).
# Two independent formats are compared before the image is used: the "same
# image for every variant" premise is checked, not assumed.
format_one() {
  rm -f "$1"
  dd if=/dev/zero of="$1" bs=1M count={size_mb} status=none
  # The trailing block count limits the filesystem to less than the device when
  # fs_blocks is set, which is what gives EXT4_IOC_GROUP_EXTEND room to grow:
  # the ioctl can only extend the last group into blocks the device has but the
  # filesystem does not. With fs_blocks empty mke2fs uses the whole device and
  # the image is exactly the campaign image of old.
  mke2fs -q -F -t ext4 -b 4096 -N 4096 -O {features} -U {uuid} \\
    -E hash_seed={hash_seed},lazy_itable_init=0,lazy_journal_init=0 "$1" {fs_blocks}
  sync
  sha256sum "$1" | cut -d' ' -f1
}
first=$(format_one /tmp/fm/{base_name}.ext4)
second=$(format_one /tmp/fm/{base_name}-verify.ext4)
rm -f /tmp/fm/{base_name}-verify.ext4
if [ "$first" != "$second" ]; then
  echo "mke2fs is not reproducible: $first != $second" >&2
  exit 3
fi
echo "sha256=$first"
echo "verify_sha256=$second"
'''

# Feature set of the campaign image. Kept as a module constant, not a default
# argument, so the value that produced base sha256 9e77fcb6... stays legible in
# one place. `quota` is what unblocks the 51% of guard failures attributed to
# sb_any_quota_loaded in the 2026-11-30 trace; `orphan_file` is disabled because
# the checker formats the same way and its model would otherwise never run.
BASE_FEATURES = '^orphan_file'
# Size of the campaign image. Changing it changes base sha256, so every run
# that uses a different value needs its own A/B baseline. See make_base_image.
DEFAULT_SIZE_MB = 64
# Feature sets worth an A/B. Each changes base sha256, so a campaign using one
# is not comparable to a campaign using the default.
FEATURE_SETS = {
    'default': BASE_FEATURES,
    'quota': '^orphan_file,quota',
    'inline': '^orphan_file,inline_data',
    'ea_inode': '^orphan_file,ea_inode',
    'orphan': 'orphan_file',
}


class Guest:
    def __init__(self, run, port=11899, memory=2048, cpus=2):
        self.run = Path(run)
        self.run.mkdir(parents=True, exist_ok=True)
        self.port = port
        self.memory = memory
        self.cpus = cpus
        self.process = None
        self.control = Path(tempfile.mkdtemp(prefix='fuzz-ssh-')) / 'cm.sock'
        self.options = ['-i', str(KEY), '-p', str(port), '-o', 'BatchMode=yes',
                        '-o', 'ConnectTimeout=5', '-o', 'StrictHostKeyChecking=no',
                        '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR',
                        '-o', 'ControlMaster=auto', '-o', f'ControlPath={self.control}',
                        '-o', 'ControlPersist=1800']

    # -- transport ---------------------------------------------------------
    def ssh(self, text, timeout=600, check=False):
        result = subprocess.run(['ssh', *self.options, 'root@127.0.0.1', text],
                                capture_output=True, text=True, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f'guest command failed ({result.returncode}): {text}\n'
                               f'{result.stdout}\n{result.stderr}')
        return result

    def _copy_options(self):
        options = list(self.options)
        options[options.index('-p')] = '-P'
        return options

    def copy_in(self, source, dest, timeout=300):
        subprocess.run(['scp', '-q', *self._copy_options(), str(source),
                        f'root@127.0.0.1:{dest}'], check=True, timeout=timeout)

    def copy_out(self, source, dest, timeout=300):
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(['scp', '-q', '-r', *self._copy_options(),
                        f'root@127.0.0.1:{source}', str(dest)], check=True, timeout=timeout)

    # -- lifecycle ---------------------------------------------------------
    def start(self):
        image = self.run / 'root.qcow2'
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'raw',
                        '-b', str(ROOTFS), str(image)], check=True)
        self.log = (self.run / 'serial.log').open('w')
        self.process = subprocess.Popen([
            'qemu-system-x86_64', '-machine', 'q35,accel=tcg', '-cpu', 'qemu64',
            '-m', str(self.memory), '-smp', str(self.cpus), '-kernel', str(KERNEL),
            '-drive', f'file={image},format=qcow2,if=virtio',
            '-netdev', f'user,id=n0,hostfwd=tcp:127.0.0.1:{self.port}-:22',
            '-device', 'virtio-net-pci,netdev=n0',
            '-append', 'root=/dev/vda rw console=ttyS0 net.ifnames=0',
            '-display', 'none', '-monitor', 'none', '-serial', 'stdio'],
            stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError('QEMU exited during boot; see serial.log')
            if self.ssh('test -e /sys/kernel/debug/ext4_efi/session', timeout=20).returncode == 0:
                return
            time.sleep(2)
        raise TimeoutError('guest did not expose the EFI session')

    def setup(self):
        result = self.ssh(SETUP, check=True)
        (self.run / 'guest-setup.txt').write_text(result.stdout + result.stderr)
        self.copy_in(HERE / 'tests/guest-round.sh', f'{GUEST_ROOT}/round.sh')
        return result.stdout

    def make_base_image(self, uuid, hash_seed, features=None, size_mb=None,
                        fs_blocks=None, name='base'):
        """Create one pristine image every variant is a byte copy of.

        ``features`` selects an mke2fs feature set from ``FEATURE_SETS``. The
        default is the campaign image; any other value changes the digest, so
        the reason is written to base-image.txt and a caller can tell the two
        apart later without re-running mke2fs.

        ``name`` names the guest-side file and the provenance record. The
        default ``base`` keeps ``base.ext4``/``base-image.txt`` exactly as
        before; a per-seed geometry gets ``base-<size>-<blocks>.ext4`` and
        ``base-<size>-<blocks>-image.txt`` so two geometries in one campaign
        cannot overwrite each other's evidence.

        ``size_mb`` exists because two bugs need an image that is not 64 MiB.
        EXT4_IOC_GROUP_EXTEND can only grow the last group, and a 64 MiB image
        already fills its device, so the ioctl has nowhere to grow into: the
        resize sites never ran (93% EFAULT in the 2026-11-30 run). A full
        filesystem is also what makes posix_acl_chmod fail with ENOSPC, which
        is the trigger for R-ACL-MODE; 8 MiB fills in a few writes instead of
        needing a multi-gigabyte write loop.
        """
        features = features or BASE_FEATURES
        size_mb = size_mb or DEFAULT_SIZE_MB
        script = (BASE_IMAGE.replace('{uuid}', uuid)
                  .replace('{hash_seed}', hash_seed)
                  .replace('{features}', features)
                  .replace('{base_name}', name)
                  .replace('{size_mb}', str(size_mb))
                  .replace('{fs_blocks}', str(fs_blocks) if fs_blocks else ''))
        result = self.ssh(script, check=True, timeout=600)
        fields = dict(line.split('=', 1) for line in result.stdout.split() if '=' in line)
        digest = fields.get('sha256', '')
        if len(digest) != 64:
            raise RuntimeError(f'unexpected base image digest: {result.stdout!r}')
        if fields.get('verify_sha256') != digest:
            raise RuntimeError(f'base image is not reproducible: {result.stdout!r}')
        (self.run.parent / f'{name}-image.txt').write_text(
            f'name={name}\npath={GUEST_ROOT}/{name}.ext4\nsha256={digest}\n'
            f'verify_sha256={fields["verify_sha256"]}\n'
            f'uuid={uuid}\nhash_seed={hash_seed}\nfeatures={features}\n'
            f'size_mb={size_mb}\nfs_blocks={fs_blocks or "whole-device"}\n')
        return digest

    def stop(self):
        if self.process and self.process.poll() is None:
            self.ssh('systemctl poweroff', timeout=20)
            try:
                self.process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        try:
            self.log.close()
        except Exception:
            pass
        subprocess.run(['ssh', *self.options, '-O', 'exit', 'root@127.0.0.1'],
                       capture_output=True, timeout=15)
        shutil.rmtree(self.control.parent, ignore_errors=True)
