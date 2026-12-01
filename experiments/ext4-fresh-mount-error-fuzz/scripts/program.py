"""Generate variable-length syzkaller programs and bind them to the EFI runtime.

The only difference from the counter-trace/fault-injection pipeline is where
the runtime comes from: this experiment owns a forked tests/syz-runtime.h whose
ct_inode_identity also covers the widened syscall set, and it does not force a
persistent seed inode (the guest round recreates the seed tree on every fresh
mount, so re-opening the seed path is legitimate).
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
BASE = PROJECT.parent / 'ext4-counter-trace'
sys.path.insert(0, str(BASE / 'scripts'))
import syz_workload  # noqa: E402

GENERATOR = PROJECT / 'build' / 'ctf-syzgen'
CONFIG = PROJECT / 'config' / 'syscalls.json'


def runtime():
    text = (PROJECT / 'tests/syz-runtime.h').read_text()
    session = (PROJECT / 'tests/efi-runtime.h').read_text()
    start = text.index('static int ct_kcov_fd')
    text = text[:start] + session + '\n' + text[start:]
    replacements = [
        # The guest round created the seed tree on the fresh image and passed
        # the exact dev/ino it observed, so this open is also the mount check.
        ('  /* Keep fallback descriptors valid after generated rename/unlink operations.\n'
         '   * The directory entry may disappear, but an open regular file remains a\n'
         '   * valid target for later data syscalls. */\n'
         '  int seed_fd = open("./file0/file0", O_RDWR | O_CLOEXEC);\n'
         '  if (seed_fd < 0) seed_fd = open("./file0/data", O_RDWR | O_CLOEXEC);\n'
         '  if (seed_fd < 0) { perror("stable data file"); exit(91); }',
         '  /* Fresh mount: verify we are inside the image the plan targets. */\n'
         '  int seed_fd = efi_open_stable_file();'),
        ('  return fd >= 0 && (fd == ct_stable_fd || fd == ct_stable_fd_backup ||\n'
         '                     fd == ct_dir_fd || fd == ct_dir_fd_backup);',
         '  return fd >= 0 && (fd == ct_stable_fd || fd == ct_stable_fd_backup ||\n'
         '                     fd == ct_dir_fd || fd == ct_dir_fd_backup || fd == efi_fd);'),
        ('  ct_phase("END", "runtime_init");\n}', '  ct_phase("END", "runtime_init");\n  efi_init();\n}'),
        ('  long ret = syscall(nr,a,b,c,d,e,f);',
         '  efi_call_begin(index, nr, object_dev);\n  errno = 0;\n  long ret = syscall(nr,a,b,c,d,e,f);'),
        ('  int error = ret == -1 ? errno : 0;\n  ct_kcov_stop();',
         '  int error = ret == -1 ? errno : 0;\n  efi_call_end();\n  ct_kcov_stop();'),
    ]
    for before, after in replacements:
        if text.count(before) != 1:
            raise ValueError(f'runtime interface changed: {before}')
        text = text.replace(before, after)
    return text


def export(folder):
    folder = Path(folder)
    meta = json.loads((folder / 'program.json').read_text())
    (folder / 'workload.c').write_text(
        syz_workload.instrument((folder / 'original.c').read_text(), meta, runtime()))
    subprocess.run(['gcc', '-O2', '-static', '-pthread', '-o', str(folder / 'workload'),
                    str(folder / 'workload.c')], check=True, timeout=120)
    meta['efi_session'] = 'fresh_mount_native_syscall_windows'
    meta['sha256'] = {name: hashlib.sha256((folder / name).read_bytes()).hexdigest()
                      for name in ('program.syz', 'original.c', 'workload.c', 'workload')}
    (folder / 'program.json').write_text(json.dumps(meta, indent=2) + '\n')
    return meta


def generate(folder, seed, parent=None, splice_dir=None, min_calls=3, max_calls=24,
             length_mode='uniform'):
    folder = Path(folder)
    if not GENERATOR.is_file():
        raise ValueError(f'missing {GENERATOR}; run scripts/build.sh')
    argv = [str(GENERATOR), '-out', str(folder), '-seed', str(seed),
            '-config', str(CONFIG), '-min-calls', str(min_calls),
            '-max-calls', str(max_calls), '-length-mode', length_mode]
    if parent:
        argv += ['-mutate', str(parent)]
    if splice_dir:
        argv += ['-splice-dir', str(splice_dir)]
    subprocess.run(argv, check=True, timeout=180)
    return export(folder)


def generate_exact(folder, seed_path):
    """Compile a .syz program verbatim, with no trimming and no mutation.

    The generator's normal parent mode rewrites calls, which is right for
    fuzzing and wrong for a seed written against one specific error site: after
    mutation the calls that reach the site may be gone. Gate and mutating
    requirements are disabled because a seed is chosen for the path it builds,
    not for how many allowlist groups it spans.

    A seed that cannot be compiled raises instead of falling back. The
    generator substitutes a random program when mutation fails, which is right
    for a campaign and wrong here: the caller would then report a site as
    unreachable when the seed never ran.
    """
    folder = Path(folder)
    if not GENERATOR.is_file():
        raise ValueError(f'missing {GENERATOR}; run scripts/build.sh')
    argv = [str(GENERATOR), '-out', str(folder), '-config', str(CONFIG),
            '-mutate', str(seed_path), '-exact',
            '-require-gate=false', '-require-mutating=false',
            '-min-calls', '1', '-max-calls', '256']
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    reason = result.stderr.strip().splitlines()[:2]
    if result.returncode:
        raise ValueError(f'seed {seed_path} could not be compiled: {reason}')
    if 'falling back' in result.stderr:
        raise ValueError(f'seed {seed_path} was replaced by a generated program: {reason}')
    return export(folder)
