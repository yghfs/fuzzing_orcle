#!/usr/bin/env python3
"""Directed A/B for the ioctl fd repair in tests/syz-runtime.h.

A campaign-level measurement of this fix needs many executions, because only
programs that happen to draw an ioctl call exercise it. This script instead
pins one workload and runs it against two runtime headers, so the only
difference between the two runs is ``ct_repair_fd``.

The workload prints one ``### call=N errno=M`` line per syscall. Counting the
EBADF share among the ioctl lines is the measurement; the 2026-11-30 campaign
recorded 49% (625 of 1,275).

    python3 -I tests/ab-ioctl-fd.py \\
        --runtime /tmp/syz-runtime.before.h \\
        --runtime /tmp/syz-runtime.after.h
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
import program as program_mod  # noqa: E402
import vm  # noqa: E402

RUNTIME = HERE / 'tests/syz-runtime.h'


def ioctl_errnos(folder):
    """Per-call errno for the ioctl calls of one executed round."""
    names = [line.split('(')[0].strip()
             for line in (folder / 'program.syz').read_text().splitlines()
             if line.strip() and not line.startswith('#')]
    text = (folder / 'workload.txt').read_text()
    errnos = collections.Counter()
    for match in re.finditer(r'### call=(\d+) errno=(-?\d+)', text):
        index, err = int(match.group(1)), int(match.group(2))
        if index >= len(names) or not names[index].startswith('ioctl'):
            continue
        errnos['EBADF' if err == 9 else ('ok' if err == 0 else 'other:%d' % err)] += 1
    return errnos


def run_variant(guest, base, variant, seed, uuid, hash_seed, syz=None):
    """Generate, compile and execute one workload with ``variant`` in place."""
    RUNTIME.write_text(Path(variant).read_text())
    folder = Path(tempfile.mkdtemp(prefix='ab-ioctl-program-'))
    try:
        meta = program_mod.generate(
            folder, seed=seed,
            parent=Path(syz) if syz else None,
            min_calls=8 if syz else 16, max_calls=8 if syz else 24,
            length_mode='fixed' if syz else 'uniform')
        ident = f'ab-{Path(variant).stem}'
        guest.copy_in(folder / 'workload', f'{vm.GUEST_ROOT}/workloads/{ident}')
        guest.ssh(f'chmod +x {vm.GUEST_ROOT}/workloads/{ident}', check=True)
        (folder / 'plan.txt').write_text('')
        remote = f'{vm.GUEST_ROOT}/{ident}'
        guest.ssh(f'mkdir -p {remote}', check=True)
        guest.copy_in(folder / 'plan.txt', remote + '/plan.txt')
        guest.ssh(
            f'sh {vm.GUEST_ROOT}/round.sh {remote} {vm.GUEST_ROOT}/workloads/{ident} '
            f'{vm.GUEST_ROOT}/base.ext4 9001 15 {uuid} {hash_seed}',
            timeout=400)
        guest.copy_out(remote + '/.', folder)
        guest.ssh(f'rm -rf {remote}')
        errnos = ioctl_errnos(folder)
        return dict(runtime=Path(variant).name, calls=meta['call_count'],
                    ioctl_calls=sum(errnos.values()), errnos=dict(errnos))
    finally:
        guest.ssh(f'rm -rf {vm.GUEST_ROOT}/workloads/ab-{Path(variant).stem}', check=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--runtime', action='append', required=True,
                        help='runtime header to test; repeat to compare several, in order')
    parser.add_argument('--seed', type=int, default=7)
    parser.add_argument('--syz',
                        help='optional .syz to mutate from; use one whose ioctl fd comes from '
                             'a failing openat to exercise the dangling-fd path')
    parser.add_argument('--port', type=int, default=11911)
    parser.add_argument('--uuid', default='0b7a1c9e-3f2d-4a55-9c1e-7d4b2a6f8c11')
    parser.add_argument('--hash-seed', default='5e3c8a41-9b26-4c7d-8f10-2a4d6e8f1b33')
    args = parser.parse_args(argv)

    original = RUNTIME.read_text()
    guest = vm.Guest(Path(tempfile.mkdtemp(prefix='ab-ioctl-guest-')), port=args.port)
    results = []
    try:
        guest.start()
        guest.setup()
        base = guest.make_base_image(args.uuid, args.hash_seed)
        print(f'base image sha256={base}', flush=True)
        for variant in args.runtime:
            entry = run_variant(guest, base, variant, args.seed, args.uuid,
                                args.hash_seed, args.syz)
            results.append(entry)
            total = entry['ioctl_calls']
            bad = entry['errnos'].get('EBADF', 0)
            print(f'{entry["runtime"]}: {total} ioctl calls, EBADF {bad} '
                  f'({100.0 * bad / max(1, total):.0f}%), {entry["errnos"]}', flush=True)
    finally:
        RUNTIME.write_text(original)
        guest.stop()
    print(json.dumps(results, indent=1))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
