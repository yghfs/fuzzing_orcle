#!/usr/bin/env python3
"""Does a given seed reach a given error site? One execution, one answer.

The campaign scheduler only sees sites a program happens to reach, so "site 67
never fired" has three very different causes: the seed never built the state
that calls it, the call happened but the guard refused, or the plan never
targeted it. This script runs one seed-derived workload against one fresh
image and reports, per site, how many times it was entered, whether the formula
ran (eligible) and whether the guard allowed injection.

    python3 -I tests/probe-site.py --syz syzgen/seeds/extent-grow.syz --site 67

Use it before blaming the scheduler: if `reached` is 0 here, no amount of
campaign time will help.
"""
from __future__ import annotations

import argparse
import collections
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
import analysis  # noqa: E402
import program as program_mod  # noqa: E402
import vm  # noqa: E402

DEFAULT_UUID = '0b7a1c9e-3f2d-4a55-9c1e-7d4b2a6f8c11'
DEFAULT_HASH_SEED = '5e3c8a41-9b26-4c7d-8f10-2a4d6e8f1b33'
FEATURES = {
    'default': '^orphan_file',
    'quota': '^orphan_file,quota',
    'inline': '^orphan_file,inline_data',
    'ea_inode': '^orphan_file,ea_inode',
    'orphan': 'orphan_file',
}


def run(guest, base, syz, seed, sites, uuid, hash_seed, prefill=0):
    folder = Path(tempfile.mkdtemp(prefix='probe-'))
    # -exact compiles the seed verbatim. The generator's normal -mutate path
    # would rewrite calls (a probe once turned openat into unlinkat and then
    # reported "site 67 not reached" about a program nobody wrote). The gate
    # and mutating requirements are turned off because a probe seed is chosen
    # for the path it builds, not for how many allowlist groups it spans.
    result = subprocess.run(
        [str(program_mod.GENERATOR), '-out', str(folder),
         '-config', str(program_mod.CONFIG), '-mutate', str(syz), '-exact',
         '-require-gate=false', '-require-mutating=false',
         '-min-calls', '1', '-max-calls', '256'],
        capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise SystemExit(f'generator failed: {result.stderr.strip()[:400]}')
    meta = program_mod.export(folder)
    helper = HERE / 'tests/acl-prep'
    if prefill and helper.is_file():
        guest.copy_in(helper, f'{vm.GUEST_ROOT}/acl-prep')
        guest.ssh(f'chmod +x {vm.GUEST_ROOT}/acl-prep', check=True)
    ident = f'probe-{seed}'
    guest.copy_in(folder / 'workload', f'{vm.GUEST_ROOT}/workloads/{ident}')
    guest.ssh(f'chmod +x {vm.GUEST_ROOT}/workloads/{ident}', check=True)
    remote = f'{vm.GUEST_ROOT}/{ident}'
    guest.ssh(f'mkdir -p {remote}', check=True)
    (folder / 'plan.txt').write_text('')
    guest.copy_in(folder / 'plan.txt', remote + '/plan.txt')
    guest.ssh(
        f'sh {vm.GUEST_ROOT}/round.sh {remote} {vm.GUEST_ROOT}/workloads/{ident} '
        f'{vm.GUEST_ROOT}/base.ext4 9100 15 {uuid} {hash_seed} "" {prefill}',
        timeout=400)
    guest.copy_out(remote + '/.', folder)
    guest.ssh(f'rm -rf {remote}', check=False)

    observed = {site: dict(entered=0, eligible=0, allowed=0, injected=0)
                for site in sites}
    every = collections.Counter()
    for line in (folder / 'trace.txt').read_text(errors='replace').splitlines():
        if 'efi_site:' not in line:
            continue
        fields = dict(part.split('=', 1) for part in line.split() if '=' in part)
        try:
            site = int(fields.get('site_id', -1))
            eligible = int(fields.get('eligible', 0))
            allowed = int(fields.get('allowed', 0))
            injected = int(fields.get('injected', 0))
        except (TypeError, ValueError):
            continue
        if site < 0:
            continue
        every[site] += 1
        row = observed.get(site)
        if row is None:
            continue
        row['entered'] += 1
        row['eligible'] += int(bool(eligible))
        row['allowed'] += int(bool(allowed))
        row['injected'] += int(bool(injected))
    return meta, observed, every, folder


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--syz', required=True, help='seed program to derive from')
    parser.add_argument('--site', action='append', type=int, default=[],
                        help='site id to report on; repeatable')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--features', default='', choices=('',) + tuple(FEATURES))
    parser.add_argument('--port', type=int, default=12130)
    parser.add_argument('--uuid', default=DEFAULT_UUID)
    parser.add_argument('--hash-seed', default=DEFAULT_HASH_SEED)
    parser.add_argument('--image-size', type=int, default=vm.DEFAULT_SIZE_MB,
                        help='base image size in MiB (see scripts/fuzz.py --image-size)')
    parser.add_argument('--prefill', type=int, default=0,
                        help='append 4 MiB blocks this many times or until full (0 = off)')
    parser.add_argument('--fs-blocks', type=int, default=0,
                        help='format only this many blocks, leaving device slack for '
                             'EXT4_IOC_GROUP_EXTEND (0 = whole device)')
    parser.add_argument('--all-sites', action='store_true',
                        help='report every site that was entered, not just --site')
    args = parser.parse_args(argv)

    guest = vm.Guest(Path(tempfile.mkdtemp(prefix='probe-guest-')), port=args.port)
    try:
        guest.start()
        guest.setup()
        features = FEATURES[args.features] if args.features else None
        base = guest.make_base_image(args.uuid, args.hash_seed, features=features,
                                     size_mb=args.image_size,
                                     fs_blocks=args.fs_blocks or None)
        print(f'base sha256={base} features={features or "default"}', flush=True)
        meta, observed, every, folder = run(guest, base, args.syz, args.seed,
                                            args.site, args.uuid, args.hash_seed,
                                            args.prefill)
        print(f'program calls={meta["call_count"]}: '
              f'{", ".join(c["name"] for c in meta["calls"])}', flush=True)
        print(f'{"site":>6} {"entered":>8} {"eligible":>9} {"allowed":>8} {"injected":>9}')
        for site, row in observed.items():
            print(f'{site:>6} {row["entered"]:>8} {row["eligible"]:>9} '
                  f'{row["allowed"]:>8} {row["injected"]:>9}')
        # Model counters are the other half of the answer: a site can be
        # entered and injected while the checker model still reads zero.
        counts = {}
        inv_path = folder / 'invariant-after.txt'
        if inv_path.is_file():
            for line in inv_path.read_text().splitlines():
                if line.startswith('model_') and ('_checks=' in line or '_violations=' in line):
                    key, value = line.strip().split('=', 1)
                    try:
                        counts[key] = int(value)
                    except ValueError:
                        pass
        interesting = {k: v for k, v in counts.items() if v}
        if interesting:
            print('\nmodel counters (non-zero):')
            for key in sorted(interesting):
                print(f'  {key}={interesting[key]}')
        if args.all_sites:
            print('\nall entered sites:', dict(sorted(every.items())))
        return 0
    finally:
        guest.stop()


if __name__ == '__main__':
    raise SystemExit(main())
