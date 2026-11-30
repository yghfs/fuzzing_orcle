#!/usr/bin/env python3
"""Why a checker model reported zero checks in a campaign.

The 2026-11-30 run had eight models at ``model_X_checks=0`` in every round.
Reading that as "eight blind spots" is wrong, and the difference decides where
to spend effort, so this script separates the three cases:

``probe``     ``checks`` is bumped on every verified comparison and
              ``violations`` only when the comparison fails. ``checks=0`` means
              the model never *looked*: either its precondition never held or
              its failure branch has no instrumentation. Fixable.

``violation`` ``checks`` and ``violations`` are bumped together, so ``checks``
              counts violations. ``checks=0`` means the invariant was never
              broken, which is the healthy state, not a gap.

Each entry names the counter it reads and the source line that bumps it, and the
script re-checks that line still exists, so a kernel change that reclassifies a
model shows up as a mismatch instead of a stale claim.

    python3 -I scripts/model_reach.py --run results/fm-ioctl-20261130-1230
    python3 -I scripts/model_reach.py --kernel dev/linux-6.12.1 --json
"""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
DEFAULT_KERNEL = ROOT / 'experiments/ext4-counter-trace-fault-injection/dev/linux-6.12.1'

# kind: how the model's `checks` counter behaves (see the module docstring).
# counter: the field the snapshot/debugfs reads.
# bump: the expression in counter_models.c that increments `checks`, used to
#       verify the classification against the tree actually built.
# precondition / fix: what has to become true for a probe model to look.
MODELS = {
    'orphan_file_entries': dict(
        kind='probe', counter='s_checker_model_checks[EXT4_CHECKER_MODEL_ORPHAN_FILE]',
        bump='ext4_checker_count_check(inode, EXT4_CHECKER_MODEL_ORPHAN_FILE',
        precondition='image must carry the orphan_file feature, and an orphan must exist',
        fix='format with --features orphan (verified: 0 -> 128 checks)'),
    'inline_data': dict(
        kind='probe', counter='s_checker_model_checks[EXT4_CHECKER_MODEL_INLINE_DATA]',
        bump='ext4_checker_count_check(inode, EXT4_CHECKER_MODEL_INLINE_DATA',
        precondition='an inline inode must take the conversion-error path '
                     '(inline.c:678)',
        fix='GAP: ext4_convert_inline_data_to_extent (inline.c:575-700) has no '
            'ext4_efi site, so the probe can never be reached by injection',
        gap=True),
    'inline_dir_conversion': dict(
        kind='probe', counter='s_checker_inline_dir_checks', bump='s_checker_inline_dir_checks++',
        precondition='an inline directory must grow past inline_size and the '
                     'conversion must fail (inline.c:1285-1296)',
        fix='GAP: no ext4_efi site on that branch, so no injection can reach it',
        gap=True),
    'acl_mode_consistency': dict(
        kind='probe', counter='s_checker_acl_mode_checks', bump='s_checker_acl_mode_checks++',
        precondition='chmod succeeds at the inode level and posix_acl_chmod then '
                     'fails (inode.c:5541)',
        fix='GAP: ext4_setattr has sites 221-225 but none at posix_acl_chmod',
        gap=True),
    'fileattr_atomicity': dict(
        kind='probe', counter='s_checker_fileattr_checks', bump='s_checker_fileattr_checks++',
        precondition='FS_IOC_FSSETXATTR must apply the flags and then fail '
                     'ext4_ioctl_setproject (ioctl.c:1035)',
        fix='GENERATOR: fsxattr ends in array[const[0,int8],8], which this '
            'syzlang parser cannot express, so FSSETXATTR is never emitted '
            '(0 of 40 generated programs). FS_IOC_SETFLAGS reaches the same '
            'callback but fills fsx_projid=0, and setproject(0) succeeds, so '
            'the probe still does not run.',
        gap=True),
    'ea_references': dict(
        kind='violation', counter='s_checker_model_checks[EXT4_CHECKER_MODEL_EA_REFERENCES]',
        bump='ext4_checker_ea_ref_release_error',
        precondition='an EA reference must be lost on a failed release',
        fix='nothing to fix: zero is the healthy value'),
    'xattr_block_refs': dict(
        kind='violation', counter='s_checker_model_checks[EXT4_CHECKER_MODEL_XATTR_BLOCK_REFS]',
        bump='ext4_checker_xattr_block_release_error',
        precondition='a failed xattr-block release must leave h_refcount un-decremented',
        fix='nothing to fix: zero is the healthy value'),
    'ea_inode_references': dict(
        kind='violation', counter='s_checker_model_checks[EXT4_CHECKER_MODEL_EA_INODE_REFS]',
        bump='EXT4_CHECKER_MODEL_EA_INODE_REFS',
        precondition='an ea_inode reference must be lost',
        fix='nothing to fix: zero is the healthy value'),
    'xattr_update_atomicity': dict(
        kind='violation', counter='s_checker_xattr_atomicity_checks',
        bump='s_checker_xattr_atomicity_checks++',
        precondition='a setxattr that updated the body must fail while the block is shared',
        fix='nothing to fix: zero is the healthy value'),
}


def observed_max(run):
    """Max checks per model across every round of a campaign."""
    observed = collections.Counter()
    for path in Path(run).glob('program-*/round-*/invariant-after.txt'):
        for line in path.read_text().splitlines():
            if line.startswith('model_') and '_checks=' in line:
                model, value = line[len('model_'):].split('_checks=', 1)
                try:
                    observed[model] = max(observed[model], int(value))
                except ValueError:
                    pass
    return observed


def verify_bumps(kernel):
    """Check each declared bump expression still exists in fs/ext4.

    Not counter_models.c alone: `inline_data` is bumped from inline.c and
    `orphan_file_entries` from counter_models.c, so the whole directory has to
    be searched or the check produces false staleness.
    """
    directory = Path(kernel) / 'fs/ext4'
    if not directory.is_dir():
        return {}
    text = '\n'.join(path.read_text(errors='replace')
                     for path in sorted(directory.glob('*.c')))
    return {model: info['bump'] in text for model, info in MODELS.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--run', help='campaign directory to read observed checks from')
    parser.add_argument('--kernel', default=str(DEFAULT_KERNEL),
                        help='kernel tree to verify the counter classification against')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    observed = observed_max(args.run) if args.run else {}
    verified = verify_bumps(args.kernel)
    rows = []
    for model, info in MODELS.items():
        seen = observed.get(model) if args.run else None
        if seen:
            verdict = 'looked and held'
        elif info.get('gap'):
            verdict = 'GAP: unreachable (see fix)'
        elif info['kind'] == 'violation':
            verdict = 'healthy: never broken'
        else:
            verdict = 'precondition never held'
        rows.append(dict(model=model, kind=info['kind'], observed_checks=seen,
                         verdict=verdict, gap=bool(info.get('gap')),
                         bump_present=verified.get(model),
                         precondition=info['precondition'], fix=info['fix']))
    if args.json:
        print(json.dumps(rows, indent=1))
        return 0

    stale = [r['model'] for r in rows if r['bump_present'] is False]
    print(f'{"model":<24} {"kind":<10} {"observed":>8}  verdict')
    for row in sorted(rows, key=lambda r: (r['kind'], r['model'])):
        value = '-' if row['observed_checks'] is None else row['observed_checks']
        print(f'{row["model"]:<24} {row["kind"]:<10} {value:>8}  {row["verdict"]}')
    if stale:
        print(f'\nWARNING: classification is stale for {", ".join(stale)} '
              f'(bump expression not found in counter_models.c)')
    print()
    for row in sorted(rows, key=lambda r: r['model']):
        if row['kind'] == 'violation' or row['observed_checks']:
            continue
        print(f'{row["model"]}  [{row["verdict"]}]')
        print(f'  precondition: {row["precondition"]}')
        print(f'  fix:          {row["fix"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
