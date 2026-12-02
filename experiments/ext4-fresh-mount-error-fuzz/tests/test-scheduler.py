#!/usr/bin/env python3
"""Host-only end-to-end check of the seed-sweep scheduler.

The campaign loop is where the 2026-12-01 bug lived: every verbatim seed was
discovered, but the program object holding the first N-1 seeds' plan queues was
replaced by the next seed, so only the last seed ever got error variants. This
test drives ``Campaign.run_campaign`` with a fake guest and fake generator and
asserts the transcript: both seeds get non-empty plans, and no generated
program starts before the parked seeds have run.

    python3 -I tests/test-scheduler.py
"""
from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
import fuzz  # noqa: E402


def args_for(tmp):
    args = argparse.Namespace(
        run=str(tmp), seed=1, port=1, uuid=fuzz.DEFAULT_UUID,
        hash_seed=fuzz.DEFAULT_HASH_SEED, duration_seconds=0, executions=12,
        variants_per_program=2, switch_after=2, cover_all_points=True,
        modelled_sites={588}, mutate_prob=0.0, min_calls=3, max_calls=10,
        length_mode='uniform', round_timeout=15, confirm_findings=0,
        pair_stale_after=12, root_switch_after=0, combo_fanout=8,
        sweep_seeds=False, prefill=0, image_size=64, fs_blocks=0,
        mount_options='', features='')
    args.modelled_sites = {588}
    return args


class FakeCampaign(fuzz.Campaign):
    """A Campaign with the VM, generator and analysis replaced by fixtures."""

    def __init__(self, args):
        super().__init__(args)
        self.transcript = []
        self.generated = 0
        self.base_images = {
            self.default_geometry_key(): dict(
                name='base', path='/tmp/base.ext4', sha256='0' * 64,
                size_mb=64, fs_blocks=0, features='^orphan_file',
                sources=['test']),
        }

    def feedback(self, prog, plan):
        return dict(
            complete=True, issues=[], guest_exit=0, seconds=0.0,
            report=dict(session=dict(injected=len(plan)),
                        candidates=prog.candidates,
                        adaptation={}, funnel=dict(pairs={}, guard_blocked={})),
            pcs=frozenset(), edges=frozenset(), coverage_error=None,
            saturated=False, keys=frozenset(), returns=frozenset(),
            finding=False, signature={}, checker_evidence=False,
            offline_evidence=False,
            attribution='injection' if plan else 'program',
            e2fsck=dict(rc=0), umount='plain_ok')

    def execute(self, prog, plan, lane):
        self.run_id += 1
        self.transcript.append(dict(ident=prog.ident, lane=lane,
                                    plan_size=len(plan),
                                    variant=prog.variants))
        return self.feedback(prog, plan)

    def program(self, ident, candidates, seed_source=None, method='Generate'):
        return fuzz.Program(
            ident=ident, folder=self.run / ident,
            meta=dict(call_count=1, method=method,
                      sha256={'workload': '0' * 64}),
            candidates=candidates, seed_source=seed_source,
            base_image=self.base_images[self.default_geometry_key()],
            prefill=0)

    def new_program_from_seed(self, path):
        ident = f'program-{len(self.programs):04d}'
        candidates = [dict(call=0, site_id=100 + len(self.programs),
                           occurrence=1, context=7),
                      dict(call=0, site_id=101 + len(self.programs),
                           occurrence=1, context=7)]
        prog = self.program(ident, candidates, seed_source=path.stem,
                            method='seed')
        self.programs.append(prog)
        return prog

    def new_program(self):
        self.generated += 1
        ident = f'program-{len(self.programs):04d}'
        prog = self.program(ident, [])
        self.programs.append(prog)
        return prog


def test_every_seed_gets_error_variants(tmp):
    campaign = FakeCampaign(args_for(tmp))
    campaign.seed_sweep = [Path('seed-a.syz'), Path('seed-b.syz')]
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        campaign.run_campaign()

    seeds = campaign.programs[:2]
    assert [prog.ident for prog in seeds] == ['program-0000', 'program-0001'], seeds
    for prog in seeds:
        variants = [row for row in campaign.transcript
                    if row['ident'] == prog.ident and row['plan_size']]
        # Two single-point sweep plans plus the one pair they can form.
        assert len(variants) == 3, (prog.ident, variants)
        assert prog.variants == 3, (prog.ident, prog.variants)
    # Both seeds are parked before the first generated program starts.
    first_generated = next(index for index, row in enumerate(campaign.transcript)
                           if row['ident'] == campaign.programs[2].ident)
    last_seed_variant = max(index for index, row in enumerate(campaign.transcript)
                            if row['ident'] in ('program-0000', 'program-0001')
                            and row['plan_size'])
    assert last_seed_variant < first_generated, campaign.transcript

    # Discovery order is seed-a, seed-b; variant order is seed-a, seed-b.
    discoveries = [row['ident'] for row in campaign.transcript
                   if row['lane'] == 'I' and row['plan_size'] == 0]
    assert discoveries[:2] == ['program-0000', 'program-0001'], discoveries
    variants = [row['ident'] for row in campaign.transcript if row['plan_size']]
    assert variants[:3] == ['program-0000'] * 3, variants
    assert variants[3:6] == ['program-0001'] * 3, variants


def test_seed_geometry_is_read_from_the_manifest(tmp):
    campaign = fuzz.Campaign(args_for(tmp))
    # The manifest must describe exactly the seeds the campaign can sweep.
    for stem in campaign.seed_geometry:
        assert (HERE / 'syzgen/seeds' / f'{stem}.syz').is_file(), stem
    assert campaign.seed_geometry['group-add']['image_size'] == 192
    assert campaign.seed_geometry['group-add']['fs_blocks'] == 32768
    assert campaign.seed_geometry['group-extend']['image_size'] == 128
    assert campaign.seed_geometry['group-extend']['fs_blocks'] == 24576
    assert campaign.seed_geometry['acl-mode']['prefill'] == 100
    assert 'ea_inode' in campaign.seed_geometry['large-xattr']['features']
    keys = {campaign.geometry_key(spec['image_size'], spec['fs_blocks'],
                                  spec['features'] or '^orphan_file')
            for spec in campaign.seed_geometry.values()}
    assert len(keys) >= 4, keys
    # ea-inode-ref and large-xattr share one image: same size, blocks, features.
    a = campaign.seed_geometry['ea-inode-ref']
    b = campaign.seed_geometry['large-xattr']
    assert a['features'] == b['features'] == '^orphan_file,ea_inode'


def test_feature_overrides_merge_with_campaign_features(tmp):
    """A seed's ea_inode must not drop the campaign's quota feature."""
    assert fuzz.merge_features('^orphan_file,quota', '^orphan_file,ea_inode') == \
        '^orphan_file,quota,ea_inode'
    assert fuzz.merge_features('^orphan_file', None) == '^orphan_file'
    assert fuzz.merge_features('^orphan_file', 'orphan_file') == 'orphan_file'


def main():
    tests = [value for name, value in sorted(globals().items())
             if name.startswith('test_')]
    failures = 0
    for test in tests:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                test(Path(tmp))
                print(f'ok   {test.__name__}')
            except AssertionError as exc:
                failures += 1
                print(f'FAIL {test.__name__}: {exc}')
    print(f'{len(tests) - failures}/{len(tests)} passed')
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
