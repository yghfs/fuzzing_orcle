#!/usr/bin/env python3
"""Unit checks for the root-cause ledger and the retirement rule.

These are host-only: they exercise ``scripts/fuzz.py``'s ledger by driving the
same code the scheduler runs, on synthetic feedback, and assert the properties
the 2026-11-30 replay relies on. They exist because the retirement rule's
safety argument is "a point that never answered is dropped, a point that
answered once is kept" -- and that argument is worth a test, not a comment.

    python3 -I tests/test-ledger.py
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
import fuzz  # noqa: E402


def feedback(finding, signature, pairs, complete=True):
    """Minimal ``analysis.analyze`` return value the ledger reads."""
    return dict(complete=complete,
                finding=finding,
                signature=signature if finding else {},
                keys=frozenset(),
                returns=frozenset(),
                report=dict(session=dict(injected=len(pairs)), candidates=[],
                            adaptation={}, invariant_violation_delta={},
                            kernel_diagnostics=[], before_snapshot_mismatches=0,
                            after_snapshot_mismatches=0),
                e2fsck=dict(rc=0), umount='plain_ok', attribution='injection',
                checker_evidence=finding, offline_evidence=False,
                seconds=0.0, guest_exit=0, issues=[], coverage_error=False,
                saturated=False, pcs=frozenset(), edges=frozenset())


def pair(site, context=1, call=0):
    return (call, site, 1, context)


def make_campaign(tmp, stale_after=12):
    args = argparse.Namespace(
        run=str(tmp), seed=1, port=1, uuid=fuzz.DEFAULT_UUID,
        hash_seed=fuzz.DEFAULT_HASH_SEED, duration_seconds=0, executions=0,
        variants_per_program=6, switch_after=0, cover_all_points=True,
        modelled_sites={588}, mutate_prob=0.0, min_calls=3, max_calls=24,
        length_mode='uniform', round_timeout=15, confirm_findings=0,
        pair_stale_after=stale_after, root_switch_after=0,
        sweep_seeds=False, prefill=0, image_size=64, fs_blocks=0,
        mount_options='', features='')
    args.modelled_sites = {588}
    return fuzz.Campaign(args)


def test_ledger_counts_roots_once(tmp):
    campaign = make_campaign(tmp)
    sig = dict(sources=['x'], models=['directory_link_count'], e2fsck=['ref_count'])
    prog = argparse.Namespace(ident='program-0000')

    # First proof of (588, sig): one new root.
    new, stale = campaign.note_roots(prog, [pair(588)], feedback(True, sig, [pair(588)]))
    assert new == 1, new
    assert not stale

    # Same signature at the same site: not new, and the point is *not* retired
    # because it has answered at least once.
    for _ in range(50):
        new, stale = campaign.note_roots(prog, [pair(588)], feedback(True, sig, [pair(588)]))
        assert new == 0
        assert not stale, 'a point that produced a root must never be retired'

    # Same signature at a *different* site is a different root.
    new, _ = campaign.note_roots(prog, [pair(589)], feedback(True, sig, [pair(589)]))
    assert new == 1
    assert len(campaign.root_seen) == 2


def test_yieldless_point_retired_after_limit(tmp):
    campaign = make_campaign(tmp, stale_after=3)
    prog = argparse.Namespace(ident='program-0000')
    for i in range(3):
        new, stale = campaign.note_roots(prog, [pair(5)], feedback(False, {}, [pair(5)]))
        assert new == 0
        if i < 2:
            assert not stale, f'retired before limit at injection {i + 1}'
    assert stale == {(5, 1)}, stale

    campaign.retire_pairs(stale)
    prog_obj = fuzz.Program(ident='p', folder=tmp, meta={})
    prog_obj.queue.append((pair(5),))
    prog_obj.queue.append((pair(6),))
    campaign.programs = [prog_obj]
    campaign.retire_pairs({(5, 1)})
    assert tuple(prog_obj.queue) == ((pair(6),),), prog_obj.queue
    assert campaign.dropped_plans >= 1


def test_incomplete_execution_is_not_charged(tmp):
    """A failed round must not move a point toward retirement.

    Otherwise an image that fails to mount twice would retire a healthy point;
    the 2026-11-30 run had no incomplete rounds, so this only guards the future.
    """
    campaign = make_campaign(tmp, stale_after=1)
    prog = argparse.Namespace(ident='program-0000')
    for _ in range(5):
        new, stale = campaign.note_roots(prog, [pair(5)],
                                         feedback(False, {}, [pair(5)], complete=False))
        assert not stale
    assert not campaign.pair_injections


def test_signature_key_is_order_insensitive(tmp):
    a = fuzz.signature_key(dict(sources=['b', 'a'], models=['m'], e2fsck=['y', 'x']))
    b = fuzz.signature_key(dict(sources=['a', 'b'], models=['m'], e2fsck=['x', 'y']))
    assert a == b
    assert fuzz.pair_key((3, 588, 1, 42)) == (588, 42), 'call index must not count'


def test_record_marks_redundant_findings(tmp):
    campaign = make_campaign(tmp)
    prog = fuzz.Program(ident='program-0000', folder=tmp, meta={})
    prog.rounds = 1
    sig = dict(sources=['x'], models=['m'], e2fsck=[])
    campaign.note_roots(prog, [pair(588)], feedback(True, sig, [pair(588)]))
    campaign.record(prog, [pair(588)], 'E', feedback(True, sig, [pair(588)]),
                    dict(new_points=0, new_returns=0, novel=False, candidates=1,
                         new_roots=0))
    row = json.loads((tmp / 'executions.jsonl').read_text().strip().splitlines()[-1])
    assert row['redundant_finding'] is True
    assert row['new_roots'] == 0
    assert row['signature'], 'the signature must be legible in the row'
    assert campaign.lane_stats['E']['redundant_findings'] == 1


def test_combo_fanout_bounds_pairs_not_sweep(tmp):
    """--combo-fanout must bound pair plans and leave the sweep alone.

    The 2026-11-30 data has 24 points that were reachable but never injected,
    15 of them at candidate index >= 8. A fanout that also truncated the
    single-point sweep would permanently hide exactly those points.
    """
    campaign = make_campaign(tmp)
    campaign.args.combo_fanout = 2
    prog = fuzz.Program(ident='p', folder=tmp, meta={})
    prog.candidates = [dict(call=i, site_id=100 + i, occurrence=1, context=7)
                       for i in range(10)]

    # The sweep asks for every point, not for a sample.
    campaign.exhausted_pairs = set()
    queue = campaign.plan_queue(prog)
    assert len(queue) == 10, f'sweep truncated to {len(queue)}'

    # A single-point plan queues at most combo_fanout two-point children.
    prog.seen = set()
    prog.queue = collections.deque()
    campaign.enqueue_combinations(prog, [tuple(prog.candidates[0][k] for k in fuzz.KEYS)])
    assert len(prog.queue) == 2, f'fanout not applied: {len(prog.queue)} pairs'

    # A retired partner is never paired.
    prog.seen = set()
    prog.queue = collections.deque()
    campaign.exhausted_pairs = {(100, 7)}
    campaign.enqueue_combinations(prog, [tuple(prog.candidates[1][k] for k in fuzz.KEYS)])
    assert all(fuzz.pair_key(point) != (100, 7) for plan in prog.queue for point in plan)


def test_sweep_last_variant_does_not_seed_stagnation(tmp):
    """The sweep's final execution must not pre-load the combination clock.

    Before 2026-12-01 the code reset ``stagnant`` at ``variants ==
    cover_target`` and then immediately incremented it for that same sweep
    execution. With ``--switch-after 2`` and ``--variants-per-program 2`` the
    second combination was denied: the loop saw stagnant=2 at 4/5 variants and
    exited "stagnant" although the budget still had one slot. The 3-hour log
    showed 51 programs exiting at N-1/N variants because of it.
    """
    campaign = make_campaign(tmp)
    campaign.args.variants_per_program = 2
    prog = fuzz.Program(ident='p', folder=tmp, meta={}, cover_target=3)
    prog.queue.append((pair(10),))

    # Last sweep execution: reset after recording it, no stagnation.
    prog.variants = 3
    prog.stagnant = 5
    prog.stagnant_roots = 5
    campaign.note_variant_result(prog, novel=False, new_roots=0)
    assert prog.stagnant == 0 and prog.stagnant_roots == 0

    # First combination: one quiet variant.
    prog.variants = 4
    campaign.note_variant_result(prog, novel=False, new_roots=0)
    assert prog.stagnant == 1
    assert prog.stop_reason(campaign.args, 2) is None, \
        'second combination must still be allowed at 4/5 variants'

    # Second combination: the budget is reached; that, not stagnation, ends it.
    prog.variants = 5
    campaign.note_variant_result(prog, novel=False, new_roots=0)
    assert prog.stop_reason(campaign.args, 2) == 'budget'


def test_switch_after_equal_to_combo_budget_never_fires(tmp):
    """With switch_after == variants_per_program, a quiet combo phase ends on budget.

    This is the property the [sched] warning states. The 2026-12-01 log
    contradicted it (51 stagnant exits) because the sweep's last execution was
    counted, which is what note_variant_result now prevents.
    """
    campaign = make_campaign(tmp)
    campaign.args.variants_per_program = 3
    prog = fuzz.Program(ident='p', folder=tmp, meta={}, cover_target=4)
    prog.queue.append((pair(10),))

    # Sweep execution number 4 resets the clocks.
    prog.variants = 4
    campaign.note_variant_result(prog, novel=False, new_roots=0)
    assert prog.stagnant == 0
    for variants in range(5, 8):
        prog.variants = variants
        campaign.note_variant_result(prog, novel=False, new_roots=0)
        reason = prog.stop_reason(campaign.args, 3)
        if variants < 7:
            assert reason is None, (variants, reason)
        else:
            assert reason == 'budget', (variants, reason)


def test_defect_summary_ignores_injected_provenance(tmp):
    """A defect's identity is what e2fsck/checker saw, not how it was found.

    Grouping on the raw signature JSON made the empty-signature bucket two
    defects on 2026-12-01 because one finding came from an empty-plan run.
    """
    campaign = make_campaign(tmp)
    signature = dict(sources=['src'], models=['delalloc_global_reservation'],
                     e2fsck=['block_bitmap'], injected=True)
    signatures = [dict(signature), dict(signature, injected=False)]
    campaign.findings = [dict(run=index + 1, program='p', signature=item)
                         for index, item in enumerate(signatures)]
    defects = campaign.defect_summary()
    assert len(defects) == 1, defects
    assert defects[0]['count'] == 2, defects
    assert defects[0]['models'] == ['delalloc_global_reservation'], defects


def test_confirmation_excludes_precondition_failures(tmp):
    """A replay that never fired the fault is not a failed reproduction.

    In the 2026-12-02 run one mkdir_atomicity signature recorded 1/3: one
    attempt reproduced it and two never reached the planned point. Those two
    cannot say anything about the defect's stability, so they are reported as
    ``precondition_not_met`` and excluded from the ratio.
    """
    campaign = make_campaign(tmp)
    signature = dict(sources=['failed_chmod_acl_update'],
                     models=['acl_mode_consistency'], e2fsck=[])
    campaign.findings = [dict(run=1, program='program-0000', round='program-0000/round-0000',
                              signature=signature)]
    round_dir = tmp / 'program-0000' / 'round-0000'
    round_dir.mkdir(parents=True)
    (round_dir / 'plan.json').write_text(json.dumps([[1, 588, 1, 7]]))

    progs = [fuzz.Program(ident='program-0000', folder=tmp, meta={})]
    campaign.programs = progs
    outcomes = [
        # first replay reproduces; the other two never reach the point
        (True, True),
        (False, False),
        (False, False),
    ]
    executed = []

    def fake_execute(prog, plan, lane):
        fired, finding = outcomes[len(executed)]
        executed.append(1)
        return dict(
            finding=finding, signature=signature if finding else {},
            e2fsck=dict(rc=4 if finding else 0, classes=[]),
            report=dict(plan_reached=fired, prefill=dict(used_kb=26968),
                        session=dict(injected=int(fired))))

    campaign.execute = fake_execute
    results = campaign.confirm_findings(3)
    assert len(results) == 1, results
    row = results[0]
    assert row['reproduced'] == 1, row
    assert row['attempts_with_fault'] == 1, row
    assert row['precondition_not_met'] == 2, row


def main():
    import tempfile
    tests = [value for name, value in sorted(globals().items()) if name.startswith('test_')]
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
