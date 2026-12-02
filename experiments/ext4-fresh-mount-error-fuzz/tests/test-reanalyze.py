#!/usr/bin/env python3
"""Host-only tests for the offline campaign re-analysis.

``scripts/reanalyze.py`` exists because ``report.json`` is frozen with the
parser that ran the campaign: fixing an e2fsck class or a checker-model alias
changes what the *same* round artifacts mean. The script must therefore

* exclude ``--confirm-findings`` replay rounds (they live in the same
  ``program-*/round-*`` namespace and would inflate the finding count),
* charge roots only for complete rounds, like ``note_roots`` does,
* group defects on ``signature_key``, ignoring the ``injected`` provenance,
* and report failures instead of silently skipping them.

The round analyser is injected here: a real round needs trace, session and
snapshot artifacts, and fabricating those would test the fixture rather than
the script. The end-to-end path is exercised by running the CLI on a campaign
that is on disk (``--run``), which this file skips when none exists.

    python3 -I tests/test-reanalyze.py
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
import reanalyze  # noqa: E402


def write_program(root, ident):
    folder = root / ident
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'program.json').write_text(json.dumps(dict(
        calls=[dict(index=0, name='mkdirat', nr=258)])))


def write_round(root, ident, name, run, plan):
    folder = root / ident / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'plan.json').write_text(json.dumps([list(p) for p in plan]))
    (folder / 'round-context.json').write_text(
        json.dumps(dict(run=run, lane='E' if plan else 'I', plan_size=len(plan))))


def make_campaign(root, executions):
    root.mkdir(parents=True, exist_ok=True)
    (root / 'sites.json').write_text((HERE / 'config/sites.json').read_text())
    (root / 'executions.jsonl').write_text(''.join(
        json.dumps(dict(run=run)) + '\n' for run in executions))


def stub(signature, complete=True, finding=True):
    """What analysis.analyze returns, reduced to what reanalyze.py reads."""
    return dict(signature=signature, complete=complete, finding=finding,
                issues=[] if complete else ['incomplete'],
                e2fsck=dict(rc=4 if finding else 0,
                            classes=list(signature.get('e2fsck') or ())))


def test_campaign_limit_excludes_confirm_replays(tmp):
    make_campaign(tmp, [1, 2, 3])
    assert reanalyze.campaign_limit(tmp) == 3
    # No executions.jsonl: unknown bound, so nothing is excluded.
    bare = tmp / 'bare'
    bare.mkdir()
    assert reanalyze.campaign_limit(bare) == 0


def test_reanalyze_drops_confirmation_rounds(tmp):
    """A replay round with a run id above the campaign bound is not a finding."""
    make_campaign(tmp, [1, 2])
    write_program(tmp, 'program-0000')
    plan = [[0, 588, 1, 42]]
    write_round(tmp, 'program-0000', 'round-0000', 1, plan)
    write_round(tmp, 'program-0000', 'round-0001', 2, plan)
    write_round(tmp, 'program-0000', 'round-0002', 3, plan)

    signature = dict(sources=[], models=[], e2fsck=['ref_count'])
    rounds, failed, skipped, replays, limit = reanalyze.reanalyze(
        tmp, lambda *_: stub(signature))
    assert limit == 2 and replays == 1, (limit, replays)
    assert len(rounds) == 2, [item['run'] for item in rounds]
    defects, roots, _ = reanalyze.summarise(rounds)
    assert len(defects) == 1, defects
    assert sum(entry['count'] for entry in defects.values()) == 2
    assert len(roots) == 1, roots
    assert next(iter(roots.values()))['first_run'] == 1


def test_reanalyze_skips_incomplete_rounds_for_roots(tmp):
    """An incomplete round is a finding record but proves no root."""
    make_campaign(tmp, [1])
    write_program(tmp, 'program-0000')
    write_round(tmp, 'program-0000', 'round-0000', 1, [[0, 588, 1, 42]])
    signature = dict(sources=[], models=[], e2fsck=['ref_count'])
    rounds, failed, skipped, _, _ = reanalyze.reanalyze(
        tmp, lambda *_: stub(signature, complete=False))
    assert not failed, failed
    defects, roots, _ = reanalyze.summarise(rounds)
    assert rounds[0]['finding'] is True
    assert len(defects) == 1
    assert not roots, 'an incomplete round must not be charged a root cause'


def test_reanalyze_groups_by_signature_key_not_provenance(tmp):
    """A defect is identified by what was seen, not by whether a plan ran."""
    make_campaign(tmp, [1, 2])
    write_program(tmp, 'program-0000')
    write_round(tmp, 'program-0000', 'round-0000', 1, [[0, 588, 1, 42]])
    write_round(tmp, 'program-0000', 'round-0001', 2, [])
    signature = dict(sources=['src'], models=['m'], e2fsck=['ref_count'],
                     injected=True)
    rounds, _, _, _, _ = reanalyze.reanalyze(tmp, lambda *_: stub(signature))
    # The analyser's ``injected`` differs per round only in the plan; the
    # signature itself must group to one defect either way.
    rounds[0]['signature']['injected'] = True
    rounds[1]['signature']['injected'] = False
    defects, roots, _ = reanalyze.summarise(rounds)
    assert len(defects) == 1, defects
    # Only the round with a plan can be charged against a site.
    assert len(roots) == 1 and next(iter(roots))[0] == 588, roots


def test_reanalyze_reports_failed_rounds(tmp):
    """A round that cannot be analysed must be counted, not skipped silently."""
    make_campaign(tmp, [1])
    write_program(tmp, 'program-0000')
    write_round(tmp, 'program-0000', 'round-0000', 1, [[0, 588, 1, 42]])

    def broken(*_):
        raise ValueError('trace is truncated')

    rounds, failed, skipped, _, _ = reanalyze.reanalyze(tmp, broken)
    assert not rounds
    assert len(failed) == 1 and 'trace is truncated' in failed[0][1], failed


def test_reanalyze_on_disk_campaign_matches_its_report(tmp=None):
    """When a campaign is present, the new parser must reproduce its counts.

    The 2026-12-02 campaign was analysed by a parser that already had the
    checker-model fix, so re-analysis has to agree exactly: 323 findings,
    29 defects, 83 roots, with 87 confirmation replays excluded.
    """
    run = HERE / 'results/fm-20261202-1117'
    if not (run / 'report.json').is_file():
        print('skip: no recorded campaign')
        return
    report = json.loads((run / 'report.json').read_text())
    rounds, failed, _, replays, _ = reanalyze.reanalyze(run)
    assert not failed, failed[:3]
    defects, roots, _ = reanalyze.summarise(rounds)
    findings = sum(1 for item in rounds if item['finding'])
    assert findings == len(report['findings']), (findings, len(report['findings']))
    assert len(defects) == len(report['defects']), (len(defects), len(report['defects']))
    assert len(roots) == len(report['root_causes']), (len(roots), len(report['root_causes']))
    assert replays > 0, 'the campaign ran with --confirm-findings'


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
