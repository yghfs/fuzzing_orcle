#!/usr/bin/env python3
"""Re-run round analysis over a finished campaign and print corrected counts.

``report.json`` is written with the parser that existed when the campaign ran.
When the parser changes -- a new e2fsck class, a checker model that was missing
from the signature mapping -- the recorded report keeps the old attribution and
can no longer be compared with a newer run. This script replays
``analysis.analyze`` over the round directories on disk (no VM, no re-execution)
and prints the defect/root counts the campaign would report today.

    python3 -I scripts/reanalyze.py results/fm-20261202-1117
    python3 -I scripts/reanalyze.py results/fm-20261202-1117 --e2fsck-classes
    python3 -I scripts/reanalyze.py results/fm-20261202-1117 --json

It reads only artifacts the campaign already wrote: ``program.json`` for the
call list, ``plan.json`` and ``round-context.json`` for the plan and run id,
``sites.json`` next to the campaign, and the round's own trace/dmesg/e2fsck.
Rounds that fail analysis are counted and listed, not skipped silently.

``--confirm-findings`` writes its replay rounds into the same
``program-*/round-*`` namespace, so the analysis is bounded by the largest run
id in ``executions.jsonl`` -- the same boundary ``replay_dedup.py`` uses.
Without it the confirmation replays would be counted as campaign findings
(410 instead of 323 on the 2026-12-02 run).

The retirement ledger and plan queues are *not* replayed: those depend on the
order of the campaign's own scheduling decisions, which this script does not
change. Use ``scripts/replay_dedup.py`` for the retirement rule.
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
import analysis  # noqa: E402


def signature_key(signature):
    signature = signature or {}
    return (tuple(sorted(signature.get('sources') or ())),
            tuple(sorted(signature.get('models') or ())),
            tuple(sorted(signature.get('e2fsck') or ())))


def load_round(round_dir):
    plan_path = round_dir / 'plan.json'
    context_path = round_dir / 'round-context.json'
    if not plan_path.is_file() or not context_path.is_file():
        return None
    plan = tuple(tuple(int(v) for v in item)
                 for item in json.loads(plan_path.read_text()))
    context = json.loads(context_path.read_text())
    return plan, context


def campaign_limit(run):
    """Largest run id that belongs to the campaign, or 0 if unknown.

    ``--confirm-findings`` appends replay rounds with higher run ids into the
    same tree. Everything above this bound is confirmation evidence, not a
    campaign execution.
    """
    executions = Path(run) / 'executions.jsonl'
    if not executions.is_file():
        return 0
    limit = 0
    for line in executions.read_text().splitlines():
        if line.strip():
            limit = max(limit, int(json.loads(line)['run']))
    return limit


def reanalyze(run, analyzer=None):
    """Re-analyze every campaign round under ``run``.

    ``analyzer`` defaults to ``analysis.analyze``; tests inject a stub so the
    bounding and bookkeeping below can be checked without a full round
    artifact tree. The signature of the injected callable is the same.
    """
    analyzer = analyzer or analysis.analyze
    run = Path(run).resolve()
    sites_path = run / 'sites.json'
    if not sites_path.is_file():
        raise SystemExit(f'missing {sites_path}; the campaign directory is incomplete')
    policies = json.loads((HERE / 'config/injection.json').read_text())['policies']
    limit = campaign_limit(run)
    rounds, failed, skipped, replays = [], [], 0, 0
    for program_dir in sorted(run.glob('program-*')):
        meta_path = program_dir / 'program.json'
        if not meta_path.is_file():
            continue
        meta = json.loads(meta_path.read_text())
        for round_dir in sorted(program_dir.glob('round-*')):
            loaded = load_round(round_dir)
            if loaded is None:
                skipped += 1
                continue
            plan, context = loaded
            run_id = context.get('run')
            if limit and run_id and run_id > limit:
                replays += 1
                continue
            try:
                feedback = analyzer(round_dir, meta, policies, plan, run_id)
            except (KeyError, ValueError, OSError) as error:
                failed.append((str(round_dir), repr(error)))
                continue
            # Only *injected* plan points are roots, matching note_roots(); a
            # round whose plan missed every exit proves nothing about a site.
            pairs = sorted({(int(point[1]), int(point[3])) for point in plan})
            rounds.append(dict(program=program_dir.name, round=round_dir.name,
                               run=run_id, plan=plan, pairs=pairs,
                               signature=feedback['signature'],
                               complete=feedback['complete'],
                               finding=feedback['finding'],
                               issues=feedback['issues'],
                               e2fsck=feedback['e2fsck']))
    return rounds, failed, skipped, replays, limit


def summarise(rounds):
    defects = collections.OrderedDict()
    roots = collections.OrderedDict()
    classes = collections.Counter()
    for item in rounds:
        for name in item['e2fsck']['classes']:
            classes[name] += 1
        if not item['finding']:
            continue
        key = signature_key(item['signature'])
        entry = defects.setdefault(key, dict(count=0, programs=set()))
        entry['count'] += 1
        entry['programs'].add(item['program'])
        # note_roots() charges the ledger only for a complete round; an
        # incomplete round is still a finding record but proves no root.
        if not item['complete']:
            continue
        for site, _ in item['pairs']:
            root = (site, key)
            entry = roots.setdefault(root, dict(count=0, first_run=None,
                                                programs=set()))
            entry['count'] += 1
            entry['programs'].add(item['program'])
            run = item['run'] or 0
            if entry['first_run'] is None or run < entry['first_run']:
                entry['first_run'] = run
    return defects, roots, classes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('run', help='finished campaign directory')
    parser.add_argument('--json', action='store_true', help='emit JSON')
    parser.add_argument('--e2fsck-classes', action='store_true',
                        help='print how many rounds each e2fsck class appears in')
    args = parser.parse_args(argv)

    rounds, failed, skipped, replays, limit = reanalyze(args.run)
    defects, roots, classes = summarise(rounds)
    findings = sum(1 for item in rounds if item['finding'])
    if args.json:
        print(json.dumps(dict(
            rounds=len(rounds), failed=len(failed), skipped=skipped,
            replays_excluded=replays, campaign_limit=limit, findings=findings,
            defects=[dict(key=[list(part) for part in key],
                          count=entry['count'],
                          programs=len(entry['programs']))
                     for key, entry in defects.items()],
            roots=[dict(site_id=site, key=[list(part) for part in key],
                        count=entry['count'], first_run=entry['first_run'])
                   for (site, key), entry in roots.items()],
            e2fsck_classes=dict(classes.most_common())), indent=1))
        return 0

    print(args.run)
    print(f'rounds={len(rounds)} skipped={skipped} failed={len(failed)} '
          f'replays_excluded={replays} findings={findings} '
          f'defects={len(defects)} roots={len(roots)}')
    if failed:
        print('\nfailed rounds (first 5):')
        for path, error in failed[:5]:
            print(f'  {path}: {error}')
    print(f'\n{"findings":>9} {"programs":>8}  signature (sources | models | e2fsck)')
    for key, entry in sorted(defects.items(), key=lambda item: -item[1]['count']):
        text = ' | '.join(';'.join(part) or '-' for part in key)
        print(f'{entry["count"]:>9} {len(entry["programs"]):>8}  {text}')
    if args.e2fsck_classes:
        print('\ne2fsck classes by round:')
        for name, count in classes.most_common():
            print(f'  {name:<20} {count:>5}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
