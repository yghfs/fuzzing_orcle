#!/usr/bin/env python3
"""Offline replay of a finished campaign under a root-cause deduplication rule.

The campaign scheduler retires an error point after ``--pair-stale-after``
consecutive injections of it that prove no new ``(site, signature)`` root
cause. That rule cannot be validated by reading a report: the report only says
what happened, not what the rule would have skipped. This script re-walks the
recorded executions in run order, applies the rule, and prints what it would
have cost and what it would have saved.

It reads only ``program-*/round-*/feedback.json``, which carry the plan, the
defect signature and the run id, so it works on campaigns recorded before the
ledger existed -- 2026-11-30 among them.

    scripts/replay_dedup.py results/fm-ioctl-20261130-1230
    scripts/replay_dedup.py results/fm-ioctl-20261130-1230 --sweep 2,4,8,16

Two rules are simulated, and they differ in one line:

``pair``    a point's streak resets only when *that point* proves a new root.
            A point that needs 100 injections to expose its fourth defect is
            retired after 8 quiet ones.
``global``  any new root anywhere resets every point's streak. A busy
            neighbourhood buys every point more chances, which is why it keeps
            16 of 16 signatures here -- but it also keeps 1,168 of 1,566
            injections, so it does not solve the density problem.

The default is ``pair``, because the point of the change is to stop paying for
replays, not to give well-connected points a longer leash.
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]


def signature_key(signature):
    signature = signature or {}
    return (tuple(sorted(signature.get('sources') or ())),
            tuple(sorted(signature.get('models') or ())),
            tuple(sorted(signature.get('e2fsck') or ())))


def pairs_of(plan):
    return {(int(p['site_id']), int(p['context'])) for p in plan or ()
            if p.get('status') == 'injected'}


def load_events(run):
    """Every injected plan point, in run order, with the signature it produced.

    ``executions.jsonl`` bounds the campaign: the confirmation replays that
    ``--confirm-findings`` writes afterwards live in the same tree but are not
    campaign executions, and counting them inflated the 2026-11-30 injection
    total by 51 in an earlier analysis of this same data.
    """
    run = Path(run)
    limit = 0
    executions = run / 'executions.jsonl'
    if executions.is_file():
        for line in executions.read_text().splitlines():
            if line.strip():
                limit = max(limit, json.loads(line)['run'])
    events = []
    for path in sorted(run.glob('program-*/round-*/feedback.json')):
        feedback = json.loads(path.read_text())
        if limit and feedback['run'] > limit:
            continue
        if not feedback.get('complete'):
            continue
        signature = feedback.get('defect_signature') if feedback.get('round_finding') else None
        key = signature_key(signature) if signature else None
        for pair in pairs_of(feedback.get('plans')):
            events.append(dict(run=feedback['run'], pair=pair, signature=key,
                               program=feedback['run'] and path.parts[-3],
                               path=str(path)))
    events.sort(key=lambda event: (event['run'], event['pair']))
    return events, limit


def simulate(events, stale_after, mode='yieldless'):
    """Apply a retirement rule to a recorded stream of injections.

    ``mode`` decides which points are eligible for retirement:

    ``pair``       any point after ``stale_after`` consecutive injections that
                   prove no new root. Aggressive, and wrong: it loses roots a
                   quiet point was still going to produce.
    ``global``     same limit, but any new root anywhere resets every streak.
                   Keeps nearly all roots but also nearly all injections, so it
                   does not address the density problem.
    ``yieldless``  only points that have produced *no* root cause in this whole
                   campaign, after ``stale_after`` injections. This is the rule
                   the scheduler implements, because it is the only one that can
                   be argued about without measuring: a point that has answered
                   once keeps its budget forever.

    ``roots_lost`` counts distinct ``(site, signature)`` roots present in the
    unretired run and absent from the retired one. It is *not* a count of
    dropped events: the same root usually has many proofs, and losing a proof
    is not losing the root.
    """
    if stale_after <= 0:
        stale_after = float('inf')
    baseline = _walk(events, float('inf'), mode)
    row = _walk(events, stale_after, mode)
    row['roots_lost'] = [dict(site_ids=[root[0]],
                              signature=' | '.join(';'.join(p) or '-' for p in root[1]))
                         for root in sorted(baseline['roots'] - row['roots'])]
    row.pop('roots')
    return row


def _walk(events, limit, mode):
    seen_roots, seen_signatures = set(), set()
    stale = collections.Counter()
    lifetime_roots = collections.Counter()
    injected = findings = retired = 0
    for event in events:
        pair, key = event['pair'], event['signature']
        if stale[pair] >= limit:
            if mode == 'yieldless' and lifetime_roots[pair]:
                stale[pair] = 0          # produced a root before: not eligible
            else:
                retired += 1
                continue
        injected += 1
        if key is None:
            stale[pair] += 1
            continue
        findings += 1
        root = (pair[0], key)
        if root in seen_roots:
            stale[pair] += 1
            continue
        seen_roots.add(root)
        seen_signatures.add(key)
        lifetime_roots[pair] += 1
        if mode == 'global':
            stale = collections.Counter()
        else:
            stale[pair] = 0
    return dict(signatures=len(seen_signatures), roots=seen_roots,
                injected=injected, findings=findings, retired=retired)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('run', help='campaign directory holding program-*/round-*/')
    parser.add_argument('--stale-after', type=int, default=12,
                        help='injections before a point that has never answered is retired')
    parser.add_argument('--sweep', default='',
                        help='comma-separated limits to compare in one pass, e.g. 4,8,12,16')
    parser.add_argument('--mode', default='yieldless',
                        choices=('pair', 'global', 'yieldless'),
                        help='yieldless (default) matches the scheduler; pair and global are '
                             'kept so the rejected alternatives stay reproducible')
    parser.add_argument('--json', action='store_true', help='emit the summary as JSON')
    args = parser.parse_args(argv)

    events, limit = load_events(args.run)
    if not events:
        raise SystemExit(f'no completed injected rounds under {args.run}')
    baseline = simulate(events, 0)
    # ``simulate`` drops the root set (it is not JSON-serialisable and only the
    # lost-root diff needs it), so re-walk for the baseline count.
    baseline_roots = len(_walk(events, float('inf'), args.mode)['roots'])
    limits = ([int(v) for v in args.sweep.split(',') if v] if args.sweep
              else [args.stale_after])
    rows = [(n, simulate(events, n, args.mode)) for n in limits]
    summary = dict(campaign=str(args.run), campaign_runs=limit, events=len(events),
                   baseline=dict(signatures=baseline['signatures'],
                                 roots=baseline_roots,
                                 injected=baseline['injected'],
                                 findings=baseline['findings']),
                   mode=args.mode,
                   rows=[dict(stale_after=n, injected=r['injected'],
                              findings=r['findings'], signatures=r['signatures'],
                              retired=r['retired'], roots_lost=r['roots_lost'])
                         for n, r in rows])
    if args.json:
        print(json.dumps(summary, indent=1))
        return 0

    print(f'{args.run}  campaign_runs={limit}  injected_points={len(events)}  mode={args.mode}')
    print(f'baseline (no retirement): injections {baseline["injected"]}, '
          f'findings {baseline["findings"]}, signatures {baseline["signatures"]}, '
          f'roots {baseline_roots}')
    print()
    print(f'{"stale_after":>11} {"injections":>10} {"kept":>6} {"findings":>9} '
          f'{"sigs":>5} {"roots_lost":>10}')
    for n, row in rows:
        print(f'{n:>11} {row["injected"]:>10} '
              f'{100.0 * row["injected"] / max(1, baseline["injected"]):>5.0f}% '
              f'{row["findings"]:>9} {row["signatures"]:>5} {len(row["roots_lost"]):>10}')
    for n, row in rows:
        if not row['roots_lost']:
            continue
        print(f'\nroots stale_after={n} would lose:')
        for root in row['roots_lost']:
            print(f'  sites={",".join(map(str, root["site_ids"])):<20} {root["signature"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
