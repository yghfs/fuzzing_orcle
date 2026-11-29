#!/usr/bin/env python3
"""Two-lane error-coverage-guided fuzzing, one fresh ext4 image per execution.

Lanes, following EH-Fuzz's split but with the counter-trace checker as oracle:

  lane I (input):   empty fault plan -> new KCOV PC/edge features -> the program
                    enters the input corpus and becomes a Mutate/splice parent.
  lane E (error):   non-empty fault plan -> new covered error point or new error
                    return sequence -> (program, plan) enters the error pool and
                    its plan space is mutated further.

Attribution is structural, not statistical: lane I coverage is updated only by
empty-plan executions, so code reached only because a fault was injected can
never be credited to an input.

Every execution is one byte copy of one pristine base image, one mount, one EFI
session with one program, one trace window, one unmount and one e2fsck run.
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import hashlib
import json
import random
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
import analysis  # noqa: E402
import efi_feedback  # noqa: E402
import program as program_mod  # noqa: E402
import vm  # noqa: E402

# Fixed so mke2fs is bit-reproducible and every campaign mounts the same image.
DEFAULT_UUID = '0b7a1c9e-3f2d-4a55-9c1e-7d4b2a6f8c11'
DEFAULT_HASH_SEED = '5e3c8a41-9b26-4c7d-8f10-2a4d6e8f1b33'

KEYS = efi_feedback.KEYS


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_binding():
    """Refuse to run against site tables that do not describe this kernel."""
    build = ROOT / 'experiments/ext4-counter-trace-fault-injection/build/linux-error-site-trace'
    binding = json.loads((build / 'build-binding.json').read_text())
    pairs = {'sites': HERE / 'config/sites.json',
             'injection': HERE / 'config/injection.json',
             'kernel': build / 'arch/x86/boot/bzImage'}
    for name, path in pairs.items():
        if binding.get(name) != digest(path):
            raise SystemExit(f'kernel build binding changed for {name}: {path}')
    return binding


@dataclasses.dataclass
class Program:
    ident: str
    folder: Path
    meta: dict
    candidates: list = dataclasses.field(default_factory=list)
    queue: collections.deque = dataclasses.field(default_factory=collections.deque)
    seen: set = dataclasses.field(default_factory=set)
    variants: int = 0
    rounds: int = 0
    admitted: bool = False

    @property
    def remote(self):
        return f'{vm.GUEST_ROOT}/workloads/{self.ident}'


class Campaign:
    def __init__(self, args):
        self.args = args
        self.run = Path(args.run).resolve()
        self.run.mkdir(parents=True, exist_ok=True)
        self.rng = random.Random(args.seed)
        self.guest = None
        self.run_id = 0
        self.executions = 0
        self.lane = 'I'
        self.stagnant = 0
        self.programs = []
        self.pending = collections.deque()
        self.corpus = []
        self.pc_seen, self.edge_seen = set(), set()
        self.point_keys, self.return_seqs = set(), set()
        self.error_pool = []
        self.findings = []
        self.lane_stats = {name: dict(executions=0, novel=0, programs=0)
                           for name in ('I', 'E')}
        self.base_sha = None
        self.policies = json.loads((HERE / 'config/injection.json').read_text())['policies']
        shutil.copy2(HERE / 'config/sites.json', self.run / 'sites.json')
        (self.run / 'executions.jsonl').open('w').close()
        self.seed_corpus()

    def seed_corpus(self):
        """Start from the generator's preset programs, like syz-manager does.

        These are not emitted as executions and do not carry any coverage
        signal; they only give mutation a namespace-valid parent, and the
        generator embeds the same files as choice-table priors. The seed tree
        that guest-round.sh creates on every fresh image contains exactly the
        paths these programs use.
        """
        seeds = sorted((HERE / 'syzgen/seeds').glob('*.syz'))
        corpus_dir = self.run / 'corpus'
        corpus_dir.mkdir(exist_ok=True)
        entries = []
        for path in seeds:
            ident = f'seed-{path.stem}'
            shutil.copy2(path, corpus_dir / f'{ident}.syz')
            self.corpus.append(ident)
            entries.append(dict(program=ident, run=None, new_pcs=0, new_edges=0,
                                calls=len(path.read_text().strip().splitlines()),
                                method='seed'))
        (corpus_dir / 'index.json').write_text(json.dumps(entries, indent=1) + '\n')

    # -- guest -------------------------------------------------------------
    def boot(self):
        self.guest = vm.Guest(self.run / 'guest', port=self.args.port)
        self.guest.start()
        self.guest.setup()
        self.base_sha = self.guest.make_base_image(self.args.uuid, self.args.hash_seed)
        print(f'base image sha256={self.base_sha}', flush=True)

    def shutdown(self):
        if self.guest:
            self.guest.stop()

    # -- one execution = one fresh image ----------------------------------
    def execute(self, prog, plan, lane):
        self.run_id += 1
        run_id = self.run_id
        plan = sorted(plan)
        round_dir = prog.folder / f'round-{prog.rounds:04d}'
        prog.rounds += 1
        round_dir.mkdir()
        (round_dir / 'plan.json').write_text(json.dumps([list(p) for p in plan]))
        (round_dir / 'plan.txt').write_text(efi_feedback.plan_text(plan))
        (round_dir / 'round-context.json').write_text(json.dumps({
            'run': run_id, 'lane': lane, 'program': prog.ident,
            'base_sha256': self.base_sha,
            'workload_sha256': prog.meta['sha256']['workload'],
            'plan_size': len(plan), 'injected_plan': bool(plan)}, indent=1) + '\n')
        remote = f'{vm.GUEST_ROOT}/round-{run_id}'
        self.guest.ssh(f'mkdir -p {remote}', check=True)
        self.guest.copy_in(round_dir / 'plan.txt', remote + '/plan.txt')
        started = time.monotonic()
        result = self.guest.ssh(
            f'sh {vm.GUEST_ROOT}/round.sh {remote} {prog.remote} {vm.GUEST_ROOT}/base.ext4 '
            f'{run_id} {self.args.round_timeout} {self.args.uuid} {self.args.hash_seed}',
            timeout=self.args.round_timeout + 300)
        (round_dir / 'guest.txt').write_text(result.stdout + result.stderr)
        self.guest.copy_out(remote + '/.', round_dir)
        self.guest.ssh(f'rm -rf {remote}')
        feedback = analysis.analyze(round_dir, prog.meta, self.policies, plan, run_id)
        feedback['seconds'] = round(time.monotonic() - started, 2)
        feedback['guest_exit'] = result.returncode
        if result.returncode:
            feedback['issues'].append(f'guest_exit:{result.returncode}')
            feedback['complete'] = False
        return feedback

    # -- lanes -------------------------------------------------------------
    def lane_i_signal(self, feedback):
        """New input coverage. Only empty-plan executions may call this."""
        if not feedback['complete'] or feedback['coverage_error'] or feedback['saturated']:
            return 0, 0, False
        new_pcs = feedback['pcs'] - self.pc_seen
        new_edges = feedback['edges'] - self.edge_seen
        self.pc_seen |= feedback['pcs']
        self.edge_seen |= feedback['edges']
        return len(new_pcs), len(new_edges), bool(new_pcs or new_edges)

    def lane_e_signal(self, feedback):
        """New error coverage (site x calling context) and new error sequence."""
        if not feedback['complete']:
            return 0, 0, False
        new_points = feedback['keys'] - self.point_keys
        new_returns = feedback['returns'] - self.return_seqs
        self.point_keys |= feedback['keys']
        self.return_seqs |= feedback['returns']
        return len(new_points), len(new_returns), bool(new_points or new_returns)

    def plan_queue(self, candidates, seen, covered):
        """Single-point plans first, error points no program has covered yet first.

        ``covered`` must be the point set from *before this program's discovery
        run*: discovery registers its own points below, so using the live set
        would mark every candidate as covered and reduce the order to a sort by
        plan identity.
        """
        queue = collections.deque(efi_feedback.mutate((), candidates, seen))
        return collections.deque(sorted(
            queue, key=lambda plan: (all((item[1], item[3]) in covered
                                         for item in plan), plan)))

    def new_program(self):
        ident = f'program-{len(self.programs):04d}'
        folder = self.run / ident
        mutate = self.corpus and self.rng.random() < self.args.mutate_prob
        parent = None
        if mutate:
            source = self.rng.choice(self.corpus)
            parent = self.run / 'corpus' / f'{source}.syz'
        meta = program_mod.generate(
            folder, seed=self.args.seed + 1000 * len(self.programs),
            parent=parent, splice_dir=(self.run / 'corpus') if self.corpus else None,
            min_calls=self.args.min_calls, max_calls=self.args.max_calls,
            length_mode=self.args.length_mode)
        self.guest.copy_in(folder / 'workload', f'{vm.GUEST_ROOT}/workloads/{ident}')
        self.guest.ssh(f'chmod +x {vm.GUEST_ROOT}/workloads/{ident}', check=True)
        prog = Program(ident=ident, folder=folder, meta=meta)
        self.programs.append(prog)
        return prog

    def admit_program(self, prog, new_pcs, new_edges, run_id):
        self.corpus.append(prog.ident)
        prog.admitted = True
        corpus_dir = self.run / 'corpus'
        corpus_dir.mkdir(exist_ok=True)
        shutil.copy2(prog.folder / 'program.syz', corpus_dir / f'{prog.ident}.syz')
        index = self.run / 'corpus' / 'index.json'
        entries = json.loads(index.read_text()) if index.is_file() else []
        entries.append(dict(program=prog.ident, run=run_id, new_pcs=new_pcs,
                            new_edges=new_edges, calls=prog.meta['call_count'],
                            method=prog.meta['method']))
        index.write_text(json.dumps(entries, indent=1) + '\n')

    def record(self, prog, plan, lane, feedback, extra):
        entry = dict(run=self.run_id, lane=lane, program=prog.ident,
                     plan_size=len(plan), seconds=feedback['seconds'],
                     complete=feedback['complete'], issues=feedback['issues'][:8],
                     guest_exit=feedback['guest_exit'],
                     injected=int(feedback['report']['session'].get('injected', 0)),
                     dir_repairs=int(feedback['report'].get('adaptation', {}).get('dir_repairs', 0)),
                     fd_repairs=int(feedback['report'].get('adaptation', {}).get('fd_repairs', 0)),
                     e2fsck=feedback['e2fsck']['rc'],
                     umount=feedback['umount'],
                     round_finding=feedback['finding'],
                     checker_finding=feedback['checker_evidence'],
                     offline_finding=feedback['offline_evidence'],
                     attribution=feedback['attribution'])
        entry.update(extra)
        with (self.run / 'executions.jsonl').open('a') as stream:
            stream.write(json.dumps(entry) + '\n')
        if feedback['finding']:
            record = dict(run=self.run_id, lane=lane, program=prog.ident,
                          round=str(Path(prog.folder.name) / f'round-{prog.rounds - 1:04d}'),
                          attribution=feedback['attribution'],
                          checker_evidence=feedback['checker_evidence'],
                          offline_evidence=feedback['offline_evidence'],
                          e2fsck=feedback['e2fsck'], umount=feedback['umount'],
                          invariant=feedback['report']['invariant_violation_delta'],
                          kernel=feedback['report']['kernel_diagnostics'][:5],
                          before_mismatch=feedback['report']['before_snapshot_mismatches'],
                          after_mismatch=feedback['report']['after_snapshot_mismatches'])
            self.findings.append(record)
        self.lane_stats[lane]['executions'] += 1
        self.executions += 1

    def save_state(self):
        state = dict(
            schema=1, executions=self.executions, lane=self.lane,
            base_sha256=self.base_sha,
            coverage=dict(pcs=len(self.pc_seen), edges=len(self.edge_seen)),
            error_coverage=dict(points=len(self.point_keys), returns=len(self.return_seqs)),
            corpus=self.corpus, error_pool=self.error_pool,
            seed_corpus=[ident for ident in self.corpus if ident.startswith('seed-')],
            lanes=self.lane_stats, findings=self.findings,
            programs=[dict(id=p.ident, calls=p.meta['call_count'], method=p.meta['method'],
                           candidates=len(p.candidates), rounds=p.rounds,
                           variants=p.variants, admitted=p.admitted) for p in self.programs])
        (self.run / 'state.json').write_text(json.dumps(state, indent=1) + '\n')

    # -- main loop ---------------------------------------------------------
    def run_campaign(self):
        """EH-Fuzz's greedy alternation, one program at a time.

        Error mutation runs first on a program: its discovery execution fixes
        the reachable error points, then single-point plans are tried until
        ``switch_after`` consecutive variants add no error coverage. Input
        mutation then produces the next program from the lane I corpus, and
        its discovery execution restarts the cycle.
        """
        duration = self.args.duration_seconds
        budget = self.args.executions or (0 if duration else 40)
        if duration:
            switch_after = self.args.switch_after or 3
        else:
            switch_after = self.args.switch_after or max(3, budget // 10)
        started = time.monotonic()
        current = None
        error_stagnant = 0
        print(f'campaign duration={duration or "-"} budget={budget or "until-duration"} '
              f'switch_after={switch_after} mutate_prob={self.args.mutate_prob}', flush=True)
        while True:
            if duration:
                if time.monotonic() - started > duration:
                    break
            elif self.executions >= budget:
                break
            ready = (current is not None and current.queue and
                     current.variants < self.args.variants_per_program and
                     error_stagnant < switch_after)
            if not ready:
                self.lane = 'I'
                current = self.new_program()
                feedback = self.execute(current, (), 'I')
                new_pcs, new_edges, novel = self.lane_i_signal(feedback)
                self.lane_stats['I']['programs'] += 1
                if novel:
                    self.admit_program(current, new_pcs, new_edges, self.run_id)
                current.candidates = feedback['report']['candidates']
                current.queue = self.plan_queue(current.candidates, current.seen,
                                                frozenset(self.point_keys))
                # Discovery is an execution too, so the error points it reached
                # are already covered; only corpus admission stays exclusive to
                # empty-plan runs. Without this the first injected variant would
                # be credited with every site discovery had already reached.
                if feedback['complete']:
                    self.point_keys |= feedback['keys']
                    self.return_seqs |= feedback['returns']
                self.pending.append(current)
                self.record(current, (), 'I', feedback,
                            dict(new_pcs=new_pcs, new_edges=new_edges, novel=novel,
                                 calls=current.meta['call_count'],
                                 method=current.meta['method'],
                                 candidates=len(current.candidates)))
                self.lane_stats['I']['novel'] += int(novel)
                error_stagnant = 0
                print(f'[I] run={self.run_id} {current.ident} '
                      f'calls={current.meta["call_count"]} {current.meta["method"]} '
                      f'new_pcs={new_pcs} new_edges={new_edges} '
                      f'candidates={len(current.candidates)} '
                      f'-> {"admitted" if novel else "dropped"}', flush=True)
            else:
                self.lane = 'E'
                plan = current.queue.popleft()
                current.variants += 1
                feedback = self.execute(current, plan, 'E')
                new_points, new_returns, novel = self.lane_e_signal(feedback)
                if novel:
                    current.queue.extend(efi_feedback.mutate(plan, current.candidates,
                                                             current.seen))
                    self.error_pool.append(dict(run=self.run_id, program=current.ident,
                                                plan=[list(p) for p in plan],
                                                new_points=new_points,
                                                new_returns=new_returns))
                self.record(current, plan, 'E', feedback,
                            dict(new_points=new_points, new_returns=new_returns, novel=novel,
                                 candidates=len(current.candidates)))
                self.lane_stats['E']['novel'] += int(novel)
                error_stagnant = 0 if novel else error_stagnant + 1
                print(f'[E] run={self.run_id} {current.ident} plan={len(plan)} '
                      f'injected={feedback["report"]["session"].get("injected", 0)} '
                      f'new_points={new_points} new_returns={new_returns} '
                      f'-> {"admitted" if novel else "dropped"}', flush=True)
                if error_stagnant >= switch_after:
                    print(f'[sched] {switch_after} error variants without new coverage '
                          f'-> input mutation', flush=True)
            self.stagnant = error_stagnant
            self.save_state()

        self.save_state()
        report = dict(schema=1, elapsed_seconds=round(time.monotonic() - started, 1),
                      executions=self.executions, base_image_sha256=self.base_sha,
                      lanes=self.lane_stats, corpus=self.corpus,
                      seed_corpus=[ident for ident in self.corpus
                                   if ident.startswith('seed-')],
                      error_pool_size=len(self.error_pool),
                      coverage=dict(pcs=len(self.pc_seen), edges=len(self.edge_seen)),
                      error_coverage=dict(points=len(self.point_keys),
                                          returns=len(self.return_seqs)),
                      findings=self.findings,
                      programs=[dict(id=p.ident, calls=p.meta['call_count'],
                                     method=p.meta['method'], admitted=p.admitted,
                                     candidates=len(p.candidates), rounds=p.rounds,
                                     variants=p.variants) for p in self.programs])
        (self.run / 'report.json').write_text(json.dumps(report, indent=1) + '\n')
        print(json.dumps({k: report[k] for k in
                          ('executions', 'lanes', 'coverage', 'error_coverage',
                           'error_pool_size')}, indent=1), flush=True)
        print(f'findings={len(self.findings)} corpus={len(self.corpus)}', flush=True)
        return report


def generate_only(args):
    """Host-side pipeline check: generate, instrument and compile N programs."""
    run = Path(args.run).resolve()
    run.mkdir(parents=True, exist_ok=True)
    lengths = collections.Counter()
    for index in range(args.generate_only):
        meta = program_mod.generate(run / f'program-{index:04d}', seed=args.seed + 1000 * index,
                                   min_calls=args.min_calls, max_calls=args.max_calls,
                                   length_mode=args.length_mode)
        lengths[meta['call_count']] += 1
        print(f'program-{index:04d} calls={meta["call_count"]} method={meta["method"]} '
              f'[{", ".join(c["name"] for c in meta["calls"])}]', flush=True)
    print(f'lengths={dict(sorted(lengths.items()))}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('run', help='campaign output directory')
    parser.add_argument('--executions', type=int, default=0,
                        help='total executions (a program discovery run counts as one); '
                             '0 = unlimited when --duration-seconds is set, else 40')
    parser.add_argument('--duration-seconds', type=int, default=0)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--min-calls', type=int, default=3)
    parser.add_argument('--max-calls', type=int, default=24)
    parser.add_argument('--length-mode', default='uniform', choices=('uniform', 'geometric', 'fixed'))
    parser.add_argument('--mutate-prob', type=float, default=0.8,
                        help='probability that a new lane I program mutates a corpus parent')
    parser.add_argument('--variants-per-program', type=int, default=6)
    parser.add_argument('--switch-after', type=int, default=0,
                        help='consecutive non-novel executions before switching lanes (0 = 10%% of budget)')
    parser.add_argument('--round-timeout', type=int, default=15, help='seconds per workload run')
    parser.add_argument('--port', type=int, default=11899)
    parser.add_argument('--uuid', default=DEFAULT_UUID)
    parser.add_argument('--hash-seed', default=DEFAULT_HASH_SEED)
    parser.add_argument('--generate-only', type=int, default=0,
                        help='skip the VM: only generate, instrument and compile N programs')
    args = parser.parse_args()

    verify_binding()
    if args.generate_only:
        generate_only(args)
        return 0
    campaign = Campaign(args)
    try:
        campaign.boot()
        campaign.run_campaign()
    finally:
        campaign.save_state()
        campaign.shutdown()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
