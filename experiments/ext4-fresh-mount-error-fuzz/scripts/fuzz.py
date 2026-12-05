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


def merge_features(base, override):
    """Merge an mke2fs feature override into the campaign feature set.

    A seed may need ``ea_inode`` while the campaign mounts with
    ``usrquota,grpquota`` (which adds ``quota`` at format time). Replacing the
    campaign features with the seed's would format an image that cannot be
    mounted with the campaign's options; concatenating would leave two
    contradictory ``orphan_file`` tokens. The last token wins per feature, and
    the campaign's features come first because they describe the mount contract
    every round shares.
    """
    if not override:
        return base
    tokens = {}

    def absorb(text):
        for token in (text or '').split(','):
            token = token.strip()
            if token:
                # True means the feature is enabled; a leading ^ disables it.
                tokens[token.lstrip('^')] = not token.startswith('^')

    absorb(base)
    absorb(override)
    return ','.join(('' if enabled else '^') + name
                    for name, enabled in tokens.items())

KEYS = efi_feedback.KEYS


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def signature_key(signature):
    """A defect identity, hashable.

    ``analysis.analyze`` writes the signature as a dict of three lists. As a
    dict it cannot go in a set, and as a JSON string it is order-sensitive. The
    2026-11-30 run spent 470 of its 485 findings re-proving one of fifteen
    signatures, so this key is what the campaign deduplicates on -- see
    ``Campaign.plan_exhausted``.
    """
    signature = signature or {}
    return (tuple(sorted(signature.get('sources') or ())),
            tuple(sorted(signature.get('models') or ())),
            tuple(sorted(signature.get('e2fsck') or ())))


def signature_text(key):
    return ' | '.join(';'.join(part) or '-' for part in key)


def pair_key(point):
    """The error point a plan faults, minus the call index.

    ``call`` is the position of the exit inside one workload, so the same exit
    reached by two different programs has two different ``call`` values but one
    ``(site_id, context)``. Deduplicating on ``call`` would treat every replay
    as new; deduplicating on ``(site_id, context)`` is what makes the 1,566
    injections of the 2026-11-30 run collapse to 79 distinct points.
    """
    return (int(point[1]), int(point[3]))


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
    # Consecutive variants of *this* program that added no error coverage. It
    # is per program on purpose: a campaign-wide counter made the third variant
    # of every program the last one, so a program with twenty reachable error
    # points only ever tested three of them.
    stagnant: int = 0
    # Error points this program itself reached at discovery. Programs whose
    # discovery run reached no eligible site cannot yield a plan, so they are
    # not worth promoting to the mutation corpus.
    points_reached: int = 0
    # Distinct single-point plans this program's discovery run produced, i.e.
    # the number of error points it can aim a fault at one at a time. Used as a
    # floor on the variant budget so no reachable point is left untried.
    cover_target: int = 0
    # Variants of this program that produced no *new root cause*. Distinct from
    # ``stagnant``, which counts no-new-error-coverage: the two differ exactly
    # where the campaign wasted its budget -- in the 2026-11-30 run 96% of
    # finding-producing injections landed on an already-proven (site, signature).
    stagnant_roots: int = 0
    # Points this program's queue used to hold but which the campaign has since
    # proven fruitless. Kept for the log, not for scheduling.
    dropped_exhausted: int = 0
    # Set for the verbatim seed sweep: the seed stem, and the base image that
    # seed must run on. A resize seed wrote its literal block numbers against
    # one filesystem geometry (group-add needs a full last group and device
    # slack; group-extend needs room in the last group), so the image is part
    # of the program, not a campaign-wide constant.
    seed_source: str | None = None
    base_image: dict | None = None
    # Rounds of 4 MiB prefill before the workload. A seed may require this to
    # build an ENOSPC precondition (acl-mode: 32 MiB image, 100 rounds); a
    # generated program inherits the campaign-wide --prefill value.
    prefill: int = 0
    plan_origins: dict = dataclasses.field(default_factory=dict)
    audit_queue: collections.deque = dataclasses.field(default_factory=collections.deque)
    audit_candidates: dict = dataclasses.field(default_factory=dict)
    audit_prepared: bool = False
    audit_used: int = 0

    def budget(self, args):
        """Total variants this program may run: the sweep plus the combo budget."""
        floor = self.cover_target if args.cover_all_points else 0
        return floor + args.variants_per_program

    def ready(self, args, switch_after, root_switch_after=0):
        """Should this program get another error variant?

        Every reachable error point gets one injection before the cap and the
        stagnation rule apply. A program that reached 15 exits and stopped
        after 6 had tested 40% of what it can reach, and the six it did test
        were the six the queue happened to start with -- which is how a
        campaign ends up walking the same three exits in every program.

        The sweep is a floor, not the whole budget: ``--variants-per-program``
        further variants follow it for the combination plans those sweeps
        queue. Without that slack the single-point sweep would consume the
        entire cap and pair plans -- the only way to fail two exits of one
        update -- would never run.

        Before ``cover_target`` is met, "no new error coverage" is the expected
        result of aiming at an exit discovery already reached, so stagnation
        must not end the program early. After that floor, the usual rules hold.
        """
        return self.stop_reason(args, switch_after, root_switch_after) is None

    def stop_reason(self, args, switch_after, root_switch_after=0):
        """Why this program gets no further variant, or None if it should run.

        Naming the reason matters for the two cases that look alike in the log:
        a program that hit its budget with a healthy stagnation count is
        unfinished work, while one that tripped ``--switch-after`` has stopped
        growing. The 2026-11-30 run printed ``after 22 variants (point floor 16,
        stagnant=7/10)`` for both, which read as the stagnation rule firing
        when the budget had in fact run out.
        """
        if not self.queue:
            return 'queue_empty'
        if self.variants >= self.budget(args):
            return 'budget'
        if self.variants < (self.cover_target if args.cover_all_points else 0):
            return None
        if root_switch_after and self.stagnant_roots >= root_switch_after:
            return 'no-new-root'
        if self.stagnant >= switch_after:
            return 'stagnant'
        return None

    def untried(self, modelled_sites):
        """Split the queue by whether a plan touches an exit with a checker model.

        This is bookkeeping, not a filter: both classes are tried in queue
        order. The split exists because the two mean different things when a
        campaign ends with plans left over -- a modelled plan is budget that
        would certainly have been watched, an unmodelled one is budget spent
        outside the checker's reach. An unmodelled exit is not a bad plan; it
        is an exit whose defect would have to be caught by e2fsck alone.
        """
        modelled = sum(1 for plan in self.queue
                       if any(item[1] in modelled_sites for item in plan))
        return modelled, len(self.queue) - modelled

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
        self.programs = []
        self.seed_sweep = []
        self.corpus = []
        self.pc_seen, self.edge_seen = set(), set()
        self.point_keys, self.return_seqs = set(), set()
        self.error_pool = []
        self.findings = []
        self.source_stats = {}
        self.started = time.monotonic()
        self.elapsed = None
        self.recorded_signatures = set()
        # -- root-cause ledger ------------------------------------------------
        # Three counters that the raw findings list cannot give you. The
        # 2026-11-30 run reported 485 findings at 162/hour, but they were 15
        # signatures and 40 (site, signature) roots: 97% of the traffic was
        # the same mechanism re-proven. These sets are what makes "did this
        # execution learn anything" answerable, and what the scheduling below
        # deduplicates on.
        self.root_seen = set()          # (site_id, signature_key)
        self.root_evidence = collections.defaultdict(list)  # root -> prove records
        self.signature_seen = set()     # signature_key
        # Per (site_id, context): how many consecutive injections of it have
        # produced no root cause the campaign had not already proven. A pair
        # that cannot answer anything new is taken out of every queue.
        self.pair_stale = collections.Counter()
        self.pair_injections = collections.Counter()
        self.pair_roots = collections.Counter()
        self.exhausted_pairs = set()
        self.dropped_plans = 0
        self.dropped_plans_that_used_to_find = 0
        # Campaign-level funnel: the union of each round's stage sets. Kept as
        # sets, not counters, because "we reached 1,017 points" only means
        # something if the same point reached twice counts once.
        self.funnel_stages = {name: set() for name in
                              ('reached', 'supported', 'gate_open',
                               'candidate', 'injected')}
        self.guard_classes = collections.Counter()
        # findings counts here are per lane, not the campaign findings list: a
        # finding can come from an execution that added no error coverage, and
        # the ratio of the two is what tells you whether the lane is still
        # earning its budget. In the 2026-11-30 run 48 of 160 error variants
        # reported a finding while 139 of 160 added no coverage.
        self.lane_stats = {name: dict(executions=0, novel=0, programs=0, findings=0,
                                      redundant_findings=0, new_roots=0,
                                      no_new_cov=0, no_new_cov_findings=0)
                           for name in ('I', 'E')}
        self.base_sha = None
        self.policies = json.loads((HERE / 'config/injection.json').read_text())['policies']
        # Per-seed image geometry, and the base images actually built for this
        # campaign. The default image stays at ``base.ext4``; a seed that
        # declares its own geometry gets ``base-<size>-<blocks>.ext4``.
        self.seed_geometry = self.load_seed_geometry()
        self.base_images = {}
        # Seed programs discovered during the sweep but not yet given their
        # error variants. They are parked here, not discarded; see the loop.
        self.pending_programs = collections.deque()
        self.seeds = sorted((HERE / 'syzgen/seeds').glob('*.syz'))
        shutil.copy2(HERE / 'config/sites.json', self.run / 'sites.json')
        (self.run / 'executions.jsonl').open('w').close()
        self.seed_corpus()

    @staticmethod
    def geometry_key(size_mb, fs_blocks, features):
        """Stable identity for one base-image geometry and feature set."""
        return f'{int(size_mb)}:{int(fs_blocks or 0)}:{features}'

    def default_geometry_key(self):
        return self.geometry_key(self.args.image_size, self.args.fs_blocks,
                                 self.base_features())

    def load_seed_geometry(self):
        """Read per-seed image requirements from syzgen/seeds/geometry.json.

        A seed that declares a geometry is a seed whose literals were written
        against that exact filesystem: group-add's block bitmap is 0x8011 in
        group 1, which only exists when the formatted filesystem ends on a
        group boundary and the device has a spare group; group-extend's ioctl
        argument grows into device blocks the filesystem does not own. Running
        either on the campaign default (64 MiB, whole device) cannot reach its
        site, which is why sites 593 and 597 stayed at zero candidates even
        after the seeds were added.
        """
        path = HERE / 'syzgen/seeds/geometry.json'
        if not path.is_file():
            return {}
        data = json.loads(path.read_text())
        specs = data.get('seeds') or {}
        known = {seed.stem for seed in (HERE / 'syzgen/seeds').glob('*.syz')}
        unknown = sorted(set(specs) - known)
        if unknown:
            raise SystemExit(f'{path} names unknown seeds: {", ".join(unknown)}')
        geometry = {}
        for stem, spec in specs.items():
            size = int(spec.get('image_size') or self.args.image_size)
            blocks = int(spec.get('fs_blocks') or 0)
            prefill = int(spec.get('prefill') or 0)
            features = spec.get('features')
            if features is not None:
                features = str(features).strip()
            if size <= 0 or blocks < 0 or prefill < 0:
                raise SystemExit(f'invalid geometry for seed {stem}: {spec}')
            geometry[stem] = dict(image_size=size, fs_blocks=blocks,
                                  prefill=prefill, features=features,
                                  sites=list(spec.get('sites') or ()),
                                  reason=str(spec.get('reason') or ''))
        return geometry

    def seed_corpus(self):
        """Start from the generator's preset programs, like syz-manager does.

        These are not emitted as executions and do not carry any coverage
        signal; they only give mutation a namespace-valid parent, and the
        generator embeds the same files as choice-table priors. The seed tree
        that guest-round.sh creates on every fresh image contains exactly the
        paths these programs use.

        ``--sweep-seeds`` additionally queues each seed for one *verbatim*
        execution (``-exact``, no mutation) before any generated program runs.
        Without it a seed only ever acts as a mutation parent: the generator
        rewrites its calls, so a seed written for one specific site may never
        be executed as written, and the site it was written for never becomes
        a candidate. That is what happened on 2026-12-01 -- sites 593-597 were
        reachable (probe-site.py proved it) yet stayed at zero candidates for a
        whole 40-execution campaign.
        """
        seeds = self.seeds
        corpus_dir = self.run / 'corpus'
        corpus_dir.mkdir(exist_ok=True)
        entries = []
        for path in seeds:
            ident = f'seed-{path.stem}'
            shutil.copy2(path, corpus_dir / f'{ident}.syz')
            self.corpus.append(ident)
            entry = dict(program=ident, run=None, new_pcs=0, new_edges=0,
                         calls=len(path.read_text().strip().splitlines()),
                         method='seed')
            geometry = self.seed_geometry.get(path.stem)
            if geometry:
                entry.update(image_size=geometry['image_size'],
                             fs_blocks=geometry['fs_blocks'],
                             geometry_sites=geometry['sites'])
            entries.append(entry)
        (corpus_dir / 'index.json').write_text(json.dumps(entries, indent=1) + '\n')
        if self.args.sweep_seeds:
            self.seed_sweep = [path for path in seeds]

    # -- guest -------------------------------------------------------------
    def base_features(self):
        """mke2fs -O value for this campaign, from --features or --mount-options.

        Quota is a format feature and a mount option at once, so asking for
        usrquota on the command line without also formatting quota inodes would
        mount a filesystem whose quota paths cannot work. Deriving the feature
        from the option keeps the two from drifting apart.
        """
        if self.args.features:
            if self.args.features not in vm.FEATURE_SETS:
                raise SystemExit(f'unknown --features {self.args.features!r}; '
                                 f'choose from {", ".join(sorted(vm.FEATURE_SETS))}')
            return vm.FEATURE_SETS[self.args.features]
        features = vm.BASE_FEATURES
        if 'usrquota' in self.args.mount_options or 'grpquota' in self.args.mount_options:
            features += ',quota'
        return features

    def boot(self):
        self.guest = vm.Guest(self.run / 'guest', port=self.args.port)
        self.guest.start()
        self.guest.setup()
        features = self.base_features()
        # One base image per geometry. The campaign default is always built;
        # seeds that declare a geometry in geometry.json add theirs. Each image
        # is formatted twice by make_base_image and must match byte for byte,
        # so "every variant starts from the same image" remains a checked
        # premise per geometry, not a campaign-wide assumption.
        default_size = self.args.image_size
        default_blocks = self.args.fs_blocks or 0
        geometries = {}

        def add(size, blocks, image_features, name, source):
            key = self.geometry_key(size, blocks, image_features)
            geometry = geometries.setdefault(key, dict(
                size_mb=int(size), fs_blocks=int(blocks or 0),
                features=image_features, name=name, sources=[]))
            if source not in geometry['sources']:
                geometry['sources'].append(source)

        add(default_size, default_blocks, features, 'base', 'campaign-default')
        if self.args.sweep_seeds:
            for seed in self.seeds:
                spec = self.seed_geometry.get(seed.stem)
                if not spec:
                    continue
                blocks = spec['fs_blocks']
                seed_features = merge_features(features, spec['features'])
                suffix = hashlib.sha1(seed_features.encode()).hexdigest()[:8]
                add(spec['image_size'], blocks, seed_features,
                    f'base-{spec["image_size"]}-{blocks or "whole"}-{suffix}',
                    f'seed:{seed.stem}')
        need_prefill = bool(self.args.prefill) or (
            self.args.sweep_seeds and any(
                spec.get('prefill') for spec in self.seed_geometry.values()))
        for key, geometry in geometries.items():
            geometry['sha256'] = self.guest.make_base_image(
                self.args.uuid, self.args.hash_seed,
                features=geometry['features'],
                size_mb=geometry['size_mb'],
                fs_blocks=geometry['fs_blocks'] or None,
                name=geometry['name'])
            geometry['path'] = f'{vm.GUEST_ROOT}/{geometry["name"]}.ext4'
            self.base_images[key] = geometry
            print(f'base image[{key}] sha256={geometry["sha256"]} '
                  f'size_mb={geometry["size_mb"]} '
                  f'fs_blocks={geometry["fs_blocks"] or "whole-device"} '
                  f'features={geometry["features"]} '
                  f'sources={",".join(geometry["sources"])}', flush=True)
        default = self.base_images[self.default_geometry_key()]
        self.base_sha = default['sha256']
        print(f'base image sha256={self.base_sha} features={features} '
              f'size_mb={default["size_mb"]} '
              f'fs_blocks={default["fs_blocks"] or "whole-device"} '
              f'prefill={self.args.prefill or "-"} '
              f'mount_options={self.args.mount_options or "-"}', flush=True)
        (self.run / 'base-images.json').write_text(json.dumps(dict(
            default=self.default_geometry_key(), images=self.base_images),
            indent=1) + '\n')
        # acl-prep builds the shared-ACL precondition inside each round's mount.
        # It has to run before the prefill fills the filesystem, so it lives on
        # the guest side as a small static binary rather than in the seed.
        helper = HERE / 'tests/acl-prep'
        if need_prefill and helper.is_file():
            self.guest.copy_in(helper, f'{vm.GUEST_ROOT}/acl-prep')
            self.guest.ssh(f'chmod +x {vm.GUEST_ROOT}/acl-prep', check=True)

    def shutdown(self):
        if self.guest:
            self.guest.stop()

    # -- one execution = one fresh image ----------------------------------
    def execute(self, prog, plan, lane):
        self.run_id += 1
        run_id = self.run_id
        plan = sorted(plan)
        base = prog.base_image or self.base_images[self.default_geometry_key()]
        round_dir = prog.folder / f'round-{prog.rounds:04d}'
        prog.rounds += 1
        round_dir.mkdir()
        (round_dir / 'plan.json').write_text(json.dumps([list(p) for p in plan]))
        (round_dir / 'plan.txt').write_text(efi_feedback.plan_text(plan))
        (round_dir / 'round-context.json').write_text(json.dumps({
            'run': run_id, 'lane': lane, 'program': prog.ident,
            'base_sha256': base['sha256'], 'base_image': base['name'],
            'base_size_mb': base['size_mb'], 'base_fs_blocks': base['fs_blocks'],
            'base_features': base['features'], 'prefill': prog.prefill,
            'workload_sha256': prog.meta['sha256']['workload'],
            'plan_size': len(plan), 'injected_plan': bool(plan)}, indent=1) + '\n')
        remote = f'{vm.GUEST_ROOT}/round-{run_id}'
        self.guest.ssh(f'mkdir -p {remote}', check=True)
        self.guest.copy_in(round_dir / 'plan.txt', remote + '/plan.txt')
        started = time.monotonic()
        # Empty arguments must still occupy their position. Without the quotes
        # an empty --mount-options collapses to nothing, every later argument
        # shifts left by one, and the prefill count silently becomes the mount
        # option: `mount -o 0` then fails with "wrong fs type, bad option" on a
        # perfectly good image. That cost two campaign restarts on 2026-12-01.
        result = self.guest.ssh(
            f'sh {vm.GUEST_ROOT}/round.sh {remote} {prog.remote} {base["path"]} '
            f'{run_id} {self.args.round_timeout} {self.args.uuid} {self.args.hash_seed} '
            f'"{self.args.mount_options}" {prog.prefill}',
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

    def note_roots(self, prog, plan, feedback):
        """Charge one execution against the campaign's root-cause ledger.

        Returns ``(new_roots, stale_pair)``:

        ``new_roots``  -- (site, signature) pairs this execution was the first
                          to prove. Zero means the execution re-ran a known
                          defect, whatever its e2fsck/mount output said.
        ``stale_pair`` -- every plan point that is now worth retiring, i.e. a
                          point that has *never* produced a root cause in this
                          campaign and has been injected ``--pair-stale-after``
                          times.

        Why "never produced" and not "produced nothing lately": replaying the
        2026-11-30 run (``scripts/replay_dedup.py``) shows the two rules are not
        close. A streak rule with limit 8 cuts injections to 25% but loses 13 of
        40 roots, including the compound ``rmdir+unlink`` signature first seen at
        run 1264 -- precisely the kind of defect one wants. The yieldless rule at
        limit 12 cuts injections to 74% and loses nothing, because 53 of 79
        points (629 of 1,566 injections, 40%) had never produced any finding at
        all: those are exits whose fault the checker and e2fsck both ignore.
        """
        if not feedback['complete']:
            return 0, set()
        signature = feedback['signature'] if feedback['finding'] else None
        key = signature_key(signature) if signature else None
        stale = set()
        new_roots = 0
        for point in self.actual_hits(plan, feedback):
            pair = pair_key(point)
            self.pair_injections[pair] += 1
            if key is not None:
                root = (pair[0], key)
                self.root_evidence[root].append(
                    dict(run=self.run_id, program=prog.ident, plan_size=len(plan),
                         pair=pair[0]))
                if root not in self.root_seen:
                    self.root_seen.add(root)
                    self.signature_seen.add(key)
                    self.pair_roots[pair] += 1
                    new_roots += 1
            # A point that has answered at least once keeps its budget: the
            # expensive roots in the replayed run (the fourth signature of site
            # 588, the compound rmdir+unlink one) come from points that were
            # quiet for dozens of injections in between.
            if self.pair_roots[pair]:
                self.pair_stale[pair] = 0
                continue
            self.pair_stale[pair] += 1
            if self.args.pair_stale_after > 0 and self.pair_stale[pair] >= self.args.pair_stale_after:
                stale.add(pair)
        return new_roots, stale

    def retire_pairs(self, pairs):
        """Take proven-fruitless points out of every program's plan queue.

        Rebuilding each queue instead of filtering on pop keeps ``cover_target``
        meaningful: the sweep floor still counts the plans a program was
        *created* with, while the plans actually run drop the retired points.
        """
        if not pairs:
            return
        self.exhausted_pairs |= pairs
        for prog in self.programs:
            if not prog.queue:
                continue
            kept = collections.deque()
            for plan in prog.queue:
                if len(plan) == 1 and pair_key(plan[0]) in pairs:
                    self.dropped_plans += 1
                    continue
                kept.append(plan)
            prog.dropped_exhausted += len(prog.queue) - len(kept)
            prog.queue = kept

    def plan_queue(self, prog):
        """Single-point plans over *every* exit the discovery run reached, in
        the order it reported them. No reordering and no filtering at creation:
        a newly found plan goes to the back of the queue, the way a fuzzer's
        corpus works, and an exit with no checker model today gets the same
        chance as one with a model. Restricting plans to the four sites where
        earlier defects happened to show up would keep the search inside the
        region we already understand.

        Retiring happens later, in ``retire_pairs``: a point is dropped only
        after it has actually been injected and come back empty-handed.
        """
        plans = [plan for plan in efi_feedback.mutate((), prog.candidates, prog.seen)]
        live = [plan for plan in plans
                if not any(pair_key(point) in self.exhausted_pairs for point in plan)]
        prog.dropped_exhausted += len(plans) - len(live)
        if len(live) != len(plans):
            self.dropped_plans += len(plans) - len(live)
        return collections.deque(live)

    def enqueue(self, prog, plans):
        """Append newly reachable plans to the tail of the program's queue.

        Plans touching a retired point are not queued at all: re-adding them
        from a combination or a mutation would undo ``retire_pairs`` one
        execution later.
        """
        known = {tuple(plan) for plan in prog.queue}
        for plan in plans:
            plan = tuple(plan)
            if not 1 <= len(plan) <= 2 or plan in known:
                continue
            if len(plan) == 1 and pair_key(plan[0]) in self.exhausted_pairs:
                self.dropped_plans += 1
                prog.dropped_exhausted += 1
                continue
            known.add(plan)
            prog.queue.append(plan)

    def base_image_for_seed(self, stem):
        """The base image a verbatim seed must run on.

        A seed without a geometry entry uses the campaign default. A seed with
        one must have had its image built during boot; silently falling back to
        the default would run the seed against a filesystem its literals were
        not written for and report a harmless zero-candidate round.
        """
        spec = self.seed_geometry.get(stem)
        if spec is None:
            return self.base_images[self.default_geometry_key()]
        features = merge_features(self.base_features(), spec['features'])
        key = self.geometry_key(spec['image_size'], spec['fs_blocks'], features)
        if key not in self.base_images:
            raise RuntimeError(f'seed {stem} requires base geometry {key}, '
                               f'but no such image was built')
        return self.base_images[key]

    def new_program_from_seed(self, path):
        """Compile one seed verbatim and return it as a program.

        ``-exact`` skips trimming and prog.Mutate, so the .syz the seed author
        wrote is the program that runs. That is the whole point: a seed written
        to reach a specific error site only reaches it if its calls survive.
        The seed's declared image geometry follows it into every round.
        """
        ident = f'program-{len(self.programs):04d}'
        folder = self.run / ident
        meta = program_mod.generate_exact(folder, path)
        self.guest.copy_in(folder / 'workload', f'{vm.GUEST_ROOT}/workloads/{ident}')
        self.guest.ssh(f'chmod +x {vm.GUEST_ROOT}/workloads/{ident}', check=True)
        prog = Program(ident=ident, folder=folder, meta=meta,
                       seed_source=path.stem,
                       base_image=self.base_image_for_seed(path.stem),
                       prefill=(self.seed_geometry.get(path.stem) or {}).get('prefill')
                       or self.args.prefill)
        meta['seed_sweep'] = path.stem
        meta['image_size'] = prog.base_image['size_mb']
        meta['fs_blocks'] = prog.base_image['fs_blocks']
        meta['image_features'] = prog.base_image['features']
        meta['prefill'] = prog.prefill
        (folder / 'program.json').write_text(json.dumps(meta, indent=2) + '\n')
        self.programs.append(prog)
        return prog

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
        prog = Program(ident=ident, folder=folder, meta=meta,
                       base_image=self.base_images[self.default_geometry_key()],
                       prefill=self.args.prefill)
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

    def note_funnel(self, feedback):
        """Fold one round's funnel into the campaign union.

        Storing counts would be cheaper and wrong: the campaign question is
        how many *distinct* error points reached each stage, so the sets have
        to be unioned. The 2026-11-30 run reached 1,017 distinct points and
        could inject at 79 of them; adding per-round counts instead gives a
        number several times too large.
        """
        funnel = feedback['report'].get('funnel') or {}
        for name, pairs in (funnel.get('pairs') or {}).items():
            stage = self.funnel_stages.get(name)
            if stage is None:
                continue
            stage.update((int(pair[0]), int(pair[1])) for pair in pairs)
        for name, count in (funnel.get('guard_blocked') or {}).items():
            # Summed per round, so this counts blocking *events* per class,
            # which is the number that says how much budget a class costs.
            self.guard_classes[name] += count

    def funnel_summary(self):
        counts = {name: len(values) for name, values in self.funnel_stages.items()}
        reached = counts['reached'] or 1
        return dict(counts=counts,
                    percent={name: round(100.0 * value / reached, 1)
                             for name, value in counts.items()},
                    guard_blocked=dict(self.guard_classes.most_common()))

    def actual_hits(self, plan, feedback):
        requested = set(map(tuple, plan))
        return {tuple(int(point[k]) for k in KEYS)
                for point in feedback.get('report', {}).get('plans', ())
                if point.get('status') == 'injected'
                and all(k in point for k in KEYS)} & requested

    def source_summary(self):
        elapsed = (self.elapsed if self.elapsed is not None
                   else max(0.0, time.monotonic() - self.started))
        return {source: dict(stats,
                            full_hit_rate=stats['full_hits'] / stats['executions'],
                            successes_per_hour=3600 * stats['successes'] / elapsed
                            if elapsed > 0 else 0.0)
                for source, stats in sorted(self.source_stats.items())}

    def record(self, prog, plan, lane, feedback, extra):
        origin = prog.plan_origins.get(tuple(plan), dict(
            source='single' if plan else 'baseline', parent_run=None,
            reason='single_point_sweep' if plan else 'discovery'))
        hits = self.actual_hits(plan, feedback)
        full_hit = bool(plan) and len(hits) == len(plan)
        success = full_hit and feedback['complete']
        signature = signature_key(feedback['signature']) if feedback['finding'] else None
        new_signature = signature is not None and signature not in self.recorded_signatures
        if signature is not None:
            self.recorded_signatures.add(signature)
        parent_signature = origin.get('parent_signature')
        parent_signature_differs = (
            signature != (tuple(tuple(part) for part in parent_signature)
                          if parent_signature is not None else None)
            if origin.get('parent_run') is not None else None)
        stats = self.source_stats.setdefault(origin['source'], dict(
            executions=0, full_hits=0, successes=0, seconds=0.0,
            findings=0, new_signatures=0, parent_signature_differences=0))
        stats['executions'] += 1
        stats['full_hits'] += int(full_hit)
        stats['successes'] += int(success)
        stats['seconds'] += feedback['seconds']
        stats['findings'] += int(bool(feedback['finding']))
        stats['new_signatures'] += int(new_signature)
        stats['parent_signature_differences'] += int(bool(parent_signature_differs))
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
                     attribution=feedback['attribution'],
                     # Root-cause attribution, alongside the raw finding bit.
                     # A finding that re-proves a signature already in the
                     # ledger is ``redundant_finding``: it is real, it is just
                     # not new, and the two must not be counted together.
                     new_roots=extra.get('new_roots', 0),
                     redundant_finding=bool(feedback['finding']) and not extra.get('new_roots'),
                     signature=signature_text(signature_key(feedback['signature']))
                     if feedback['finding'] else '')
        entry.update(extra)
        entry.update(origin)
        entry.update(actual_hits=sorted(hits), full_hit=full_hit, success=success,
                     new_signature=new_signature,
                     parent_signature_differs=parent_signature_differs,
                     sources=self.source_summary())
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
                          after_mismatch=feedback['report']['after_snapshot_mismatches'],
                          signature=feedback['signature'])
            record.update(origin)
            record.update(new_signature=new_signature,
                          parent_signature_differs=parent_signature_differs)
            self.findings.append(record)
        self.note_funnel(feedback)
        self.lane_stats[lane]['executions'] += 1
        self.lane_stats[lane]['findings'] += int(feedback['finding'])
        self.lane_stats[lane]['redundant_findings'] += int(
            bool(feedback['finding']) and not extra.get('new_roots'))
        self.lane_stats[lane]['new_roots'] += extra.get('new_roots', 0)
        if lane == 'E' and not extra.get('novel'):
            self.lane_stats['E']['no_new_cov'] += 1
            self.lane_stats['E']['no_new_cov_findings'] += int(feedback['finding'])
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
            sources=self.source_summary(),
            # The ledger survives a save/restore so a resumed campaign does not
            # re-inject points its earlier half already retired.
            root_causes=[dict(site_id=s, signature=list(k), first_run=e[0]['run'])
                         for (s, k), e in sorted(self.root_evidence.items())],
            exhausted_pairs=sorted([list(p) for p in self.exhausted_pairs]),
            pair_stale={f'{s}:{c}': n for (s, c), n in self.pair_stale.items()},
            dropped_plans=self.dropped_plans,
            # Per-seed geometry and the parked seed programs: a campaign
            # interrupted during the sweep must show which images were built
            # and which programs still owed their error variants.
            base_images=self.base_images,
            pending_seeds=[path.stem for path in self.seed_sweep],
            pending_programs=[prog.ident for prog in self.pending_programs],
            programs=[self.program_record(p) for p in self.programs])
        (self.run / 'state.json').write_text(json.dumps(state, indent=1) + '\n')

    def program_record(self, prog):
        modelled, unmodelled = prog.untried(self.args.modelled_sites)
        base = prog.base_image or {}
        return dict(id=prog.ident, calls=prog.meta['call_count'],
                    method=prog.meta['method'], admitted=prog.admitted,
                    seed_source=prog.seed_source,
                    image_size=base.get('size_mb'), fs_blocks=base.get('fs_blocks'),
                    image_features=base.get('features'), prefill=prog.prefill,
                    candidates=len(prog.candidates), rounds=prog.rounds,
                    variants=prog.variants, points_reached=prog.points_reached,
                    cover_target=prog.cover_target, stagnant_roots=prog.stagnant_roots,
                    dropped_exhausted=prog.dropped_exhausted,
                    audit_used=prog.audit_used,
                    audit_queue=list(prog.audit_queue),
                    audit_candidates=len(prog.audit_candidates),
                    plan_origins=[dict(plan=plan, **origin)
                                  for plan, origin in sorted(prog.plan_origins.items())],
                    untried_modelled=modelled, untried_unmodelled=unmodelled)

    def note_variant_result(self, prog, novel, new_roots):
        """Update the per-program stagnation clocks after one error variant.

        The single-point sweep is not evidence of stagnation: every execution
        aims at a different exit, so "no new error coverage" is the expected
        outcome. The sweep's last execution resets the clocks *after* its own
        result is accounted for; before 2026-12-01 the reset happened before
        the increment, so that execution seeded the combination phase with
        ``stagnant=1`` and ``--switch-after 6`` fired at the fifth combination
        instead of the sixth. The latest 3-hour log showed the symptom
        directly: 51 programs exited "stagnant after N-1/N variants" while the
        warning claimed the rule could never fire before the budget.
        """
        if prog.cover_target and prog.variants == prog.cover_target:
            prog.stagnant = 0
            prog.stagnant_roots = 0
            return
        prog.stagnant = 0 if novel else prog.stagnant + 1
        prog.stagnant_roots = 0 if new_roots else prog.stagnant_roots + 1

    # -- main loop ---------------------------------------------------------
    def run_campaign(self):
        """EH-Fuzz's greedy alternation, one program at a time.

        Error mutation runs first on a program: its discovery execution fixes
        the reachable error points, then plans are tried until the program's
        own plan queue drains, ``variants_per_program`` is reached, or
        ``switch_after`` consecutive variants of *that program* add no error
        coverage. Input mutation then produces the next program from the lane I
        corpus, and its discovery execution restarts the cycle.

        With ``--sweep-seeds`` the verbatim seeds come first, but only their
        discovery runs: each seed is parked in ``pending_programs`` and
        resumed for its error variants after the last seed has been
        discovered. That keeps the sweep's "run every seed as written" promise
        without starving the seeds of the plan budget they were written for.

        Stagnation is per program. A campaign-wide counter made the third
        variant of every program the last one, which cost 137 programs their
        unexplored plan space in the 3-hour run analysed on 2026-11-29.
        """
        duration = self.args.duration_seconds
        budget = self.args.executions or (0 if duration else 40)
        # The old default was a constant 3 in time mode and budget//10 in
        # execution mode. Either way it silently overrode
        # --variants-per-program: 137 programs that had six or more reachable
        # error points were cut off after three plans. Both budgets now follow
        # the per-program cap, which is the knob the user actually set.
        explicit_switch = bool(self.args.switch_after)
        switch_after = self.args.switch_after or max(3, self.args.variants_per_program)
        started = time.monotonic()
        self.started = started
        self.elapsed = None
        current = None
        # Say where switch_after came from: the two values in this line look
        # identical when --switch-after is omitted, and that reads as if the
        # flag had been ignored rather than defaulted.
        switch_note = '' if explicit_switch else ' (default, follows variants-per-program)'
        print(f'campaign duration={duration or "-"} budget={budget or "until-duration"} '
              f'switch_after={switch_after}{switch_note} '
              f'variants_per_program={self.args.variants_per_program} '
              f'pair_stale_after={self.args.pair_stale_after} '
              f'pair_audit_budget={self.args.pair_audit_budget} '
              f'root_switch_after={self.args.root_switch_after or "-"} '
              f'mutate_prob={self.args.mutate_prob}', flush=True)
        # The sweep's last execution resets the stagnation clocks, so the rule
        # can only fire inside the combination phase, which is exactly
        # --variants-per-program executions long. A switch_after at or above
        # that length means the rule cannot fire before the budget runs out:
        # programs end on "budget" or "queue_empty", never "stagnant".
        if switch_after >= self.args.variants_per_program:
            print(f'[sched] warning: switch_after={switch_after} >= '
                  f'variants_per_program={self.args.variants_per_program}; the stagnation '
                  f'rule cannot fire before the per-program budget runs out, so programs '
                  f'will exit on "budget" or "queue_empty", never "stagnant". Pass a '
                  f'smaller --switch-after to make it effective.', flush=True)
        while True:
            if duration:
                if time.monotonic() - started > duration:
                    break
            elif self.executions >= budget:
                break
            reason = (current.stop_reason(self.args, switch_after,
                                          self.args.root_switch_after)
                      if current else None)
            ready = reason is None and current is not None
            auditing = False
            if current is not None and not ready and not self.seed_sweep:
                self.prepare_audit(current)
                auditing = bool(current.audit_queue)
                ready = auditing
            if self.seed_sweep:
                # Discovery for every verbatim seed runs first and
                # unconditionally: a seed is only useful if it is executed as
                # written, and deferring it until the scheduler happens to
                # switch programs means most seeds never run at all (the first
                # campaign with --sweep-seeds got through two of fourteen).
                # The program being displaced is parked, not discarded: its
                # reachable points still get their error variants after the
                # sweep. Before 2026-12-01 every seed except the last was
                # dropped here, so 596's only candidate (reached by the
                # collapse-range seed) was never injected.
                if current is not None and current.queue:
                    self.pending_programs.append(current)
                    print(f'[sched] park {current.ident} for after the seed sweep '
                          f'({len(current.queue)} plans, seed {current.seed_source})',
                          flush=True)
                path = self.seed_sweep.pop(0)
                self.lane = 'I'
                current = self.new_program_from_seed(path)
                feedback = self.execute(current, (), 'I')
                new_pcs, new_edges, novel = self.lane_i_signal(feedback)
                self.lane_stats['I']['programs'] += 1
                self.lane_stats['I']['novel'] += int(novel)
                current.candidates = feedback['report']['candidates']
                current.points_reached = len(feedback['keys'])
                current.queue = self.plan_queue(current)
                current.cover_target = len(current.queue)
                if feedback['complete']:
                    self.point_keys |= feedback['keys']
                    self.return_seqs |= feedback['returns']
                self.record(current, (), 'I', feedback,
                            dict(new_pcs=new_pcs, new_edges=new_edges, novel=novel,
                                 calls=current.meta['call_count'],
                                 method='seed_sweep',
                                 candidates=len(current.candidates)))
                print(f'[I] run={self.run_id} {current.ident} source=baseline (verbatim seed '
                      f'{path.stem}, image {current.base_image["size_mb"]}MiB/'
                      f'{current.base_image["fs_blocks"] or "whole"} blocks/'
                      f'{current.base_image["features"]}, prefill {current.prefill or "-"}) '
                      f'calls={current.meta["call_count"]} '
                      f'candidates={len(current.candidates)} '
                      f'sites={",".join(str(c["site_id"]) for c in current.candidates[:10])}',
                      flush=True)
                if not self.seed_sweep and current.queue:
                    # Park the last seed too, so the parked programs run their
                    # variants in discovery order (seed 0 first), not last-in
                    # first-out.
                    self.pending_programs.append(current)
                    print(f'[sched] park {current.ident} for after the seed sweep '
                          f'({len(current.queue)} plans, seed {current.seed_source})',
                          flush=True)
                    current = None
                self.save_state()
                continue
            if not ready:
                if current is not None and current.queue:
                    modelled, unmodelled = current.untried(self.args.modelled_sites)
                    print(f'[sched] {current.ident}: {reason} after '
                          f'{current.variants}/{current.budget(self.args)} variants '
                          f'(point floor {current.cover_target}, '
                          f'stagnant={current.stagnant}/{switch_after}, '
                          f'no-new-root={current.stagnant_roots}'
                          f'/{self.args.root_switch_after or "-"}); '
                          f'leaving {modelled} modelled + {unmodelled} unmodelled '
                          f'untried plans; dropped {current.dropped_exhausted} '
                          f'retired-point plans', flush=True)
                # Seed programs parked during the sweep resume here before any
                # generated program is allowed to start.
                if self.pending_programs:
                    current = self.pending_programs.popleft()
                    remaining = max(0, current.cover_target - current.variants)
                    print(f'[sched] resume {current.ident} (seed '
                          f'{current.seed_source or "-"}) with {len(current.queue)} '
                          f'plans, {remaining} sweep variants left', flush=True)
                    self.save_state()
                    continue
                self.lane = 'I'
                current = self.new_program()
                feedback = self.execute(current, (), 'I')
                new_pcs, new_edges, novel = self.lane_i_signal(feedback)
                self.lane_stats['I']['programs'] += 1
                current.candidates = feedback['report']['candidates']
                current.points_reached = len(feedback['keys'])
                # A program that reached no eligible error point cannot produce
                # a meaningful plan: every variant would be "injected, nothing
                # happened", which is what 631 of 816 lane E executions spent
                # their time on. It still earns its lane I coverage, so it is
                # recorded as an input, but it is not promoted to a mutation
                # parent -- mutation copies its shape, not its reachability.
                if novel and current.candidates:
                    self.admit_program(current, new_pcs, new_edges, self.run_id)
                elif novel:
                    print(f'[I] {current.ident}: new input coverage but no eligible error '
                          f'point ({current.points_reached} reached) -> not a corpus parent',
                          flush=True)
                current.queue = self.plan_queue(current)
                current.cover_target = len(current.queue)
                # Discovery is an execution too, so the error points it reached
                # are already covered; only corpus admission stays exclusive to
                # empty-plan runs. Without this the first injected variant would
                # be credited with every site discovery had already reached.
                if feedback['complete']:
                    self.point_keys |= feedback['keys']
                    self.return_seqs |= feedback['returns']
                self.record(current, (), 'I', feedback,
                            dict(new_pcs=new_pcs, new_edges=new_edges, novel=novel,
                                 calls=current.meta['call_count'],
                                 method=current.meta['method'],
                                 candidates=len(current.candidates)))
                self.lane_stats['I']['novel'] += int(novel)
                print(f'[I] run={self.run_id} {current.ident} '
                      f'source=baseline '
                      f'calls={current.meta["call_count"]} {current.meta["method"]} '
                      f'new_pcs={new_pcs} new_edges={new_edges} '
                      f'candidates={len(current.candidates)} '
                      f'-> {"admitted" if current in self.programs and current.admitted else "dropped"}',
                      flush=True)
            else:
                self.lane = 'E'
                if auditing:
                    plan = current.audit_queue.popleft()
                    current.audit_used += 1
                else:
                    plan = current.queue.popleft()
                    current.variants += 1
                feedback = self.execute(current, plan, 'E')
                new_points, new_returns, novel = self.lane_e_signal(feedback)
                new_roots, stale = self.note_roots(current, plan, feedback)
                self.enqueue_combinations(current, plan, feedback)
                if novel:
                    self.error_pool.append(dict(run=self.run_id, program=current.ident,
                                                plan=[list(p) for p in plan],
                                                new_points=new_points,
                                                new_returns=new_returns))
                self.record(current, plan, 'E', feedback,
                            dict(new_points=new_points, new_returns=new_returns, novel=novel,
                                 candidates=len(current.candidates),
                                 new_roots=new_roots))
                self.lane_stats['E']['novel'] += int(novel)
                # Retiring is global and happens after the execution, so the
                # plan that proved the point empty is itself still recorded:
                # the ledger keeps the evidence, the queues stop paying for it.
                self.retire_pairs(stale)
                # The sweep's last execution resets the clocks after its own
                # result has been recorded; see note_variant_result().
                if not auditing:
                    self.note_variant_result(current, novel, new_roots)
                # "no-new-error-cov", not "dropped": 48 of the 160 error
                # variants in the 2026-11-30 run reported a finding while
                # adding no coverage, so the old word read as a verdict on the
                # execution when it only described the coverage counter.
                cov = 'new-error-cov' if novel else 'no-new-error-cov'
                if not feedback['finding']:
                    hit = ''
                elif new_roots:
                    hit = f' new-root({new_roots})'
                else:
                    hit = ' redundant-finding'
                retired = f' retired={len(stale)}' if stale else ''
                print(f'[E] run={self.run_id} {current.ident} plan={len(plan)} '
                      f'source={current.plan_origins.get(tuple(plan), {}).get("source", "single")} '
                      f'sites={",".join(str(p[1]) for p in plan)} '
                      f'injected={feedback["report"]["session"].get("injected", 0)} '
                      f'new_points={new_points} new_returns={new_returns} '
                      f'-> {cov}{hit}{retired}', flush=True)
            self.save_state()

        self.elapsed = max(0.0, time.monotonic() - started)
        self.save_state()
        report = dict(schema=1, elapsed_seconds=round(self.elapsed, 1),
                      executions=self.executions, base_image_sha256=self.base_sha,
                      lanes=self.lane_stats, corpus=self.corpus,
                      sources=self.source_summary(),
                      seed_corpus=[ident for ident in self.corpus
                                   if ident.startswith('seed-')],
                      error_pool_size=len(self.error_pool),
                      coverage=dict(pcs=len(self.pc_seen), edges=len(self.edge_seen)),
                      error_coverage=dict(points=len(self.point_keys),
                                          returns=len(self.return_seqs)),
                      findings=self.findings,
                      defects=self.defect_summary(),
                      # The three counts that must never be read as one. 485
                      # findings / 15 signatures / 40 roots was the 2026-11-30
                      # shape: the finding count says how often the machine
                      # ran, the root count says how much it learned.
                      root_causes=self.root_summary(),
                      redundant_findings=self.lane_stats['E']['redundant_findings'],
                      # The number to read instead of watching the log for
                      # "no-new-error-cov": if it is well above zero, the lane
                      # is still finding defects and the coverage counter is
                      # simply saturated.
                      lane_e_findings_per_execution=round(
                          self.lane_stats['E']['findings'] /
                          max(1, self.lane_stats['E']['executions']), 4),
                      lane_e_roots_per_execution=round(
                          self.lane_stats['E']['new_roots'] /
                          max(1, self.lane_stats['E']['executions']), 4),
                      lane_e_findings_without_new_cov=round(
                          self.lane_stats['E']['no_new_cov_findings'] /
                          max(1, self.lane_stats['E']['no_new_cov']), 4),
                      untried_modelled=sum(p.untried(self.args.modelled_sites)[0]
                                           for p in self.programs),
                      untried_unmodelled=sum(p.untried(self.args.modelled_sites)[1]
                                             for p in self.programs),
                      retired=dict(pairs=sorted(self.exhausted_pairs),
                                   plans_dropped=self.dropped_plans),
                      # reached -> supported -> gate_open -> candidate ->
                      # injected, unioned over every execution. The gap between
                      # the first and last stage is what "we reached N error
                      # points" usually hides.
                      funnel=self.funnel_summary(),
                      base_features=self.base_features(),
                      base_images=self.base_images,
                      base_geometry=self.default_geometry_key(),
                      pending_seeds=[path.stem for path in self.seed_sweep],
                      pending_programs=[prog.ident for prog in self.pending_programs],
                      mount_options=self.args.mount_options,
                      programs=[self.program_record(p) for p in self.programs])
        (self.run / 'report.json').write_text(json.dumps(report, indent=1) + '\n')
        print(json.dumps({k: report[k] for k in
                          ('executions', 'lanes', 'sources', 'coverage', 'error_coverage',
                           'error_pool_size', 'untried_modelled',
                           'untried_unmodelled', 'retired')}, indent=1), flush=True)
        print(f'findings={len(self.findings)} defects={len(report["defects"])} '
              f'roots={len(self.root_seen)} signatures={len(self.signature_seen)} '
              f'redundant={report["redundant_findings"]} corpus={len(self.corpus)}',
              flush=True)
        return report

    # -- defect bookkeeping ------------------------------------------------
    def root_summary(self):
        """One entry per (site, signature): the unit the campaign learns in.

        485 findings became 15 signatures, but a signature is what the image
        looks like, not which exit produced it -- ``add_dirent_to_buf`` and
        ``ext4_rmdir`` can both leave a wrong parent link count. Pairing the
        two keeps those apart while still collapsing the 174 replays of one
        (site, signature) into a single entry.

        ``first_run`` / ``first_program`` are the execution that proved it;
        ``replays`` is how many later injections of that same point repeated
        it. A campaign whose replays swamp its firsts is re-proving, not
        exploring, and this row is where that becomes visible.
        """
        out = []
        for (site, key), evidence in sorted(self.root_evidence.items()):
            first = min(evidence, key=lambda e: e['run'])
            out.append(dict(site_id=site, signature=list(key),
                            first_run=first['run'], first_program=first['program'],
                            first_plan_size=first['plan_size'],
                            proved_by=len(evidence),
                            pair_injections=sum(n for pair, n in self.pair_injections.items()
                                                if pair[0] == site)))
        return out

    def defect_summary(self):
        """One entry per distinct defect, not per reproduction.

        183 finding records in the 3-hour run were 24 signatures: the same torn
        link count reproduced by many programs. Counting records makes a
        campaign look like it is still discovering things when it is re-finding
        one mechanism, so the report carries the grouping explicitly.

        The group key is ``signature_key``, the same key the root-cause ledger
        uses. It deliberately excludes the ``injected`` provenance flag: a
        defect is identified by what e2fsck and the checker saw, not by whether
        this particular execution had a fault plan. Grouping on the raw JSON
        split the empty-signature bucket into two defects on 2026-12-01 purely
        because one finding came from an empty-plan execution.
        """
        groups = collections.OrderedDict()
        for finding in self.findings:
            signature = finding.get('signature') or {}
            key = signature_key(signature)
            entry = groups.setdefault(key, dict(signature=signature, runs=[], programs=[],
                                                e2fsck=set(), models=set()))
            entry['runs'].append(finding['run'])
            if finding['program'] not in entry['programs']:
                entry['programs'].append(finding['program'])
            entry['e2fsck'].update(signature.get('e2fsck') or [])
            entry['models'].update(signature.get('models') or [])
        return [dict(signature=entry['signature'], key=[list(part) for part in key],
                     count=len(entry['runs']),
                     first_run=min(entry['runs']), last_run=max(entry['runs']),
                     programs=len(entry['programs']),
                     e2fsck=sorted(entry['e2fsck']), models=sorted(entry['models']))
                for key, entry in groups.items()]

    def enqueue_combinations(self, prog, plan, feedback=None):
        if len(plan) != 1:
            return
        anchor = tuple(plan[0])
        evidence = (feedback or {}).get('pair_evidence') or {}
        valid = bool((feedback or {}).get('complete') and evidence.get('valid')
                     and tuple(evidence.get('anchor') or ()) == anchor)
        partners = {}
        orders = {}
        for event in evidence.get('events', ()):
            point = tuple(int(event[k]) for k in KEYS)
            orders.setdefault(point, []).append(event['order'])
        parent_signature = (signature_key(feedback['signature'])
                            if feedback and feedback.get('finding') else None)
        if valid:
            for event in evidence['events']:
                point = tuple(int(event[k]) for k in KEYS)
                if event['order'] > evidence['anchor_order'] and all(
                        event[k] for k in ('eligible', 'allowed', 'supported')):
                    partners.setdefault(point, event['order'])
        children = []
        cap = self.args.combo_fanout
        for partner, order in partners.items():
            key = tuple(sorted((anchor, partner)))
            if partner == anchor or key in prog.seen:
                continue
            if cap and len(children) >= cap:
                break
            prog.seen.add(key)
            prog.plan_origins[key] = dict(source='pair_evidence', parent_run=self.run_id,
                                          reason='eligible_after_anchor',
                                          parent_signature=parent_signature,
                                          anchor=anchor, partner=partner,
                                          anchor_order=evidence['anchor_order'],
                                          partner_order=order, orders_source='pair_evidence')
            children.append(key)
        baseline = [tuple(int(point[k]) for k in KEYS) for point in prog.candidates]
        if anchor in baseline:
            for partner in baseline[baseline.index(anchor) + 1:]:
                key = tuple(sorted((anchor, partner)))
                if partner == anchor or partner in partners or key in prog.seen:
                    continue
                reason = 'not_eligible_after_anchor' if valid else 'invalid_pair_evidence'
                prog.audit_candidates.setdefault(key, dict(
                    source='baseline_audit', parent_run=self.run_id, reason=reason,
                    parent_signature=parent_signature, anchor=anchor, partner=partner,
                    anchor_order=evidence.get('anchor_order'),
                    partner_orders=orders.get(partner, []), orders_source='pair_evidence',
                    baseline_anchor_index=baseline.index(anchor),
                    baseline_partner_index=baseline.index(partner)))
        self.enqueue(prog, children)

    def prepare_audit(self, prog):
        if prog.audit_prepared:
            return
        prog.audit_prepared = True
        budget = max(0, getattr(self.args, 'pair_audit_budget', 1) - prog.audit_used)
        ranked = sorted(
            (hashlib.sha256(json.dumps(
                [self.args.seed, prog.ident, key], separators=(',', ':')).encode()).digest(), key)
            for key in prog.audit_candidates if key not in prog.seen)
        for _, key in ranked[:budget]:
            prog.seen.add(key)
            prog.plan_origins[key] = prog.audit_candidates[key]
            prog.audit_queue.append(key)

    # -- confirmation ------------------------------------------------------
    def confirm_findings(self, repeats):
        """Replay one plan per distinct defect and record how often it recurs.

        Every finding in the campaign is a single execution. A defect that
        reproduces on the same image with the same program and plan is a defect
        of ext4's error handling; one that does not is evidence that the
        injection contract (or the execution) was unstable. The two need
        different follow-up, so they are separated here instead of in prose.

        A replay can also fail to reach the exit at all, which is neither: the
        program took a different path. On 2026-12-02 no single-point plan
        missed its point (0 of 1,135), while 64% of pair plans missed one --
        and in 220 of 232 cases the pair shared a single syscall and the
        *first* point was injected, so the fault changed the control flow and
        the second exit was never executed. A confirmation replay that hits
        this is recorded as ``precondition_not_met`` and excluded from the
        ratio rather than counting against reproducibility.
        """
        groups = collections.OrderedDict()
        for finding in self.findings:
            groups.setdefault(signature_key(finding.get('signature')), finding)
        if not groups:
            print('[confirm] no findings to replay', flush=True)
            return []
        by_ident = {prog.ident: prog for prog in self.programs}
        results = []
        for key, finding in groups.items():
            prog = by_ident.get(finding['program'])
            round_dir = self.run / finding['round']
            plan_path = round_dir / 'plan.json'
            if prog is None or not plan_path.is_file():
                results.append(dict(signature=finding.get('signature'),
                                    key=[list(part) for part in key],
                                    program=finding['program'],
                                    round=finding['round'], repeats=0, reproduced=0,
                                    error='round artifacts missing'))
                continue
            plan = tuple(tuple(int(v) for v in item) for item in json.loads(plan_path.read_text()))
            reference = analysis.prefill_evidence(round_dir)
            reproduced, reached, outcomes = 0, 0, []
            for attempt in range(repeats):
                self.lane = 'E'
                feedback = self.execute(prog, plan, 'E')
                # A replay is not a new campaign execution: it confirms an
                # existing finding, so it must not add coverage or findings.
                # Match on the ledger key, not the raw JSON: ``injected`` is
                # provenance, not part of the defect's identity.
                matched = bool(feedback['finding']) and \
                    signature_key(feedback['signature']) == key
                # ``plan_reached is False`` means a planned point was never
                # entered -- the fault did not fire, so this attempt cannot
                # count for or against reproducibility.
                fired = feedback['report'].get('plan_reached') is not False
                reached += int(fired)
                reproduced += int(matched and fired)
                prefill = feedback['report'].get('prefill') or {}
                outcomes.append(dict(attempt=attempt,
                                     run=self.run_id,
                                     e2fsck=feedback['e2fsck'],
                                     round_finding=feedback['finding'],
                                     plan_reached=fired,
                                     prefill_used_kb=prefill.get('used_kb'),
                                     prefill_reference_kb=reference.get('used_kb'),
                                     signature=feedback['signature']))
            attempts = reached
            results.append(dict(signature=finding.get('signature'),
                                key=[list(part) for part in key],
                                program=finding['program'],
                                round=finding['round'], plan=[list(p) for p in plan],
                                repeats=repeats, reproduced=reproduced,
                                attempts_with_fault=attempts,
                                precondition_not_met=repeats - attempts,
                                prefill_reference=reference,
                                outcomes=outcomes))
            print(f'[confirm] {signature_text(key)} -> {reproduced}/{attempts} reproduced '
                  f'({finding["program"]}'
                  f'{f", {repeats - attempts} precondition not met" if attempts != repeats else ""})',
                  flush=True)
        (self.run / 'confirmation.json').write_text(json.dumps(results, indent=1) + '\n')
        return results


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
                        help='consecutive non-novel variants of one program before leaving it '
                             '(0 = variants-per-program)')
    parser.add_argument('--cover-all-points', dest='cover_all_points',
                        action='store_true', default=True,
                        help='try every error point the discovery run reached at least once before '
                             'the per-program cap applies (on by default)')
    parser.add_argument('--no-cover-all-points', dest='cover_all_points',
                        action='store_false',
                        help='stop at --variants-per-program even if reachable points are untried')
    parser.add_argument('--modelled-sites', default='588,589,590,591',
                        help='comma-separated exit sites the checker has a model for; used only '
                             'to split untried plans in the report, never to order or filter them')
    parser.add_argument('--pair-stale-after', type=int, default=12,
                        help='retire a (site, context) point after this many injections that '
                             'produced no root cause ever, i.e. only points which have never '
                             'answered are retired (0 = never retire). 12 is the largest value '
                             'that changes nothing on the 2026-11-30 replay; it cuts injections '
                             '26%% and loses none of the 40 roots')
    parser.add_argument('--root-switch-after', type=int, default=0,
                        help='leave a program after this many consecutive variants that proved '
                             'no new root cause (0 = off, the old --switch-after rule applies)')
    parser.add_argument('--combo-fanout', type=int, default=8,
                        help='maximum trajectory two-point partners queued after the anchor '
                             'of one single-point plan (0 = unlimited)')
    parser.add_argument('--pair-audit-budget', type=int, default=1,
                        help='excluded baseline successor pairs sampled per program (0 = off)')
    parser.add_argument('--features', default='',
                        help='named mke2fs feature set: '
                             + ', '.join(sorted(vm.FEATURE_SETS))
                             + ' (changes base sha256, so an A/B is required before '
                               'comparing runs)')
    parser.add_argument('--mount-options', default='',
                        help='extra ext4 mount options, e.g. usrquota,grpquota (implies the '
                             'quota format feature); changes base sha256')
    parser.add_argument('--image-size', type=int, default=vm.DEFAULT_SIZE_MB,
                        help='base image size in MiB (default %(default)s). Two bugs need a '
                             'different size: EXT4_IOC_GROUP_EXTEND cannot grow into a device '
                             'that is already full, so a bigger image is required for the '
                             'resize sites; a smaller one fills quickly, which is the ENOSPC '
                             'trigger for R-ACL-MODE. Changes base sha256')
    parser.add_argument('--fs-blocks', type=int, default=0,
                        help='format only this many 4 KiB blocks of the image, leaving the '
                             'rest of the device unallocated (0 = use the whole device). '
                             'EXT4_IOC_GROUP_EXTEND needs that slack: it can only grow the '
                             'last group into blocks the device has and the filesystem does '
                             'not. Changes base sha256')
    parser.add_argument('--prefill', type=int, default=0,
                        help='before the workload, append 4 MiB blocks this many times or until '
                             'the filesystem is full (0 = off). R-ACL-MODE needs posix_acl_chmod '
                             'to fail with ENOSPC, and a 24-call program cannot fill a filesystem '
                             'on its own')
    parser.add_argument('--sweep-seeds', action='store_true',
                        help='run every syzgen/seeds/*.syz verbatim before any generated '
                             'program, then resume each seed for its error variants. Seeds '
                             'with an entry in syzgen/seeds/geometry.json get their own base '
                             'image (size, fs_blocks, features, prefill), because a literal '
                             'written for one geometry cannot reach its site on another. '
                             'Without this flag a seed only acts as a mutation parent and the '
                             'generator rewrites its calls, so a seed written for one error '
                             'site may never reach it (sites 593-597 stayed at zero candidates '
                             'for a whole campaign on 2026-12-01 because of this)')
    parser.add_argument('--confirm-findings', type=int, default=0,
                        help='after the campaign, replay each distinct defect this many times '
                             'to separate a reproducible defect from a one-off execution')
    parser.add_argument('--round-timeout', type=int, default=15, help='seconds per workload run')
    parser.add_argument('--port', type=int, default=11899)
    parser.add_argument('--uuid', default=DEFAULT_UUID)
    parser.add_argument('--hash-seed', default=DEFAULT_HASH_SEED)
    parser.add_argument('--generate-only', type=int, default=0,
                        help='skip the VM: only generate, instrument and compile N programs')
    args = parser.parse_args()
    if args.combo_fanout < 0:
        parser.error('--combo-fanout must be non-negative')
    if args.pair_audit_budget < 0:
        parser.error('--pair-audit-budget must be non-negative')
    args.modelled_sites = {int(site) for site in str(args.modelled_sites).split(',') if site}

    verify_binding()
    if args.generate_only:
        generate_only(args)
        return 0
    campaign = Campaign(args)
    try:
        campaign.boot()
        report = campaign.run_campaign()
        if args.confirm_findings:
            report['confirmation'] = campaign.confirm_findings(args.confirm_findings)
            (campaign.run / 'report.json').write_text(json.dumps(report, indent=1) + '\n')
    finally:
        campaign.save_state()
        campaign.shutdown()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
