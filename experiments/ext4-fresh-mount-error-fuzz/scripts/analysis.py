"""Round analysis for the fresh-mount experiment.

The trajectory, gate and checker analysis is the counter-trace/fault-injection
analyzer, unchanged. This module adds what a fresh mount changes:

  * every image starts as a byte copy of one pristine base, so a mismatch in
    the before-snapshot is a harness failure, not inherited damage, and any
    mismatch in the after-snapshot is this execution's doing -- including on
    an empty plan, where no fault was injected at all;
  * offline e2fsck evidence is collected per variant;
  * the two lane signals are extracted: KCOV PC/edge features (lane I) and the
    covered error points (lane E, EH-Fuzz's ErrSeq).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
BASE = HERE.parent / 'ext4-counter-trace'
FI = HERE.parent / 'ext4-counter-trace-fault-injection'
sys.path.insert(0, str(BASE / 'scripts'))
sys.path.insert(0, str(FI / 'scripts'))
import kcov_feedback  # noqa: E402
import efi_feedback  # noqa: E402


def read_text(path, default=''):
    try:
        return Path(path).read_text(errors='replace')
    except OSError:
        return default


def load_json(path, default=None):
    text = read_text(path).strip()
    if not text:
        return {} if default is None else default
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {} if default is None else default


E2FSCK_FINDING = re.compile(
    r'(Inode \d+ ref count|should be|corrupt|superblock|not cleanly unmounted|'
    r'bitmap|Unattached inode|deleted/unused inode|incorrect filetype)', re.I)

# e2fsck's problem lines, grouped by what they say about the on-disk state.
# The classes are the report's deduplication key: one class plus the injected
# exit is one defect, however many executions reproduced it.
E2FSCK_CLASSES = (
    ('ref_count', re.compile(r'Inode \d+ ref count', re.I)),
    ('unattached_inode', re.compile(r'Unattached inode', re.I)),
    ('deleted_inode', re.compile(r'deleted/unused inode', re.I)),
    ('filetype', re.compile(r'incorrect filetype', re.I)),
    ('dirent', re.compile(r'^Entry ', re.I)),
    ('unclean', re.compile(r'not cleanly unmounted', re.I)),
)


def defect_classes(lines):
    """Stable class names for e2fsck problem lines (order-preserving, unique)."""
    found = []
    for line in lines:
        for name, pattern in E2FSCK_CLASSES:
            if pattern.search(line) and name not in found:
                found.append(name)
    return found


def e2fsck_evidence(round_dir):
    text = read_text(Path(round_dir) / 'e2fsck.txt')
    match = re.search(r'e2fsck_rc=(\d+)', text)
    rc = int(match.group(1)) if match else None
    clean = rc == 0 and 'not cleanly unmounted' not in text
    # `Unattached inode` and `Entry ... has deleted/unused inode` are the two
    # most common results of a torn namespace update; a parser that only knows
    # "ref count"/"corrupt"/"bitmap" reports rc=4 with an empty finding list,
    # which reads as "e2fsck disagrees but says nothing".
    findings = [line.strip() for line in text.splitlines()
                if E2FSCK_FINDING.search(line)]
    return dict(rc=rc, clean=clean, findings=findings[:20],
                classes=defect_classes(findings))


# The checker reports a defect through two channels that do not always carry
# the same detail: the counter summary names the model counter that grew
# (``model_directory_link_count_violations``), while dmesg names the exit that
# recorded it (``model=directory_link_count source=...``). A snapshot-scan
# violation has only the counter channel -- dmesg prints
# ``snapshot violations=N`` without a model name -- so reading dmesg alone
# silently drops the attribution for exactly the defects the checker found on
# its own.
COUNTER_MODELS = {
    'directory_link_count': re.compile(r'^model_directory_link_count_violations$'),
    'mkdir_atomicity': re.compile(r'^model_mkdir_atomicity_violations$'),
    'rename': re.compile(r'^model_rename_.*_violations$'),
    'xattr': re.compile(r'^model_xattr_.*_violations$'),
    'orphan': re.compile(r'^model_orphan_.*_violations$'),
    'inline_data': re.compile(r'^model_inline_data_violations$'),
    'ea_references': re.compile(r'^model_ea_.*_violations$'),
    'bitmap': re.compile(r'^model_(inode|block)_bitmap_violations$'),
    'extent_blocks': re.compile(r'^model_extent_blocks_violations$'),
}


def counter_models(invariant):
    """Model names behind the counters that grew in this round."""
    names = []
    for key in (invariant or {}):
        for name, pattern in COUNTER_MODELS.items():
            if pattern.match(key) and name not in names:
                names.append(name)
    return names


def checker_models(round_dir, invariant=None):
    """Model sources the in-kernel checker reported in this round only.

    The dmesg delta is used rather than the whole buffer: ``EXT4 invariant
    violation`` lines survive from earlier rounds in the same guest, and a
    finding must name what *this* execution did. The counter summary is added
    as a second channel because the snapshot scanner reports a mismatch there
    without naming a model in dmesg.
    """
    round_dir = Path(round_dir)
    current = read_text(round_dir / 'dmesg.txt').splitlines()
    previous = set(read_text(round_dir / 'dmesg-before.txt').splitlines())
    found, sources = [], []
    for line in current:
        if line in previous:
            continue
        match = re.search(r'EXT4 invariant violation: model=(\w+) source=(\w+)', line)
        if not match:
            continue
        if match.group(1) not in found:
            found.append(match.group(1))
        if match.group(2) not in sources:
            sources.append(match.group(2))
    return dict(models=found, sources=sources, counters=counter_models(invariant))


def coverage_evidence(round_dir):
    """KCOV feature set of the single program sample (one program per round)."""
    path = Path(round_dir) / 'coverage' / 'p.bin'
    if not path.is_file():
        return dict(error='missing_sample', pcs=frozenset(), edges=frozenset(),
                    saturated=False, raw_count=0)
    try:
        sample = kcov_feedback.read_sample_features(path)
    except (ValueError, OSError) as error:
        return dict(error=str(error), pcs=frozenset(), edges=frozenset(),
                    saturated=False, raw_count=0)
    return dict(error=None, pcs=frozenset(sample['pcs']),
                edges=frozenset(sample['edges']), saturated=sample['saturated'],
                raw_count=sample['raw_count'])


def adaptation_evidence(round_dir):
    """Runtime adaptations the workload reported, including dirfd rebinding."""
    text = read_text(Path(round_dir) / 'workload.txt')
    match = re.search(r'CT_WORKLOAD_SUMMARY (.*)', text)
    if not match:
        return {}
    return {key: int(value) for key, value in re.findall(r'(\w+)=(\d+)', match.group(1))}


def error_evidence(round_dir):
    """Covered error points and their outcomes from the joint trajectory.

    ``points`` addresses a dynamic occurrence for plans. ``keys`` is the
    coverage identity EH-Fuzz uses, an error location plus its calling context;
    the occurrence counter is a property of one execution, not of a code path,
    so it must not decide whether error coverage grew.

    ``returns`` is the error-sequence view: a point plus the class of result it
    produced (``errno:-12``, ``null``, ``zero``, ...). Neither the occurrence
    nor the ``injected`` flag is part of it: if they were, every injection would
    look like new coverage and the scheduler's "N variants without new error
    coverage" rule could never fire.
    """
    points, keys, returns = set(), set(), set()
    path = Path(round_dir) / 'joint.jsonl'
    for line in read_text(path).splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get('kind') != 'error':
            continue
        point = (event['call'], event['site_id'], event['occurrence'], event['context'])
        points.add(point)
        if event.get('phase') == 'enter':
            keys.add((event['site_id'], event['context']))
        if event.get('phase') == 'return':
            returns.add((event['site_id'], event['context'], event.get('result_class')))
    return sorted(points), sorted(keys), sorted(returns)


def guard_class(guard):
    """Normalise a site's guard expression to the reason it blocks.

    The trace showed 21,822 ``eligible=1 && allowed=0`` events in the 2026-11-30
    run, but a raw count cannot say what to do about them. Grouping by the
    guard that failed can: quota blocking means the image needs the quota
    feature, buffer_dirty means the page state never matched, and
    crypt_verity means the seed tree has no encrypted or verity file.
    """
    text = (guard or '').replace(' ', '')
    if text == 'false':
        # 36 sites carry `false` as their guard: they are the
        # requires_stateful_failure_model set, where no faithful one-shot fault
        # exists. Counting them as "blocked" would overstate how much a mount
        # option or a seed could unlock.
        return 'unsupported_contract'
    if 'sb_any_quota_loaded' in text or 'dquot' in text:
        return 'quota'
    if 'buffer_dirty' in text or 'buffer_jbddirty' in text:
        return 'buffer_dirty'
    if 'IS_ENCRYPTED' in text or 'IS_VERITY' in text or 'fscrypt' in text \
            or 'fsverity' in text:
        return 'crypt_verity'
    if 'check_contract' in text or 'contract_failure' in text:
        return 'call_contract'
    if 'EXT4_HAS_RO_COMPAT' in text or 'ext4_has_feature' in text:
        return 'feature'
    return 'other'


def funnel_evidence(round_dir, policies, plans):
    """The five stages between "reached an exit" and "the fault fired".

    Each stage is a subset of the one before, counted on distinct
    ``(site_id, context)`` so a loop that hits one exit fifty times does not
    look like fifty points:

        reached     an instrumented exit entered, whatever its guard said
        supported   that site's injection contract was considered satisfiable
        gate_open   ``eligible && allowed``: the formula ran and the guard held
        candidate   the kernel offered it to EFI as an injectable candidate
        injected    the plan actually fired a fault there

    The gaps are the whole point. In the 2026-11-30 run the funnel was
    1,017 -> 194 -> 191 -> 103 -> 79, so "we reached 1,017 error points" and
    "we can inject at 79 of them" are both true and only the second one
    describes what the campaign can do.
    """
    by_site = {policy['site_id']: policy for policy in policies}
    stages = {name: set() for name in
              ('reached', 'supported', 'gate_open', 'candidate', 'injected')}
    blocked, ineligible = {}, set()
    path = Path(round_dir) / 'joint.jsonl'
    for line in read_text(path).splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get('kind') != 'error':
            continue
        key = (event['site_id'], event['context'])
        stages['reached'].add(key)
        policy = by_site.get(event['site_id']) or {}
        if policy.get('supported'):
            stages['supported'].add(key)
        if event.get('eligible') and event.get('allowed'):
            stages['gate_open'].add(key)
        elif event.get('eligible'):
            # Eligible but the guard refused: this is the class the mount
            # options or the seed tree can change.
            blocked.setdefault(key, guard_class(policy.get('guard')))
        elif event.get('phase') == 'enter':
            # Not eligible at all: the formula never ran, so no plan can
            # target it. A different problem from a closed guard.
            ineligible.add(key)
    for plan in plans or ():
        key = (plan['site_id'], plan['context'])
        if key not in stages['reached']:
            continue
        stages['candidate'].add(key)
        if plan.get('status') == 'injected':
            stages['injected'].add(key)
    counts = {name: len(values) for name, values in stages.items()}
    # A point can be both guard-blocked and ineligible across executions; the
    # guard verdict wins because it is the one an operator can act on.
    classes = {}
    for pair in (stages['reached'] - stages['gate_open']) - set(blocked):
        name = 'never_eligible' if pair in ineligible else 'unknown'
        classes[name] = classes.get(name, 0) + 1
    for pair in blocked:
        if pair in stages['gate_open']:
            continue
        classes[blocked[pair]] = classes.get(blocked[pair], 0) + 1
    return dict(counts=counts,
                guard_blocked=dict(sorted(classes.items(),
                                          key=lambda item: -item[1])),
                blocked_pairs=len(stages['reached'] - stages['gate_open']),
                # The pairs, not just the counts: the campaign unions these
                # across rounds, and a count cannot be unioned. Each round sees
                # a few hundred at most, so the file stays readable.
                pairs={name: [list(key) for key in sorted(values)]
                       for name, values in stages.items()})


def sequence_digest(items):
    return hashlib.sha256(json.dumps(items, separators=(',', ':')).encode()).hexdigest()


def mismatches(sample):
    try:
        return efi_feedback.snapshot_mismatches(sample)
    except (KeyError, TypeError):
        return None


def analyze(round_dir, metadata, policies, plan, run):
    round_dir = Path(round_dir)
    report = efi_feedback.analyze_round(round_dir, metadata, policies, plan, run)
    issues = list(report['issues'])

    injected = int(report['session'].get('injected', 0))
    umount = read_text(round_dir / 'umount.txt').strip() or 'missing'
    image_sha = read_text(round_dir / 'image.sha256').strip() or None
    e2fsck = e2fsck_evidence(round_dir)
    before = load_json(round_dir / 'target-before.json')
    after = load_json(round_dir / 'target-after.json')
    before_mismatch = mismatches(before)
    after_mismatch = mismatches(after)

    if not umount.startswith('plain_ok'):
        issues.append('mount_not_torn_down_cleanly:' + umount)
    if image_sha is None:
        issues.append('missing_image_digest')
    if e2fsck['rc'] is None:
        issues.append('missing_e2fsck')
    if before_mismatch is None or after_mismatch is None:
        issues.append('snapshot_unreadable')
    # A pristine image must be reported clean before the program runs. If it
    # is not, the fresh-mount premise is broken and the round proves nothing.
    if before_mismatch:
        issues.append(f'before_snapshot_not_pristine:{before_mismatch}')
    if not before.get('valid') or not before.get('namespace_valid') \
            or not before.get('relations_valid'):
        issues.append('before_snapshot_invalid')
    ctx_mismatch = load_json(round_dir / 'round-context.json')
    if ctx_mismatch.get('base_sha256') and image_sha and ctx_mismatch['base_sha256'] != image_sha:
        issues.append('image_not_a_copy_of_base')

    coverage = coverage_evidence(round_dir)
    if coverage['error']:
        issues.append('coverage_' + coverage['error'])
    points, keys, returns = error_evidence(round_dir)

    # Re-run the model-counter delta without the "no injection => no defect"
    # exemption: a pristine mount means a violation found on the empty plan is
    # the program's own defect report, which is exactly what lane I must see.
    invariant, invariant_violations = efi_feedback.invariant_delta(round_dir)
    model_growth = bool(invariant and invariant.get('violations_total', 0) > 0)
    stable_mismatch = bool(after_mismatch)
    confirmed = bool(report['checker_observed_mismatch']) or model_growth
    diagnostic_lines = report['kernel_diagnostics']
    fs_error_lines = report['fs_error_lines']
    # Two separate oracles: the in-kernel checker (snapshot relations, model
    # counters, dmesg) and the offline e2fsck pass. They are reported apart so
    # a finding can say which oracle spoke, and agreement between them is
    # visible instead of being averaged into one boolean.
    checker_evidence = bool(stable_mismatch or invariant_violations or confirmed or
                            diagnostic_lines)
    offline_evidence = e2fsck['rc'] not in (None, 0)
    finding = bool(checker_evidence or offline_evidence)
    attribution = 'injection' if injected else 'program'
    # A finding's identity, for counting distinct defects instead of counting
    # executions: what the device looks like afterwards (e2fsck classes) plus
    # which checker model objected. Both are needed -- a torn link count is
    # reported by the model long before e2fsck sees it, and an injection that
    # only confuses the in-memory model leaves no on-disk mark at all.
    checker = checker_models(round_dir, invariant_violations)
    models = sorted(set(checker['models']) | set(checker['counters']))
    signature = dict(e2fsck=sorted(e2fsck['classes']), models=models,
                     sources=sorted(checker['sources']), injected=bool(injected))
    report.update(
        state_policy='fresh_pristine_image_per_execution',
        mount_dirty_before=False,
        before_snapshot_mismatches=before_mismatch,
        after_snapshot_mismatches=after_mismatch,
        invariant_violation_delta=invariant_violations,
        invariant_violations_total=(invariant or {}).get('violations_total'),
        checker_finding=checker_evidence,
        offline_finding=offline_evidence,
        round_finding=finding,
        checker_attribution=attribution,
        injected_faults=injected,
        issues=issues,
        complete=not issues,
        fresh_mount=dict(image_sha256=image_sha, umount=umount, e2fsck=e2fsck,
                         before_mismatches=before_mismatch,
                         after_mismatches=after_mismatch),
        adaptation=adaptation_evidence(round_dir),
        coverage=dict(error=coverage['error'], saturated=coverage['saturated'],
                      raw_count=coverage['raw_count'],
                      pc_count=len(coverage['pcs']), edge_count=len(coverage['edges'])),
        error_points=[list(p) for p in points],
        error_point_keys=[list(k) for k in keys],
        error_returns=[list(r) for r in returns],
        error_points_sha256=sequence_digest(points),
        error_sequence_sha256=sequence_digest(returns),
        defect_signature=signature,
        # The five-stage funnel and the guard classes that close the gate.
        # Reported per execution so the campaign can sum them without the
        # one-off trace parsing that produced the 2026-11-30 numbers by hand.
        funnel=funnel_evidence(round_dir, policies, report.get('plans') or ()),
    )
    (round_dir / 'feedback.json').write_text(json.dumps(report, indent=2) + '\n')
    return dict(report=report, points=frozenset(points), keys=frozenset(keys),
                returns=frozenset(returns),
                pcs=coverage['pcs'], edges=coverage['edges'],
                coverage_error=coverage['error'], saturated=coverage['saturated'],
                complete=not issues, issues=issues, finding=finding,
                checker_evidence=checker_evidence, offline_evidence=offline_evidence,
                attribution=attribution, e2fsck=e2fsck, umount=umount,
                signature=signature)
