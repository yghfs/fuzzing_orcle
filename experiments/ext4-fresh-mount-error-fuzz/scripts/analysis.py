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


def e2fsck_evidence(round_dir):
    text = read_text(Path(round_dir) / 'e2fsck.txt')
    match = re.search(r'e2fsck_rc=(\d+)', text)
    rc = int(match.group(1)) if match else None
    clean = rc == 0 and 'not cleanly unmounted' not in text
    findings = [line for line in text.splitlines()
                if re.search(r'(Inode \d+ ref count|should be|corrupt|'
                             r'superblock|not cleanly unmounted|bitmap)', line, re.I)]
    return dict(rc=rc, clean=clean, findings=findings[:20])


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
    )
    (round_dir / 'feedback.json').write_text(json.dumps(report, indent=2) + '\n')
    return dict(report=report, points=frozenset(points), keys=frozenset(keys),
                returns=frozenset(returns),
                pcs=coverage['pcs'], edges=coverage['edges'],
                coverage_error=coverage['error'], saturated=coverage['saturated'],
                complete=not issues, issues=issues, finding=finding,
                checker_evidence=checker_evidence, offline_evidence=offline_evidence,
                attribution=attribution, e2fsck=e2fsck, umount=umount)
