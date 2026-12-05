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


# e2fsck's problem lines, grouped by what they say about the on-disk state.
# The classes are the report's deduplication key: one class plus the injected
# exit is one defect, however many executions reproduced it.
#
# This table is derived from every non-zero e2fsck run recorded under
# results/ (2,446 rounds on 2026-12-01), not from a guess about what e2fsck
# might print. The test suite re-parses those files and fails if any problem
# record has no class, so a new e2fsck message cannot silently collapse back
# into the empty-signature bucket. A line may match more than one class (an
# Entry line is both a dirent problem and, say, a filetype problem); all
# matches are kept, as the original parser did.
E2FSCK_CLASSES = (
    ('ref_count', re.compile(r'Inode \d+ ref count', re.I)),
    ('unattached_inode', re.compile(r'Unattached inode', re.I)),
    ('deleted_inode', re.compile(r'deleted/unused inode', re.I)),
    ('filetype', re.compile(r'incorrect filetype', re.I)),
    ('block_bitmap', re.compile(r'Block bitmap differences', re.I)),
    ('inode_bitmap', re.compile(r'Inode bitmap differences', re.I)),
    ('bitmap_checksum', re.compile(r'block bitmap does not match checksum', re.I)),
    ('free_blocks', re.compile(r'Free blocks count wrong', re.I)),
    ('extent_checksum', re.compile(
        r'extent block passes checks, but checksum does not match extent', re.I)),
    ('i_blocks', re.compile(r'\bi_blocks is \d+, should be \d+', re.I)),
    # A block number at or past s_blocks_count. This is the direct evidence
    # that a resize published metadata for capacity the superblock never
    # accepted; the group-add seed (192 MiB device / 32768 blocks) produced it
    # at blocks 32770-32784 in the 2026-12-02 campaign.
    ('illegal_block', re.compile(r'illegal block', re.I)),
    # When more than ten blocks are illegal e2fsck stops listing them and asks
    # whether to clear the whole inode. That is one problem, not a new shape.
    ('invalid_inode', re.compile(r'Too many illegal blocks', re.I)),
    ('dtime', re.compile(r'Deleted inode \d+ has zero dtime', re.I)),
    ('dotdot', re.compile(r"'\.\.' in .* is .*, should be", re.I)),
    ('dir_link', re.compile(r'is a link to directory', re.I)),
    ('duplicate_entry', re.compile(r'Duplicate entry', re.I)),
    ('nonunique_name', re.compile(r'has a non-unique filename', re.I)),
    ('corrupt', re.compile(r'corrupt|superblock', re.I)),
    ('dirent', re.compile(r'^Entry ', re.I)),
    ('unclean', re.compile(r'not cleanly unmounted', re.I)),
)

# e2fsck's interactive questions. `-n` answers no, so the prompt itself is
# never a finding. A problem may share its line with the prompt
# ("Inode 23 ref count ... Fix? no"), which is why the pure-prompt test is
# separate from "the line ended with a prompt".
E2FSCK_PURE_PROMPT = re.compile(
    r'^(?:Fix|Clear|Abort|Ignore|Suppress)[? ]*'
    r'(?:messages|inode)?\??\s*(?:yes|no)$|'
    r'^(?:Connect to|Rename to)\b.*\?\s*(?:yes|no)$|^IGNORED\.$', re.I)
E2FSCK_INLINE_PROMPT = re.compile(r'\?\s*(?:yes|no)\s*$', re.I)
# ``IGNORED.`` terminates a per-block record. It is not a prompt the user can
# answer: e2fsck prints it because -n was given.
E2FSCK_IGNORED_END = re.compile(r'\bIGNORED\.\s*$', re.I)
E2FSCK_BOILERPLATE = ('e2fsck ', 'Pass ', '/tmp/', 'e2fsck_rc=')

# Kept as a union of the class patterns for callers that only need the old
# boolean "does this line describe a problem?" question. It is not used by
# e2fsck_evidence, which needs the class table and the record boundaries.
E2FSCK_FINDING = re.compile('|'.join(f'(?:{pattern.pattern})'
                                     for _, pattern in E2FSCK_CLASSES), re.I)


def defect_classes(lines):
    """Stable class names for e2fsck problem lines (order-preserving, unique)."""
    found = []
    for line in lines:
        for name, pattern in E2FSCK_CLASSES:
            if pattern.search(line) and name not in found:
                found.append(name)
    return found


def e2fsck_problem_records(text):
    """Split e2fsck output into problem records.

    e2fsck writes one problem as one or more lines followed by a prompt
    ("Fix? no", "Clear? no", "Connect to ...? no", "IGNORED."). Some problems
    carry the prompt on the same line ("Inode 23 ref count ... Fix? no"), and
    some action lines ("Marking / to be rebuilt.") belong to a problem but
    have no prompt of their own. Records are therefore accumulated until a
    blank line, a pass header, the file summary, or a pure prompt.

    ``IGNORED.`` ends a record too. e2fsck prints one line per illegal block
    ("Illegal block #2060 (32770) in inode 7.  IGNORED."), and treating the
    whole run as one record collapsed a hundred of them into a single string
    whose class set no longer said how many blocks were bad.

    The distinction that matters is between a *problem* line and a *prompt*
    line: treating every line ending in "? no" as a prompt dropped all of
    "Entry ... Clear? no" and "Inode ... Fix? no", which is why the earlier
    parser reported rc=4 with an empty finding list for those rounds.
    """
    records, pending = [], []

    def flush():
        if pending:
            records.append(' '.join(pending))
            pending.clear()

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(E2FSCK_BOILERPLATE):
            flush()
            continue
        if E2FSCK_PURE_PROMPT.match(line):
            flush()
            continue
        pending.append(line)
        if E2FSCK_INLINE_PROMPT.search(line) or E2FSCK_IGNORED_END.search(line):
            flush()
    flush()
    return records


def e2fsck_evidence(round_dir):
    text = read_text(Path(round_dir) / 'e2fsck.txt')
    match = re.search(r'e2fsck_rc=(\d+)', text)
    rc = int(match.group(1)) if match else None
    clean = rc == 0 and 'not cleanly unmounted' not in text
    problems = []
    for record in e2fsck_problem_records(text):
        classes = defect_classes([record])
        if not classes:
            # An unrecognized problem must not disappear into an empty
            # signature. Keep it as an explicit class and preserve the text so
            # the next analysis can add a real pattern instead of guessing.
            classes = ['unclassified']
        problems.append(dict(text=record, classes=classes))
    classes = []
    for problem in problems:
        for name in problem['classes']:
            if name not in classes:
                classes.append(name)
    if rc not in (0, None) and not problems:
        # e2fsck failed but printed nothing this parser recognises. Keep the
        # failure visible as its own signature instead of returning rc=4 with
        # an empty class list, which would merge every such round into one
        # anonymous defect. No recorded round on 2026-12-01 hits this path.
        problems.append(dict(text=f'e2fsck_rc={rc} with no parsed problem',
                             classes=['unclassified']))
        classes.append('unclassified')
    return dict(rc=rc, clean=clean,
                findings=[problem['text'] for problem in problems[:20]],
                classes=classes, problems=problems[:20])


# The checker reports a defect through two channels that do not always carry
# the same detail: the counter summary names the model counter that grew
# (``model_directory_link_count_violations``), while dmesg names the exit that
# recorded it (``model=directory_link_count source=...``). A snapshot-scan
# violation has only the counter channel -- dmesg prints
# ``snapshot violations=N`` without a model name -- so reading dmesg alone
# silently drops the attribution for exactly the defects the checker found on
# its own.
#
# The counter channel is the authoritative one for *which* models objected:
# the kernel's counter dump is generated from its model enum, so any
# ``model_<name>_violations`` counter that grew names a model. The alias table
# below only decides which names share a signature family (``bitmap``,
# ``xattr``, ``ea_references``, ``orphan``); a name with no alias keeps its own
# identity. It is deliberately not a closed list -- a model added to
# counter_models.c must not silently disappear from every signature, which is
# exactly what happened to a model that was missing from a previous
# hand-written regex table.
COUNTER_MODEL_ALIASES = {
    'inode_bitmap': 'bitmap',
    'block_bitmap': 'bitmap',
    'xattr_block_refs': 'xattr',
    'xattr_update_atomicity': 'xattr',
    'ea_references': 'ea_references',
    'orphan_file_entries': 'orphan',
}
COUNTER_MODEL_PREFIXES = (
    ('rename_', 'rename'),
    ('xattr_', 'xattr'),
    ('orphan_', 'orphan'),
    ('ea_', 'ea_references'),
)
COUNTER_MODEL_KEY = re.compile(r'^model_(.+)_violations$')


def model_family(name):
    """The signature family for one checker model name.

    Used for both channels: dmesg prints the raw kernel name
    (``xattr_block_refs``) while the counter dump is read through
    ``model_<name>_violations``. Without this, one defect could carry both
    ``xattr_block_refs`` and ``xattr`` in its model set depending on which
    channel happened to speak, and would then be counted as two signatures.
    """
    if name in COUNTER_MODEL_ALIASES:
        return COUNTER_MODEL_ALIASES[name]
    for prefix, family in COUNTER_MODEL_PREFIXES:
        if name.startswith(prefix):
            return family
    return name


def counter_model_name(key):
    """The signature family for one ``model_*_violations`` counter key."""
    match = COUNTER_MODEL_KEY.match(key)
    if not match:
        return None
    return model_family(match.group(1))


def counter_models(invariant):
    """Model names behind the counters that grew in this round."""
    names = []
    for key in (invariant or ()):
        name = counter_model_name(key)
        if name and name not in names:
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
        # ``source=`` is optional: some models print ``model=... ino=...``
        # without a source, and the old regex required both fields.
        match = re.search(r'EXT4 invariant violation: model=(\w+)(?: source=(\w+))?',
                          line)
        if not match:
            continue
        name = model_family(match.group(1))
        if name not in found:
            found.append(name)
        if match.group(2) and match.group(2) not in sources:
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


def prefill_evidence(round_dir):
    """The state the prefill left the filesystem in.

    ``prefill_rounds`` alone does not describe the state. ``guest-round.sh``
    appends 4 MiB blocks until one fails, so the last append can be a short
    write and the end usage varies: on 2026-12-02 the acl-mode rounds all
    recorded ``prefill_rounds=6`` yet ended at 26964, 26968 or 26972 used KiB.
    A controlled repeat (one base image, one program, four rounds) reproduced
    that spread and reached site 588 in none of them, so this field records
    the state for inspection; it is not a diagnosis of any missing point.
    """
    text = read_text(Path(round_dir) / 'prefill.txt')
    rounds = re.search(r'prefill_rounds=(\d+)', text)
    used = free = total = None
    for line in text.splitlines():
        match = re.match(r'/dev/\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%', line.strip())
        if match:
            total, used, free = (int(match.group(1)), int(match.group(2)),
                                 int(match.group(3)))
            break
    return dict(rounds=int(rounds.group(1)) if rounds else None,
                total_kb=total, used_kb=used, free_kb=free)


def plan_reached(plans):
    """Did every planned fault actually fire?

    A plan whose point was never entered proves nothing about that point: the
    program took a different path (here: the gate call failed earlier). Kept
    separate from "reached but produced no finding", which is a real
    non-reproduction.
    """
    plans = list(plans or ())
    if not plans:
        return None
    return all(plan.get('status') == 'injected' for plan in plans)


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


# A successful resize changes the filesystem's geometry inside the trace
# interval. The checker's snapshot trajectory then cannot pair the two sides,
# so it reports the same consequence blockers as a torn update
# (trajectory_snapshot_discontinuity + single_writer_unverified_episode) even
# though the before/after snapshots are stable and e2fsck is clean. Those
# blockers describe the operation, not a defect: the resize seeds for sites
# 593/597 produce exactly this pattern on their discovery round. They are
# excused only when the classification contains no persistent or
# operation-exit mismatch -- a real torn update still marks the round
# unusable.
RESIZE_CALLS = frozenset((
    'ioctl$EXT4_IOC_GROUP_ADD',
    'ioctl$EXT4_IOC_GROUP_EXTEND',
    'ioctl$EXT4_IOC_RESIZE_FS',
))
RESIZE_CONSEQUENCE_BLOCKERS = frozenset((
    'target:trajectory_snapshot_discontinuity',
    'target:single_writer_unverified_episode',
))


def resize_program(metadata):
    """Does this program contain a filesystem-geometry change?"""
    return any(call.get('name') in RESIZE_CALLS
               for call in (metadata.get('calls') or ()))


def resize_blocker_excusal(report, metadata, finding):
    """Consequence blockers explained by a resize rather than by a defect.

    Returns the blockers to excuse, or an empty list. Three conditions keep
    this from hiding a real defect:

    * the program contains a geometry-changing ioctl;
    * the only blockers are the two snapshot-pairing consequences;
    * the round produced no finding and the classifier saw no persistent or
      operation-exit mismatch.

    A round with a finding is never excused. That matters because the campaign
    ledger only charges a root cause for a complete round: excusing a
    defect-bearing round would silently drop it from ``root_causes``, while
    leaving it incomplete keeps the pre-existing behaviour (the finding is
    recorded in ``findings``, the ledger does not charge it).
    """
    if finding:
        return []
    if not resize_program(metadata):
        return []
    blockers = set(report.get('checker_blockers') or ())
    if not blockers or not blockers <= RESIZE_CONSEQUENCE_BLOCKERS:
        return []
    classes = report.get('checker_classifications') or {}
    if any(classes.get(name, 0) for name in
           ('persistent_mismatch', 'operation_exit_mismatch')):
        return []
    return sorted(blockers)


def mismatches(sample):
    try:
        return efi_feedback.snapshot_mismatches(sample)
    except (KeyError, TypeError):
        return None


def pair_evidence(round_dir, policies, report):
    evidence = dict(valid=False, anchor=None, anchor_order=None, events=[])
    by_site = {policy['site_id']: policy for policy in policies}
    try:
        candidates = {efi_feedback.identity(point)
                      for point in report.get('candidates', ())}
        points = set()
        last_order = 0
        for line in read_text(Path(round_dir) / 'joint.jsonl').splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get('kind') != 'error' or event.get('phase') != 'enter':
                continue
            point = efi_feedback.identity(event)
            order = event['order']
            if type(order) is not int or order <= last_order or point in points:
                return evidence
            if any(event[key] not in (0, 1) for key in
                   ('eligible', 'allowed', 'injected')):
                return evidence
            last_order = order
            points.add(point)
            evidence['events'].append(dict(
                zip(efi_feedback.KEYS, point), order=order,
                eligible=bool(event['eligible']), allowed=bool(event['allowed']),
                injected=bool(event['injected']),
                supported=bool(by_site.get(event['site_id'], {}).get('supported'))))
        plans = report.get('plans') or ()
        fired = [event for event in evidence['events'] if event['injected']]
        offered = {efi_feedback.identity(event) for event in evidence['events']
                   if event['eligible'] and event['allowed'] and event['supported']}
        if not report.get('complete') or report.get('issues') or len(plans) != 1 \
                or plans[0].get('status') != 'injected' or len(fired) != 1 \
                or report.get('session', {}).get('injected') != 1 \
                or candidates != offered:
            return evidence
        anchor = efi_feedback.identity(plans[0])
        if efi_feedback.identity(fired[0]) != anchor or anchor not in candidates:
            return evidence
        evidence.update(valid=True, anchor=list(anchor), anchor_order=fired[0]['order'])
    except (ValueError, KeyError, TypeError, AttributeError):
        return evidence
    return evidence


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
    # A resize changes the filesystem geometry inside the interval, so the
    # snapshot trajectory cannot pair its two sides. That is a property of the
    # operation, not a harness failure; excuse only the two consequence
    # blockers and only when the classifier saw no persistent or
    # operation-exit mismatch. The raw blockers stay in checker_blockers and
    # the excused ones are listed separately.
    resize_excused = resize_blocker_excusal(report, metadata, finding)
    if resize_excused:
        excused_issues = {f'checker:{blocker}' for blocker in resize_excused}
        issues = [issue for issue in issues if issue not in excused_issues]
        report['checker_excused_blockers'] = sorted(
            set(report.get('checker_excused_blockers') or ()) | set(resize_excused))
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
        checker_resize_excusal=resize_excused,
        injected_faults=injected,
        issues=issues,
        complete=not issues,
        fresh_mount=dict(image_sha256=image_sha, umount=umount, e2fsck=e2fsck,
                         before_mismatches=before_mismatch,
                         after_mismatches=after_mismatch),
        adaptation=adaptation_evidence(round_dir),
        prefill=prefill_evidence(round_dir),
        plan_reached=plan_reached(report.get('plans')),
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
    report['pair_evidence'] = pair_evidence(round_dir, policies, report)
    (round_dir / 'feedback.json').write_text(json.dumps(report, indent=2) + '\n')
    return dict(report=report, points=frozenset(points), keys=frozenset(keys),
                returns=frozenset(returns),
                pcs=coverage['pcs'], edges=coverage['edges'],
                coverage_error=coverage['error'], saturated=coverage['saturated'],
                complete=not issues, issues=issues, finding=finding,
                checker_evidence=checker_evidence, offline_evidence=offline_evidence,
                attribution=attribution, e2fsck=e2fsck, umount=umount,
                signature=signature, pair_evidence=report['pair_evidence'])
