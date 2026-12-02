#!/usr/bin/env python3
"""Host-only checks for the e2fsck and checker-model parsers.

These are the two attribution channels the campaign report depends on. A
missing e2fsck class, or a checker model that is not in the signature mapping,
turns a real defect into the empty-signature bucket -- where every distinct
problem is counted as one. The class table and the model mapping are therefore
tested against the same outputs the campaigns recorded, not against guesses.

    python3 -I tests/test-analysis.py
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
import sys  # noqa: E402
sys.path.insert(0, str(HERE / 'scripts'))
import analysis  # noqa: E402


SAMPLE = '''e2fsck 1.47.0 (5-Feb-2023)
Pass 1: Checking inodes, blocks, and sizes
Inode 23 ref count is 1, should be 2.  Fix? no

Inode 28, i_blocks is 64, should be 56.  Fix? no

Inode 5 extent block passes checks, but checksum does not match extent
\t(logical block 1280, physical block 3097, len 1)
Fix? no

Deleted inode 9 has zero dtime.  Fix? no

Pass 2: Checking directory structure
Duplicate entry 'linked' found.
\tMarking / (2) to be rebuilt.

Pass 3: Checking directory connectivity
Entry 'linked' in / (2) has a non-unique filename.
Rename to linked~0? no

Entry 'file0' in /file0 (12) is a link to directory /created-empty (27).
Clear? no

Entry 'created-empty' in / (2) has deleted/unused inode 27.  Clear? no

Entry 'created-empty' in / (2) has an incorrect filetype (was 1, should be 2).
Fix? no

'..' in /created-empty (27) is /file0 (12), should be / (2).
Fix? no

Pass 4: Checking reference counts
Unattached inode 31
Connect to /lost+found? no

Pass 5: Checking group summary information
Free blocks count wrong for group #0 (15070, counted=15071).
Fix? no

Free blocks count wrong (15070, counted=15071).
Fix? no

Block bitmap differences:  -1817
Fix? no

Inode bitmap differences:  -27
Fix? no

Block bitmap differences: Group 0 block bitmap does not match checksum.
IGNORED.

Illegal block #2060 (32770) in inode 7.  IGNORED.
Illegal block #3084 (32771) in inode 7.  IGNORED.
Too many illegal blocks in inode 7.
Clear inode? no

/tmp/example/image.ext4: ********** WARNING: Filesystem still has errors **********

/tmp/example/image.ext4: 27/4096 files (7.4% non-contiguous), 1318/16384 blocks
e2fsck_rc=4
'''


def test_e2fsck_classes_cover_every_recorded_shape():
    expected = {
        'ref_count', 'i_blocks', 'extent_checksum', 'dtime', 'duplicate_entry',
        'nonunique_name', 'dir_link', 'deleted_inode', 'filetype', 'dotdot',
        'unattached_inode', 'free_blocks', 'block_bitmap', 'inode_bitmap',
        'bitmap_checksum', 'dirent', 'illegal_block', 'invalid_inode',
    }
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'e2fsck.txt').write_text(SAMPLE)
        evidence = analysis.e2fsck_evidence(tmp)
    assert evidence['rc'] == 4 and not evidence['clean'], evidence
    missing = expected - set(evidence['classes'])
    assert not missing, f'missing e2fsck classes: {sorted(missing)}'
    assert evidence['problems'], 'no problem records were parsed'
    assert not any('unclassified' in problem['classes']
                   for problem in evidence['problems']), evidence['problems']


def test_problem_is_not_swallowed_by_its_prompt():
    """The old parser treated every line ending in "? no" as a prompt.

    "Entry ... Clear? no" and "Inode 23 ref count ... Fix? no" are problem
    lines with an inline prompt, not prompt-only lines. Dropping them is what
    produced rc=4 with an empty finding list.
    """
    records = analysis.e2fsck_problem_records(SAMPLE)
    joined = '\n'.join(records)
    assert 'ref count is 1' in joined
    assert 'deleted/unused inode 27' in joined
    assert 'Block bitmap differences:  -1817' in joined
    # Prompt-only lines and action lines must not become classes.
    classes = analysis.defect_classes(records)
    assert 'Fix? no' not in classes and 'IGNORED.' not in classes


def test_ignored_ends_each_illegal_block_record():
    """e2fsck prints one IGNORED. line per illegal block.

    Accumulating until a blank line merged a hundred of them into one record,
    so the class set no longer carried a per-block identity and the text grew
    to the whole run. Each block must be its own record.
    """
    records = analysis.e2fsck_problem_records(SAMPLE)
    illegal = [record for record in records if 'Illegal block #' in record]
    assert len(illegal) == 2, illegal
    assert all(record.count('IGNORED') == 1 for record in illegal), illegal
    too_many = [record for record in records if 'Too many illegal blocks' in record]
    assert len(too_many) == 1, too_many


def test_counter_models_keep_every_kernel_model():
    """Every model_<name>_violations counter must keep a signature identity.

    The closed COUNTER_MODELS table on 2026-12-01 dropped
    delalloc_global_reservation -- 402 violations across 201 rounds -- because
    it was not one of the nine hand-written regexes. The alias table now only
    decides which names share a family; an unknown name keeps its own.
    """
    invariant = {
        'model_delalloc_global_reservation_violations': 2,
        'model_block_bitmap_violations': 3,
        'model_inode_bitmap_violations': 4,
        'model_xattr_block_refs_violations': 1,
        'model_xattr_update_atomicity_violations': 1,
        'model_ea_references_violations': 1,
        'model_ea_inode_references_violations': 1,
        'model_orphan_file_entries_violations': 1,
        'model_directory_link_count_violations': 1,
        'model_mkdir_atomicity_violations': 1,
        'model_extent_blocks_violations': 1,
        'model_acl_mode_consistency_violations': 1,
        'model_inline_dir_conversion_violations': 1,
        'model_fileattr_atomicity_violations': 1,
        'model_migrate_postcondition_violations': 1,
        'model_flex_group_counts_violations': 1,
    }
    models = analysis.counter_models(invariant)
    assert 'delalloc_global_reservation' in models, models
    assert models.count('bitmap') == 1, models
    assert 'xattr' in models and 'ea_references' in models and 'orphan' in models
    for name in ('acl_mode_consistency', 'inline_dir_conversion',
                 'fileattr_atomicity', 'migrate_postcondition',
                 'flex_group_counts'):
        assert name in models, (name, models)
    # A model the kernel adds later must not disappear.
    assert analysis.counter_model_name('model_new_model_violations') == 'new_model'


def test_checker_models_accepts_source_less_lines():
    """delalloc_global_reservation prints model=... without source=...

    Requiring both fields dropped exactly the model that has no source name.
    The dmesg name is also folded through the same family aliases as the
    counter channel: otherwise a single defect carries both
    ``xattr_block_refs`` and ``xattr`` depending on which channel spoke.
    """
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'dmesg-before.txt').write_text('old\n')
        Path(tmp, 'dmesg.txt').write_text(
            'old\n'
            'EXT4 invariant violation: model=delalloc_global_reservation '
            'ino=12 expected=3 actual=2\n'
            'EXT4 invariant violation: model=directory_link_count '
            'source=unlink_error_entry_removed_link_count ino=12\n'
            'EXT4 invariant violation: model=xattr_block_refs ino=3\n')
        evidence = analysis.checker_models(tmp, {
            'model_delalloc_global_reservation_violations': 1,
            'model_directory_link_count_violations': 1,
            'model_xattr_block_refs_violations': 1,
        })
    assert evidence['models'] == ['delalloc_global_reservation',
                                  'directory_link_count', 'xattr'], evidence
    assert evidence['sources'] == ['unlink_error_entry_removed_link_count'], evidence
    assert evidence['counters'] == ['delalloc_global_reservation',
                                    'directory_link_count', 'xattr'], evidence


def test_unparsed_e2fsck_failure_is_never_an_empty_signature():
    """rc != 0 with no recognised problem must still produce a class."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'e2fsck.txt').write_text(
            'e2fsck 1.47.0\nPass 1: Checking inodes, blocks, and sizes\n'
            '/tmp/x/image.ext4: ********** WARNING: Filesystem still has errors **********\n'
            'e2fsck_rc=4\n')
        evidence = analysis.e2fsck_evidence(tmp)
    assert evidence['rc'] == 4
    assert evidence['classes'] == ['unclassified'], evidence
    assert evidence['problems'][0]['text'].startswith('e2fsck_rc=4')


def test_prefill_state_is_recorded_and_distinguishes_runs():
    """prefill_rounds alone does not describe the state the prefill left.

    All acl-mode rounds on 2026-12-02 recorded prefill_rounds=6 but ended at
    26964, 26968 or 26972 used KiB, so the round's end state has to travel with
    the evidence. This records the state; it does not claim the variance
    explains any particular missing site (see the campaign notes).
    """
    text = ('prefill_rounds=6\n'
            'Filesystem     1024-blocks  Used Available Capacity Mounted on\n'
            '/dev/loop0           27620 26964         0     100% /mnt/fuzz\n')
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'prefill.txt').write_text(text)
        evidence = analysis.prefill_evidence(tmp)
    assert evidence == dict(rounds=6, total_kb=27620, used_kb=26964, free_kb=0), evidence
    # No prefill file: an empty record, not an exception.
    with tempfile.TemporaryDirectory() as tmp:
        assert analysis.prefill_evidence(tmp) == dict(
            rounds=None, total_kb=None, used_kb=None, free_kb=None)


def test_plan_reached_distinguishes_missed_point_from_no_finding():
    """A plan whose point was never entered proves nothing about that point."""
    assert analysis.plan_reached([]) is None, 'discovery makes no claim'
    assert analysis.plan_reached([dict(status='injected')]) is True
    assert analysis.plan_reached([dict(status='not_reached')]) is False
    assert analysis.plan_reached([dict(status='injected'),
                                  dict(status='not_reached')]) is False


def test_resize_blockers_are_excused_only_for_resize():
    """A resize changes geometry, so its trajectory blockers are expected.

    The safety condition is that only the two consequence blockers are present
    and the classifier saw no persistent or operation-exit mismatch. A real
    torn update, a different blocker, or a program without a resize call must
    keep the round incomplete.
    """
    blockers = ['target:trajectory_snapshot_discontinuity',
                'target:single_writer_unverified_episode']
    resize = {'calls': [{'name': 'ioctl$EXT4_IOC_GROUP_ADD'}]}
    report = dict(checker_blockers=blockers,
                  checker_classifications={'transient_mismatch': 12})
    assert set(analysis.resize_blocker_excusal(report, resize, False)) == set(blockers)
    # Not a resize program: same evidence is a harness failure.
    assert analysis.resize_blocker_excusal(
        report, {'calls': [{'name': 'unlinkat'}]}, False) == []
    # A round that produced a finding is never excused: the ledger only
    # charges complete rounds, so excusing it would drop the root cause.
    assert analysis.resize_blocker_excusal(report, resize, True) == []
    # A persistent mismatch is evidence about the filesystem, not the pairing.
    report['checker_classifications']['persistent_mismatch'] = 1
    assert analysis.resize_blocker_excusal(report, resize, False) == []
    report['checker_classifications']['persistent_mismatch'] = 0
    # An unrelated blocker must not be excused by the resize explanation.
    report['checker_blockers'] = blockers + ['target:missing_confirmation']
    assert analysis.resize_blocker_excusal(report, resize, False) == []


def test_recorded_outputs_have_no_unclassified_problem():
    """Re-parse every e2fsck output this checkout still has.

    results/ is gitignored, so a fresh checkout skips this check rather than
    failing; when the evidence is present, a new e2fsck message must fail the
    suite instead of silently returning to the empty-signature bucket.
    """
    results = HERE / 'results'
    if not results.is_dir():
        print('skip: no results/ directory')
        return
    paths = sorted(results.glob('*/program-*/*/e2fsck.txt'))
    if not paths:
        print('skip: no recorded e2fsck.txt files')
        return
    unclassified = []
    parsed = 0
    for path in paths:
        text = path.read_text(errors='replace')
        if 'e2fsck_rc=0' in text:
            continue
        parsed += 1
        evidence = analysis.e2fsck_evidence(path.parent)
        for problem in evidence['problems']:
            if 'unclassified' in problem['classes']:
                unclassified.append((str(path), problem['text']))
    assert parsed, 'no non-zero e2fsck outputs found'
    assert not unclassified, unclassified[:5]
    print(f'checked {parsed} non-zero e2fsck outputs')


def main():
    tests = [value for name, value in sorted(globals().items())
             if name.startswith('test_')]
    failures = 0
    for test in tests:
        try:
            test()
            print(f'ok   {test.__name__}')
        except AssertionError as exc:
            failures += 1
            print(f'FAIL {test.__name__}: {exc}')
    print(f'{len(tests) - failures}/{len(tests)} passed')
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
