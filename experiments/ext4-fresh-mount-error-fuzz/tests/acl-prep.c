/* Prepare the R-ACL-MODE precondition on the mounted filesystem.
 *
 *   acl-prep <mountpoint>
 *
 * Creates acla and aclb, gives both the same POSIX access ACL, and exits. The
 * point is that they end up sharing one external xattr block: a later chmod on
 * either one has to clone that block instead of rewriting it in place, and if
 * the filesystem is then full the clone fails with ENOSPC.
 *
 * The order matters and is why this is a separate helper rather than part of
 * the seed program: the ACL has to exist *before* the prefill loop fills the
 * filesystem. A seed that ran after the prefill got ENOSPC from fsetxattr and
 * never created an ACL at all, so acl_mode_consistency stayed at zero checks.
 *
 * The ACL bytes are the xattr representation of a POSIX ACL that
 * tools/victim.c "setacl <path> 5" writes in ext4-audit-repro: a u32 version 2
 * header followed by four 8-byte entries (tag u16, perm u16, id u32) for
 * user::rw-, group::r-x, mask::r-x, other::---.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static int make(const char *dir, const char *name)
{
	char path[512];
	uint8_t acl[4 + 4 * 8];
	uint32_t version = 2;
	uint16_t tags[4] = {0x01, 0x04, 0x10, 0x20};
	uint16_t perms[4] = {6, 5, 5, 0};
	int fd;

	snprintf(path, sizeof path, "%s/%s", dir, name);
	fd = open(path, O_CREAT | O_RDWR, 0755);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return 1;
	}
	close(fd);

	memcpy(acl, &version, 4);
	for (int i = 0; i < 4; i++) {
		uint32_t id = 0xffffffffU;
		uint8_t *entry = acl + 4 + i * 8;

		memcpy(entry, &tags[i], 2);
		memcpy(entry + 2, &perms[i], 2);
		memcpy(entry + 4, &id, 4);
	}
	if (setxattr(path, "system.posix_acl_access", acl, sizeof acl, 0)) {
		fprintf(stderr, "setxattr %s: %s\n", path, strerror(errno));
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: %s <mountpoint>\n", argv[0]);
		return 2;
	}
	if (make(argv[1], "acla") || make(argv[1], "aclb"))
		return 1;
	printf("ACL_PREP_OK\n");
	return 0;
}
