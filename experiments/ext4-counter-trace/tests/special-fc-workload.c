// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BLOCK_SIZE 4096
#define BLOCKS 64

static int seed_rmdir(const char *dir)
{
	char child_path[512];
	char child_file[1024];
	int childfd, child_file_fd;
	int dirfd;

	if (mkdir(dir, 0700) < 0)
		return -1;
	dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0)
		return -1;
	if (fsync(dirfd) < 0 || syncfs(dirfd) < 0) {
		close(dirfd);
		return -1;
	}
	close(dirfd);

	snprintf(child_path, sizeof(child_path), "%s/child", dir);
	if (mkdir(child_path, 0700) < 0)
		return -1;
	snprintf(child_file, sizeof(child_file), "%s/committed", child_path);
	child_file_fd = open(child_file,
				     O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
	if (child_file_fd < 0)
		return -1;
	if (write(child_file_fd, "C", 1) != 1 || fsync(child_file_fd) < 0) {
		close(child_file_fd);
		return -1;
	}
	close(child_file_fd);
	/*
	 * Commit the directory and its contents first.  The remove must be in a
	 * later transaction; otherwise fast-commit coalesces the create and remove
	 * and there is no EXT4_FC_TAG_UNLINK to replay.
	 */
	childfd = open(child_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (childfd < 0)
		return -1;
	if (fsync(childfd) < 0) {
		close(childfd);
		return -1;
	}
	close(childfd);
	dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0)
		return -1;
	if (fsync(dirfd) < 0 || syncfs(dirfd) < 0) {
		close(dirfd);
		return -1;
	}
	close(dirfd);

	if (unlink(child_file) < 0)
		return -1;
	childfd = open(child_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (childfd < 0)
		return -1;
	if (fsync(childfd) < 0) {
		close(childfd);
		return -1;
	}
	close(childfd);
	if (rmdir(child_path) < 0)
		return -1;
	dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0)
		return -1;
	if (fsync(dirfd) < 0) {
		close(dirfd);
		return -1;
	}
	close(dirfd);
	puts("fast_commit_ready rmdir=1");
	fflush(stdout);
	for (;;)
		pause();
}

static int verify_rmdir(const char *dir)
{
	char child_path[512];

	snprintf(child_path, sizeof(child_path), "%s/child", dir);
	if (access(child_path, F_OK) == 0 || errno != ENOENT)
		return -1;
	puts("fast_commit_rmdir_verify=ok");
	return 0;
}

static int seed_link_mode(const char *dir, int long_name)
{
	char path[512], alias[512];
	const char *alias_name = long_name ?
		"alias-name-longer-than-dname-inline-limit-0123456789" : "alias";
	int fd, dirfd;

	if (mkdir(dir, 0700) < 0)
		return -1;
	snprintf(path, sizeof(path), "%s/tracked", dir);
	fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	if (write(fd, "L", 1) != 1 || fsync(fd) < 0) {
		close(fd);
		return -1;
	}
	close(fd);
	dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0)
		return -1;
	if (fsync(dirfd) < 0 || syncfs(dirfd) < 0) {
		close(dirfd);
		return -1;
	}
	close(dirfd);
	snprintf(alias, sizeof(alias), "%s/%s", dir, alias_name);
	if (link(path, alias) < 0)
		return -1;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (fsync(fd) < 0) {
		close(fd);
		return -1;
	}
	close(fd);
	dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0)
		return -1;
	if (fsync(dirfd) < 0) {
		close(dirfd);
		return -1;
	}
	close(dirfd);
	printf("fast_commit_ready link=1 long_name=%d alias=%s\n",
	       long_name, alias_name);
	fflush(stdout);
	for (;;)
		pause();
}

static int verify_link_mode(const char *dir, int long_name)
{
	char path[512], alias[512];
	const char *alias_name = long_name ?
		"alias-name-longer-than-dname-inline-limit-0123456789" : "alias";
	struct stat st;

	snprintf(path, sizeof(path), "%s/tracked", dir);
	snprintf(alias, sizeof(alias), "%s/%s", dir, alias_name);
	if (stat(path, &st) < 0 || st.st_nlink != 2)
		return -1;
	if (stat(alias, &st) < 0 || st.st_nlink != 2)
		return -1;
	printf("fast_commit_link_verify=ok long_name=%d alias=%s\n",
	       long_name, alias_name);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 3 || (strcmp(argv[1], "seed-rmdir") &&
			  strcmp(argv[1], "verify-rmdir") &&
			  strcmp(argv[1], "seed-link") &&
			  strcmp(argv[1], "verify-link") &&
			  strcmp(argv[1], "seed-link-long") &&
			  strcmp(argv[1], "verify-link-long"))) {
		fprintf(stderr, "usage: %s seed-rmdir|verify-rmdir|seed-link|verify-link|seed-link-long|verify-link-long DIR\n",
				argv[0]);
		return 2;
	}
	if (!strcmp(argv[1], "seed-rmdir")) {
		if (seed_rmdir(argv[2]) < 0) {
			perror("fast-commit rmdir seed");
			return 1;
		}
	} else if (!strcmp(argv[1], "seed-link")) {
		if (seed_link_mode(argv[2], 0) < 0) {
			perror("fast-commit link seed");
			return 1;
		}
	} else if (!strcmp(argv[1], "seed-link-long")) {
		if (seed_link_mode(argv[2], 1) < 0) {
			perror("fast-commit long-link seed");
			return 1;
		}
	} else if (!strcmp(argv[1], "verify-rmdir")) {
		if (verify_rmdir(argv[2]) < 0) {
			perror("fast-commit rmdir verify");
			return 1;
		}
	} else if (!strcmp(argv[1], "verify-link")) {
		if (verify_link_mode(argv[2], 0) < 0) {
			perror("fast-commit link verify");
			return 1;
		}
	} else if (!strcmp(argv[1], "verify-link-long")) {
		if (verify_link_mode(argv[2], 1) < 0) {
			perror("fast-commit long-link verify");
			return 1;
		}
	}
	return 0;
}
