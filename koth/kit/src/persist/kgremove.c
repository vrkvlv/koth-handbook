/* kgremove — evict an LD_PRELOAD rootkit from /etc/ld.so.preload.
 *
 *   gcc -O2 -static -s -o kgremove kgremove.c
 *
 * Static on purpose: whatever is in /etc/ld.so.preload is already injected into
 * every dynamically linked process on the box, including bash, rm, cat and the
 * shell you are typing in. Their fopen/open/unlink hooks will block or fake the
 * removal. A static binary links no libc at runtime, so the hooks never load.
 *
 *   kgremove            clear ld.so.preload, print what WAS there
 *   kgremove --list     print entries, change nothing
 *   kgremove --purge    clear it, then unlink every /lib|/usr/lib entry listed
 *
 * Exit: 0 removed / already clean, 1 could not write, 2 usage.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PRELOAD "/etc/ld.so.preload"
#define MAXFILE 8192

static char buf[MAXFILE];

static ssize_t slurp(void)
{
	int fd = open(PRELOAD, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = 0;
	return n;
}

int main(int argc, char **argv)
{
	int list_only = 0, purge = 0, i;
	ssize_t n;
	struct stat st;

	if (argc > 1) {
		for (i = 1; i < argc; i++) {
			if (!strcmp(argv[i], "--list"))
				list_only = 1;
			else if (!strcmp(argv[i], "--purge"))
				purge = 1;
			else {
				fprintf(stderr, "usage: kgremove [--list|--purge]\n");
				return 2;
			}
		}
	}

	if (stat(PRELOAD, &st) != 0) {
		printf("kgremove: %s absent, nothing to do\n", PRELOAD);
		return 0;
	}
	n = slurp();
	if (n < 0) {
		fprintf(stderr, "kgremove: read %s: %s\n", PRELOAD, strerror(errno));
		return 1;
	}
	if (n == 0) {
		printf("kgremove: %s is empty\n", PRELOAD);
		return 0;
	}

	if (list_only) {
		printf("%s", buf);
		return 0;
	}

	/* truncate, do not unlink: some images ship an empty file and the loader
	 * reads it on every exec; an empty file is the quiet, expected state. */
	int fd = open(PRELOAD, O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (fd < 0) {
		/* fall back to unlink+recreate */
		if (unlink(PRELOAD) != 0) {
			fprintf(stderr, "kgremove: cannot truncate or unlink %s: %s\n",
				PRELOAD, strerror(errno));
			fprintf(stderr, "kgremove: are you running a dynamically linked binary?\n");
			return 1;
		}
		fd = open(PRELOAD, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		if (fd < 0) {
			fprintf(stderr, "kgremove: recreate: %s\n", strerror(errno));
			return 1;
		}
	}
	fsync(fd);
	close(fd);

	printf("kgremove: %s cleared, was:\n", PRELOAD);
	printf("%s", buf);
	if (buf[n - 1] != '\n')
		putchar('\n');

	if (purge) {
		char *line = buf, *nl;
		while (line && *line) {
			nl = strchr(line, '\n');
			if (nl)
				*nl = 0;
			if (*line == '/') {
				if (unlink(line) == 0)
					printf("kgremove: removed %s\n", line);
				else
					printf("kgremove: keep   %s (%s)\n", line, strerror(errno));
			}
			line = nl ? nl + 1 : NULL;
		}
		/* a purged library is gone, so nothing is left to preload */
		fd = open(PRELOAD, O_WRONLY | O_TRUNC | O_CLOEXEC);
		if (fd >= 0)
			close(fd);
	}
	return 0;
}
