/* procscan — list processes straight from /proc with raw syscalls.
 *
 *   gcc -O2 -static -s -o procscan procscan.c
 *
 * An LD_PRELOAD rootkit hides PIDs by filtering readdir()/getdents on /proc, so
 * `ls /proc`, `ps` and `top` all lose the same entries and cross-checking them
 * finds nothing. A static binary never loads the preload, so it sees the truth.
 *
 *   procscan                 all pids: pid gid comm
 *   procscan --hidden        only pids with gid != 0        (likely rootkits)
 *   procscan --gid 5005      only pids with that gid
 *   procscan --compare       pids visible to us but missing from `ps -e`
 *
 * Exit 0 always; output is meant to be read, not checked.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct linux_dirent64 {
	unsigned long long d_ino;
	long long d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[];
};

#define BUF 32768

static void read_comm(long pid, char *out, size_t n)
{
	char p[64];
	int fd;
	ssize_t r;

	snprintf(p, sizeof p, "/proc/%ld/comm", pid);
	fd = (int)syscall(SYS_openat, AT_FDCWD, p, O_RDONLY | O_CLOEXEC, 0);
	if (fd < 0) {
		snprintf(out, n, "?");
		return;
	}
	r = syscall(SYS_read, fd, out, n - 1);
	syscall(SYS_close, fd);
	if (r <= 0) {
		snprintf(out, n, "?");
		return;
	}
	out[r] = 0;
	char *nl = strchr(out, '\n');
	if (nl)
		*nl = 0;
}

static long read_gid(long pid)
{
	char p[64];
	struct stat st;

	snprintf(p, sizeof p, "/proc/%ld", pid);
	if (syscall(SYS_newfstatat, AT_FDCWD, p, &st, 0) != 0)
		return -1;
	return (long)st.st_gid;
}

int main(int argc, char **argv)
{
	int fd, n, hidden = 0, compare = 0;
	long want_gid = -1;
	char buf[BUF], comm[256];
	long pids[8192];
	int npids = 0, i;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--hidden"))
			hidden = 1;
		else if (!strcmp(argv[i], "--compare"))
			compare = 1;
		else if (!strcmp(argv[i], "--gid") && i + 1 < argc)
			want_gid = atol(argv[++i]);
		else {
			fprintf(stderr, "usage: procscan [--hidden|--gid N|--compare]\n");
			return 2;
		}
	}

	fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
	if (fd < 0) {
		perror("open /proc");
		return 1;
	}

	for (;;) {
		n = (int)syscall(SYS_getdents64, fd, buf, sizeof buf);
		if (n <= 0)
			break;
		for (int off = 0; off < n;) {
			struct linux_dirent64 *d = (void *)(buf + off);
			const char *name = d->d_name;
			off += d->d_reclen;
			if (name[0] < '0' || name[0] > '9')
				continue;
			long pid = strtol(name, NULL, 10);
			if (pid <= 0)
				continue;
			long gid = read_gid(pid);
			if (gid < 0)
				continue;	/* exited while scanning */
			if (hidden && gid == 0)
				continue;
			if (want_gid >= 0 && gid != want_gid)
				continue;
			read_comm(pid, comm, sizeof comm);
			if (compare) {
				if (npids < 8192)
					pids[npids++] = pid;
				continue;
			}
			printf("%-8ld %-6ld %s\n", pid, gid, comm);
		}
	}
	syscall(SYS_close, fd);

	if (compare) {
		/* ask ps, which is (probably) hooked, and diff */
		FILE *ps = popen("ps -e -o pid= 2>/dev/null", "r");
		static char seen[1 << 20];
		size_t used = 0;
		if (!ps) {
			perror("popen ps");
			return 0;
		}
		size_t r = fread(seen, 1, sizeof seen - 1, ps);
		seen[r] = 0;
		pclose(ps);
		used = r;
		(void)used;
		for (i = 0; i < npids; i++) {
			char needle[32];
			snprintf(needle, sizeof needle, "%ld", pids[i]);
			/* crude but sufficient: pid must appear as a standalone token */
			char *p = seen, *hit = NULL;
			while ((p = strstr(p, needle))) {
				char before = (p == seen) ? ' ' : p[-1];
				char after = p[strlen(needle)];
				if ((before == ' ' || before == '\n') &&
				    (after == ' ' || after == '\n' || after == 0)) {
					hit = p;
					break;
				}
				p += strlen(needle);
			}
			if (!hit) {
				long gid = read_gid(pids[i]);
				read_comm(pids[i], comm, sizeof comm);
				printf("hidden %-8ld gid=%-6ld %s\n", pids[i], gid, comm);
			}
		}
	}
	return 0;
}
