/* kingd — KotH hill holder (static, no libc-version coupling).
 *
 *   gcc -O2 -static -s -o kingd kingd.c
 *
 * Modes:
 *   kingd -t TEAM                 run as daemon, hold /root/king.txt
 *   kingd -t TEAM --once          enforce once (safe to call from anywhere)
 *   kingd --status                print state, exit 0 if held by our tag
 *
 * What it does, in order, whenever the file is touched or every --interval ms:
 *   1. drops any bind/overlay mount sitting on the file or on /root
 *      (that is how the "mount trick" and kingkit keep a foreign king.txt);
 *   2. clears FS_IMMUTABLE_FL|FS_APPEND_FL so we can write;
 *   3. rewrites the tag, fsync;
 *   4. re-locks with FS_IMMUTABLE_FL|FS_APPEND_FL, and with --ro also
 *      bind-mounts the file read-only.
 *
 * Deliberately cheap: inotify + poll(), no busy loop. Everything is bypassed
 * by a static binary, so kingd itself must be static and is unaffected by any
 * LD_PRELOAD rootkit a competitor installs.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define DEF_KING "/root/king.txt"
#define LOCKFILE "/dev/shm/.kc.lock"

static char king[PATH_MAX] = DEF_KING;
static char pidfile[PATH_MAX] = "/dev/shm/.kc.pid";
static char lockpath[PATH_MAX] = LOCKFILE;
static char tag[256];
static size_t taglen;
static int verbose, ro_mode, status_only, once;
static int interval_ms = 250;
static volatile sig_atomic_t stop;

static void logmsg(const char *fmt, ...)
{
	if (!verbose)
		return;
	va_list ap;
	va_start(ap, fmt);
	fputs("[kingd] ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static void on_sig(int s)
{
	(void)s;
	stop = 1;
}

/* ---------- mount helpers ---------- */

/* Drop every mount whose mount point is the king file or /root itself.
 * mountinfo fields: 1 id, 2 parent, 3 maj:min, 4 root, 5 mount point. */
static int drop_mounts(void)
{
	FILE *f = fopen("/proc/self/mountinfo", "r");
	char line[4096], parent[PATH_MAX];
	int acted = 0;

	if (!f)
		return 0;
	snprintf(parent, sizeof parent, "%s", king);
	char *slash = strrchr(parent, '/');
	if (slash && slash != parent)
		*slash = '\0';
	else
		snprintf(parent, sizeof parent, "/");

	while (fgets(line, sizeof line, f)) {
		char *p = line, *mp = NULL;
		int fld = 0;

		for (; *p; p++) {
			if (*p != ' ')
				continue;
			if (++fld == 4) {	/* entering field 5 */
				mp = p + 1;
				break;
			}
		}
		if (!mp)
			continue;
		char *sp = strchr(mp, ' ');
		if (sp)
			*sp = '\0';
		if (!strcmp(mp, king) || !strcmp(mp, parent) || !strcmp(mp, "/root")) {
			if (umount2(mp, MNT_DETACH) == 0) {
				logmsg("umount2 %s", mp);
				acted++;
			}
		}
	}
	fclose(f);
	return acted;
}

/* ---------- fs flags ---------- */

static int flags_get(int fd, int *fl)
{
	return ioctl(fd, FS_IOC_GETFLAGS, fl);
}

static int flags_put(int fd, int fl)
{
	return ioctl(fd, FS_IOC_SETFLAGS, &fl);
}

static int unlock_path(void)
{
	int fd = open(king, O_RDONLY | O_CLOEXEC);
	int fl;

	if (fd < 0)
		return -1;
	if (flags_get(fd, &fl) == 0) {
		int want = fl & ~(FS_IMMUTABLE_FL | FS_APPEND_FL);
		if (want != fl && flags_put(fd, want) == 0)
			logmsg("flags unlocked (%#x -> %#x)", fl, want);
	}
	close(fd);
	return 0;
}

static int lock_path(void)
{
	int fd = open(king, O_RDONLY | O_CLOEXEC);
	int fl;

	if (fd < 0)
		return -1;
	if (flags_get(fd, &fl) == 0) {
		int want = fl | FS_IMMUTABLE_FL | FS_APPEND_FL;
		if (want != fl && flags_put(fd, want) != 0)
			logmsg("flags_put failed: %s (fs without immutable support?)",
			       strerror(errno));
	}
	close(fd);
	return 0;
}

static void bind_ro(void)
{
	/* A bind mount survives `chattr -i` and needs umount2 to defeat. */
	if (mount(king, king, NULL, MS_BIND, NULL) != 0) {
		logmsg("bind mount failed: %s", strerror(errno));
		return;
	}
	if (mount(king, king, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) != 0)
		logmsg("remount ro failed: %s", strerror(errno));
	else
		logmsg("bind-mounted %s read-only", king);
}

/* ---------- content ---------- */

/* 1 = file content already equals our tag (ignoring trailing whitespace) */
static int held(void)
{
	char buf[512];
	ssize_t n;
	int fd = open(king, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n < 0)
		return 0;
	buf[n] = '\0';
	while (n > 0 && isspace((unsigned char)buf[n - 1]))
		buf[--n] = '\0';
	return n == (ssize_t)taglen && !memcmp(buf, tag, taglen);
}

static int write_tag(void)
{
	int fd;
	size_t off = 0;

	fd = open(king, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0) {
		logmsg("open for write failed: %s", strerror(errno));
		return -1;
	}
	while (off < taglen) {
		ssize_t w = write(fd, tag + off, taglen - off);
		if (w <= 0) {
			logmsg("write failed: %s", strerror(errno));
			close(fd);
			return -1;
		}
		off += (size_t)w;
	}
	if (write(fd, "\n", 1) < 0)
		logmsg("newline write failed: %s", strerror(errno));
	fsync(fd);
	close(fd);
	return 0;
}

/* Full enforcement pass. Returns number of corrective actions taken. */
static int enforce(void)
{
	int acted = 0;

	/* A symlink or a fifo at the scored path is always an attack. */
	struct stat st;
	if (lstat(king, &st) == 0 && !S_ISREG(st.st_mode)) {
		logmsg("non-regular file at %s -> replacing", king);
		unlink(king);
		acted++;
	}

	acted += drop_mounts() ? 1 : 0;

	if (held() && !ro_mode)
		return acted;

	unlock_path();
	if (!held()) {
		if (write_tag() == 0) {
			logmsg("tag rewritten: %s", tag);
			acted++;
		}
	}
	lock_path();
	if (ro_mode)
		bind_ro();
	return acted;
}

/* ---------- main ---------- */

static void usage(void)
{
	fprintf(stderr,
		"usage: kingd -t TEAM [--path /root/king.txt] [--interval MS] [--ro] [--once|--status] [-v]\n"
		"  --ro       also bind-mount the file read-only after each write\n"
		"  --once     enforce a single time and exit (no daemon, no lock)\n"
		"  --status   print tag/mount/flag state; exit 0 when held by TEAM\n");
}

static int status_print(void)
{
	int fd, fl = -1, n;
	char buf[512] = {0};

	fd = open(king, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		n = (int)read(fd, buf, sizeof buf - 1);
		if (n > 0)
			buf[n] = 0;
		if (flags_get(fd, &fl) != 0)
			fl = -1;
		close(fd);
	}
	char *nl = strchr(buf, '\n');
	if (nl)
		*nl = 0;
	/* machine-readable: flags is a letter set (i=immutable, a=append, -=none)
	 * so kothmon.sh can parse it without shelling out to the replaceable
	 * lsattr binary. */
	printf("path=%s content=\"%s\" flags=", king, buf);
	if (fl < 0)
		printf("?");
	else if ((fl & (FS_IMMUTABLE_FL | FS_APPEND_FL)) == 0)
		printf("-");
	else
		printf("%s%s", (fl & FS_IMMUTABLE_FL) ? "i" : "",
		       (fl & FS_APPEND_FL) ? "a" : "");
	printf(" held=%d\n", held());
	return held() ? 0 : 1;
}

int main(int argc, char **argv)
{
	int i, infd = -1, wd_file, lockfd = -1;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-t") || !strcmp(argv[i], "--tag")) {
			if (++i >= argc)
				goto bad;
			snprintf(tag, sizeof tag, "%s", argv[i]);
		} else if (!strcmp(argv[i], "-p") || !strcmp(argv[i], "--path")) {
			if (++i >= argc)
				goto bad;
			snprintf(king, sizeof king, "%s", argv[i]);
		} else if (!strcmp(argv[i], "--interval")) {
			if (++i >= argc)
				goto bad;
			interval_ms = atoi(argv[i]);
			if (interval_ms < 20)
				interval_ms = 20;
		} else if (!strcmp(argv[i], "--lock")) {
			if (++i >= argc)
				goto bad;
			snprintf(lockpath, sizeof lockpath, "%s", argv[i]);
		} else if (!strcmp(argv[i], "--pidfile")) {
			if (++i >= argc)
				goto bad;
			snprintf(pidfile, sizeof pidfile, "%s", argv[i]);
		} else if (!strcmp(argv[i], "--ro")) {
			ro_mode = 1;
		} else if (!strcmp(argv[i], "--once")) {
			once = 1;
		} else if (!strcmp(argv[i], "--status")) {
			status_only = 1;
		} else if (!strcmp(argv[i], "-v")) {
			verbose = 1;
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage();
			return 0;
		} else {
			goto bad;
		}
	}

	if (status_only) {
		if (!tag[0])
			goto bad;
		taglen = strlen(tag);
		return status_print();
	}

	if (!tag[0] || strlen(tag) > 200)
		goto bad;
	if (strpbrk(tag, "\r\n"))
		goto bad;
	taglen = strlen(tag);

	if (geteuid() != 0) {
		fprintf(stderr, "kingd: must run as root\n");
		return 1;
	}

	if (once) {
		enforce();
		return held() ? 0 : 1;
	}

	/* single instance; the lock lives in tmpfs so a reboot clears it */
	lockfd = open(lockpath, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if (lockfd < 0) {
		fprintf(stderr, "kingd: lock %s: %s\n", lockpath, strerror(errno));
		return 1;
	}
	if (flock(lockfd, LOCK_EX | LOCK_NB) != 0) {
		/* Another instance owns the lock. flock is released by the kernel when
		 * that process dies, so a busy lock means a live daemon, not a stale
		 * file. Say so instead of exiting silently: a silent exit looks like a
		 * successful start and hides a misconfigured interval or tag. */
		int have_pid = 0;
		if (pidfile[0]) {
			int pf = open(pidfile, O_RDONLY | O_CLOEXEC);
			if (pf >= 0) {
				char pb[32] = {0};
				if (read(pf, pb, sizeof pb - 1) > 0 && atoi(pb) > 0) {
					fprintf(stderr, "kingd: already running, pid %s", pb);
					have_pid = 1;
				}
				close(pf);
			}
		}
		if (!have_pid)
			fprintf(stderr, "kingd: another instance holds %s\n", lockpath);
		/* still make sure the hill is correct, then leave ownership alone */
		enforce();
		return have_pid ? 0 : 1;
	}

	signal(SIGTERM, on_sig);
	signal(SIGINT, on_sig);
	signal(SIGHUP, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, SIG_IGN);

	/* The pid matters: `pkill -f kingd` matches unrelated shells whose
	 * command line merely mentions the path, and a daemonised child is not
	 * the pid the caller started. Write the real pid after daemonising. */
	if (daemon(0, 0) != 0) {
		fprintf(stderr, "kingd: daemon: %s\n", strerror(errno));
		return 1;
	}
	if (pidfile[0]) {
		int pf = open(pidfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (pf >= 0) {
			char pb[32];
			int n = snprintf(pb, sizeof pb, "%d\n", (int)getpid());
			if (n > 0 && write(pf, pb, (size_t)n) < 0)
				logmsg("pidfile rewrite failed");
			close(pf);
		}
	}
	prctl(PR_SET_NAME, "[kworker/u8:1]", 0, 0, 0);
	umask(022);

	enforce();

	/* inotify on the directory catches replacement/mount-over/rename,
	 * the file watch catches content writes. */
	infd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	wd_file = -1;
	if (infd >= 0) {
		char parent[PATH_MAX];
		snprintf(parent, sizeof parent, "%s", king);
		char *sl = strrchr(parent, '/');
		if (sl && sl != parent) {
			*sl = '\0';
			inotify_add_watch(infd, parent,
						   IN_CREATE | IN_MOVED_TO | IN_DELETE |
						   IN_ATTRIB | IN_MOVED_FROM);
		}
		wd_file = inotify_add_watch(infd, king, IN_MODIFY | IN_ATTRIB |
							 IN_DELETE_SELF | IN_MOVE_SELF);
	}

	logmsg("holding %s as \"%s\" (interval %dms, ro=%d)", king, tag,
	       interval_ms, ro_mode);

	while (!stop) {
		struct pollfd p = { .fd = infd, .events = POLLIN };

		if (infd < 0) {
			struct timespec ts = { interval_ms / 1000,
					       (long)(interval_ms % 1000) * 1000000L };
			nanosleep(&ts, NULL);
		} else {
			/* The timeout is the safety net for things inotify cannot
			 * report (mount by another namespace, ioctl flag changes
			 * done on an already-open fd, a competitor's own daemon). */
			if (poll(&p, 1, interval_ms) > 0) {
				char buf[4096];
				while (read(infd, buf, sizeof buf) > 0)
					;
				/* the file may have been replaced: re-arm the watch */
				if (wd_file >= 0)
					inotify_rm_watch(infd, wd_file);
				wd_file = inotify_add_watch(infd, king,
							    IN_MODIFY | IN_ATTRIB |
							    IN_DELETE_SELF | IN_MOVE_SELF);
			}
		}
		enforce();
	}

	logmsg("exiting on signal");
	if (pidfile[0])
		unlink(pidfile);
	if (infd >= 0)
		close(infd);
	close(lockfd);
	return 0;

bad:
	usage();
	return 2;
}
