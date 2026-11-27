/*
 * fsatrace shared library - intercepts file system calls
 *
 * On macOS: Uses DYLD_INTERPOSE (__DATA,__interpose section)
 *           Calls to original functions from within this library go directly
 *           to the originals - DYLD_INTERPOSE only affects external callers.
 *
 * On Linux: Uses LD_PRELOAD with dlsym(RTLD_NEXT) to get originals.
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/mman.h>
#include <limits.h>
#include <stdbool.h>
#include <stdarg.h>
#include <errno.h>
#include <assert.h>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <dlfcn.h>

#include "../emit.h"
#include "../fsatrace.h"
#include "../proc.h"

static const int  wmode = O_RDWR | O_WRONLY | O_APPEND | O_CREAT | O_TRUNC;
static const bool debug = false;

#define D                                                                 \
	do {                                                              \
		char b[PATH_MAX];                                         \
		if (!debug)                                               \
			break;                                            \
		procPath(b);                                              \
		fprintf(stderr, "%s:%d %s\n", b, getpid(), __FUNCTION__); \
		fflush(stderr);                                           \
	} while (0)
#define DD                                                         \
	do {                                                       \
		char b[PATH_MAX];                                  \
		if (!debug)                                        \
			break;                                     \
		procPath(b);                                       \
		fprintf(stderr, "%s:%d /%s ->%lld\n", b, getpid(), \
		    __FUNCTION__, (long long)r);                   \
		fflush(stderr);                                    \
	} while (0)
#define DP                                                                  \
	do {                                                                \
		char b[PATH_MAX];                                           \
		if (!debug)                                                 \
			break;                                              \
		procPath(b);                                                \
		fprintf(                                                    \
		    stderr, "%s:%d %s %s\n", b, getpid(), __FUNCTION__, p); \
		fflush(stderr);                                             \
	} while (0)

#define SE int _oerrno = errno
#define RE errno = _oerrno

static void
err(const char *msg, int err)
{
	extern const char *__progname;
	if (debug)
		fprintf(stderr, "%s %s error: %x\n", __progname, msg, err);
}

static void
emit(int c, const char *p1)
{
	char ap[PATH_MAX];
	SE;
	emitOp(c, realpath(p1, ap), 0);
	RE;
}

static int
fdpath(int fd, char *ap, size_t sz)
{
	int ok;
#ifdef F_GETPATH
	ok = -1 != fcntl(fd, F_GETPATH, ap);
#else
	ssize_t written;
	char	fdp[100];
	snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", fd);
	ap[0] = 0;
	written = readlink(fdp, ap, sz);
	ok = written >= 0 && written < sz;
	if (ok)
		ap[written] = 0;
#endif
	if (!ok)
		ap[0] = 0;
	return ok;
}

static void
fdemit(int c, int fd)
{
	char ap[PATH_MAX];
	int  ok;
	SE;
	ok = fdpath(fd, ap, sizeof(ap));
	emitOp(c, ok ? ap : 0, 0);
	RE;
}

static void __attribute((constructor(101))) init()
{
	int r;
	D;
	r = emitInit();
	if (r)
		err("init", r);
	else {
		char b[PATH_MAX];
		procPath(b);
		emit('r', b);
	}
	DD;
}

static void __attribute((destructor(101))) term()
{
	int r;
	r = emitTerm();
	D;
	if (r)
		err("term", r);
	DD;
}

/*
 * =============================================================================
 * macOS: Use DYLD_INTERPOSE
 *
 * Key insight: When called from within this library, function calls go to
 * the original implementations. DYLD_INTERPOSE only redirects calls from
 * OTHER binaries. So we can call open(), fopen(), etc. directly without
 * needing dlsym(RTLD_NEXT).
 * =============================================================================
 */
#ifdef __APPLE__

/* DYLD_INTERPOSE macro - creates entries in __DATA,__interpose section */
#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static struct { \
		const void *replacement; \
		const void *replacee; \
	} _interpose_##_replacement __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(unsigned long)&_replacement, \
		(const void *)(unsigned long)&_replacee \
	}

/* Avoid recursive tracing during path resolution */
static volatile int nested = 0;

/* Helper for realpathat - uses original openat directly */
static char *
realpathat(int ifd, const char *p, char *ap, size_t sz)
{
	int f;
	int ok;
	int fd;
	int cur = ifd == AT_FDCWD;

	if (cur)
		fd = openat(AT_FDCWD, ".", O_RDONLY, 0);
	else
		fd = ifd;
	f = openat(fd, p, O_RDONLY, 0);
	ok = fdpath(f, ap, sz);
	close(f);
	if (cur)
		close(fd);
	return ok ? ap : NULL;
}

static void
atemit(int c, int fd, const char *p, char *pp)
{
	char ap[PATH_MAX];
	SE;
	emitOp(c, realpathat(fd, p, ap, sizeof(ap)), pp);
	RE;
}

/* Wrapper functions - call originals directly (no dlsym needed) */

FILE *
fsat_fopen(const char *p, const char *m)
{
	FILE *r;
	DP;
	r = fopen(p, m);  /* calls original */
	if (r)
		emit(strchr(m, 'r') ? 'r' : 'w', p);
	DD;
	return r;
}

int
fsat_open(const char *p, int f, ...)
{
	int r;
	mode_t m = 0;
	DP;
	if (f & O_CREAT) {
		va_list ap;
		va_start(ap, f);
		m = (mode_t)va_arg(ap, int);  /* mode_t promoted to int */
		va_end(ap);
	}
	r = open(p, f, m);  /* calls original */
	if (r >= 0)
		emit(f & wmode ? 'w' : 'r', p);
	DD;
	return r;
}

int
fsat_openat(int fd, const char *p, int f, ...)
{
	int r;
	mode_t m = 0;
	DP;
	if (f & O_CREAT) {
		va_list ap;
		va_start(ap, f);
		m = (mode_t)va_arg(ap, int);  /* mode_t promoted to int */
		va_end(ap);
	}
	r = openat(fd, p, f, m);  /* calls original */
	if (r >= 0)
		fdemit(f & wmode ? 'w' : 'r', r);
	DD;
	return r;
}

int
fsat_rename(const char *p1, const char *p2)
{
	int   r;
	char  b1[PATH_MAX];
	char *rp1 = realpath(p1, b1);
	D;
	r = rename(p1, p2);  /* calls original */
	if (!r) {
		char  b2[PATH_MAX];
		char *rp2 = realpath(p2, b2);
		emitOp(rp1 ? 'm' : 'M', rp2, rp1);
	}
	DD;
	return r;
}

int
fsat_renamex_np(const char *p1, const char *p2, unsigned fl)
{
	int   r;
	char  b1[PATH_MAX];
	char *rp1 = realpath(p1, b1);
	D;
	r = renamex_np(p1, p2, fl);  /* calls original */
	if (!r) {
		char  b2[PATH_MAX];
		char *rp2 = realpath(p2, b2);
		emitOp(rp1 ? 'm' : 'M', rp2, rp1);
	}
	DD;
	return r;
}

int
fsat_renameat(int fd1, const char *p1, int fd2, const char *p2)
{
	int r;
	D;
	char b[PATH_MAX];
	realpathat(fd1, p1, b, sizeof(b));
	r = renameat(fd1, p1, fd2, p2);  /* calls original */
	if (!r)
		atemit('m', fd2, p2, b);
	DD;
	return r;
}

int
fsat_renameatx_np(int fd1, const char *p1, int fd2, const char *p2, unsigned fl)
{
	int  r;
	char b[PATH_MAX];
	D;
	realpathat(fd1, p1, b, sizeof(b));
	r = renameatx_np(fd1, p1, fd2, p2, fl);  /* calls original */
	if (!r)
		atemit('m', fd2, p2, b);
	DD;
	return r;
}

int
fsat_unlink(const char *p)
{
	int   r;
	char  b[PATH_MAX];
	char *rp;
	DP;
	rp = realpath(p, b);
	r = unlink(p);  /* calls original */
	if (!r)
		emitOp('d', rp, 0);
	DD;
	return r;
}

int
fsat_unlinkat(int fd, const char *p, int f)
{
	int r;
	DP;
	char  b[PATH_MAX];
	char *rp = realpathat(fd, p, b, sizeof(b));
	r = unlinkat(fd, p, f);  /* calls original */
	if (!r)
		emitOp(rp ? 'd' : 'D', rp ? rp : p, 0);
	DD;
	return r;
}

int
fsat_futimes(int fd, const struct timeval t[2])
{
	int r;
	D;
	r = futimes(fd, t);  /* calls original */
	if (!r)
		fdemit('t', fd);
	DD;
	return r;
}

int
fsat_utimes(const char *p, const struct timeval t[2])
{
	int r;
	DP;
	r = utimes(p, t);  /* calls original */
	if (!r)
		emit('t', p);
	DD;
	return r;
}

int
fsat_fstat(int fd, struct stat *buf)
{
	int r;
	D;
	nested++;
	r = fstat(fd, buf);  /* calls original */
	if (!r && nested == 1)
		fdemit('q', fd);
	nested--;
	DD;
	return r;
}

int
fsat_stat(const char *p, struct stat *buf)
{
	int r;
	DP;
	nested++;
	r = stat(p, buf);  /* calls original */
	if (!r && nested == 1)
		emit('q', p);
	nested--;
	DD;
	return r;
}

int
fsat_access(const char *p, int m)
{
	int r;
	DP;
	nested++;
	r = access(p, m);  /* calls original */
	if (!r && nested == 1)
		emit('q', p);
	nested--;
	DD;
	return r;
}

int
fsat_lstat(const char *restrict p, struct stat *buf)
{
	int r;
	DP;
	nested++;
	r = lstat(p, buf);  /* calls original */
	if (!r && nested == 1)
		emit('q', p);
	nested--;
	DD;
	return r;
}

int
fsat_fstatat(int fd, const char *p, struct stat *buf, int flag)
{
	int r;
	DP;
	r = fstatat(fd, p, buf, flag);  /* calls original */
	if (!r)
		atemit('q', fd, p, NULL);
	DD;
	return r;
}

/* Register interpositions */
DYLD_INTERPOSE(fsat_fopen, fopen);
DYLD_INTERPOSE(fsat_open, open);
DYLD_INTERPOSE(fsat_openat, openat);
DYLD_INTERPOSE(fsat_rename, rename);
DYLD_INTERPOSE(fsat_renamex_np, renamex_np);
DYLD_INTERPOSE(fsat_renameat, renameat);
DYLD_INTERPOSE(fsat_renameatx_np, renameatx_np);
DYLD_INTERPOSE(fsat_unlink, unlink);
DYLD_INTERPOSE(fsat_unlinkat, unlinkat);
DYLD_INTERPOSE(fsat_futimes, futimes);
DYLD_INTERPOSE(fsat_utimes, utimes);
DYLD_INTERPOSE(fsat_fstat, fstat);
DYLD_INTERPOSE(fsat_stat, stat);
DYLD_INTERPOSE(fsat_lstat, lstat);
DYLD_INTERPOSE(fsat_fstatat, fstatat);
DYLD_INTERPOSE(fsat_access, access);

#endif /* __APPLE__ */

/*
 * =============================================================================
 * Linux: Use LD_PRELOAD with symbol overriding (original approach)
 * =============================================================================
 */
#ifdef __linux__

static void
resolv(void **p, const char *n)
{
	if (!*p) {
		SE;
		*p = dlsym(RTLD_NEXT, n);
		RE;
	}
	assert(*p);
}

#define R(f) resolv((void **)&o##f, #f)

static char *
realpathat(int ifd, const char *p, char *ap, size_t sz)
{
	int f;
	int ok;
	int fd;
	int cur = ifd == AT_FDCWD;
	static int (*oopenat)(int, const char *, int, mode_t) = 0;
	R(openat);
	if (cur)
		fd = oopenat(AT_FDCWD, ".", O_RDONLY, 0);
	else
		fd = ifd;
	f = oopenat(fd, p, O_RDONLY, 0);
	ok = fdpath(f, ap, sz);
	close(f);
	if (cur)
		close(fd);
	return ok ? ap : NULL;
}

static void
atemit(int c, int fd, const char *p, char *pp)
{
	char ap[PATH_MAX];
	SE;
	emitOp(c, realpathat(fd, p, ap, sizeof(ap)), pp);
	RE;
}

FILE *
fopen(const char *p, const char *m)
{
	FILE *r;
	static FILE *(*ofopen)(const char *, const char *) = 0;
	DP;
	R(fopen);
	r = ofopen(p, m);
	if (r)
		emit(strchr(m, 'r') ? 'r' : 'w', p);
	DD;
	return r;
}

FILE *
fopen64(const char *p, const char *m)
{
	FILE *r;
	static FILE *(*ofopen64)(const char *, const char *) = 0;
	DP;
	R(fopen64);
	r = ofopen64(p, m);
	if (r)
		emit(strchr(m, 'r') ? 'r' : 'w', p);
	DD;
	return r;
}

int
open(const char *p, int f, mode_t m)
{
	int r;
	static int (*oopen)(const char *, int, mode_t) = 0;
	DP;
	R(open);
	r = oopen(p, f, m);
	if (r >= 0)
		emit(f & wmode ? 'w' : 'r', p);
	DD;
	return r;
}

int
open64(const char *p, int f, mode_t m)
{
	int r;
	static int (*oopen64)(const char *, int, mode_t) = 0;
	DP;
	R(open64);
	r = oopen64(p, f, m);
	if (r >= 0)
		emit(f & wmode ? 'w' : 'r', p);
	DD;
	return r;
}

int
openat(int fd, const char *p, int f, mode_t m)
{
	int r;
	DP;
	static int (*oopenat)(int, const char *, int, mode_t) = 0;
	R(openat);
	r = oopenat(fd, p, f, m);
	if (r >= 0)
		fdemit(f & wmode ? 'w' : 'r', r);
	DD;
	return r;
}

int
openat64(int fd, const char *p, int f, mode_t m)
{
	int r;
	DP;
	static int (*oopenat64)(int, const char *, int, mode_t) = 0;
	R(openat64);
	r = oopenat64(fd, p, f, m);
	if (r >= 0)
		fdemit(f & wmode ? 'w' : 'r', r);
	DD;
	return r;
}

int
rename(const char *p1, const char *p2)
{
	int   r;
	char  b1[PATH_MAX];
	char *rp1 = realpath(p1, b1);
	static int (*orename)(const char *, const char *) = 0;
	D;
	R(rename);
	r = orename(p1, p2);
	if (!r) {
		char  b2[PATH_MAX];
		char *rp2 = realpath(p2, b2);
		emitOp(rp1 ? 'm' : 'M', rp2, rp1);
	}
	DD;
	return r;
}

int
unlink(const char *p)
{
	int   r;
	char  b[PATH_MAX];
	char *rp;
	static int (*ounlink)(const char *) = 0;
	DP;
	R(unlink);
	rp = realpath(p, b);
	r = ounlink(p);
	if (!r)
		emitOp('d', rp, 0);
	DD;
	return r;
}

int
unlinkat(int fd, const char *p, int f)
{
	int r;
	DP;
	char  b[PATH_MAX];
	char *rp = realpathat(fd, p, b, sizeof(b));
	static int (*ounlinkat)(int, const char *, int);
	R(unlinkat);
	r = ounlinkat(fd, p, f);
	if (!r)
		emitOp(rp ? 'd' : 'D', rp ? rp : p, 0);
	DD;
	return r;
}

int
__fxstat(int v, int fd, struct stat *restrict buf)
{
	int r;
	static int (*o__fxstat)(int, int, struct stat *restrict) = 0;
	D;
	R(__fxstat);
	r = o__fxstat(v, fd, buf);
	if (!r)
		fdemit('q', fd);
	DD;
	return r;
}

int
__xstat(int v, const char *restrict p, struct stat *restrict buf)
{
	int r;
	static int (*o__xstat)(
	    int, const char *restrict, struct stat *restrict) = 0;
	DP;
	R(__xstat);
	r = o__xstat(v, p, buf);
	if (!r)
		emit('q', p);
	DD;
	return r;
}

int
__xlstat(int v, const char *restrict p, struct stat *restrict buf)
{
	int r;
	static int (*o__xlstat)(
	    int, const char *restrict, struct stat *restrict) = 0;
	DP;
	R(__xlstat);
	r = o__xlstat(v, p, buf);
	if (!r)
		emit('q', p);
	DD;
	return r;
}

int
__lxstat(int v, const char *restrict p, struct stat *restrict buf)
{
	int r;
	static int (*o__lxstat)(
	    int, const char *restrict, struct stat *restrict) = 0;
	DP;
	R(__lxstat);
	r = o__lxstat(v, p, buf);
	if (!r)
		emit('q', p);
	DD;
	return r;
}

int
__fxstatat(int v, int fd, const char *p, struct stat *buf, int flag)
{
	int r;
	DP;
	static int (*o__fxstatat)(
	    int, int, const char *, struct stat *restrict, int) = 0;
	R(__fxstatat);
	r = o__fxstatat(v, fd, p, buf, flag);
	if (!r)
		atemit('q', fd, p, NULL);
	DD;
	return r;
}

int
utimensat(int fd, const char *p, const struct timespec ts[2], int flags)
{
	int r;
	static int (*outimensat)(
	    int, const char *, const struct timespec[2], int);
	DP;
	R(utimensat);
	r = outimensat(fd, p, ts, flags);
	if (!r)
		atemit('t', fd, p, NULL);
	DD;
	return r;
}

int
futimens(int fd, const struct timespec ts[2])
{
	int r;
	static int (*ofutimens)(int, const struct timespec[2]);
	D;
	R(futimens);
	r = ofutimens(fd, ts);
	if (!r)
		fdemit('t', fd);
	DD;
	return r;
}

#endif /* __linux__ */
