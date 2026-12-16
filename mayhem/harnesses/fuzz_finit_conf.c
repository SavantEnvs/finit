/* finit: .conf file parser (/etc/finit.conf, /etc/finit.d/*.conf).
 *
 * The input is written to a scratch NAME.conf under $TMPDIR and parsed
 * with the public conf_parse_file(file, is_rcsd), exactly what
 * conf_reload() does for every file in /etc/finit.d: the libconfuse
 * new-format parser (conf_parse_cfg: service/task/run/sysv/tty
 * translation, cgroup, rlimit, env, if/provides), and on a parse error
 * the legacy one-line parser (legacy_parse_conf), both feeding
 * service_register()'s option-line parser.
 *
 * finit runs in runlevel 2 here, not S (bootstrap): the bootstrap-only
 * directives (mknod, modules) run commands with run_interactive() and
 * kmod_load(), which a fuzzer must not do; upstream gates them on
 * BOOTSTRAP, so they are parsed but not executed.  That is finit's own
 * behaviour for a .conf read after boot (initctl reload).
 *
 * State: an input can change process-global state that is not
 * BOOTSTRAP-gated: env {} / environment {} / KEY=VAL lines call setenv()
 * and grow conf.c's env_list, the svc list and its provides, and the
 * globals the static settings write (runlevel, cfglevel, readiness, log
 * size/count, shutdown, reboot-delay, reboot-watchdog, service-interval,
 * current cgroup, global rlimits).  All of it is put back after every
 * input, the way conf_reload() does before it re-reads the files:
 * services deleted, svc_provides_reset(), conf_reset_env() and then the
 * process environment restored to the snapshot taken before the first
 * input, and each global restored to its value from that snapshot.
 * $TMPDIR is read once, from the snapshot, so an input that sets TMPDIR
 * can't move later inputs' scratch file.  Nothing else carries over. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "finit.h"
#include "conf.h"
#include "svc.h"

extern int runlevel;
extern int service_interval;
extern char **environ;

static char tmpdir[256];
static char **saved_env;
static int saved_cfglevel, saved_readiness, saved_syncsec, saved_wdtreboot;
static int saved_log_size, saved_log_count, saved_service_interval;
static char *saved_sdown;
static struct rlimit saved_rlimit[RLIMIT_NLIMITS];

static void snapshot(void)
{
	const char *tmp = getenv("TMPDIR");
	size_t n = 0, i;

	if (!tmp || !*tmp || strlen(tmp) >= sizeof(tmpdir) - 32)
		tmp = "/tmp";
	strcpy(tmpdir, tmp);

	while (environ && environ[n])
		n++;
	saved_env = calloc(n + 1, sizeof(char *));
	if (!saved_env)
		abort();
	for (i = 0; i < n; i++)
		if (!(saved_env[i] = strdup(environ[i])))
			abort();

	saved_cfglevel = cfglevel;
	saved_readiness = readiness;
	saved_syncsec = syncsec;
	saved_wdtreboot = wdtreboot;
	saved_log_size = logfile_size_max;
	saved_log_count = logfile_count_max;
	saved_service_interval = service_interval;
	saved_sdown = sdown;
	memcpy(saved_rlimit, global_rlimit, sizeof(saved_rlimit));
}

static void restore(void)
{
	size_t i;

	/* finit's own reset first (frees env_list, unsetenv()s its keys) */
	conf_reset_env();
	clearenv();
	for (i = 0; saved_env[i]; i++) {
		char *eq = strchr(saved_env[i], '=');
		char *key;

		if (!eq)
			continue;
		key = strndup(saved_env[i], (size_t)(eq - saved_env[i]));
		if (!key)
			abort();
		setenv(key, eq + 1, 1);
		free(key);
	}

	svc_provides_reset();
	cfglevel = saved_cfglevel;
	readiness = saved_readiness;
	syncsec = saved_syncsec;
	wdtreboot = saved_wdtreboot;
	logfile_size_max = saved_log_size;
	logfile_count_max = saved_log_count;
	service_interval = saved_service_interval;
	if (sdown != saved_sdown) {
		free(sdown);
		sdown = saved_sdown;
	}
	cgroup_current[0] = 0;
	cgroup_settings_current[0] = 0;
	cgroup_delegate_current = 0;
	memcpy(global_rlimit, saved_rlimit, sizeof(global_rlimit));
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	char path[512];
	svc_t *svc, *iter = NULL;
	int fd;

	if (!initialized) {
		snapshot();
		initialized = 1;
	}

	snprintf(path, sizeof(path), "%s/fuzz-XXXXXX.conf", tmpdir);
	fd = mkstemps(path, 5);
	if (fd < 0)
		abort();
	if (size && write(fd, data, size) != (ssize_t)size)
		abort();
	close(fd);

	runlevel = 2;
	conf_parse_file(path, 1);

	while ((svc = svc_iterator(&iter, 1)))
		svc_del(svc);
	unlink(path);

	restore();
	return 0;
}
