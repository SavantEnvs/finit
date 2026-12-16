/* finit .conf parser known-answer oracle (built with normal flags by mayhem/build.sh).
 *
 * Usage: conf_oracle FILE.conf...
 *
 * Feeds each file to conf_parse_file() the way finit reads /etc/finit.d/*.conf (runlevel 2,
 * so nothing BOOTSTRAP-gated runs), then prints every registered service's parsed fields and
 * the return code.  mayhem/test.sh diffs the output against mayhem/tests/conf-oracle.expected.
 * The inputs are the ones upstream's own namespace tests (test/conf-if.sh, test/conf-format.sh)
 * write (with /bin/true for the commands: upstream's serv/service.sh exist only in its test
 * sysroot), so the expected loaded/not-loaded set is the one those tests assert.
 *
 * Services are deleted and conf_reset_env() runs between files, so each file is independent.
 * SPDX-License-Identifier: MIT
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "finit.h"
#include "conf.h"
#include "svc.h"

extern int runlevel;

static void dump(void)
{
	svc_t *svc, *iter = NULL;
	char ident[MAX_IDENT_LEN];
	int i;

	for (svc = svc_iterator(&iter, 1); svc; svc = svc_iterator(&iter, 0)) {
		printf("  %s %s\n", svc_typestr(svc), svc_ident(svc, ident, sizeof(ident)));
		printf("    cmd=%s args=", svc->cmd);
		for (i = 1; i < MAX_NUM_SVC_ARGS && svc->args[i][0]; i++)
			printf("%s[%s]", i > 1 ? "," : "", svc->args[i]);
		printf("\n    desc=%s runlevels=%#x cond=%s\n", svc->desc, svc->runlevels, svc->cond);
		printf("    pidfile=%s user=%s group=%s env=%s\n",
		       svc->pidfile, svc->username, svc->group, svc->env);
		printf("    log=%d restart_max=%d killdelay=%d sighalt=%d pre=%s pre_tmo=%d\n",
		       svc->log.enabled, svc->restart_max, svc->killdelay, svc->sighalt,
		       svc->pre_script, svc->pre_tmo);
	}
}

int main(int argc, char *argv[])
{
	svc_t *svc, *iter = NULL;
	const char *v;
	int i, rc;

	for (i = 1; i < argc; i++) {
		const char *base = strrchr(argv[i], '/');

		runlevel = 2;
		rc = conf_parse_file(argv[i], 1);
		printf("%s rc=%d\n", base ? base + 1 : argv[i], rc);
		v = getenv("CONF_FORMAT_VAR");
		printf("  env CONF_FORMAT_VAR=%s\n", v ? v : "(unset)");
		dump();

		while ((svc = svc_iterator(&iter, 1)))
			svc_del(svc);
		conf_reset_env();
		svc_provides_reset();
	}

	return 0;
}
