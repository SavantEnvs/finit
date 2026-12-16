/* keventd: udev .rules file parser.
 *
 * The input is written to a scratch file under $TMPDIR and loaded with
 * the public rules_load(list, path), which is what keventd does for every
 * file in /lib/udev/rules.d, /run/udev/rules.d and /etc/udev/rules.d
 * (line continuation, key/attr/op/value tokenizing, quoting, pattern
 * classification, IMPORT/RUN subtypes).  The rules are then freed.
 *
 * rules_apply() is deliberately not called: it fork()s and execs the
 * PROGRAM= / IMPORT{program} / RUN+= commands named in the rules, and a
 * fuzzer must not run arbitrary commands.
 *
 * No state is kept across inputs (the scratch file is removed). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "rules.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct rule_list list = TAILQ_HEAD_INITIALIZER(list);
	const char *tmp = getenv("TMPDIR");
	char path[512];
	int fd;

	if (!tmp || !*tmp)
		tmp = "/tmp";
	snprintf(path, sizeof(path), "%s/fuzz-XXXXXX.rules", tmp);
	fd = mkstemps(path, 6);
	if (fd < 0)
		abort();
	if (size && write(fd, data, size) != (ssize_t)size)
		abort();
	close(fd);

	TAILQ_INIT(&list);
	rules_load(&list, path);
	rules_free(&list);

	unlink(path);
	return 0;
}
