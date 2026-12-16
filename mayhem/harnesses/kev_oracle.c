/* keventd known-answer oracle (built with normal flags by mayhem/build.sh).
 *
 * Usage: kev_oracle RULES-FILE
 *
 * 1. uevent_parse() on a fixed kernel netlink datagram (the receive path keventd uses), and
 *    prints the parsed fields.
 * 2. rules_load() on RULES-FILE, prints every parsed key (class, operator, attr, value).
 * 3. rules_apply() of those rules to the event, prints what the rules engine assigned
 *    (mode/owner/group, NAME, SYMLINK+=, TAG+=, ENV{}, the RUN+= list; RUN is only queued,
 *    rules_run_cmds() is never called, and the rules use no PROGRAM/IMPORT{program}/ATTR).
 * mayhem/test.sh diffs the output against mayhem/tests/kev-oracle.expected.
 * SPDX-License-Identifier: MIT
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "keventd.h"
#include "rules.h"

static const char msg[] =
	"add@/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1\0"
	"ACTION=add\0"
	"DEVPATH=/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1\0"
	"SUBSYSTEM=block\0"
	"MAJOR=8\0"
	"MINOR=1\0"
	"DEVNAME=sda1\0"
	"DEVTYPE=partition\0"
	"PARTN=1\0"
	"SEQNUM=4711\0";

static const char *s(const char *p)
{
	return p ? p : "(null)";
}

int main(int argc, char *argv[])
{
	struct rule_list list = TAILQ_HEAD_INITIALIZER(list);
	struct uevent ev;
	struct rule *r;
	char buf[sizeof(msg)];
	int i, n = 0;

	if (argc != 2) {
		fprintf(stderr, "usage: %s RULES-FILE\n", argv[0]);
		return 2;
	}

	memcpy(buf, msg, sizeof(msg));
	if (uevent_parse(buf, sizeof(msg) - 1, &ev)) {
		printf("uevent_parse failed\n");
		return 1;
	}
	printf("action=%s devpath=%s\n", s(uevent_action_str(ev.action)), s(ev.devpath));
	printf("subsystem=%s devname=%s devtype=%s major=%d minor=%d seqnum=%s\n",
	       s(ev.subsystem), s(ev.devname), s(ev.devtype), ev.major, ev.minor, s(ev.seqnum));
	printf("sysname=%s nenv=%d PARTN=%s\n", s(uevent_sysname(&ev)), ev.nenv,
	       s(uevent_getenv(&ev, "PARTN")));

	TAILQ_INIT(&list);
	printf("rules_load=%d\n", rules_load(&list, argv[1]));
	TAILQ_FOREACH(r, &list, link) {
		printf("rule %d line=%d nkeys=%d:", n++, r->lineno, r->nkeys);
		for (i = 0; i < r->nkeys; i++) {
			const struct rule_key *k = &r->keys[i];

			printf(" %d/%d", k->cls, k->op);
			if (k->attr)
				printf("{%s}", k->attr);
			printf("=\"%s\"/%d", s(k->value), k->pat_type);
		}
		printf("\n");
	}

	rules_apply(&list, &ev);
	printf("mode=%d:%o owner=%d:%d group=%d:%d name=%s\n",
	       ev.applied.has_mode, (unsigned)ev.applied.mode, ev.applied.has_owner,
	       (int)ev.applied.uid, ev.applied.has_group, (int)ev.applied.gid, s(ev.applied.name));
	for (i = 0; i < ev.applied.nsymlinks; i++)
		printf("symlink=%s\n", s(ev.applied.symlinks[i]));
	for (i = 0; i < ev.ntags; i++)
		printf("tag=%s\n", s(ev.tags[i]));
	for (i = 0; i < ev.applied.nruncmds; i++)
		printf("run=%s type=%d\n", s(ev.applied.run_cmds[i]), ev.applied.run_types[i]);
	printf("ID_ORACLE=%s ID_SKIPPED=%s\n", s(uevent_getenv(&ev, "ID_ORACLE")),
	       s(uevent_getenv(&ev, "ID_SKIPPED")));

	rules_free(&list);
	uevent_env_free(&ev);
	return 0;
}
