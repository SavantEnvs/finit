/* keventd: kernel kobject uevent message parser.
 *
 * keventd recv()s a netlink datagram into its buffer, NUL-terminates it
 * at the received length (keventd.c uevent_cb: uevent_buf[len] = 0) and
 * hands it to uevent_parse(buf, len, &ev), which splits ACTION@DEVPATH
 * and the KEY=VALUE pairs in place.  The harness reproduces exactly that
 * contract on an exact-size heap copy, then queries the parsed event the
 * way the rule engine does (uevent_getenv, uevent_sysname,
 * uevent_action_str, uevent_setenv).  Nothing that touches the system
 * (devnode_add, firmware_load, rules RUN) is called.
 *
 * No state is kept across inputs. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "keventd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *keys[] = {
		"ACTION", "DEVPATH", "SUBSYSTEM", "DEVNAME", "DEVTYPE", "MAJOR",
		"MINOR", "MODALIAS", "DRIVER", "SEQNUM", "INTERFACE", "ID_PATH",
	};
	struct uevent ev;
	volatile size_t sink = 0;
	const char *s;
	char *buf;
	size_t i;

	/* keventd receives at most UEVENT_BUFFER_SIZE - 1 bytes. */
	if (size >= UEVENT_BUFFER_SIZE)
		return -1;

	buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = 0;

	if (uevent_parse(buf, size, &ev) == 0) {
		for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
			s = uevent_getenv(&ev, keys[i]);
			if (s)
				sink += strlen(s);
		}
		s = uevent_sysname(&ev);
		if (s)
			sink += strlen(s);
		s = uevent_action_str(ev.action);
		if (s)
			sink += strlen(s);
		if (ev.devname)
			sink += strlen(ev.devname);
		uevent_setenv(&ev, "ID_FUZZ", "1");
		uevent_setenv(&ev, "SUBSYSTEM", "overridden");
		s = uevent_getenv(&ev, "SUBSYSTEM");
		if (s)
			sink += strlen(s);
		uevent_env_free(&ev);
	}
	(void)sink;

	free(buf);
	return 0;
}
