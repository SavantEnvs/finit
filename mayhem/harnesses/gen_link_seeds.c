/* Seed generator for the libink targets (not a fuzz target; run by hand
 * to (re)create mayhem/<target>/testsuite).  Builds well-formed D-Bus
 * frames with libink's own builders so the seeds match the wire format.
 *
 *   gen_link_seeds <outdir>   -> <outdir>/{server,attach,client}/NN.bin
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "internal.h"
#include "marshal.h"

static uint8_t out[16384];
static size_t outlen;

static void put(const void *p, size_t n) { memcpy(out + outlen, p, n); outlen += n; }

static ssize_t marshal(uint8_t *body, size_t cap, const char *sig, ...)
{
	va_list ap;
	ssize_t n;

	va_start(ap, sig);
	n = __marshal_va(body, cap, sig, ap);
	va_end(ap);
	return n;
}

static void call(uint32_t serial, const char *path, const char *iface, const char *member,
		 const char *dest, const char *sig, ...)
{
	uint8_t hdr[1024], body[1024];
	ssize_t hl, bl = 0;
	va_list ap;

	if (sig && *sig) {
		va_start(ap, sig);
		bl = __marshal_va(body, sizeof(body), sig, ap);
		va_end(ap);
	}
	hl = __msg_build_method_call(hdr, sizeof(hdr), serial, path, iface, member, dest, sig, (uint32_t)bl);
	put(hdr, (size_t)hl);
	put(body, (size_t)bl);
}

static void ret(uint32_t serial, uint32_t rs, const char *sig, ...)
{
	uint8_t hdr[1024], body[1024];
	ssize_t hl, bl = 0;
	va_list ap;

	if (sig && *sig) {
		va_start(ap, sig);
		bl = __marshal_va(body, sizeof(body), sig, ap);
		va_end(ap);
	}
	hl = __msg_build_return(hdr, sizeof(hdr), serial, rs, NULL, sig, (uint32_t)bl);
	put(hdr, (size_t)hl);
	put(body, (size_t)bl);
}

static void err(uint32_t serial, uint32_t rs, const char *name, const char *msg)
{
	uint8_t hdr[1024], body[1024];
	ssize_t hl, bl;

	bl = marshal(body, sizeof(body), "s", msg);
	hl = __msg_build_error(hdr, sizeof(hdr), serial, rs, NULL, name, "s", (uint32_t)bl);
	put(hdr, (size_t)hl);
	put(body, (size_t)bl);
}

static void sig(uint32_t serial, const char *s)
{
	uint8_t hdr[1024], body[1024];
	ssize_t hl, bl;

	bl = marshal(body, sizeof(body), "s", s);
	hl = __msg_build_signal(hdr, sizeof(hdr), serial, "/org/example/Test",
				"org.example.Test1", "Poked", "s", (uint32_t)bl);
	put(hdr, (size_t)hl);
	put(body, (size_t)bl);
}

static void save(const char *dir, const char *sub, int n)
{
	char path[512];
	FILE *fp;

	snprintf(path, sizeof(path), "%s/%s", dir, sub);
	mkdir(path, 0755);
	snprintf(path, sizeof(path), "%s/%s/%02d.bin", dir, sub, n);
	fp = fopen(path, "wb");
	fwrite(out, 1, outlen, fp);
	fclose(fp);
	outlen = 0;
}

/* The client-to-server frames every server seed carries after its prefix. */
static void calls(int which)
{
	const char *T = "/org/example/Test", *I = "org.example.Test1";

	switch (which) {
	case 0:
		call(1, "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "org.freedesktop.DBus", NULL);
		call(2, T, I, "Echo", NULL, "s", "hello");
		call(3, T, I, "Add", NULL, "uu", 40u, 2u);
		break;
	case 1:
		call(1, T, "org.freedesktop.DBus.Introspectable", "Introspect", NULL, NULL);
		call(2, T, "org.freedesktop.DBus.Properties", "Get", NULL, "ss", I, "Name");
		call(3, T, "org.freedesktop.DBus.Properties", "GetAll", NULL, "s", I);
		break;
	case 2:
		call(1, "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "org.freedesktop.DBus",
		     "s", "type='signal',interface='org.example.Test1',member='Poked'");
		call(2, T, I, "Poke", NULL, "s", "boo");
		call(3, T, I, "Mixed", NULL, "ybtos", 7, 1, (uint64_t)5, "/a/b", "str");
		break;
	default:
		call(1, T, "org.freedesktop.DBus.Peer", "Ping", NULL, NULL);
		call(2, T, "org.freedesktop.DBus.Peer", "GetMachineId", NULL, NULL);
		call(3, T, I, "Nope", NULL, "s", "x");
		call(4, "/nowhere", NULL, "Echo", NULL, "s", "y");
		break;
	}
}

int main(int argc, char *argv[])
{
	const char *dir = argc > 1 ? argv[1] : ".";
	int i;

	for (i = 0; i < 4; i++) {
		/* Server: SASL prefix; uid 0 claimed (matches a root runner,
		 * otherwise rejected and the frames still follow BEGIN). */
		put("\0AUTH EXTERNAL 30\r\nBEGIN\r\n", 26);
		calls(i);
		save(dir, "server", i);

		/* Attach: flag byte (root peer), then frames only. */
		put(i & 1 ? "\x01" : "\x03", 1);
		calls(i);
		save(dir, "attach", i);
	}

	put("OK 0123456789abcdef0123456789abcdef\r\n", 37);
	ret(1, 1, "s", "hello");
	ret(2, 2, "u", 3u);
	sig(3, "boo");
	save(dir, "client", 0);

	put("OK 0123456789abcdef0123456789abcdef\r\n", 37);
	err(1, 1, "org.freedesktop.DBus.Error.UnknownMethod", "no such method");
	ret(2, 2, "u", 3u);
	save(dir, "client", 1);

	put("OK 0123456789abcdef0123456789abcdef\r\n", 37);
	sig(1, "early");
	ret(2, 1, "s", "hello");
	ret(3, 2, "s", "not a u32");
	save(dir, "client", 2);

	return 0;
}
