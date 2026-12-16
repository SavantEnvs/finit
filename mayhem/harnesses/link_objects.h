/* Shared libink object table for the mayhem harnesses and selftest.
 *
 * Registers one object at /org/example/Test with methods that read every
 * argument type libink's public reader API offers (link_call_read_*), a
 * privileged method, properties and a signal, so dispatch.c, builtin.c
 * (Introspect, Properties.Get/GetAll, Peer, Hello/AddMatch) and marshal.c
 * all have something real to work on.  The table itself is const. */
#ifndef MAYHEM_LINK_OBJECTS_H_
#define MAYHEM_LINK_OBJECTS_H_

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "link.h"

#define TEST_PATH  "/org/example/Test"
#define TEST_IFACE "org.example.Test1"

static int bad_args(link_call_t *call)
{
	return link_call_reply_error(call, "org.freedesktop.DBus.Error.InvalidArgs", "bad arguments");
}

static int m_echo(link_call_t *call, void *u)
{
	const char *s;
	link_writer_t *w;
	(void)u;
	if (link_call_read_string(call, &s) < 0)
		return bad_args(call);
	w = link_call_reply(call);
	if (!w)
		return -1;
	link_w_string(w, s);
	return 0;
}

static int m_add(link_call_t *call, void *u)
{
	uint32_t a, b;
	link_writer_t *w;
	(void)u;
	if (link_call_read_u32(call, &a) < 0 || link_call_read_u32(call, &b) < 0)
		return bad_args(call);
	w = link_call_reply(call);
	if (!w)
		return -1;
	link_w_u32(w, a + b);
	return 0;
}

static int m_mixed(link_call_t *call, void *u)
{
	uint8_t y; int b; uint64_t t; const char *o, *s;
	link_writer_t *w;
	(void)u;
	if (link_call_read_byte(call, &y) < 0 || link_call_read_bool(call, &b) < 0 ||
	    link_call_read_u64(call, &t) < 0 || link_call_read_path(call, &o) < 0 ||
	    link_call_read_string(call, &s) < 0)
		return bad_args(call);
	w = link_call_reply(call);
	if (!w)
		return -1;
	link_w_struct_begin(w);
	link_w_byte(w, y);
	link_w_bool(w, b);
	link_w_u64(w, t);
	link_w_path(w, o);
	link_w_string(w, s);
	link_w_struct_end(w);
	link_w_array_begin(w, 's');
	link_w_string(w, link_call_member(call));
	link_w_string(w, link_call_interface(call) ? link_call_interface(call) : "");
	link_w_array_end(w);
	return 0;
}

static int m_poke(link_call_t *call, void *u)
{
	uint8_t body[256];
	link_writer_t w;
	const char *s;
	ssize_t n;
	(void)u;
	if (link_call_read_string(call, &s) < 0)
		return bad_args(call);
	/* Fan a signal out through the match rules of this connection. */
	link_writer_init(&w, body, sizeof(body));
	link_w_string(&w, s);
	n = link_writer_finish(&w);
	if (n >= 0)
		link_connection_emit_signal(link_call_connection(call), TEST_PATH,
					    TEST_IFACE, "Poked", "s", body, (size_t)n);
	(void)link_call_reply(call);
	return 0;
}

static int p_name(link_writer_t *w, void *u)    { (void)u; link_w_string(w, "selftest"); return 0; }
static int p_version(link_writer_t *w, void *u) { (void)u; link_w_u32(w, 42); return 0; }

static const link_method_t test_methods[] = {
	{ .name = "Echo",  .in_sig = "s",     .out_sig = "s",         .handler = m_echo  },
	{ .name = "Add",   .in_sig = "uu",    .out_sig = "u",         .handler = m_add   },
	{ .name = "Mixed", .in_sig = "ybtos", .out_sig = "(ybtos)as", .handler = m_mixed },
	{ .name = "Poke",  .in_sig = "s",     .out_sig = "",          .flags = LINK_METHOD_PRIVILEGED,
	  .handler = m_poke },
	{ NULL, NULL, NULL, 0, NULL }
};

static const link_property_t test_props[] = {
	{ .name = "Name",    .sig = "s", .getter = p_name    },
	{ .name = "Version", .sig = "u", .getter = p_version },
	{ NULL, NULL, NULL }
};

static const link_signal_t test_signals[] = {
	{ .name = "Poked", .sig = "s" },
	{ NULL, NULL }
};

static const link_vtable_t test_vtable = {
	.interface  = TEST_IFACE,
	.methods    = test_methods,
	.properties = test_props,
	.signals    = test_signals,
};

static void quiet_logger(void *ud, const char *func, const char *msg)
{
	(void)ud; (void)func; (void)msg;
}

/* A unique socket path under $TMPDIR (default /tmp). */
static int make_sock_path(char *out, size_t len, const char *tag)
{
	const char *tmp = getenv("TMPDIR");
	char dir[96];

	if (!tmp || !*tmp || strlen(tmp) > 40)
		tmp = "/tmp";
	snprintf(dir, sizeof(dir), "%s/link-XXXXXX", tmp);
	if (!mkdtemp(dir))
		return -1;
	snprintf(out, len, "%s/%s.sock", dir, tag);
	return 0;
}

/* A fresh server on an existing socket path (link_server_new unlinks a
 * stale socket first; link_server_free unlinks it again). */
static link_server_t *new_test_server(const char *path)
{
	link_server_t *srv = NULL;

	link_set_logger(quiet_logger, NULL);
	if (link_server_new(&srv, path, 0600) < 0)
		return NULL;
	if (link_server_add_object(srv, TEST_PATH, &test_vtable, NULL) < 0) {
		link_server_free(srv);
		return NULL;
	}
	return srv;
}

static link_server_t *make_test_server(char *path, size_t len, const char *tag)
{
	if (make_sock_path(path, len, tag) < 0)
		return NULL;
	return new_test_server(path);
}

#endif
