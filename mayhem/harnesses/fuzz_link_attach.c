/* libink pre-authenticated peer: link_server_attach() + D-Bus frames.
 *
 * The SASL phase is skipped (as for a broker or an outbound peer that
 * finit promotes), so every input byte after the first goes straight into
 * __msg_parse, dispatch.c, builtin.c, match.c and the method handlers.
 * The first byte picks the peer: bit 0 = root (privileged methods allowed)
 * or uid -1 (privileged methods refused), bit 1 = LINK_ATTACH_BROKER.
 *
 * State kept across inputs: only the socket path (a mkdtemp() directory
 * under $TMPDIR, made on the first input).  The server is created with
 * link_server_new() for every input and freed with link_server_free()
 * after it, because an input changes it: each Hello bumps the server's
 * next_unique_id, which picks the :1.N name and the reply length.  The
 * logger hook is set to the same no-op every time. */
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#include "link_objects.h"

static char sock_path[160];

static void drain(int fd)
{
	char buf[4096];
	while (read(fd, buf, sizeof(buf)) > 0)
		;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	link_connection_t *conn;
	link_server_t *srv;
	unsigned int flags;
	size_t off = 0;
	uid_t uid;
	int sv[2], i;

	if (size < 1)
		return -1;
	if (!sock_path[0] && make_sock_path(sock_path, sizeof(sock_path), "att") < 0)
		abort();
	srv = new_test_server(sock_path);
	if (!srv)
		abort();

	uid   = (data[0] & 1) ? 0 : (uid_t)-1;
	flags = (data[0] & 2) ? LINK_ATTACH_BROKER : 0;
	data++;
	size--;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
		abort();
	conn = link_server_attach(srv, sv[0], uid, flags);
	if (!conn) {
		close(sv[1]);
		link_server_free(srv);
		return 0;
	}

	fcntl(sv[1], F_SETFL, O_NONBLOCK);
	if (size == 0)
		shutdown(sv[1], SHUT_WR);
	for (i = 0; ; i++) {
		int rc;

		if (off < size) {
			ssize_t n = write(sv[1], data + off, size - off);
			if (n > 0)
				off += (size_t)n;
			if (off >= size)
				shutdown(sv[1], SHUT_WR);
		}
		rc = link_connection_process(conn);
		drain(sv[1]);
		if (rc < 0)
			break;
		if (off >= size && i > 4 * (int)(size / 1024 + 4))
			break;
	}

	link_connection_close(conn);
	close(sv[1]);
	link_server_free(srv);
	return 0;
}
