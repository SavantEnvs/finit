/* libink server connection, from the first byte a peer sends.
 *
 * A client socket connects to a real link_server_new() listener, the
 * server accepts it (link_server_accept: SASL state, SO_PEERCRED uid) and
 * the fuzz input is what the peer writes: the NUL byte, the SASL EXTERNAL
 * line protocol (auth.c), then D-Bus binary frames that go through
 * __msg_parse, dispatch.c, builtin.c and the method handlers in
 * link_objects.h.  The server's replies are drained so it never blocks.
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
#include <sys/un.h>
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
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	link_connection_t *conn = NULL;
	link_server_t *srv;
	size_t off = 0;
	int cfd, i;

	if (!sock_path[0] && make_sock_path(sock_path, sizeof(sock_path), "srv") < 0)
		abort();
	srv = new_test_server(sock_path);
	if (!srv)
		abort();

	cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (cfd < 0)
		abort();
	strncpy(sun.sun_path, sock_path, sizeof(sun.sun_path) - 1);
	if (connect(cfd, (struct sockaddr *)&sun, sizeof(sun)) < 0)
		abort();
	if (link_server_accept(srv, &conn) < 0)
		abort();

	fcntl(cfd, F_SETFL, O_NONBLOCK);
	if (size == 0)
		shutdown(cfd, SHUT_WR);
	for (i = 0; ; i++) {
		int rc;

		/* Feed the input as a socket would, as fast as it drains. */
		if (off < size) {
			ssize_t n = write(cfd, data + off, size - off);
			if (n > 0)
				off += (size_t)n;
			if (off >= size)
				shutdown(cfd, SHUT_WR);
		}

		rc = link_connection_process(conn);
		drain(cfd);
		if (rc < 0)
			break;
		/* Still in the SASL phase after the peer closed: done. */
		if (off >= size && i > 4 * (int)(size / 1024 + 4))
			break;
	}

	link_connection_close(conn);
	close(cfd);
	link_server_free(srv);
	return 0;
}
