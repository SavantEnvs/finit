/* libink client: what a server sends back to initctl/keventd.
 *
 * A listener thread accepts the client, writes the fuzz input as the
 * whole server-to-client stream (SASL "OK <guid>" line, then method
 * return / error / signal frames), half-closes and drains what the client
 * sent.  The main thread runs the public client API: link_client_open
 * (auth.c __auth_client), link_client_call_v + link_client_reply +
 * link_reply_get_string/u32 (client.c read_reply, proto.c
 * __msg_to_reply, marshal.c readers) and link_client_wait.
 *
 * State kept across inputs: only the listening socket. */
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "link_objects.h"

static int lfd = -1;
static char sock_path[160];

struct feed {
	const uint8_t *data;
	size_t size;
};

static void *server_thread(void *arg)
{
	struct feed *f = arg;
	char buf[4096];
	size_t off = 0;
	int fd;

	fd = accept(lfd, NULL, NULL);
	if (fd < 0)
		return NULL;
	while (off < f->size) {
		ssize_t n = write(fd, f->data + off, f->size - off);
		if (n <= 0)
			break;
		off += (size_t)n;
	}
	shutdown(fd, SHUT_WR);
	while (read(fd, buf, sizeof(buf)) > 0)
		;
	close(fd);
	return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct feed f = { data, size };
	link_client_t *c;
	pthread_t th;

	if (lfd < 0) {
		struct sockaddr_un sun = { .sun_family = AF_UNIX };

		link_set_logger(quiet_logger, NULL);
		if (make_sock_path(sock_path, sizeof(sock_path), "cli") < 0)
			abort();
		lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		strncpy(sun.sun_path, sock_path, sizeof(sun.sun_path) - 1);
		if (lfd < 0 || bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) < 0 ||
		    listen(lfd, 4) < 0)
			abort();
	}

	if (pthread_create(&th, NULL, server_thread, &f))
		abort();

	c = link_client_open(sock_path);
	if (c) {
		const link_reply_t *r;
		const char *s;
		uint32_t u;
		int rc;

		rc = link_client_call_v(c, TEST_PATH, TEST_IFACE, "Echo", "s", "hello");
		r = link_client_reply(c);
		if (r) {
			link_reply_get_string(r, &s);
			link_reply_get_u32(r, &u);
		}
		if (rc != LINK_CALL_FAIL) {
			rc = link_client_call_v(c, TEST_PATH, TEST_IFACE, "Add", "uu", 1u, 2u);
			r = link_client_reply(c);
			if (r) {
				link_reply_get_u32(r, &u);
				link_reply_get_string(r, &s);
			}
		}
		if (rc != LINK_CALL_FAIL && link_client_wait(c, 0) == 0) {
			r = link_client_reply(c);
			if (r)
				link_reply_get_string(r, &s);
		}
		link_client_close(c);
	}

	pthread_join(th, NULL);
	return 0;
}
