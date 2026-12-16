/* libink known-answer round trip, used by mayhem/test.sh.
 *
 * Runs a real link server (in a thread) and the real link client over a
 * unix socket, and prints one line per call.  test.sh compares the output
 * with expected values, so a libink that stops answering, or answers
 * wrong, fails the oracle. */
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>
#include "link_objects.h"

static link_server_t *srv;
static char sock_path[160];

static void *server_thread(void *arg)
{
	link_connection_t *conn = NULL;
	struct pollfd pfd;
	(void)arg;

	pfd.fd = link_server_get_fd(srv);
	pfd.events = POLLIN;
	if (poll(&pfd, 1, -1) < 1 || link_server_accept(srv, &conn) < 0)
		return NULL;

	pfd.fd = link_connection_get_fd(conn);
	for (;;) {
		if (poll(&pfd, 1, -1) < 1)
			break;
		if (link_connection_process(conn) < 0)
			break;
	}
	link_connection_close(conn);
	return NULL;
}

static void show(link_client_t *c, const char *what, int rc, char kind)
{
	const link_reply_t *r = link_client_reply(c);
	const char *s = NULL;
	uint32_t u = 0;

	if (rc == LINK_CALL_ERROR) {
		printf("%s: error %s\n", what, r && r->error_name ? r->error_name : "?");
		return;
	}
	if (rc != LINK_CALL_OK) {
		printf("%s: fail\n", what);
		return;
	}
	if (kind == 's' && link_reply_get_string(r, &s) == 0)
		printf("%s: %s\n", what, s);
	else if (kind == 'u' && link_reply_get_u32(r, &u) == 0)
		printf("%s: %u\n", what, u);
	else if (kind == '-')
		printf("%s: ok\n", what);
	else
		printf("%s: unreadable\n", what);
}

int main(void)
{
	link_client_t *c;
	pthread_t th;
	int rc;

	srv = make_test_server(sock_path, sizeof(sock_path), "self");
	if (!srv) {
		perror("server");
		return 1;
	}
	pthread_create(&th, NULL, server_thread, NULL);

	c = link_client_open(sock_path);
	if (!c) {
		printf("open: fail\n");
		return 1;
	}
	printf("open: ok\n");

	rc = link_client_call_v(c, TEST_PATH, TEST_IFACE, "Echo", "s", "hello finit");
	show(c, "Echo", rc, 's');
	rc = link_client_call_v(c, TEST_PATH, TEST_IFACE, "Add", "uu", 40u, 2u);
	show(c, "Add", rc, 'u');
	rc = link_client_call_v(c, TEST_PATH, TEST_IFACE, "Add", "s", "oops");
	show(c, "AddBad", rc, 'u');
	rc = link_client_call_v(c, TEST_PATH, TEST_IFACE, "Missing", NULL);
	show(c, "Missing", rc, '-');
	rc = link_client_call_v(c, "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", NULL);
	show(c, "Hello", rc, 's');
	rc = link_client_call_v(c, TEST_PATH, "org.freedesktop.DBus.Peer", "Ping", NULL);
	show(c, "Ping", rc, '-');
	link_client_close(c);

	pthread_join(th, NULL);
	link_server_free(srv);
	return 0;
}
