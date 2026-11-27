/*
 * Stand-in for the tunnel client used by tools/selftest.sh.
 *
 * The runtime launches the configured client with `--config <path>` and waits
 * for a quick-tunnel hostname on stderr. This stub prints exactly one matching
 * URL and then sleeps until it is killed, so the selftest can exercise the
 * supervisor, subscription refresh and shutdown path without any network.
 */
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	(void)argc;
	(void)argv;

	if (fputs("INF |  https://selftest-quick.trycloudflare.com  |\n", stderr) == EOF)
		return 1;
	if (fflush(stderr) != 0)
		return 1;

	for (;;)
		pause();

	return 0;
}
