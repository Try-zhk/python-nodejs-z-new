/*
 * Stand-in for the tunnel client used by tools/selftest.sh and
 * tools/tunnel_env_test.py.
 *
 * The runtime launches the configured client and waits for a quick-tunnel
 * hostname on stderr. This stub prints exactly one matching URL and then sleeps
 * until it is killed.
 *
 * When STUB_DUMP is set it also writes its argv and the environment keys the
 * supervisor is supposed to provide, so a test can assert what the child really
 * received (that is how the empty-TUNNEL_TOKEN regression was caught).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void dump(const char *path, int argc, char **argv)
{
	static const char *keys[] = {"TUNNEL_TOKEN", "TUNNEL_PROXY",
				     "HTTPS_PROXY", "HTTP_PROXY"};
	FILE *f = fopen(path, "w");
	unsigned i;

	if (f == NULL)
		return;
	for (i = 0; i < (unsigned)argc; i++)
		fprintf(f, "argv[%u]=%s\n", i, argv[i] == NULL ? "" : argv[i]);
	for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
		fprintf(f, "%s=%s\n", keys[i], getenv(keys[i]) ? getenv(keys[i]) : "");
	fprintf(f, "argc=%d\n", argc);
	fclose(f);
}

int main(int argc, char **argv)
{
	const char *out = getenv("STUB_DUMP");

	if (out != NULL && out[0] != '\0')
		dump(out, argc, argv);

	if (fputs("INF |  https://selftest-quick.trycloudflare.com  |\n", stderr) == EOF)
		return 1;
	if (fflush(stderr) != 0)
		return 1;

	for (;;)
		pause();

	return 0;
}
