#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEFAULT_ITERATIONS 1000

static void usage(const char *progname)
{
	printf("Usage: %s [-i ifname] [-n iterations] [-a]\n", progname);
	printf("  -i ifname      interface to test, default is the first interface from pcap_findalldevs()\n");
	printf("  -n iterations  loop count, default %d\n", DEFAULT_ITERATIONS);
	printf("  -a             call pcap_activate() before pcap_close()\n");
}

static int count_open_fds(void)
{
	DIR *dir;
	struct dirent *entry;
	int count = 0;

	dir = opendir("/proc/self/fd");
	if (dir == NULL) {
		return -1;
	}

	while ((entry = readdir(dir)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
			continue;
		}
		count++;
	}

	closedir(dir);

	if (count > 0) {
		count--;
	}

	return count;
}

static int count_eventfds(void)
{
	DIR *dir;
	struct dirent *entry;
	char linkpath[PATH_MAX];
	char target[PATH_MAX];
	ssize_t size;
	int count = 0;

	dir = opendir("/proc/self/fd");
	if (dir == NULL) {
		return -1;
	}

	while ((entry = readdir(dir)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
			continue;
		}

		snprintf(linkpath, sizeof(linkpath), "/proc/self/fd/%s", entry->d_name);
		size = readlink(linkpath, target, sizeof(target) - 1);
		if (size < 0) {
			continue;
		}

		target[size] = '\0';
		if (strstr(target, "anon_inode:[eventfd]") != NULL) {
			count++;
		}
	}

	closedir(dir);
	return count;
}

static const char *pick_interface(const char *ifname, pcap_if_t **alldevs, char *errbuf)
{
	pcap_if_t *devs;

	if (ifname != NULL) {
		return ifname;
	}

	if (pcap_findalldevs(&devs, errbuf) == -1) {
		return NULL;
	}

	if (devs == NULL || devs->name == NULL) {
		pcap_freealldevs(devs);
		snprintf(errbuf, PCAP_ERRBUF_SIZE, "no interface found");
		return NULL;
	}

	*alldevs = devs;
	return devs->name;
}

int main(int argc, char **argv)
{
	char errbuf[PCAP_ERRBUF_SIZE] = {0};
	pcap_if_t *alldevs = NULL;
	pcap_t *handle;
	const char *ifname = NULL;
	int iterations = DEFAULT_ITERATIONS;
	int call_activate = 0;
	int before_fds;
	int before_eventfds;
	int after_fds;
	int after_eventfds;
	int fd_delta;
	int eventfd_delta;
	int index;
	int ret;

	for (index = 1; index < argc; index++) {
		if (strcmp(argv[index], "-i") == 0) {
			index++;
			if (index >= argc) {
				usage(argv[0]);
				return 1;
			}
			ifname = argv[index];
		} else if (strcmp(argv[index], "-n") == 0) {
			index++;
			if (index >= argc) {
				usage(argv[0]);
				return 1;
			}
			iterations = atoi(argv[index]);
			if (iterations <= 0) {
				fprintf(stderr, "invalid iteration count: %s\n", argv[index]);
				return 1;
			}
		} else if (strcmp(argv[index], "-a") == 0) {
			call_activate = 1;
		} else if (strcmp(argv[index], "-h") == 0 || strcmp(argv[index], "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			usage(argv[0]);
			return 1;
		}
	}

	ifname = pick_interface(ifname, &alldevs, errbuf);
	if (ifname == NULL) {
		fprintf(stderr, "failed to get test interface: %s\n", errbuf[0] ? errbuf : "unknown error");
		return 1;
	}

	before_fds = count_open_fds();
	before_eventfds = count_eventfds();
	if (before_fds < 0 || before_eventfds < 0) {
		fprintf(stderr, "failed to inspect /proc/self/fd: %s\n", strerror(errno));
		ret = 1;
		goto out;
	}

	for (index = 0; index < iterations; index++) {
		handle = pcap_create(ifname, errbuf);
		if (handle == NULL) {
			fprintf(stderr, "pcap_create failed at loop %d: %s\n", index, errbuf[0] ? errbuf : "unknown error");
			ret = 1;
			goto out;
		}

		if (call_activate) {
			int activate_ret = pcap_activate(handle);
			if (activate_ret < 0) {
				fprintf(stderr, "pcap_activate failed at loop %d: %s\n", index, pcap_geterr(handle));
				pcap_close(handle);
				ret = 1;
				goto out;
			}
		}

		pcap_close(handle);
	}

	after_fds = count_open_fds();
	after_eventfds = count_eventfds();
	if (after_fds < 0 || after_eventfds < 0) {
		fprintf(stderr, "failed to inspect /proc/self/fd after test: %s\n", strerror(errno));
		ret = 1;
		goto out;
	}

	fd_delta = after_fds - before_fds;
	eventfd_delta = after_eventfds - before_eventfds;

	printf("interface: %s\n", ifname);
	printf("mode: %s\n", call_activate ? "pcap_create -> pcap_activate -> pcap_close" : "pcap_create -> pcap_close");
	printf("iterations: %d\n", iterations);
	printf("open fds: before=%d after=%d delta=%d\n", before_fds, after_fds, fd_delta);
	printf("eventfd : before=%d after=%d delta=%d\n", before_eventfds, after_eventfds, eventfd_delta);

	if (eventfd_delta > 0) {
		printf("result  : leak suspected\n");
		ret = 2;
	} else {
		printf("result  : no eventfd leak observed\n");
		ret = 0;
	}

out:
	if (alldevs != NULL) {
		pcap_freealldevs(alldevs);
	}

	return ret;
}