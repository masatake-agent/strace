/*
 * Check decoding of vhost ioctl commands.
 *
 * Copyright (c) 2026 The strace developers.
 * All rights reserved.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "tests.h"

#ifdef HAVE_LINUX_VHOST_H

# include "scno.h"
# include <inttypes.h>
# include <stdio.h>
# include <stdlib.h>
# include <unistd.h>
# include <sys/ioctl.h>
# include <linux/vhost.h>
# ifdef HAVE_LINUX_VIRTIO_NET_H
#  include <linux/virtio_net.h>
# endif

# ifndef VHOST_F_LOG_ALL
#  define VHOST_F_LOG_ALL 26
# endif
# ifndef VHOST_NET_F_VIRTIO_NET_HDR
#  define VHOST_NET_F_VIRTIO_NET_HDR 27
# endif
# ifndef VIRTIO_F_VERSION_1
#  define VIRTIO_F_VERSION_1 32
# endif

# ifndef VHOST_BACKEND_F_IOTLB_MSG_V2
#  define VHOST_BACKEND_F_IOTLB_MSG_V2 0x1
# endif
# ifndef VHOST_BACKEND_F_IOTLB_BATCH
#  define VHOST_BACKEND_F_IOTLB_BATCH 0x2
# endif

# ifdef INJECT_RETVAL
#  define INJSTR " (INJECTED)"
# else
#  define INJSTR ""
# endif

static const char *errstr;

static long
sys_ioctl(kernel_long_t fd, kernel_ulong_t cmd, kernel_ulong_t arg)
{
	const long rc = syscall(__NR_ioctl, fd, cmd, arg);
	errstr = sprintrc(rc);
	return rc;
}

int
main(int argc, char *argv[])
{
# ifdef INJECT_RETVAL
	if (argc < 2)
		error_msg_and_fail("Usage: %s NUM_SKIP", argv[0]);

	unsigned long num_skip = strtoul(argv[1], NULL, 0);

	for (unsigned int i = 0; i < num_skip; i++) {
		long rc = sys_ioctl(-1, VHOST_SET_OWNER, 0);
		printf("ioctl(-1, VHOST_SET_OWNER) = %s%s\n",
		       errstr, rc == INJECT_RETVAL ? INJSTR : "");

		if (rc == INJECT_RETVAL)
			goto locked;
	}

	error_msg_and_fail("Have not locked on ioctl(-1, VHOST_SET_OWNER)"
			   " returning %d", INJECT_RETVAL);

locked:
# endif /* INJECT_RETVAL */

	static const kernel_ulong_t magic =
		(kernel_ulong_t) 0xdeadbeefbadc0dedULL;

	/* VHOST_SET_OWNER */
	sys_ioctl(-1, VHOST_SET_OWNER, 0);
	printf("ioctl(-1, VHOST_SET_OWNER) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_OWNER, magic);
	printf("ioctl(-1, VHOST_SET_OWNER) = %s" INJSTR "\n", errstr);

	/* VHOST_RESET_OWNER */
	sys_ioctl(-1, VHOST_RESET_OWNER, 0);
	printf("ioctl(-1, VHOST_RESET_OWNER) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_RESET_OWNER, magic);
	printf("ioctl(-1, VHOST_RESET_OWNER) = %s" INJSTR "\n", errstr);

	uint64_t features = 0;

	/* VHOST_GET_FEATURES */
	sys_ioctl(-1, VHOST_GET_FEATURES, 0);
	printf("ioctl(-1, VHOST_GET_FEATURES, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_GET_FEATURES, magic);
	printf("ioctl(-1, VHOST_GET_FEATURES, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	features = 0;
	if (sys_ioctl(-1, VHOST_GET_FEATURES, (uintptr_t) &features) < 0) {
		printf("ioctl(-1, VHOST_GET_FEATURES, %p) = %s\n",
		       &features, errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_FEATURES, [0]) = %s" INJSTR "\n",
		       errstr);
	}

	features = (1ULL << VHOST_F_LOG_ALL) |
		   (1ULL << VHOST_NET_F_VIRTIO_NET_HDR) |
		   (1ULL << VIRTIO_F_VERSION_1);
	if (sys_ioctl(-1, VHOST_GET_FEATURES, (uintptr_t) &features) < 0) {
		printf("ioctl(-1, VHOST_GET_FEATURES, %p) = %s\n",
		       &features, errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_FEATURES, [1<<VHOST_F_LOG_ALL"
		       "|1<<VHOST_NET_F_VIRTIO_NET_HDR"
		       "|1<<VIRTIO_F_VERSION_1]) = %s" INJSTR "\n", errstr);
	}

	features = 0x8000000000000000ULL;
	if (sys_ioctl(-1, VHOST_GET_FEATURES, (uintptr_t) &features) < 0) {
		printf("ioctl(-1, VHOST_GET_FEATURES, %p) = %s\n",
		       &features, errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_FEATURES, [0x8000000000000000"
		       " /* VHOST_F_??? */]) = %s" INJSTR "\n", errstr);
	}

	/* VHOST_SET_FEATURES */
	sys_ioctl(-1, VHOST_SET_FEATURES, 0);
	printf("ioctl(-1, VHOST_SET_FEATURES, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_FEATURES, magic);
	printf("ioctl(-1, VHOST_SET_FEATURES, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	features = 0;
	sys_ioctl(-1, VHOST_SET_FEATURES, (uintptr_t) &features);
	printf("ioctl(-1, VHOST_SET_FEATURES, [0]) = %s" INJSTR "\n", errstr);

	features = (1ULL << VHOST_F_LOG_ALL) |
		   (1ULL << VHOST_NET_F_VIRTIO_NET_HDR) |
		   (1ULL << VIRTIO_F_VERSION_1);
	sys_ioctl(-1, VHOST_SET_FEATURES, (uintptr_t) &features);
	printf("ioctl(-1, VHOST_SET_FEATURES, [1<<VHOST_F_LOG_ALL"
	       "|1<<VHOST_NET_F_VIRTIO_NET_HDR"
	       "|1<<VIRTIO_F_VERSION_1]) = %s" INJSTR "\n", errstr);

	features = 0x8000000000000000ULL;
	sys_ioctl(-1, VHOST_SET_FEATURES, (uintptr_t) &features);
	printf("ioctl(-1, VHOST_SET_FEATURES, [0x8000000000000000"
	       " /* VHOST_F_??? */]) = %s" INJSTR "\n", errstr);

# if defined VHOST_GET_BACKEND_FEATURES && defined VHOST_SET_BACKEND_FEATURES
	uint64_t bfeatures = 0;

	/* VHOST_GET_BACKEND_FEATURES */
	sys_ioctl(-1, VHOST_GET_BACKEND_FEATURES, 0);
	printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, NULL) = %s" INJSTR "\n",
	       errstr);

	sys_ioctl(-1, VHOST_GET_BACKEND_FEATURES, magic);
	printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	bfeatures = 0;
	if (sys_ioctl(-1, VHOST_GET_BACKEND_FEATURES, (uintptr_t) &bfeatures) < 0) {
		printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, %p) = %s\n",
		       &bfeatures, errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, [0]) = %s" INJSTR "\n",
		       errstr);
	}

	bfeatures = (1ULL << VHOST_BACKEND_F_IOTLB_MSG_V2) |
		    (1ULL << VHOST_BACKEND_F_IOTLB_BATCH);
	if (sys_ioctl(-1, VHOST_GET_BACKEND_FEATURES, (uintptr_t) &bfeatures) < 0) {
		printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, %p) = %s\n",
		       &bfeatures, errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, "
		       "[1<<VHOST_BACKEND_F_IOTLB_MSG_V2"
		       "|1<<VHOST_BACKEND_F_IOTLB_BATCH]) = %s" INJSTR "\n", errstr);
	}

	bfeatures = 0x8000000000000000ULL;
	if (sys_ioctl(-1, VHOST_GET_BACKEND_FEATURES, (uintptr_t) &bfeatures) < 0) {
		printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, %p) = %s\n",
		       &bfeatures, errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_BACKEND_FEATURES, [0x8000000000000000"
		       " /* VHOST_BACKEND_F_??? */]) = %s" INJSTR "\n", errstr);
	}

	/* VHOST_SET_BACKEND_FEATURES */
	sys_ioctl(-1, VHOST_SET_BACKEND_FEATURES, 0);
	printf("ioctl(-1, VHOST_SET_BACKEND_FEATURES, NULL) = %s" INJSTR "\n",
	       errstr);

	sys_ioctl(-1, VHOST_SET_BACKEND_FEATURES, magic);
	printf("ioctl(-1, VHOST_SET_BACKEND_FEATURES, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	bfeatures = 0;
	sys_ioctl(-1, VHOST_SET_BACKEND_FEATURES, (uintptr_t) &bfeatures);
	printf("ioctl(-1, VHOST_SET_BACKEND_FEATURES, [0]) = %s" INJSTR "\n",
	       errstr);

	bfeatures = (1ULL << VHOST_BACKEND_F_IOTLB_MSG_V2) |
		    (1ULL << VHOST_BACKEND_F_IOTLB_BATCH);
	sys_ioctl(-1, VHOST_SET_BACKEND_FEATURES, (uintptr_t) &bfeatures);
	printf("ioctl(-1, VHOST_SET_BACKEND_FEATURES, "
	       "[1<<VHOST_BACKEND_F_IOTLB_MSG_V2"
	       "|1<<VHOST_BACKEND_F_IOTLB_BATCH]) = %s" INJSTR "\n", errstr);

	bfeatures = 0x8000000000000000ULL;
	sys_ioctl(-1, VHOST_SET_BACKEND_FEATURES, (uintptr_t) &bfeatures);
	printf("ioctl(-1, VHOST_SET_BACKEND_FEATURES, [0x8000000000000000"
	       " /* VHOST_BACKEND_F_??? */]) = %s" INJSTR "\n", errstr);
# endif

	puts("+++ exited with 0 +++");
	return 0;
}

#else

SKIP_MAIN_UNDEFINED("HAVE_LINUX_VHOST_H")

#endif
