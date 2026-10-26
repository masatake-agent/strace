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

# ifndef VHOST_VRING_F_LOG
#  define VHOST_VRING_F_LOG 0
# endif

# ifndef VHOST_VRING_LITTLE_ENDIAN
#  define VHOST_VRING_LITTLE_ENDIAN 0
# endif
# ifndef VHOST_VRING_BIG_ENDIAN
#  define VHOST_VRING_BIG_ENDIAN 1
# endif
# ifndef VHOST_SET_VRING_ENDIAN
#  define VHOST_SET_VRING_ENDIAN _IOW(VHOST_VIRTIO, 0x13, struct vhost_vring_state)
# endif
# ifndef VHOST_GET_VRING_ENDIAN
#  define VHOST_GET_VRING_ENDIAN _IOW(VHOST_VIRTIO, 0x14, struct vhost_vring_state)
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

	struct vhost_vring_state vs;

	/* VHOST_SET_VRING_NUM */
	sys_ioctl(-1, VHOST_SET_VRING_NUM, 0);
	printf("ioctl(-1, VHOST_SET_VRING_NUM, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_VRING_NUM, magic);
	printf("ioctl(-1, VHOST_SET_VRING_NUM, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vs.index = 1;
	vs.num = 256;
	sys_ioctl(-1, VHOST_SET_VRING_NUM, (uintptr_t) &vs);
	printf("ioctl(-1, VHOST_SET_VRING_NUM, {index=1, num=256}) = %s" INJSTR "\n",
	       errstr);

	/* VHOST_SET_VRING_BASE */
	sys_ioctl(-1, VHOST_SET_VRING_BASE, 0);
	printf("ioctl(-1, VHOST_SET_VRING_BASE, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_VRING_BASE, magic);
	printf("ioctl(-1, VHOST_SET_VRING_BASE, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vs.index = 2;
	vs.num = 123;
	sys_ioctl(-1, VHOST_SET_VRING_BASE, (uintptr_t) &vs);
	printf("ioctl(-1, VHOST_SET_VRING_BASE, {index=2, num=123}) = %s" INJSTR "\n",
	       errstr);

	/* VHOST_GET_VRING_BASE */
	sys_ioctl(-1, VHOST_GET_VRING_BASE, 0);
	printf("ioctl(-1, VHOST_GET_VRING_BASE, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_GET_VRING_BASE, magic);
	printf("ioctl(-1, VHOST_GET_VRING_BASE, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vs.index = 3;
	vs.num = 456;
	if (sys_ioctl(-1, VHOST_GET_VRING_BASE, (uintptr_t) &vs) < 0) {
		printf("ioctl(-1, VHOST_GET_VRING_BASE, {index=3}) = %s\n",
		       errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_VRING_BASE, {index=3, num=456}) = %s"
		       INJSTR "\n", errstr);
	}

	/* VHOST_SET_VRING_ENDIAN */
	sys_ioctl(-1, VHOST_SET_VRING_ENDIAN, 0);
	printf("ioctl(-1, VHOST_SET_VRING_ENDIAN, NULL) = %s" INJSTR "\n",
	       errstr);

	sys_ioctl(-1, VHOST_SET_VRING_ENDIAN, magic);
	printf("ioctl(-1, VHOST_SET_VRING_ENDIAN, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vs.index = 0;
	vs.num = VHOST_VRING_LITTLE_ENDIAN;
	sys_ioctl(-1, VHOST_SET_VRING_ENDIAN, (uintptr_t) &vs);
	printf("ioctl(-1, VHOST_SET_VRING_ENDIAN, "
	       "{index=0, num=VHOST_VRING_LITTLE_ENDIAN}) = %s" INJSTR "\n",
	       errstr);

	vs.index = 1;
	vs.num = VHOST_VRING_BIG_ENDIAN;
	sys_ioctl(-1, VHOST_SET_VRING_ENDIAN, (uintptr_t) &vs);
	printf("ioctl(-1, VHOST_SET_VRING_ENDIAN, "
	       "{index=1, num=VHOST_VRING_BIG_ENDIAN}) = %s" INJSTR "\n",
	       errstr);

	vs.index = 2;
	vs.num = 2;
	sys_ioctl(-1, VHOST_SET_VRING_ENDIAN, (uintptr_t) &vs);
	printf("ioctl(-1, VHOST_SET_VRING_ENDIAN, "
	       "{index=2, num=0x2 /* VHOST_VRING_???_ENDIAN */}) = %s"
	       INJSTR "\n", errstr);

	/* VHOST_GET_VRING_ENDIAN */
	sys_ioctl(-1, VHOST_GET_VRING_ENDIAN, 0);
	printf("ioctl(-1, VHOST_GET_VRING_ENDIAN, NULL) = %s" INJSTR "\n",
	       errstr);

	sys_ioctl(-1, VHOST_GET_VRING_ENDIAN, magic);
	printf("ioctl(-1, VHOST_GET_VRING_ENDIAN, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vs.index = 3;
	vs.num = VHOST_VRING_LITTLE_ENDIAN;
	if (sys_ioctl(-1, VHOST_GET_VRING_ENDIAN, (uintptr_t) &vs) < 0) {
		printf("ioctl(-1, VHOST_GET_VRING_ENDIAN, {index=3}) = %s\n",
		       errstr);
	} else {
		printf("ioctl(-1, VHOST_GET_VRING_ENDIAN, "
		       "{index=3, num=VHOST_VRING_LITTLE_ENDIAN}) = %s"
		       INJSTR "\n", errstr);
	}

	/* VHOST_SET_VRING_ADDR */
	sys_ioctl(-1, VHOST_SET_VRING_ADDR, 0);
	printf("ioctl(-1, VHOST_SET_VRING_ADDR, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_VRING_ADDR, magic);
	printf("ioctl(-1, VHOST_SET_VRING_ADDR, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct vhost_vring_addr va = {
		.index = 0,
		.flags = 0,
		.desc_user_addr = 0,
		.used_user_addr = 0,
		.avail_user_addr = 0,
		.log_guest_addr = 0,
	};
	sys_ioctl(-1, VHOST_SET_VRING_ADDR, (uintptr_t) &va);
	printf("ioctl(-1, VHOST_SET_VRING_ADDR, {index=0, flags=0, "
	       "desc_user_addr=NULL, used_user_addr=NULL, avail_user_addr=NULL, "
	       "log_guest_addr=0}) = %s" INJSTR "\n", errstr);

	va.index = 1;
	va.flags = (1 << VHOST_VRING_F_LOG) | 0x2;
	va.desc_user_addr = 0x1000;
	va.used_user_addr = 0x2000;
	va.avail_user_addr = 0x3000;
	va.log_guest_addr = 0x4000;
	sys_ioctl(-1, VHOST_SET_VRING_ADDR, (uintptr_t) &va);
	printf("ioctl(-1, VHOST_SET_VRING_ADDR, {index=1, "
	       "flags=1<<VHOST_VRING_F_LOG|0x2, "
	       "desc_user_addr=%#llx, used_user_addr=%#llx, "
	       "avail_user_addr=%#llx, log_guest_addr=%#llx}) = %s" INJSTR "\n",
	       (unsigned long long) va.desc_user_addr,
	       (unsigned long long) va.used_user_addr,
	       (unsigned long long) va.avail_user_addr,
	       (unsigned long long) va.log_guest_addr,
	       errstr);

	va.flags = 0x2;
	sys_ioctl(-1, VHOST_SET_VRING_ADDR, (uintptr_t) &va);
	printf("ioctl(-1, VHOST_SET_VRING_ADDR, {index=1, "
	       "flags=0x2 /* 1<<VHOST_VRING_F_??? */, "
	       "desc_user_addr=%#llx, used_user_addr=%#llx, "
	       "avail_user_addr=%#llx, log_guest_addr=%#llx}) = %s" INJSTR "\n",
	       (unsigned long long) va.desc_user_addr,
	       (unsigned long long) va.used_user_addr,
	       (unsigned long long) va.avail_user_addr,
	       (unsigned long long) va.log_guest_addr,
	       errstr);

	struct vhost_vring_file vf;

	/* VHOST_SET_VRING_KICK */
	sys_ioctl(-1, VHOST_SET_VRING_KICK, 0);
	printf("ioctl(-1, VHOST_SET_VRING_KICK, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_VRING_KICK, magic);
	printf("ioctl(-1, VHOST_SET_VRING_KICK, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vf.index = 0;
	vf.fd = -1;
	sys_ioctl(-1, VHOST_SET_VRING_KICK, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_SET_VRING_KICK, {index=0, fd=-1}) = %s" INJSTR "\n",
	       errstr);

	vf.index = 1;
	vf.fd = 0;
	sys_ioctl(-1, VHOST_SET_VRING_KICK, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_SET_VRING_KICK, {index=1, fd=0}) = %s" INJSTR "\n",
	       errstr);

	/* VHOST_SET_VRING_CALL */
	sys_ioctl(-1, VHOST_SET_VRING_CALL, 0);
	printf("ioctl(-1, VHOST_SET_VRING_CALL, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_VRING_CALL, magic);
	printf("ioctl(-1, VHOST_SET_VRING_CALL, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vf.index = 0;
	vf.fd = -1;
	sys_ioctl(-1, VHOST_SET_VRING_CALL, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_SET_VRING_CALL, {index=0, fd=-1}) = %s" INJSTR "\n",
	       errstr);

	vf.index = 1;
	vf.fd = 0;
	sys_ioctl(-1, VHOST_SET_VRING_CALL, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_SET_VRING_CALL, {index=1, fd=0}) = %s" INJSTR "\n",
	       errstr);

	/* VHOST_SET_VRING_ERR */
	sys_ioctl(-1, VHOST_SET_VRING_ERR, 0);
	printf("ioctl(-1, VHOST_SET_VRING_ERR, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_VRING_ERR, magic);
	printf("ioctl(-1, VHOST_SET_VRING_ERR, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vf.index = 0;
	vf.fd = -1;
	sys_ioctl(-1, VHOST_SET_VRING_ERR, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_SET_VRING_ERR, {index=0, fd=-1}) = %s" INJSTR "\n",
	       errstr);

	vf.index = 1;
	vf.fd = 0;
	sys_ioctl(-1, VHOST_SET_VRING_ERR, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_SET_VRING_ERR, {index=1, fd=0}) = %s" INJSTR "\n",
	       errstr);

# ifdef VHOST_NET_SET_BACKEND
	/* VHOST_NET_SET_BACKEND */
	sys_ioctl(-1, VHOST_NET_SET_BACKEND, 0);
	printf("ioctl(-1, VHOST_NET_SET_BACKEND, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_NET_SET_BACKEND, magic);
	printf("ioctl(-1, VHOST_NET_SET_BACKEND, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	vf.index = 0;
	vf.fd = -1;
	sys_ioctl(-1, VHOST_NET_SET_BACKEND, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_NET_SET_BACKEND, {index=0, fd=-1}) = %s" INJSTR "\n",
	       errstr);

	vf.index = 1;
	vf.fd = 0;
	sys_ioctl(-1, VHOST_NET_SET_BACKEND, (uintptr_t) &vf);
	printf("ioctl(-1, VHOST_NET_SET_BACKEND, {index=1, fd=0}) = %s" INJSTR "\n",
	       errstr);
# endif

	/* VHOST_SET_MEM_TABLE */
	sys_ioctl(-1, VHOST_SET_MEM_TABLE, 0);
	printf("ioctl(-1, VHOST_SET_MEM_TABLE, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, VHOST_SET_MEM_TABLE, magic);
	printf("ioctl(-1, VHOST_SET_MEM_TABLE, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct vhost_memory mem0 = { .nregions = 0, .padding = 0 };
	sys_ioctl(-1, VHOST_SET_MEM_TABLE, (uintptr_t) &mem0);
	printf("ioctl(-1, VHOST_SET_MEM_TABLE, {nregions=0, regions=[]}) = %s"
	       INJSTR "\n", errstr);

	struct vhost_memory mem_pad = { .nregions = 0, .padding = 0x42 };
	sys_ioctl(-1, VHOST_SET_MEM_TABLE, (uintptr_t) &mem_pad);
	printf("ioctl(-1, VHOST_SET_MEM_TABLE, {nregions=0, padding=0x42, "
	       "regions=[]}) = %s" INJSTR "\n", errstr);

	struct {
		struct vhost_memory mem;
		struct vhost_memory_region reg[2];
	} mem2 = {
		.mem = { .nregions = 2, .padding = 0 },
		.reg = {
			{
				.guest_phys_addr = 0,
				.memory_size = 0x100000,
				.userspace_addr = 0x7f0000000000ULL,
				.flags_padding = 0,
			},
			{
				.guest_phys_addr = 0x100000,
				.memory_size = 0x200000,
				.userspace_addr = 0x7f0000100000ULL,
				.flags_padding = 1,
			},
		},
	};
	sys_ioctl(-1, VHOST_SET_MEM_TABLE, (uintptr_t) &mem2);
	printf("ioctl(-1, VHOST_SET_MEM_TABLE, {nregions=2, regions=["
	       "{guest_phys_addr=0, memory_size=1048576, "
	       "userspace_addr=%#llx}, "
	       "{guest_phys_addr=0x100000, memory_size=2097152, "
	       "userspace_addr=%#llx, flags_padding=0x1}]}) = %s" INJSTR "\n",
	       (unsigned long long) mem2.reg[0].userspace_addr,
	       (unsigned long long) mem2.reg[1].userspace_addr,
	       errstr);

	puts("+++ exited with 0 +++");
	return 0;
}

#else

SKIP_MAIN_UNDEFINED("HAVE_LINUX_VHOST_H")

#endif
