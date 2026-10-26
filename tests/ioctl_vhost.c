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

	puts("+++ exited with 0 +++");
	return 0;
}

#else

SKIP_MAIN_UNDEFINED("HAVE_LINUX_VHOST_H")

#endif
