/*
 * Check decoding of KVM IRQ-related ioctl commands.
 *
 * Copyright (c) 2026 The strace developers.
 * All rights reserved.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "tests.h"

#ifdef HAVE_LINUX_KVM_H

# include "scno.h"
# include <inttypes.h>
# include <stdio.h>
# include <stdlib.h>
# include <unistd.h>
# include <sys/ioctl.h>
# include <linux/kvm.h>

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
		long rc = sys_ioctl(-1, KVM_CREATE_IRQCHIP, 0);
		printf("ioctl(-1, KVM_CREATE_IRQCHIP) = %s%s\n",
		       errstr, rc == INJECT_RETVAL ? INJSTR : "");

		if (rc == INJECT_RETVAL)
			goto locked;
	}

	error_msg_and_fail("Have not locked on ioctl(-1, KVM_CREATE_IRQCHIP)"
			   " returning %d", INJECT_RETVAL);

locked:
# endif /* INJECT_RETVAL */

	static const kernel_ulong_t magic =
		(kernel_ulong_t) 0xdeadbeefbadc0dedULL;

	/* KVM_CREATE_IRQCHIP */
	sys_ioctl(-1, KVM_CREATE_IRQCHIP, 0);
	printf("ioctl(-1, KVM_CREATE_IRQCHIP) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_CREATE_IRQCHIP, magic);
	printf("ioctl(-1, KVM_CREATE_IRQCHIP) = %s" INJSTR "\n", errstr);

#ifdef KVM_IRQ_LINE
	/* KVM_IRQ_LINE */
	sys_ioctl(-1, KVM_IRQ_LINE, 0);
	printf("ioctl(-1, KVM_IRQ_LINE, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_IRQ_LINE, magic);
	printf("ioctl(-1, KVM_IRQ_LINE, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct kvm_irq_level irq_level = {
		.irq = 23,
		.level = 1,
	};
	sys_ioctl(-1, KVM_IRQ_LINE, (uintptr_t) &irq_level);
	printf("ioctl(-1, KVM_IRQ_LINE, {{irq=%u}, level=%u}) = %s" INJSTR "\n",
	       irq_level.irq, irq_level.level, errstr);
#endif

#ifdef KVM_IRQ_LINE_STATUS
	/* KVM_IRQ_LINE_STATUS */
	sys_ioctl(-1, KVM_IRQ_LINE_STATUS, 0);
	printf("ioctl(-1, KVM_IRQ_LINE_STATUS, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_IRQ_LINE_STATUS, magic);
	printf("ioctl(-1, KVM_IRQ_LINE_STATUS, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	irq_level.irq = 23;
	irq_level.level = 1;
	sys_ioctl(-1, KVM_IRQ_LINE_STATUS, (uintptr_t) &irq_level);
# ifdef INJECT_RETVAL
	printf("ioctl(-1, KVM_IRQ_LINE_STATUS, {{irq=%u, status=%d}, level=%u})"
	       " = %s" INJSTR "\n",
	       irq_level.irq, irq_level.status, irq_level.level, errstr);
# else
	printf("ioctl(-1, KVM_IRQ_LINE_STATUS, {{irq=%u}, level=%u}) = %s\n",
	       irq_level.irq, irq_level.level, errstr);
# endif
#endif

	puts("+++ exited with 0 +++");
	return 0;
}

#else

SKIP_MAIN_UNDEFINED("HAVE_LINUX_KVM_H")

#endif
