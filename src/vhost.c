/*
 * Decoder of vhost ioctl commands.
 *
 * Copyright (c) 2026 The strace developers.
 * All rights reserved.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "defs.h"

#ifdef HAVE_LINUX_VHOST_H

# include <linux/vhost.h>

int
vhost_ioctl(struct tcb *const tcp, const unsigned int code,
	    const kernel_ulong_t arg)
{
	switch (code) {
	case VHOST_SET_OWNER:
	case VHOST_RESET_OWNER:
		return RVAL_IOCTL_DECODED;

	default:
		return RVAL_DECODED;
	}
}

#endif /* HAVE_LINUX_VHOST_H */
