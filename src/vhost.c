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
# ifdef HAVE_LINUX_VIRTIO_NET_H
#  include <linux/virtio_net.h>
# endif

# include "xlat/vhost_features.h"
# include "xlat/vhost_backend_features.h"

static void
vhost_ioctl_decode_features(struct tcb *const tcp, const kernel_ulong_t arg)
{
	uint64_t features;

	if (!umove_or_printaddr(tcp, arg, &features)) {
		tprint_indirect_begin();
		printflags64(vhost_features, features, "VHOST_F_???");
		tprint_indirect_end();
	}
}

static void
vhost_ioctl_decode_backend_features(struct tcb *const tcp,
				    const kernel_ulong_t arg)
{
	uint64_t features;

	if (!umove_or_printaddr(tcp, arg, &features)) {
		tprint_indirect_begin();
		printflags64(vhost_backend_features, features,
			     "VHOST_BACKEND_F_???");
		tprint_indirect_end();
	}
}

int
vhost_ioctl(struct tcb *const tcp, const unsigned int code,
	    const kernel_ulong_t arg)
{
	switch (code) {
	case VHOST_SET_OWNER:
	case VHOST_RESET_OWNER:
		return RVAL_IOCTL_DECODED;

	case VHOST_GET_FEATURES:
		if (entering(tcp))
			return 0;
		ATTRIBUTE_FALLTHROUGH;
	case VHOST_SET_FEATURES:
		tprints_arg_next_name("argp");
		vhost_ioctl_decode_features(tcp, arg);
		return RVAL_IOCTL_DECODED;

# ifdef VHOST_GET_BACKEND_FEATURES
	case VHOST_GET_BACKEND_FEATURES:
		if (entering(tcp))
			return 0;
		ATTRIBUTE_FALLTHROUGH;
# endif
# ifdef VHOST_SET_BACKEND_FEATURES
	case VHOST_SET_BACKEND_FEATURES:
		tprints_arg_next_name("argp");
		vhost_ioctl_decode_backend_features(tcp, arg);
		return RVAL_IOCTL_DECODED;
# endif

	default:
		return RVAL_DECODED;
	}
}

#endif /* HAVE_LINUX_VHOST_H */
