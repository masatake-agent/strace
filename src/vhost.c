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
# include "xlat/vhost_vring_flags.h"
# include "xlat/vhost_vring_endian.h"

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

static bool
print_vhost_memory_region(struct tcb *const tcp, void *const elem_buf,
			  const size_t elem_size, void *const opaque)
{
	const struct vhost_memory_region *const region = elem_buf;

	tprint_struct_begin();
	PRINT_FIELD_X(*region, guest_phys_addr);
	tprint_struct_next();
	PRINT_FIELD_U(*region, memory_size);
	tprint_struct_next();
	PRINT_FIELD_ADDR64(*region, userspace_addr);
	if (region->flags_padding) {
		tprint_struct_next();
		PRINT_FIELD_X(*region, flags_padding);
	}
	tprint_struct_end();

	return true;
}

static void
vhost_ioctl_decode_mem_table(struct tcb *const tcp, const kernel_ulong_t arg)
{
	struct vhost_memory memory;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &memory))
		return;

	tprint_struct_begin();
	PRINT_FIELD_U(memory, nregions);
	if (memory.padding) {
		tprint_struct_next();
		PRINT_FIELD_X(memory, padding);
	}

	struct vhost_memory_region region;
	tprint_struct_next();
	tprints_field_name("regions");
	print_array(tcp, arg + offsetof(struct vhost_memory, regions),
		    memory.nregions, &region, sizeof(region),
		    tfetch_mem, print_vhost_memory_region, NULL);

	tprint_struct_end();
}

static int
vhost_ioctl_decode_vring_state(struct tcb *const tcp, const unsigned int code,
			       const kernel_ulong_t arg)
{
	struct vhost_vring_state state;

	if (entering(tcp)) {
		tprints_arg_next_name("argp");
		if (umove_or_printaddr(tcp, arg, &state))
			return RVAL_IOCTL_DECODED;

		tprint_struct_begin();
		PRINT_FIELD_U(state, index);

		if (code == VHOST_GET_VRING_BASE)
			return 0;

		tprint_struct_next();
		PRINT_FIELD_U(state, num);
		tprint_struct_end();
		return RVAL_IOCTL_DECODED;
	}

	if (!syserror(tcp)) {
		if (umove(tcp, arg, &state) < 0) {
			tprint_struct_next();
			tprint_unavailable();
		} else {
			tprint_struct_next();
			PRINT_FIELD_U(state, num);
		}
	}
	tprint_struct_end();
	return RVAL_IOCTL_DECODED;
}

# if defined VHOST_SET_VRING_ENDIAN || defined VHOST_GET_VRING_ENDIAN
static int
vhost_ioctl_decode_vring_endian(struct tcb *const tcp, const unsigned int code,
				const kernel_ulong_t arg)
{
	struct vhost_vring_state state;

	if (entering(tcp)) {
		tprints_arg_next_name("argp");
		if (umove_or_printaddr(tcp, arg, &state))
			return RVAL_IOCTL_DECODED;

		tprint_struct_begin();
		PRINT_FIELD_U(state, index);

#  ifdef VHOST_GET_VRING_ENDIAN
		if (code == VHOST_GET_VRING_ENDIAN)
			return 0;
#  endif

		tprint_struct_next();
		PRINT_FIELD_XVAL(state, num, vhost_vring_endian,
				 "VHOST_VRING_???_ENDIAN");
		tprint_struct_end();
		return RVAL_IOCTL_DECODED;
	}

	if (!syserror(tcp)) {
		if (umove(tcp, arg, &state) < 0) {
			tprint_struct_next();
			tprint_unavailable();
		} else {
			tprint_struct_next();
			PRINT_FIELD_XVAL(state, num, vhost_vring_endian,
					 "VHOST_VRING_???_ENDIAN");
		}
	}
	tprint_struct_end();
	return RVAL_IOCTL_DECODED;
}
# endif

static void
vhost_ioctl_decode_vring_file(struct tcb *const tcp, const kernel_ulong_t arg)
{
	struct vhost_vring_file file;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &file))
		return;

	tprint_struct_begin();
	PRINT_FIELD_U(file, index);
	tprint_struct_next();
	PRINT_FIELD_FD(file, fd, tcp);
	tprint_struct_end();
}

static void
vhost_ioctl_decode_vring_addr(struct tcb *const tcp, const kernel_ulong_t arg)
{
	struct vhost_vring_addr addr;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &addr))
		return;

	tprint_struct_begin();
	PRINT_FIELD_U(addr, index);
	tprint_struct_next();
	PRINT_FIELD_FLAGS(addr, flags, vhost_vring_flags,
			  "1<<VHOST_VRING_F_???");
	tprint_struct_next();
	PRINT_FIELD_ADDR64(addr, desc_user_addr);
	tprint_struct_next();
	PRINT_FIELD_ADDR64(addr, used_user_addr);
	tprint_struct_next();
	PRINT_FIELD_ADDR64(addr, avail_user_addr);
	tprint_struct_next();
	PRINT_FIELD_X(addr, log_guest_addr);
	tprint_struct_end();
}

int
vhost_ioctl(struct tcb *const tcp, const unsigned int code,
	    const kernel_ulong_t arg)
{
	switch (code) {
	case VHOST_SET_OWNER:
	case VHOST_RESET_OWNER:
		return RVAL_IOCTL_DECODED;

	case VHOST_SET_MEM_TABLE:
		vhost_ioctl_decode_mem_table(tcp, arg);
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

	case VHOST_SET_VRING_NUM:
	case VHOST_SET_VRING_BASE:
	case VHOST_GET_VRING_BASE:
		return vhost_ioctl_decode_vring_state(tcp, code, arg);

# ifdef VHOST_SET_VRING_ENDIAN
	case VHOST_SET_VRING_ENDIAN:
# endif
# ifdef VHOST_GET_VRING_ENDIAN
	case VHOST_GET_VRING_ENDIAN:
# endif
# if defined VHOST_SET_VRING_ENDIAN || defined VHOST_GET_VRING_ENDIAN
		return vhost_ioctl_decode_vring_endian(tcp, code, arg);
# endif

	case VHOST_SET_VRING_ADDR:
		vhost_ioctl_decode_vring_addr(tcp, arg);
		return RVAL_IOCTL_DECODED;

	case VHOST_SET_VRING_KICK:
	case VHOST_SET_VRING_CALL:
	case VHOST_SET_VRING_ERR:
# ifdef VHOST_NET_SET_BACKEND
	case VHOST_NET_SET_BACKEND:
# endif
		vhost_ioctl_decode_vring_file(tcp, arg);
		return RVAL_IOCTL_DECODED;

	default:
		return RVAL_DECODED;
	}
}

#endif /* HAVE_LINUX_VHOST_H */
