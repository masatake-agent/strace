/*
 * Support for decoding of KVM_* ioctl commands.
 *
 * Copyright (c) 2017 Masatake YAMATO <yamato@redhat.com>
 * Copyright (c) 2017 Red Hat, Inc.
 * Copyright (c) 2017-2026 The strace developers.
 * All rights reserved.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "defs.h"

#ifdef HAVE_LINUX_KVM_H
# include <linux/kvm.h>
# include "arch_kvm.c"
# include "xmalloc.h"
# include "mmap_cache.h"
# include "xlat/kvm_exit_io.h"

struct vcpu_info {
	struct vcpu_info *next;
	int fd;
	int cpuid;
	unsigned long mmap_addr;
	unsigned long mmap_len;
	bool resolved;
};

enum decode_kvm_run_structure_modes decode_kvm_run_structure;

static struct vcpu_info *
vcpu_find(struct tcb *const tcp, int fd)
{
	for (struct vcpu_info *vcpu_info = tcp->vcpu_info_list;
	     vcpu_info;
	     vcpu_info = vcpu_info->next)
		if (vcpu_info->fd == fd)
			return vcpu_info;

	return NULL;
}

static struct vcpu_info *
vcpu_alloc(struct tcb *const tcp, int fd, int cpuid)
{
	struct vcpu_info *vcpu_info = xzalloc(sizeof(*vcpu_info));

	vcpu_info->fd = fd;
	vcpu_info->cpuid = cpuid;

	vcpu_info->next = tcp->vcpu_info_list;
	tcp->vcpu_info_list = vcpu_info;

	return vcpu_info;
}

void
kvm_vcpu_info_free(struct tcb *tcp)
{
	struct vcpu_info *next;

	for (struct vcpu_info *head = tcp->vcpu_info_list; head; head = next) {
		next = head->next;
		free(head);
	}

	tcp->vcpu_info_list = NULL;
	tcp->vcpu_leaving = NULL;
	if (tcp->vcpu_entering) {
		free(tcp->vcpu_entering);
		tcp->vcpu_entering = NULL;
	}
}

static void
vcpu_register(struct tcb *const tcp, int fd, int cpuid)
{
	if (fd < 0)
		return;

	struct vcpu_info *vcpu_info = vcpu_find(tcp, fd);

	if (!vcpu_info) {
		vcpu_alloc(tcp, fd, cpuid);
	} else if (vcpu_info->cpuid != cpuid) {
		vcpu_info->cpuid = cpuid;
		vcpu_info->resolved = false;
	}
}

static bool
is_map_for_file(struct mmap_cache_entry_t *map_info, void *data)
{
	/* major version for anon inode may be given in get_anon_bdev()
	 * in linux kernel.
	 *
	 *	*p = MKDEV(0, dev & MINORMASK);
	 *-----------------^
	 */
	return map_info->binary_filename &&
		map_info->major == 0 &&
		strcmp(map_info->binary_filename, data) == 0;
}

static unsigned long
map_len(struct mmap_cache_entry_t *map_info)
{
	return map_info->start_addr < map_info->end_addr
		? map_info->end_addr - map_info->start_addr
		: 0;
}

# define VCPU_DENTRY_PREFIX "anon_inode:kvm-vcpu:"

static struct vcpu_info*
vcpu_get_info(struct tcb *const tcp, int fd)
{
	struct vcpu_info *vcpu_info = vcpu_find(tcp, fd);
	struct mmap_cache_entry_t *map_info;
	const char *cpuid_str;

	enum mmap_cache_rebuild_result mc_stat =
		mmap_cache_rebuild_if_invalid(tcp, __func__);
	if (mc_stat == MMAP_CACHE_REBUILD_NOCACHE)
		return NULL;

	if (vcpu_info && vcpu_info->resolved) {
		if (mc_stat == MMAP_CACHE_REBUILD_READY)
			return vcpu_info;
		else {
			map_info = mmap_cache_search(tcp, vcpu_info->mmap_addr);
			if (map_info) {
				cpuid_str =
					STR_STRIP_PREFIX(map_info->binary_filename,
							 VCPU_DENTRY_PREFIX);
				if (cpuid_str != map_info->binary_filename) {
					int cpuid = string_to_uint(cpuid_str);
					if (cpuid < 0)
						return NULL;
					if (vcpu_info->cpuid == cpuid)
						return vcpu_info;
				}
			}

			/* The vcpu vma may be mremap'ed. */
			vcpu_info->resolved = false;
		}
	}

	/* Slow path: !vcpu_info || !vcpu_info->resolved */
	char path[PATH_MAX + 1];
	cpuid_str = path;
	if (getfdpath(tcp, fd, path, sizeof(path)) >= 0)
		cpuid_str = STR_STRIP_PREFIX(path, VCPU_DENTRY_PREFIX);
	if (cpuid_str == path)
		map_info = NULL;
	else
		map_info = mmap_cache_search_custom(tcp, is_map_for_file, path);

	if (map_info) {
		int cpuid = string_to_uint(cpuid_str);
		if (cpuid < 0)
			return NULL;
		if (!vcpu_info)
			vcpu_info = vcpu_alloc(tcp, fd, cpuid);
		else if (vcpu_info->cpuid != cpuid)
			vcpu_info->cpuid = cpuid;
		vcpu_info->mmap_addr = map_info->start_addr;
		vcpu_info->mmap_len  = map_len(map_info);
		vcpu_info->resolved  = true;
		return vcpu_info;
	}

	return NULL;
}

static int
kvm_ioctl_create_vcpu(struct tcb *const tcp, const kernel_ulong_t arg)
{
	uint32_t cpuid = arg;

	if (entering(tcp)) {
		tprints_arg_next_name("argp");
		PRINT_VAL_U(cpuid);
		if (decode_kvm_run_structure)
			return 0;
	} else if (!syserror(tcp)) {
		vcpu_register(tcp, tcp->u_rval, cpuid);
	}

	return RVAL_IOCTL_DECODED | RVAL_FD;
}

# ifdef HAVE_STRUCT_KVM_USERSPACE_MEMORY_REGION
#  include "xlat/kvm_mem_flags.h"
static int
kvm_ioctl_set_user_memory_region(struct tcb *const tcp, const kernel_ulong_t arg)
{
	struct kvm_userspace_memory_region u_memory_region;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &u_memory_region))
		return RVAL_IOCTL_DECODED;

	tprint_struct_begin();
	PRINT_FIELD_U(u_memory_region, slot);
	tprint_struct_next();
	PRINT_FIELD_FLAGS(u_memory_region, flags, kvm_mem_flags, "KVM_MEM_???");
	tprint_struct_next();
	PRINT_FIELD_X(u_memory_region, guest_phys_addr);
	tprint_struct_next();
	PRINT_FIELD_U(u_memory_region, memory_size);
	tprint_struct_next();
	PRINT_FIELD_X(u_memory_region, userspace_addr);
	tprint_struct_end();

	return RVAL_IOCTL_DECODED;
}
# endif /* HAVE_STRUCT_KVM_USERSPACE_MEMORY_REGION */

# ifdef HAVE_STRUCT_KVM_REGS
static int
kvm_ioctl_decode_regs(struct tcb *const tcp, const unsigned int code,
		      const kernel_ulong_t arg)
{
	struct kvm_regs regs;

	if (code == KVM_GET_REGS && entering(tcp))
		return 0;

	tprints_arg_next_name("argp");
	if (!umove_or_printaddr(tcp, arg, &regs))
		arch_print_kvm_regs(tcp, arg, &regs);

	return RVAL_IOCTL_DECODED;
}
# endif /* HAVE_STRUCT_KVM_REGS */

# ifdef HAVE_STRUCT_KVM_CPUID2
#  include "xlat/kvm_cpuid_flags.h"
static bool
print_kvm_cpuid_entry(struct tcb *const tcp,
		      void* elem_buf, size_t elem_size, void* data)
{
	const struct kvm_cpuid_entry2 *entry = elem_buf;
	tprint_struct_begin();
	PRINT_FIELD_X(*entry, function);
	tprint_struct_next();
	PRINT_FIELD_X(*entry, index);
	tprint_struct_next();
	PRINT_FIELD_FLAGS(*entry, flags, kvm_cpuid_flags, "KVM_CPUID_FLAG_???");
	tprint_struct_next();
	PRINT_FIELD_X(*entry, eax);
	tprint_struct_next();
	PRINT_FIELD_X(*entry, ebx);
	tprint_struct_next();
	PRINT_FIELD_X(*entry, ecx);
	tprint_struct_next();
	PRINT_FIELD_X(*entry, edx);
	tprint_struct_end();

	return true;
}

static int
kvm_ioctl_decode_cpuid2(struct tcb *const tcp, const unsigned int code,
			const kernel_ulong_t arg)
{
	struct kvm_cpuid2 cpuid;

	if (entering(tcp) && (code == KVM_GET_SUPPORTED_CPUID
#  ifdef KVM_GET_EMULATED_CPUID
			      || code == KVM_GET_EMULATED_CPUID
#  endif
			     ))
		return 0;

	tprints_arg_next_name("argp");
	if (!umove_or_printaddr(tcp, arg, &cpuid)) {
		tprint_struct_begin();
		PRINT_FIELD_U(cpuid, nent);

		tprint_struct_next();
		tprints_field_name("entries");
		if (abbrev(tcp)) {
			tprint_array_begin();
			if (cpuid.nent)
				tprint_more_data_follows();
			tprint_array_end();

		} else {
			struct kvm_cpuid_entry2 entry;
			print_array(tcp, arg + sizeof(cpuid), cpuid.nent,
				    &entry, sizeof(entry), tfetch_mem,
				    print_kvm_cpuid_entry, NULL);
		}
		tprint_struct_end();
	}

	return RVAL_IOCTL_DECODED;
}
# endif /* HAVE_STRUCT_KVM_CPUID2 */

# ifdef HAVE_STRUCT_KVM_SREGS
static int
kvm_ioctl_decode_sregs(struct tcb *const tcp, const unsigned int code,
		       const kernel_ulong_t arg)
{
	struct kvm_sregs sregs;

	if (code == KVM_GET_SREGS && entering(tcp))
		return 0;

	tprints_arg_next_name("argp");
	if (!umove_or_printaddr(tcp, arg, &sregs))
		arch_print_kvm_sregs(tcp, arg, &sregs);

	return RVAL_IOCTL_DECODED;
}
# endif /* HAVE_STRUCT_KVM_SREGS */

#if defined HAVE_STRUCT_KVM_LAPIC_STATE && \
    (defined KVM_GET_LAPIC || defined KVM_SET_LAPIC)
static int
kvm_ioctl_decode_lapic(struct tcb *const tcp, const unsigned int code,
		       const kernel_ulong_t arg)
{
	struct kvm_lapic_state lapic;

# ifdef KVM_GET_LAPIC
	if (code == KVM_GET_LAPIC && entering(tcp))
		return 0;
# endif

	tprints_arg_next_name("argp");
	if (!umove_or_printaddr(tcp, arg, &lapic)) {
		tprint_struct_begin();
		PRINT_FIELD_ARRAY(lapic, regs, tcp, print_xint_array_member);
		tprint_struct_end();
	}

	return RVAL_IOCTL_DECODED;
}
#endif /* HAVE_STRUCT_KVM_LAPIC_STATE */

# include "xlat/kvm_cap.h"
static int
kvm_ioctl_decode_check_extension(struct tcb *const tcp, const unsigned int code,
				 const kernel_ulong_t arg)
{
	tprints_arg_next_name("argp");
	printxval64(kvm_cap, arg, "KVM_CAP_???");
	return RVAL_IOCTL_DECODED;
}

static bool
kvm_ioctl_run_umove(struct tcb *const tcp, struct vcpu_info *info,
		    struct kvm_run *buf)
{
	if (info->mmap_len < sizeof(*buf))
		return false;

	if (umove(tcp, info->mmap_addr, buf) < 0)
		return false;

	return true;
}

# include "xlat/kvm_exit_reason.h"
static void
kvm_ioctl_run_attach_auxstr(struct tcb *const tcp,
			    struct vcpu_info *info)

{
	static struct kvm_run vcpu_run_struct;

	if (!kvm_ioctl_run_umove(tcp, info, &vcpu_run_struct))
		return;

	tcp->auxstr = xlookup(kvm_exit_reason, vcpu_run_struct.exit_reason);
	if (!tcp->auxstr)
		tcp->auxstr = "KVM_EXIT_???";
	if (decode_kvm_run_structure > DECODE_KVM_RUN_STRUCTURE_EXIT_REASON)
		tcp->vcpu_leaving = &vcpu_run_struct;
}

static int
kvm_ioctl_decode_run(struct tcb *const tcp)
{

	if (entering(tcp)) {
		if (decode_kvm_run_structure > DECODE_KVM_RUN_STRUCTURE_EXIT_REASON) {
			int fd = tcp->u_arg[0];
			struct vcpu_info *info = vcpu_get_info(tcp, fd);
			if (info) {
				struct kvm_run tmp;
				if (kvm_ioctl_run_umove(tcp, info, &tmp)) {
					tcp->vcpu_entering
						= malloc(sizeof(*tcp->vcpu_entering));
					if (tcp->vcpu_entering)
						memcpy(tcp->vcpu_entering, &tmp, sizeof(tmp));
				}
			}
		}
		return 0;
	}

	int r = RVAL_DECODED;

	if (syserror(tcp))
		return r;

	if (decode_kvm_run_structure) {
		tcp->auxstr = NULL;
		int fd = tcp->u_arg[0];
		struct vcpu_info *info = vcpu_get_info(tcp, fd);

		if (info) {
			kvm_ioctl_run_attach_auxstr(tcp, info);
			if (tcp->auxstr)
				r |= RVAL_STR;
		}
	}

	return r;
}

#if defined KVM_IRQ_LINE || defined KVM_IRQ_LINE_STATUS
static int
kvm_ioctl_decode_irq_line(struct tcb *const tcp, const unsigned int code,
			  const kernel_ulong_t arg)
{
	struct kvm_irq_level irq_level;

	if (entering(tcp)) {
		tprints_arg_next_name("argp");
		if (umove_or_printaddr(tcp, arg, &irq_level))
			return RVAL_IOCTL_DECODED;

		tprint_struct_begin();
		tprint_union_begin();
		PRINT_FIELD_U(irq_level, irq);

# ifdef KVM_IRQ_LINE
		if (code == KVM_IRQ_LINE) {
			tprint_union_end();
			tprint_struct_next();
			PRINT_FIELD_U(irq_level, level);
			tprint_struct_end();
			return RVAL_IOCTL_DECODED;
		}
# endif

		set_tcb_priv_ulong(tcp, irq_level.level);
		return 0;
	}

	if (!syserror(tcp) && !umove(tcp, arg, &irq_level)) {
		tprint_union_next();
		PRINT_FIELD_D(irq_level, status);
	}

	tprint_union_end();
	tprint_struct_next();
	irq_level.level = get_tcb_priv_ulong(tcp);
	PRINT_FIELD_U(irq_level, level);
	tprint_struct_end();

	return RVAL_IOCTL_DECODED;
}
#endif

#if (defined KVM_SET_GSI_ROUTING && defined HAVE_STRUCT_KVM_IRQ_ROUTING) || \
    (defined KVM_SIGNAL_MSI && defined HAVE_STRUCT_KVM_MSI)
# include "xlat/kvm_msi_flags.h"
#endif

#if defined KVM_SET_GSI_ROUTING && defined HAVE_STRUCT_KVM_IRQ_ROUTING
# include "xlat/kvm_irq_routing_type.h"

static bool
print_kvm_irq_routing_entry(struct tcb *const tcp, void *const elem_buf,
			    const size_t elem_size, void *const opaque)
{
	const struct kvm_irq_routing_entry *const entry = elem_buf;

	tprint_struct_begin();
	PRINT_FIELD_U(*entry, gsi);
	tprint_struct_next();
	PRINT_FIELD_XVAL(*entry, type, kvm_irq_routing_type,
			 "KVM_IRQ_ROUTING_???");
	tprint_struct_next();
	PRINT_FIELD_FLAGS(*entry, flags, kvm_msi_flags, "KVM_MSI_???");

	switch (entry->type) {
# ifdef KVM_IRQ_ROUTING_IRQCHIP
	case KVM_IRQ_ROUTING_IRQCHIP:
		tprint_struct_next();
		tprints_field_name("irqchip");
		tprint_struct_begin();
		PRINT_FIELD_U(entry->u.irqchip, irqchip);
		tprint_struct_next();
		PRINT_FIELD_U(entry->u.irqchip, pin);
		tprint_struct_end();
		break;
# endif
# ifdef KVM_IRQ_ROUTING_MSI
	case KVM_IRQ_ROUTING_MSI:
		tprint_struct_next();
		tprints_field_name("msi");
		tprint_struct_begin();
		PRINT_FIELD_X(entry->u.msi, address_lo);
		tprint_struct_next();
		PRINT_FIELD_X(entry->u.msi, address_hi);
		tprint_struct_next();
		PRINT_FIELD_X(entry->u.msi, data);
#  ifdef HAVE_STRUCT_KVM_IRQ_ROUTING_MSI_DEVID
		if (entry->flags & KVM_MSI_VALID_DEVID) {
			tprint_struct_next();
			PRINT_FIELD_U(entry->u.msi, devid);
		}
#  endif
		tprint_struct_end();
		break;
# endif
# if defined KVM_IRQ_ROUTING_S390_ADAPTER && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_ADAPTER
	case KVM_IRQ_ROUTING_S390_ADAPTER:
		tprint_struct_next();
		tprints_field_name("adapter");
		tprint_struct_begin();
		PRINT_FIELD_X(entry->u.adapter, ind_addr);
		tprint_struct_next();
		PRINT_FIELD_X(entry->u.adapter, summary_addr);
		tprint_struct_next();
		PRINT_FIELD_X(entry->u.adapter, ind_offset);
		tprint_struct_next();
		PRINT_FIELD_X(entry->u.adapter, summary_offset);
		tprint_struct_next();
		PRINT_FIELD_U(entry->u.adapter, adapter_id);
		tprint_struct_end();
		break;
# endif
# if defined KVM_IRQ_ROUTING_HV_SINT && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_HV_SINT
	case KVM_IRQ_ROUTING_HV_SINT:
		tprint_struct_next();
		tprints_field_name("hv_sint");
		tprint_struct_begin();
		PRINT_FIELD_U(entry->u.hv_sint, vcpu);
		tprint_struct_next();
		PRINT_FIELD_U(entry->u.hv_sint, sint);
		tprint_struct_end();
		break;
# endif
# if defined KVM_IRQ_ROUTING_XEN_EVTCHN && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_XEN_EVTCHN
	case KVM_IRQ_ROUTING_XEN_EVTCHN:
		tprint_struct_next();
		tprints_field_name("xen_evtchn");
		tprint_struct_begin();
		PRINT_FIELD_U(entry->u.xen_evtchn, port);
		tprint_struct_next();
		PRINT_FIELD_U(entry->u.xen_evtchn, vcpu);
		tprint_struct_next();
		PRINT_FIELD_U(entry->u.xen_evtchn, priority);
		tprint_struct_end();
		break;
# endif
	}

	tprint_struct_end();
	return true;
}

static int
kvm_ioctl_decode_set_gsi_routing(struct tcb *const tcp,
				 const kernel_ulong_t arg)
{
	struct kvm_irq_routing routing;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &routing))
		return RVAL_IOCTL_DECODED;

	tprint_struct_begin();
	PRINT_FIELD_U(routing, nr);
	tprint_struct_next();
	PRINT_FIELD_U(routing, flags);

	struct kvm_irq_routing_entry entry;
	tprint_struct_next();
	tprints_field_name("entries");
	print_array(tcp, arg + offsetof(struct kvm_irq_routing, entries),
		    routing.nr, &entry, sizeof(entry),
		    tfetch_mem, print_kvm_irq_routing_entry, NULL);

	tprint_struct_end();

	return RVAL_IOCTL_DECODED;
}
#endif

#if defined KVM_SIGNAL_MSI && defined HAVE_STRUCT_KVM_MSI
static int
kvm_ioctl_decode_signal_msi(struct tcb *const tcp, const kernel_ulong_t arg)
{
	struct kvm_msi msi;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &msi))
		return RVAL_IOCTL_DECODED;

	tprint_struct_begin();
	PRINT_FIELD_X(msi, address_lo);
	tprint_struct_next();
	PRINT_FIELD_X(msi, address_hi);
	tprint_struct_next();
	PRINT_FIELD_X(msi, data);
	tprint_struct_next();
	PRINT_FIELD_FLAGS(msi, flags, kvm_msi_flags, "KVM_MSI_???");
# ifdef HAVE_STRUCT_KVM_MSI_DEVID
	tprint_struct_next();
	PRINT_FIELD_U(msi, devid);
# endif
	tprint_struct_end();

	return RVAL_IOCTL_DECODED;
}
#endif

#if defined KVM_IRQFD && defined HAVE_STRUCT_KVM_IRQFD
# include "xlat/kvm_irqfd_flags.h"
static int
kvm_ioctl_decode_irqfd(struct tcb *const tcp, const kernel_ulong_t arg)
{
	struct kvm_irqfd irqfd;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &irqfd))
		return RVAL_IOCTL_DECODED;

	tprint_struct_begin();
	PRINT_FIELD_FD(irqfd, fd, tcp);
	tprint_struct_next();
	PRINT_FIELD_U(irqfd, gsi);
	tprint_struct_next();
	PRINT_FIELD_FLAGS(irqfd, flags, kvm_irqfd_flags, "KVM_IRQFD_FLAG_???");
# ifdef HAVE_STRUCT_KVM_IRQFD_RESAMPLEFD
	if (irqfd.flags & KVM_IRQFD_FLAG_RESAMPLE) {
		tprint_struct_next();
		PRINT_FIELD_FD(irqfd, resamplefd, tcp);
	}
# endif
	tprint_struct_end();

	return RVAL_IOCTL_DECODED;
}
#endif

#if defined KVM_IOEVENTFD && defined HAVE_STRUCT_KVM_IOEVENTFD
# include "xlat/kvm_ioeventfd_flags.h"
static int
kvm_ioctl_decode_ioeventfd(struct tcb *const tcp, const kernel_ulong_t arg)
{
	struct kvm_ioeventfd ioeventfd;

	tprints_arg_next_name("argp");
	if (umove_or_printaddr(tcp, arg, &ioeventfd))
		return RVAL_IOCTL_DECODED;

	tprint_struct_begin();
	PRINT_FIELD_U(ioeventfd, datamatch);
	tprint_struct_next();
	PRINT_FIELD_X(ioeventfd, addr);
	tprint_struct_next();
	PRINT_FIELD_U(ioeventfd, len);
	tprint_struct_next();
	PRINT_FIELD_FD(ioeventfd, fd, tcp);
	tprint_struct_next();
	PRINT_FIELD_FLAGS(ioeventfd, flags, kvm_ioeventfd_flags,
			  "KVM_IOEVENTFD_FLAG_???");
	tprint_struct_end();

	return RVAL_IOCTL_DECODED;
}
#endif

#if defined HAVE_STRUCT_KVM_IRQCHIP && \
    (defined KVM_GET_IRQCHIP || defined KVM_SET_IRQCHIP)
# if defined HAVE_STRUCT_KVM_PIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
static void
kvm_ioctl_decode_pic_state(struct tcb *const tcp,
			   const struct kvm_pic_state *const pic_state)
{
	tprint_struct_begin();
	PRINT_FIELD_U(*pic_state, last_irr);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, irr);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, imr);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, isr);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, priority_add);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, irq_base);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, read_reg_select);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, poll);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, special_mask);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, init_state);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, auto_eoi);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, rotate_on_auto_eoi);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, special_fully_nested_mode);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, init4);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, elcr);
	tprint_struct_next();
	PRINT_FIELD_U(*pic_state, elcr_mask);
	tprint_struct_end();
}
# endif

# if defined HAVE_STRUCT_KVM_IOAPIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_IOAPIC
static bool
print_kvm_ioapic_redir_entry(struct tcb *const tcp, void *const elem_buf,
			     const size_t elem_size, void *const opaque_data)
{
	const typeof_field(struct kvm_ioapic_state, redirtbl[0]) *const entry =
		elem_buf;

	tprint_union_begin();
	tprints_field_name("fields");
	tprint_struct_begin();
	PRINT_FIELD_U(entry->fields, vector);
	tprint_struct_next();
	PRINT_FIELD_U_CAST(entry->fields, delivery_mode, unsigned);
	tprint_struct_next();
	PRINT_FIELD_U_CAST(entry->fields, dest_mode, unsigned);
	tprint_struct_next();
	PRINT_FIELD_U_CAST(entry->fields, delivery_status, unsigned);
	tprint_struct_next();
	PRINT_FIELD_U_CAST(entry->fields, polarity, unsigned);
	tprint_struct_next();
	PRINT_FIELD_U_CAST(entry->fields, remote_irr, unsigned);
	tprint_struct_next();
	PRINT_FIELD_U_CAST(entry->fields, trig_mode, unsigned);
	tprint_struct_next();
	PRINT_FIELD_U_CAST(entry->fields, mask, unsigned);
	tprint_struct_next();
	PRINT_FIELD_U(entry->fields, dest_id);
	tprint_struct_end();
	tprint_union_end();

	return true;
}

static void
kvm_ioctl_decode_ioapic_state(struct tcb *const tcp,
			      const struct kvm_ioapic_state *const ioapic_state)
{
	tprint_struct_begin();
	PRINT_FIELD_0X(*ioapic_state, base_address);
	tprint_struct_next();
	PRINT_FIELD_U(*ioapic_state, ioregsel);
	tprint_struct_next();
	PRINT_FIELD_U(*ioapic_state, id);
	tprint_struct_next();
	PRINT_FIELD_U(*ioapic_state, irr);
	tprint_struct_next();
	PRINT_FIELD_ARRAY(*ioapic_state, redirtbl, tcp,
			  print_kvm_ioapic_redir_entry);
	tprint_struct_end();
}
# endif

static void
kvm_ioctl_decode_irqchip_chip(struct tcb *const tcp,
			      const struct kvm_irqchip *const irqchip)
{
	switch (irqchip->chip_id) {
# if defined HAVE_STRUCT_KVM_PIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
	case KVM_IRQCHIP_PIC_MASTER:
	case KVM_IRQCHIP_PIC_SLAVE:
		tprint_struct_next();
		tprints_field_name("chip");
		tprint_union_begin();
		tprints_field_name("pic");
		kvm_ioctl_decode_pic_state(tcp, &irqchip->chip.pic);
		tprint_union_end();
		break;
# endif
# if defined HAVE_STRUCT_KVM_IOAPIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_IOAPIC
	case KVM_IRQCHIP_IOAPIC:
		tprint_struct_next();
		tprints_field_name("chip");
		tprint_union_begin();
		tprints_field_name("ioapic");
		kvm_ioctl_decode_ioapic_state(tcp, &irqchip->chip.ioapic);
		tprint_union_end();
		break;
# endif
	default:
		break;
	}
}

# include "xlat/kvm_irqchip.h"

static int
kvm_ioctl_decode_irqchip(struct tcb *const tcp, const unsigned int code,
			 const kernel_ulong_t arg)
{
	struct kvm_irqchip irqchip;

	if (entering(tcp)) {
		tprints_arg_next_name("argp");
		if (umove_or_printaddr(tcp, arg, &irqchip))
			return RVAL_IOCTL_DECODED;

		tprint_struct_begin();
		PRINT_FIELD_XVAL(irqchip, chip_id, kvm_irqchip,
				 "KVM_IRQCHIP_???");

# ifdef KVM_SET_IRQCHIP
		if (code == KVM_SET_IRQCHIP) {
			kvm_ioctl_decode_irqchip_chip(tcp, &irqchip);
			tprint_struct_end();
			return RVAL_IOCTL_DECODED;
		}
# endif

		set_tcb_priv_ulong(tcp, irqchip.chip_id);
		return 0;
	}

	if (!syserror(tcp) && !umove(tcp, arg, &irqchip)) {
		irqchip.chip_id = get_tcb_priv_ulong(tcp);
		kvm_ioctl_decode_irqchip_chip(tcp, &irqchip);
	}
	tprint_struct_end();

	return RVAL_IOCTL_DECODED;
}
#endif

int
kvm_ioctl(struct tcb *const tcp, const unsigned int code, const kernel_ulong_t arg)
{
	switch (code) {
	case KVM_CREATE_VCPU:
		return kvm_ioctl_create_vcpu(tcp, arg);

# ifdef HAVE_STRUCT_KVM_USERSPACE_MEMORY_REGION
	case KVM_SET_USER_MEMORY_REGION:
		return kvm_ioctl_set_user_memory_region(tcp, arg);
# endif

# ifdef HAVE_STRUCT_KVM_REGS
	case KVM_SET_REGS:
	case KVM_GET_REGS:
		return kvm_ioctl_decode_regs(tcp, code, arg);
# endif

# ifdef HAVE_STRUCT_KVM_SREGS
	case KVM_SET_SREGS:
	case KVM_GET_SREGS:
		return kvm_ioctl_decode_sregs(tcp, code, arg);
# endif

# ifdef HAVE_STRUCT_KVM_CPUID2
       case KVM_SET_CPUID2:
       case KVM_GET_SUPPORTED_CPUID:
#  ifdef KVM_GET_EMULATED_CPUID
       case KVM_GET_EMULATED_CPUID:
#  endif
               return kvm_ioctl_decode_cpuid2(tcp, code, arg);
# endif

	case KVM_CHECK_EXTENSION:
		return kvm_ioctl_decode_check_extension(tcp, code, arg);

	case KVM_CREATE_VM:
		return RVAL_DECODED | RVAL_FD;

	case KVM_RUN:
		tcp->flags |= TCP_AFTER_KVM_RUN;
		return kvm_ioctl_decode_run(tcp);

#ifdef KVM_IRQ_LINE
	case KVM_IRQ_LINE:
#endif
#ifdef KVM_IRQ_LINE_STATUS
	case KVM_IRQ_LINE_STATUS:
#endif
#if defined KVM_IRQ_LINE || defined KVM_IRQ_LINE_STATUS
		return kvm_ioctl_decode_irq_line(tcp, code, arg);
#endif

#if defined KVM_SET_GSI_ROUTING && defined HAVE_STRUCT_KVM_IRQ_ROUTING
	case KVM_SET_GSI_ROUTING:
		return kvm_ioctl_decode_set_gsi_routing(tcp, arg);
#endif

#if defined KVM_SIGNAL_MSI && defined HAVE_STRUCT_KVM_MSI
	case KVM_SIGNAL_MSI:
		return kvm_ioctl_decode_signal_msi(tcp, arg);
#endif

#if defined KVM_IRQFD && defined HAVE_STRUCT_KVM_IRQFD
	case KVM_IRQFD:
		return kvm_ioctl_decode_irqfd(tcp, arg);
#endif

#if defined KVM_IOEVENTFD && defined HAVE_STRUCT_KVM_IOEVENTFD
	case KVM_IOEVENTFD:
		return kvm_ioctl_decode_ioeventfd(tcp, arg);
#endif

#ifdef KVM_CREATE_IRQCHIP
	case KVM_CREATE_IRQCHIP:
		return RVAL_IOCTL_DECODED;
#endif

#if defined HAVE_STRUCT_KVM_IRQCHIP && \
    (defined KVM_GET_IRQCHIP || defined KVM_SET_IRQCHIP)
# ifdef KVM_GET_IRQCHIP
	case KVM_GET_IRQCHIP:
# endif
# ifdef KVM_SET_IRQCHIP
	case KVM_SET_IRQCHIP:
# endif
		return kvm_ioctl_decode_irqchip(tcp, code, arg);
#endif

#if defined HAVE_STRUCT_KVM_LAPIC_STATE && \
    (defined KVM_GET_LAPIC || defined KVM_SET_LAPIC)
# ifdef KVM_GET_LAPIC
	case KVM_GET_LAPIC:
# endif
# ifdef KVM_SET_LAPIC
	case KVM_SET_LAPIC:
# endif
		return kvm_ioctl_decode_lapic(tcp, code, arg);
#endif

	case KVM_GET_VCPU_MMAP_SIZE:
	case KVM_GET_API_VERSION:
	default:
		return RVAL_DECODED;
	}
}

static void
kvm_run_structure_decode_io(struct tcb *tcp,
			      struct kvm_run *state, struct vcpu_info *info)
{
	tprints_field_name("io");
	tprint_struct_begin();
	PRINT_FIELD_XVAL(state->io, direction, kvm_exit_io, "KVM_EXIT_IO_???");
	tprint_struct_next();
	PRINT_FIELD_U(state->io, size);
	tprint_struct_next();
	PRINT_FIELD_0X(state->io, port);
	tprint_struct_next();
	PRINT_FIELD_U(state->io, count);
	tprint_struct_next();
	PRINT_FIELD_0X(state->io, data_offset);

	if (info) {
		unsigned long data = info->mmap_addr + state->io.data_offset;
		unsigned long data_len = state->io.size * state->io.count;
		unsigned char buf;

		tprint_struct_next();
		tprints_field_name("data");
		print_array(tcp, data, data_len, &buf, sizeof(buf), tfetch_mem,
			    print_xint_array_member, NULL);
	}

	tprint_struct_end();
}

static void
kvm_run_structure_decode_mmio(struct tcb *tcp,
			      struct kvm_run *state)
{
	tprints_field_name("mmio");
	tprint_struct_begin();
	PRINT_FIELD_0X(state->mmio, phys_addr);
	tprint_struct_next();
	PRINT_FIELD_ARRAY(state->mmio, data, tcp, print_xint_array_member);
	tprint_struct_next();
	PRINT_FIELD_U(state->mmio, len);
	tprint_struct_next();
	PRINT_FIELD_U(state->mmio, is_write);
	tprint_struct_end();
}

static void
kvm_run_structure_decode_main(struct tcb *tcp,
			      struct kvm_run *state,
			      struct vcpu_info *info,
			      const char *auxstr)
{
	tprint_struct_begin();

	PRINT_FIELD_U(*state, request_interrupt_window);
	tprint_struct_next();
# ifdef HAVE_STRUCT_KVM_RUN_IMMEDIATE_EXIT
	PRINT_FIELD_U(*state, immediate_exit);
	tprint_struct_next();
# endif

	PRINT_FIELD_U(*state, exit_reason);
	if (auxstr)
		tprints_comment(auxstr);
	tprint_struct_next();
	PRINT_FIELD_U(*state, ready_for_interrupt_injection);
	tprint_struct_next();
	PRINT_FIELD_U(*state, if_flag);
	tprint_struct_next();
# ifdef	HAVE_STRUCT_KVM_RUN_FLAGS
	PRINT_FIELD_X(*state, flags);
	tprint_struct_next();
# endif

	PRINT_FIELD_0X(*state, cr8);
	tprint_struct_next();
	PRINT_FIELD_0X(*state, apic_base);

# define DECODE_UNION(...)			\
	do {					\
		tprint_struct_next();		\
		tprint_union_begin();		\
		__VA_ARGS__;			\
		tprint_union_end();		\
	} while (0)

	switch (state->exit_reason) {
	case KVM_EXIT_IO:
		DECODE_UNION(kvm_run_structure_decode_io(tcp, state, info));
		break;
	case KVM_EXIT_MMIO:
		DECODE_UNION(kvm_run_structure_decode_mmio(tcp, state));
		break;
	}

	tprint_struct_end();
	tprint_newline();
}

void
kvm_run_structure_decode(struct tcb * tcp)
{
	int fd = tcp->u_arg[0];
	struct vcpu_info * info = vcpu_get_info(tcp, fd);

	/* Before */
	if (tcp->vcpu_entering) {
		if (info)
			tprintf_string(" VCPU:%d< ", info->cpuid);
		else
			tprints_string(" VCPU< ");
		const char *auxstr = xlookup(kvm_exit_reason,
					     tcp->vcpu_entering->exit_reason);
		kvm_run_structure_decode_main(tcp, tcp->vcpu_entering, info,
					      auxstr);
	}

	if (syserror(tcp)) {
		tcp->vcpu_leaving = NULL;
		return;
	}

	/* After */
	if (tcp->vcpu_leaving) {
		if (info)
			tprintf_string(" VCPU:%d> ", info->cpuid);
		else
			tprints_string(" VCPU> ");
		kvm_run_structure_decode_main(tcp, tcp->vcpu_leaving, info,
					      tcp->auxstr);
	}

	tcp->vcpu_leaving = NULL;
}

void
kvm_run_structure_decoder_init(enum decode_kvm_run_structure_modes mode)
{
	decode_kvm_run_structure = mode;
	mmap_cache_enable();
}

#endif /* HAVE_LINUX_KVM_H */
