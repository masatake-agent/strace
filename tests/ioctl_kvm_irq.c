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
# include <string.h>
# include <unistd.h>
# include <sys/ioctl.h>
# include <linux/kvm.h>

# ifndef KVM_IRQFD_FLAG_DEASSIGN
#  define KVM_IRQFD_FLAG_DEASSIGN (1 << 0)
# endif
# ifndef KVM_IRQFD_FLAG_RESAMPLE
#  define KVM_IRQFD_FLAG_RESAMPLE (1 << 1)
# endif

# ifndef KVM_IOEVENTFD_FLAG_DATAMATCH
#  define KVM_IOEVENTFD_FLAG_DATAMATCH (1 << 0)
# endif
# ifndef KVM_IOEVENTFD_FLAG_PIO
#  define KVM_IOEVENTFD_FLAG_PIO (1 << 1)
# endif
# ifndef KVM_IOEVENTFD_FLAG_DEASSIGN
#  define KVM_IOEVENTFD_FLAG_DEASSIGN (1 << 2)
# endif
# ifndef KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY
#  define KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY (1 << 3)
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

#if defined HAVE_STRUCT_KVM_IRQCHIP && \
    (defined KVM_GET_IRQCHIP || defined KVM_SET_IRQCHIP)
# if defined HAVE_STRUCT_KVM_PIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
static void
print_pic(const struct kvm_pic_state *const pic)
{
	printf("{last_irr=%u, irr=%u, imr=%u, isr=%u, priority_add=%u"
	       ", irq_base=%u, read_reg_select=%u, poll=%u, special_mask=%u"
	       ", init_state=%u, auto_eoi=%u, rotate_on_auto_eoi=%u"
	       ", special_fully_nested_mode=%u, init4=%u, elcr=%u"
	       ", elcr_mask=%u}",
	       pic->last_irr, pic->irr, pic->imr, pic->isr, pic->priority_add,
	       pic->irq_base, pic->read_reg_select, pic->poll,
	       pic->special_mask, pic->init_state, pic->auto_eoi,
	       pic->rotate_on_auto_eoi, pic->special_fully_nested_mode,
	       pic->init4, pic->elcr, pic->elcr_mask);
}
# endif

# if defined HAVE_STRUCT_KVM_IOAPIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_IOAPIC
static void
print_ioapic(const struct kvm_ioapic_state *const ioapic)
{
	printf("{base_address=%#016" PRIx64 ", ioregsel=%u, id=%u, irr=%u"
	       ", redirtbl=[",
	       (uint64_t) ioapic->base_address, ioapic->ioregsel,
	       ioapic->id, ioapic->irr);
	for (unsigned int i = 0; i < 24; i++) {
		printf("%s{fields={vector=%u, delivery_mode=%u, dest_mode=%u"
		       ", delivery_status=%u, polarity=%u, remote_irr=%u"
		       ", trig_mode=%u, mask=%u, dest_id=%u}}",
		       i ? ", " : "",
		       ioapic->redirtbl[i].fields.vector,
		       ioapic->redirtbl[i].fields.delivery_mode,
		       ioapic->redirtbl[i].fields.dest_mode,
		       ioapic->redirtbl[i].fields.delivery_status,
		       ioapic->redirtbl[i].fields.polarity,
		       ioapic->redirtbl[i].fields.remote_irr,
		       ioapic->redirtbl[i].fields.trig_mode,
		       ioapic->redirtbl[i].fields.mask,
		       ioapic->redirtbl[i].fields.dest_id);
	}
	printf("]}");
}
# endif
#endif

#if defined HAVE_STRUCT_KVM_LAPIC_STATE && \
    (defined KVM_GET_LAPIC || defined KVM_SET_LAPIC)
static void
print_lapic(const struct kvm_lapic_state *const lapic)
{
	printf("{regs=[");
	for (unsigned int i = 0; i < 32; i++) {
		printf("%s%#x", i ? ", " : "", (uint8_t) lapic->regs[i]);
	}
	printf(", ...]}");
}
#endif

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

#if defined KVM_SET_GSI_ROUTING && defined HAVE_STRUCT_KVM_IRQ_ROUTING
	/* KVM_SET_GSI_ROUTING */
	sys_ioctl(-1, KVM_SET_GSI_ROUTING, 0);
	printf("ioctl(-1, KVM_SET_GSI_ROUTING, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_SET_GSI_ROUTING, magic);
	printf("ioctl(-1, KVM_SET_GSI_ROUTING, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct kvm_irq_routing empty_routing = {
		.nr = 0,
		.flags = 0,
	};
	sys_ioctl(-1, KVM_SET_GSI_ROUTING, (uintptr_t) &empty_routing);
	printf("ioctl(-1, KVM_SET_GSI_ROUTING, {nr=0, flags=0, entries=[]})"
	       " = %s" INJSTR "\n", errstr);

	struct kvm_irq_routing *trunc_routing =
		tail_alloc(offsetof(struct kvm_irq_routing, entries) +
			   sizeof(struct kvm_irq_routing_entry));
	trunc_routing->nr = 2;
	trunc_routing->flags = 0;
	trunc_routing->entries[0] = (struct kvm_irq_routing_entry) {
		.gsi = 1,
		.type = KVM_IRQ_ROUTING_IRQCHIP,
		.flags = 0,
		.u.irqchip = {
			.irqchip = 0,
			.pin = 1,
		},
	};
	sys_ioctl(-1, KVM_SET_GSI_ROUTING, (uintptr_t) trunc_routing);
	printf("ioctl(-1, KVM_SET_GSI_ROUTING, {nr=2, flags=0, entries=["
	       "{gsi=1, type=KVM_IRQ_ROUTING_IRQCHIP, flags=0, "
	       "irqchip={irqchip=0, pin=1}}, ... /* %p */]}) = %s" INJSTR "\n",
	       &trunc_routing->entries[1], errstr);

	struct kvm_irq_routing_entry test_entries[] = {
		{
			.gsi = 1,
			.type = KVM_IRQ_ROUTING_IRQCHIP,
			.flags = 0,
			.u.irqchip = {
				.irqchip = 0,
				.pin = 1,
			},
		},
		{
			.gsi = 2,
			.type = KVM_IRQ_ROUTING_MSI,
			.flags = 0,
			.u.msi = {
				.address_lo = 0xfee00000,
				.address_hi = 0,
				.data = 0x4020,
			},
		},
# if defined KVM_MSI_VALID_DEVID && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_MSI_DEVID
		{
			.gsi = 3,
			.type = KVM_IRQ_ROUTING_MSI,
			.flags = KVM_MSI_VALID_DEVID,
			.u.msi = {
				.address_lo = 0xfee01000,
				.address_hi = 0,
				.data = 0x4021,
				.devid = 256,
			},
		},
# endif
# if defined KVM_IRQ_ROUTING_S390_ADAPTER && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_ADAPTER
		{
			.gsi = 4,
			.type = KVM_IRQ_ROUTING_S390_ADAPTER,
			.flags = 0,
			.u.adapter = {
				.ind_addr = 0x1000,
				.summary_addr = 0x2000,
				.ind_offset = 0x10,
				.summary_offset = 0x20,
				.adapter_id = 7,
			},
		},
# endif
# if defined KVM_IRQ_ROUTING_HV_SINT && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_HV_SINT
		{
			.gsi = 5,
			.type = KVM_IRQ_ROUTING_HV_SINT,
			.flags = 0,
			.u.hv_sint = {
				.vcpu = 1,
				.sint = 2,
			},
		},
# endif
# if defined KVM_IRQ_ROUTING_XEN_EVTCHN && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_XEN_EVTCHN
		{
			.gsi = 6,
			.type = KVM_IRQ_ROUTING_XEN_EVTCHN,
			.flags = 0,
			.u.xen_evtchn = {
				.port = 10,
				.vcpu = 1,
				.priority = 2,
			},
		},
# endif
		{
			.gsi = 7,
			.type = 0xbad,
			.flags = 0x2,
		},
	};

	struct kvm_irq_routing *full_routing =
		tail_alloc(offsetof(struct kvm_irq_routing, entries) +
			   sizeof(test_entries));
	full_routing->nr = ARRAY_SIZE(test_entries);
	full_routing->flags = 0;
	for (size_t i = 0; i < ARRAY_SIZE(test_entries); i++)
		full_routing->entries[i] = test_entries[i];

	sys_ioctl(-1, KVM_SET_GSI_ROUTING, (uintptr_t) full_routing);
	printf("ioctl(-1, KVM_SET_GSI_ROUTING, {nr=%u, flags=0, entries=["
	       "{gsi=1, type=KVM_IRQ_ROUTING_IRQCHIP, flags=0, "
	       "irqchip={irqchip=0, pin=1}}, "
	       "{gsi=2, type=KVM_IRQ_ROUTING_MSI, flags=0, "
	       "msi={address_lo=0xfee00000, address_hi=0, data=0x4020}}"
# if defined KVM_MSI_VALID_DEVID && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_MSI_DEVID
	       ", {gsi=3, type=KVM_IRQ_ROUTING_MSI, flags=KVM_MSI_VALID_DEVID, "
	       "msi={address_lo=0xfee01000, address_hi=0, data=0x4021, "
	       "devid=256}}"
# endif
# if defined KVM_IRQ_ROUTING_S390_ADAPTER && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_ADAPTER
	       ", {gsi=4, type=KVM_IRQ_ROUTING_S390_ADAPTER, flags=0, "
	       "adapter={ind_addr=0x1000, summary_addr=0x2000, "
	       "ind_offset=0x10, summary_offset=0x20, adapter_id=7}}"
# endif
# if defined KVM_IRQ_ROUTING_HV_SINT && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_HV_SINT
	       ", {gsi=5, type=KVM_IRQ_ROUTING_HV_SINT, flags=0, "
	       "hv_sint={vcpu=1, sint=2}}"
# endif
# if defined KVM_IRQ_ROUTING_XEN_EVTCHN && \
     defined HAVE_STRUCT_KVM_IRQ_ROUTING_ENTRY_U_XEN_EVTCHN
	       ", {gsi=6, type=KVM_IRQ_ROUTING_XEN_EVTCHN, flags=0, "
	       "xen_evtchn={port=10, vcpu=1, priority=2}}"
# endif
	       ", {gsi=7, type=0xbad /* KVM_IRQ_ROUTING_??? */, "
	       "flags=0x2 /* KVM_MSI_??? */}"
	       "]}) = %s" INJSTR "\n",
	       full_routing->nr, errstr);
#endif

#if defined KVM_SIGNAL_MSI && defined HAVE_STRUCT_KVM_MSI
	/* KVM_SIGNAL_MSI */
	sys_ioctl(-1, KVM_SIGNAL_MSI, 0);
	printf("ioctl(-1, KVM_SIGNAL_MSI, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_SIGNAL_MSI, magic);
	printf("ioctl(-1, KVM_SIGNAL_MSI, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct kvm_msi msi = {
		.address_lo = 0xfee00000,
		.address_hi = 0,
		.data = 0x4020,
		.flags = 0,
# ifdef HAVE_STRUCT_KVM_MSI_DEVID
		.devid = 0,
# endif
	};
	sys_ioctl(-1, KVM_SIGNAL_MSI, (uintptr_t) &msi);
	printf("ioctl(-1, KVM_SIGNAL_MSI, {address_lo=0xfee00000, address_hi=0"
	       ", data=0x4020, flags=0"
# ifdef HAVE_STRUCT_KVM_MSI_DEVID
	       ", devid=0"
# endif
	       "}) = %s" INJSTR "\n", errstr);

	msi.address_lo = 0xfee01000;
	msi.data = 0x4021;
# ifdef HAVE_STRUCT_KVM_MSI_DEVID
	msi.devid = 0x100;
# endif

# ifdef KVM_MSI_VALID_DEVID
	msi.flags = KVM_MSI_VALID_DEVID;
	sys_ioctl(-1, KVM_SIGNAL_MSI, (uintptr_t) &msi);
	printf("ioctl(-1, KVM_SIGNAL_MSI, {address_lo=0xfee01000, address_hi=0"
	       ", data=0x4021, flags=KVM_MSI_VALID_DEVID"
#  ifdef HAVE_STRUCT_KVM_MSI_DEVID
	       ", devid=256"
#  endif
	       "}) = %s" INJSTR "\n", errstr);
# endif

	msi.flags = 0x2;
	sys_ioctl(-1, KVM_SIGNAL_MSI, (uintptr_t) &msi);
	printf("ioctl(-1, KVM_SIGNAL_MSI, {address_lo=0xfee01000, address_hi=0"
	       ", data=0x4021, flags=0x2 /* KVM_MSI_??? */"
# ifdef HAVE_STRUCT_KVM_MSI_DEVID
	       ", devid=256"
# endif
	       "}) = %s" INJSTR "\n", errstr);
#endif
#if defined HAVE_STRUCT_KVM_IRQCHIP && defined KVM_GET_IRQCHIP
	/* KVM_GET_IRQCHIP */
	sys_ioctl(-1, KVM_GET_IRQCHIP, 0);
	printf("ioctl(-1, KVM_GET_IRQCHIP, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_GET_IRQCHIP, magic);
	printf("ioctl(-1, KVM_GET_IRQCHIP, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct kvm_irqchip irqchip = {
		.chip_id = 0, /* KVM_IRQCHIP_PIC_MASTER */
	};
# if defined HAVE_STRUCT_KVM_PIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
	irqchip.chip.pic = (struct kvm_pic_state) {
		.last_irr = 1,
		.irr = 2,
		.imr = 3,
		.isr = 4,
		.priority_add = 5,
		.irq_base = 6,
		.read_reg_select = 7,
		.poll = 8,
		.special_mask = 9,
		.init_state = 10,
		.auto_eoi = 11,
		.rotate_on_auto_eoi = 12,
		.special_fully_nested_mode = 13,
		.init4 = 14,
		.elcr = 15,
		.elcr_mask = 16,
	};
# endif

	sys_ioctl(-1, KVM_GET_IRQCHIP, (uintptr_t) &irqchip);
# ifdef INJECT_RETVAL
	printf("ioctl(-1, KVM_GET_IRQCHIP, {chip_id=KVM_IRQCHIP_PIC_MASTER");
#  if defined HAVE_STRUCT_KVM_PIC_STATE && \
      defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
	printf(", chip={pic=");
	print_pic(&irqchip.chip.pic);
	printf("}");
#  endif
	printf("}) = %s" INJSTR "\n", errstr);
# else
	printf("ioctl(-1, KVM_GET_IRQCHIP, {chip_id=KVM_IRQCHIP_PIC_MASTER}) = %s\n",
	       errstr);
# endif

	irqchip.chip_id = 1; /* KVM_IRQCHIP_PIC_SLAVE */
	sys_ioctl(-1, KVM_GET_IRQCHIP, (uintptr_t) &irqchip);
# ifdef INJECT_RETVAL
	printf("ioctl(-1, KVM_GET_IRQCHIP, {chip_id=KVM_IRQCHIP_PIC_SLAVE");
#  if defined HAVE_STRUCT_KVM_PIC_STATE && \
      defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
	printf(", chip={pic=");
	print_pic(&irqchip.chip.pic);
	printf("}");
#  endif
	printf("}) = %s" INJSTR "\n", errstr);
# else
	printf("ioctl(-1, KVM_GET_IRQCHIP, {chip_id=KVM_IRQCHIP_PIC_SLAVE}) = %s\n",
	       errstr);
# endif

	irqchip.chip_id = 2; /* KVM_IRQCHIP_IOAPIC */
# if defined HAVE_STRUCT_KVM_IOAPIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_IOAPIC
	memset(&irqchip.chip.ioapic, 0, sizeof(irqchip.chip.ioapic));
	irqchip.chip.ioapic.base_address = 0xfec00000;
	irqchip.chip.ioapic.ioregsel = 1;
	irqchip.chip.ioapic.id = 2;
	irqchip.chip.ioapic.irr = 3;
	irqchip.chip.ioapic.redirtbl[0].fields.vector = 0x20;
	irqchip.chip.ioapic.redirtbl[0].fields.delivery_mode = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.dest_mode = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.delivery_status = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.polarity = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.remote_irr = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.trig_mode = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.mask = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.dest_id = 0x55;
# endif

	sys_ioctl(-1, KVM_GET_IRQCHIP, (uintptr_t) &irqchip);
# ifdef INJECT_RETVAL
	printf("ioctl(-1, KVM_GET_IRQCHIP, {chip_id=KVM_IRQCHIP_IOAPIC");
#  if defined HAVE_STRUCT_KVM_IOAPIC_STATE && \
      defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_IOAPIC
	printf(", chip={ioapic=");
	print_ioapic(&irqchip.chip.ioapic);
	printf("}");
#  endif
	printf("}) = %s" INJSTR "\n", errstr);
# else
	printf("ioctl(-1, KVM_GET_IRQCHIP, {chip_id=KVM_IRQCHIP_IOAPIC}) = %s\n",
	       errstr);
# endif

	irqchip.chip_id = 3;
	sys_ioctl(-1, KVM_GET_IRQCHIP, (uintptr_t) &irqchip);
	printf("ioctl(-1, KVM_GET_IRQCHIP, {chip_id=0x3 /* KVM_IRQCHIP_??? */}) = %s"
	       INJSTR "\n", errstr);
#endif

#if defined HAVE_STRUCT_KVM_IRQCHIP && defined KVM_SET_IRQCHIP
	/* KVM_SET_IRQCHIP */
	sys_ioctl(-1, KVM_SET_IRQCHIP, 0);
	printf("ioctl(-1, KVM_SET_IRQCHIP, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_SET_IRQCHIP, magic);
	printf("ioctl(-1, KVM_SET_IRQCHIP, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	irqchip.chip_id = 0; /* KVM_IRQCHIP_PIC_MASTER */
# if defined HAVE_STRUCT_KVM_PIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
	irqchip.chip.pic = (struct kvm_pic_state) {
		.last_irr = 1,
		.irr = 2,
		.imr = 3,
		.isr = 4,
		.priority_add = 5,
		.irq_base = 6,
		.read_reg_select = 7,
		.poll = 8,
		.special_mask = 9,
		.init_state = 10,
		.auto_eoi = 11,
		.rotate_on_auto_eoi = 12,
		.special_fully_nested_mode = 13,
		.init4 = 14,
		.elcr = 15,
		.elcr_mask = 16,
	};
# endif
	sys_ioctl(-1, KVM_SET_IRQCHIP, (uintptr_t) &irqchip);
	printf("ioctl(-1, KVM_SET_IRQCHIP, {chip_id=KVM_IRQCHIP_PIC_MASTER");
# if defined HAVE_STRUCT_KVM_PIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
	printf(", chip={pic=");
	print_pic(&irqchip.chip.pic);
	printf("}");
# endif
	printf("}) = %s" INJSTR "\n", errstr);

	irqchip.chip_id = 1; /* KVM_IRQCHIP_PIC_SLAVE */
	sys_ioctl(-1, KVM_SET_IRQCHIP, (uintptr_t) &irqchip);
	printf("ioctl(-1, KVM_SET_IRQCHIP, {chip_id=KVM_IRQCHIP_PIC_SLAVE");
# if defined HAVE_STRUCT_KVM_PIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_PIC
	printf(", chip={pic=");
	print_pic(&irqchip.chip.pic);
	printf("}");
# endif
	printf("}) = %s" INJSTR "\n", errstr);

	irqchip.chip_id = 2; /* KVM_IRQCHIP_IOAPIC */
# if defined HAVE_STRUCT_KVM_IOAPIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_IOAPIC
	memset(&irqchip.chip.ioapic, 0, sizeof(irqchip.chip.ioapic));
	irqchip.chip.ioapic.base_address = 0xfec00000;
	irqchip.chip.ioapic.ioregsel = 1;
	irqchip.chip.ioapic.id = 2;
	irqchip.chip.ioapic.irr = 3;
	irqchip.chip.ioapic.redirtbl[0].fields.vector = 0x20;
	irqchip.chip.ioapic.redirtbl[0].fields.delivery_mode = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.dest_mode = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.delivery_status = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.polarity = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.remote_irr = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.trig_mode = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.mask = 1;
	irqchip.chip.ioapic.redirtbl[0].fields.dest_id = 0x55;
# endif
	sys_ioctl(-1, KVM_SET_IRQCHIP, (uintptr_t) &irqchip);
	printf("ioctl(-1, KVM_SET_IRQCHIP, {chip_id=KVM_IRQCHIP_IOAPIC");
# if defined HAVE_STRUCT_KVM_IOAPIC_STATE && \
     defined HAVE_STRUCT_KVM_IRQCHIP_CHIP_IOAPIC
	printf(", chip={ioapic=");
	print_ioapic(&irqchip.chip.ioapic);
	printf("}");
# endif
	printf("}) = %s" INJSTR "\n", errstr);

	irqchip.chip_id = 3;
	sys_ioctl(-1, KVM_SET_IRQCHIP, (uintptr_t) &irqchip);
	printf("ioctl(-1, KVM_SET_IRQCHIP, {chip_id=0x3 /* KVM_IRQCHIP_??? */}) = %s"
	       INJSTR "\n", errstr);
#endif

#if defined HAVE_STRUCT_KVM_LAPIC_STATE && defined KVM_GET_LAPIC
	/* KVM_GET_LAPIC */
	sys_ioctl(-1, KVM_GET_LAPIC, 0);
	printf("ioctl(-1, KVM_GET_LAPIC, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_GET_LAPIC, magic);
	printf("ioctl(-1, KVM_GET_LAPIC, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct kvm_lapic_state lapic;
	memset(&lapic, 0, sizeof(lapic));
	lapic.regs[0] = 0x12;
	lapic.regs[1] = 0x34;

	sys_ioctl(-1, KVM_GET_LAPIC, (uintptr_t) &lapic);
# ifdef INJECT_RETVAL
	printf("ioctl(-1, KVM_GET_LAPIC, ");
	print_lapic(&lapic);
	printf(") = %s" INJSTR "\n", errstr);
# else
	printf("ioctl(-1, KVM_GET_LAPIC, %p) = %s\n", &lapic, errstr);
# endif
#endif

#if defined HAVE_STRUCT_KVM_LAPIC_STATE && defined KVM_SET_LAPIC
	/* KVM_SET_LAPIC */
	sys_ioctl(-1, KVM_SET_LAPIC, 0);
	printf("ioctl(-1, KVM_SET_LAPIC, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_SET_LAPIC, magic);
	printf("ioctl(-1, KVM_SET_LAPIC, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	memset(&lapic, 0, sizeof(lapic));
	lapic.regs[0] = 0x56;
	lapic.regs[1] = 0x78;

	sys_ioctl(-1, KVM_SET_LAPIC, (uintptr_t) &lapic);
	printf("ioctl(-1, KVM_SET_LAPIC, ");
	print_lapic(&lapic);
	printf(") = %s" INJSTR "\n", errstr);
#endif

#if defined HAVE_STRUCT_KVM_IRQFD && defined KVM_IRQFD
	/* KVM_IRQFD */
	sys_ioctl(-1, KVM_IRQFD, 0);
	printf("ioctl(-1, KVM_IRQFD, NULL)    = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_IRQFD, magic);
	printf("ioctl(-1, KVM_IRQFD, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct kvm_irqfd irqfd;
	memset(&irqfd, 0, sizeof(irqfd));
	irqfd.fd = -1;
	irqfd.gsi = 5;
	irqfd.flags = 0;

	sys_ioctl(-1, KVM_IRQFD, (uintptr_t) &irqfd);
	printf("ioctl(-1, KVM_IRQFD, {fd=-1, gsi=5, flags=0}) = %s" INJSTR "\n",
	       errstr);

	irqfd.fd = -2;
	irqfd.gsi = 7;
	irqfd.flags = KVM_IRQFD_FLAG_DEASSIGN;

	sys_ioctl(-1, KVM_IRQFD, (uintptr_t) &irqfd);
	printf("ioctl(-1, KVM_IRQFD, {fd=-2, gsi=7"
	       ", flags=KVM_IRQFD_FLAG_DEASSIGN}) = %s" INJSTR "\n", errstr);

# ifdef HAVE_STRUCT_KVM_IRQFD_RESAMPLEFD
	irqfd.fd = -3;
	irqfd.gsi = 9;
	irqfd.flags = KVM_IRQFD_FLAG_RESAMPLE;
	irqfd.resamplefd = -4;

	sys_ioctl(-1, KVM_IRQFD, (uintptr_t) &irqfd);
	printf("ioctl(-1, KVM_IRQFD, {fd=-3, gsi=9"
	       ", flags=KVM_IRQFD_FLAG_RESAMPLE, resamplefd=-4}) = %s" INJSTR "\n",
	       errstr);
# endif

	irqfd.fd = -5;
	irqfd.gsi = 11;
	irqfd.flags = 0x8;

	sys_ioctl(-1, KVM_IRQFD, (uintptr_t) &irqfd);
	printf("ioctl(-1, KVM_IRQFD, {fd=-5, gsi=11"
	       ", flags=0x8 /* KVM_IRQFD_FLAG_??? */}) = %s" INJSTR "\n",
	       errstr);
#endif

#if defined HAVE_STRUCT_KVM_IOEVENTFD && defined KVM_IOEVENTFD
	/* KVM_IOEVENTFD */
	sys_ioctl(-1, KVM_IOEVENTFD, 0);
	printf("ioctl(-1, KVM_IOEVENTFD, NULL) = %s" INJSTR "\n", errstr);

	sys_ioctl(-1, KVM_IOEVENTFD, magic);
	printf("ioctl(-1, KVM_IOEVENTFD, %#lx) = %s" INJSTR "\n",
	       (unsigned long) magic, errstr);

	struct kvm_ioeventfd ioeventfd;
	memset(&ioeventfd, 0, sizeof(ioeventfd));
	ioeventfd.datamatch = 0;
	ioeventfd.addr = 0x1000;
	ioeventfd.len = 4;
	ioeventfd.fd = -1;
	ioeventfd.flags = 0;

	sys_ioctl(-1, KVM_IOEVENTFD, (uintptr_t) &ioeventfd);
	printf("ioctl(-1, KVM_IOEVENTFD, {datamatch=0, addr=0x1000, len=4"
	       ", fd=-1, flags=0}) = %s" INJSTR "\n", errstr);

	ioeventfd.datamatch = 0x123456789abcdef0ULL;
	ioeventfd.addr = 0xc000;
	ioeventfd.len = 2;
	ioeventfd.fd = -2;
	ioeventfd.flags = KVM_IOEVENTFD_FLAG_DATAMATCH |
			  KVM_IOEVENTFD_FLAG_PIO |
			  KVM_IOEVENTFD_FLAG_DEASSIGN |
			  KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY;

	sys_ioctl(-1, KVM_IOEVENTFD, (uintptr_t) &ioeventfd);
	printf("ioctl(-1, KVM_IOEVENTFD, {datamatch=%" PRIu64
	       ", addr=0xc000, len=2, fd=-2"
	       ", flags=KVM_IOEVENTFD_FLAG_DATAMATCH"
	       "|KVM_IOEVENTFD_FLAG_PIO"
	       "|KVM_IOEVENTFD_FLAG_DEASSIGN"
	       "|KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY}) = %s" INJSTR "\n",
	       (uint64_t) ioeventfd.datamatch, errstr);

	memset(&ioeventfd, 0, sizeof(ioeventfd));
	ioeventfd.fd = -3;
	ioeventfd.flags = 0x10;

	sys_ioctl(-1, KVM_IOEVENTFD, (uintptr_t) &ioeventfd);
	printf("ioctl(-1, KVM_IOEVENTFD, {datamatch=0, addr=0, len=0"
	       ", fd=-3, flags=0x10 /* KVM_IOEVENTFD_FLAG_??? */}) = %s" INJSTR "\n",
	       errstr);
#endif

	puts("+++ exited with 0 +++");
	return 0;
}

#else

SKIP_MAIN_UNDEFINED("HAVE_LINUX_KVM_H")

#endif
