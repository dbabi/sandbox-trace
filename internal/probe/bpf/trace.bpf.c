// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// sandbox-trace kernel side. Follows one command and every task it forks,
// and streams scheduler, syscall, page-fault, block I/O and DNS events for
// those tasks to user space through a ring buffer. All attribution logic
// (thread states, critical path, per-sandbox sums) lives in Go, where it is
// unit tested; this program only filters and timestamps.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

enum {
	EV_FORK = 1,
	EV_EXEC = 2,
	EV_EXIT = 3,
	EV_SWITCH = 4,
	EV_WAKEUP = 5,
	EV_SYS_ENTER = 6,
	EV_SYS_EXIT = 7,
	EV_FAULT = 8,
	EV_BIO = 9,
	EV_DNS = 10,
};

// Keep in sync with internal/event/event.go.
struct event {
	u64 ts;
	u64 cgid;
	u64 a;
	u64 b;
	u32 type;
	u32 tid;
	u32 pid;
	u32 arg;
	char comm[16];
};

struct exec_event {
	struct event h;
	char filename[128];
};

struct bio_start {
	u64 ts;
	u64 cgid;
	u64 bytes;
	u32 tid;
	u32 pid;
	u32 op;
	char comm[16];
};

// Port treated as DNS. Set by the loader before load.
volatile const u16 dns_port = 53;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u8);
} tracked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 << 20);
} events SEC(".maps");

// Number of events dropped because the ring buffer was full.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} lost SEC(".maps");

// Inserts that failed because a map was full, by map. A task left out of
// tracked is not traced, nor is anything it forks; a request left out of
// bio_inflight gets no block I/O record; a cgroup left out of cgroups_seen
// or new_cgroups is not sent to user space, so it is not sampled.
enum {
	FULL_TRACKED = 0,
	FULL_BIO = 1,
	FULL_CGROUPS = 2,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 3);
	__type(key, u32);
	__type(value, u64);
} full SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u64);
} fault_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, struct bio_start);
} bio_inflight SEC(".maps");

// Cgroups that tracked tasks ran in. The first time one shows up, its id
// also goes to new_cgroups, which always wakes its reader: user space must
// name and sample a short-lived container cgroup while it exists, whatever
// wakeup_bytes is.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u8);
} cgroups_seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 << 10);
} new_cgroups SEC(".maps");

// Wake the reader only once this much data is pending (set by the loader;
// 0 wakes it for every record). Waking it on every record sends an IPI per
// event, which on a VM with idle vCPUs costs far more than the record
// itself. The reader drains the rest on Flush.
volatile const u64 wakeup_bytes = 256 << 10;

static __always_inline void submit(void *e)
{
	u64 flags = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) >= wakeup_bytes ?
			    BPF_RB_FORCE_WAKEUP :
			    BPF_RB_NO_WAKEUP;

	bpf_ringbuf_submit(e, flags);
}

static __always_inline void count_full(u32 k)
{
	u64 *c = bpf_map_lookup_elem(&full, &k);

	if (c)
		(*c)++;
}

// Called with the cgroup of a tracked task that is running.
static __always_inline void note_cgroup(u64 cgid)
{
	u8 one = 1;
	long err;
	u64 *e;

	if (bpf_map_lookup_elem(&cgroups_seen, &cgid))
		return;
	err = bpf_map_update_elem(&cgroups_seen, &cgid, &one, BPF_NOEXIST);
	if (err) {
		if (err != -17) // -EEXIST: another CPU added it first
			count_full(FULL_CGROUPS);
		return;
	}
	e = bpf_ringbuf_reserve(&new_cgroups, sizeof(*e), 0);
	if (!e) {
		count_full(FULL_CGROUPS);
		return;
	}
	*e = cgid;
	bpf_ringbuf_submit(e, BPF_RB_FORCE_WAKEUP);
}

static __always_inline bool is_tracked(u32 tid)
{
	return bpf_map_lookup_elem(&tracked, &tid) != NULL;
}

static __always_inline void count_lost(void)
{
	u32 k = 0;
	u64 *c = bpf_map_lookup_elem(&lost, &k);

	if (c)
		(*c)++;
}

static __always_inline void fill(struct event *e, u32 type)
{
	u64 pt = bpf_get_current_pid_tgid();

	e->ts = bpf_ktime_get_ns();
	e->cgid = bpf_get_current_cgroup_id();
	e->a = 0;
	e->b = 0;
	e->type = type;
	e->tid = (u32)pt;
	e->pid = pt >> 32;
	e->arg = 0;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
}

static __always_inline struct event *reserve(u32 type)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e) {
		count_lost();
		return NULL;
	}
	fill(e, type);
	return e;
}

// Inode number of the PID namespace the task lives in (not the one its
// children will get), i.e. task_active_pid_ns(t)->ns.inum.
static __always_inline u32 pidns_of(struct task_struct *t)
{
	struct pid *p = BPF_CORE_READ(t, thread_pid);
	unsigned int level = BPF_CORE_READ(p, level);
	struct upid up = {};

	bpf_core_read(&up, sizeof(up), &p->numbers[level]);
	return BPF_CORE_READ(up.ns, ns.inum);
}

#if defined(__TARGET_ARCH_x86)
// On x86 the preempt count is a per-CPU variable: pcpu_hot.preempt_count on
// kernels 6.2 to 6.14, __preempt_count before and after. The loader sets
// these to the addresses of pcpu_hot, __preempt_count and __per_cpu_offset
// in /proc/kallsyms, or 0 where it shows none; then the check is off. Not
// __ksym externs: cilium/ebpf fails the whole load when kallsyms hides
// their addresses (kptr_restrict).
volatile const u64 pcpu_hot_addr = 0;
volatile const u64 preempt_count_addr = 0;
volatile const u64 per_cpu_offset_addr = 0;

struct pcpu_hot___x86 {
	int preempt_count;
} __attribute__((preserve_access_index));
#endif

// True when the current context is a hard or soft interrupt (or NMI). The
// "current" task there is whatever got interrupted, so it is not the waker.
static __always_inline bool in_irq_ctx(void)
{
#if defined(__TARGET_ARCH_arm64)
	struct task_struct *t = bpf_get_current_task_btf();
	u64 pc = t->thread_info.preempt_count;
#else
	u64 addr = preempt_count_addr, base = 0;
	u32 pc = 0;

	// Without the type, the field offset below is poisoned: keep it dead.
	if (bpf_core_type_exists(struct pcpu_hot___x86) && pcpu_hot_addr)
		addr = pcpu_hot_addr + bpf_core_field_offset(struct pcpu_hot___x86, preempt_count);
	// This CPU's copy is at the variable's address plus __per_cpu_offset[cpu].
	if (!addr || !per_cpu_offset_addr ||
	    bpf_probe_read_kernel(&base, sizeof(base),
				  (u64 *)per_cpu_offset_addr + bpf_get_smp_processor_id()))
		return false;
	bpf_probe_read_kernel(&pc, sizeof(pc), (void *)(addr + base));
#endif
	// NMI_MASK | HARDIRQ_MASK | SOFTIRQ_OFFSET
	return (pc & (0x00f00000 | 0x000f0000 | 0x00000100)) != 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	u32 ptid = BPF_CORE_READ(parent, pid);
	u32 ctid = BPF_CORE_READ(child, pid);
	u8 one = 1;
	struct event *e;

	if (!is_tracked(ptid))
		return 0;
	if (bpf_map_update_elem(&tracked, &ctid, &one, BPF_ANY))
		count_full(FULL_TRACKED);
	e = reserve(EV_FORK);
	if (!e)
		return 0;
	note_cgroup(e->cgid);
	e->arg = ctid;
	e->a = pidns_of(child);
	e->b = BPF_CORE_READ(child, tgid);
	submit(e);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	u32 tid = BPF_CORE_READ(p, pid);
	struct exec_event *e;

	if (!is_tracked(tid) && !is_tracked(old_pid))
		return 0;
	if (tid != (u32)old_pid) {
		u32 old = old_pid;
		u8 one = 1;

		// A thread other than the leader exec'd and took the leader's tid.
		// Its old tid now belongs to the dying old leader: stop tracking
		// it, so a task that reuses it later is not picked up.
		if (bpf_map_update_elem(&tracked, &tid, &one, BPF_ANY))
			count_full(FULL_TRACKED);
		bpf_map_delete_elem(&tracked, &old);
	}
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost();
		return 0;
	}
	fill(&e->h, EV_EXEC);
	note_cgroup(e->h.cgid);
	e->h.arg = old_pid;
	e->h.a = pidns_of(p);
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), BPF_CORE_READ(bprm, filename));
	submit(e);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
	u32 tid = BPF_CORE_READ(p, pid);
	struct event *e;

	if (!is_tracked(tid))
		return 0;
	e = reserve(EV_EXIT);
	if (!e)
		return 0;
	e->a = BPF_CORE_READ(p, exit_code);
	submit(e);
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(on_switch, bool preempt, struct task_struct *prev, struct task_struct *next,
	     unsigned int prev_state)
{
	u32 ptid = BPF_CORE_READ(prev, pid);
	u32 ntid = BPF_CORE_READ(next, pid);
	bool pt = ptid && is_tracked(ptid);
	bool nt = ntid && is_tracked(ntid);
	struct event *e;

	if (!pt && !nt)
		return 0;
	e = reserve(EV_SWITCH);
	if (e) {
		if (pt)
			note_cgroup(e->cgid);
		e->arg = ntid;
		e->a = prev_state;
		e->b = preempt ? 1 : 0;
		submit(e);
	}
	// TASK_DEAD: this is the task's last switch; stop tracking the tid so a
	// reused tid in an unrelated process is not picked up.
	if (pt && (prev_state & 0x80))
		bpf_map_delete_elem(&tracked, &ptid);
	return 0;
}

static __always_inline int wakeup(struct task_struct *p, u64 is_new)
{
	u32 tid = BPF_CORE_READ(p, pid);
	struct event *e;

	if (!is_tracked(tid))
		return 0;
	e = reserve(EV_WAKEUP);
	if (!e)
		return 0;
	e->arg = tid;
	e->a = is_new;
	e->b = in_irq_ctx() ? 1 : 0;
	submit(e);
	return 0;
}

// sched_waking runs in the waker's context; sched_wakeup may run later on
// the target CPU from an IPI, where "current" is unrelated.
SEC("tp_btf/sched_waking")
int BPF_PROG(on_waking, struct task_struct *p)
{
	return wakeup(p, 0);
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(on_wakeup_new, struct task_struct *p)
{
	return wakeup(p, 1);
}

SEC("tp_btf/sys_enter")
int BPF_PROG(on_sys_enter, struct pt_regs *regs, long id)
{
	struct event *e;

	if (!is_tracked((u32)bpf_get_current_pid_tgid()))
		return 0;
	e = reserve(EV_SYS_ENTER);
	if (!e)
		return 0;
	note_cgroup(e->cgid);
	e->a = id;
	submit(e);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(on_sys_exit, struct pt_regs *regs, long ret)
{
	struct event *e;

	if (!is_tracked((u32)bpf_get_current_pid_tgid()))
		return 0;
	e = reserve(EV_SYS_EXIT);
	if (!e)
		return 0;
	e->a = ret;
	submit(e);
	return 0;
}

SEC("fentry/handle_mm_fault")
int BPF_PROG(on_fault_enter)
{
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 now;

	if (!is_tracked(tid))
		return 0;
	now = bpf_ktime_get_ns();
	bpf_map_update_elem(&fault_start, &tid, &now, BPF_NOEXIST);
	return 0;
}

// fexit programs get the return value from bpf_get_func_ret: it comes after
// all the arguments, and their number changes across kernels.
SEC("fexit/handle_mm_fault")
int BPF_PROG(on_fault_exit, struct vm_area_struct *vma, unsigned long address, unsigned int flags)
{
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 *start = bpf_map_lookup_elem(&fault_start, &tid);
	struct event *e;
	u64 s, ret = 0;

	if (!start)
		return 0;
	s = *start;
	bpf_map_delete_elem(&fault_start, &tid);
	e = reserve(EV_FAULT);
	if (!e)
		return 0;
	bpf_get_func_ret(ctx, &ret);
	e->a = s;
	e->b = (vm_fault_t)ret;
	e->arg = flags;
	submit(e);
	return 0;
}

SEC("tp_btf/block_io_start")
int BPF_PROG(on_bio_start, struct request *rq)
{
	u64 pt = bpf_get_current_pid_tgid();
	u64 key = (u64)rq;
	struct bio_start s = {};

	if (!is_tracked((u32)pt))
		return 0;
	s.ts = bpf_ktime_get_ns();
	s.cgid = bpf_get_current_cgroup_id();
	s.bytes = BPF_CORE_READ(rq, __data_len);
	s.tid = (u32)pt;
	s.pid = pt >> 32;
	s.op = BPF_CORE_READ(rq, cmd_flags) & 0xff;
	bpf_get_current_comm(s.comm, sizeof(s.comm));
	if (bpf_map_update_elem(&bio_inflight, &key, &s, BPF_ANY))
		count_full(FULL_BIO);
	return 0;
}

SEC("tp_btf/block_io_done")
int BPF_PROG(on_bio_done, struct request *rq)
{
	u64 key = (u64)rq;
	struct bio_start *s = bpf_map_lookup_elem(&bio_inflight, &key);
	struct event *e;

	if (!s)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost();
		bpf_map_delete_elem(&bio_inflight, &key);
		return 0;
	}
	// Completion runs in irq/softirq context: report the issuer, not current.
	e->ts = bpf_ktime_get_ns();
	e->cgid = s->cgid;
	e->a = s->ts;
	e->b = s->bytes;
	e->type = EV_BIO;
	e->tid = s->tid;
	e->pid = s->pid;
	e->arg = s->op;
	__builtin_memcpy(e->comm, s->comm, sizeof(e->comm));
	submit(e);
	bpf_map_delete_elem(&bio_inflight, &key);
	return 0;
}

// Port of the peer in msg_name (sockaddr_in and sockaddr_in6 both keep the
// port at offset 2), or the connected peer port of the socket. Network order.
static __always_inline u16 peer_port(struct sock *sk, struct msghdr *msg)
{
	void *name = BPF_CORE_READ(msg, msg_name);
	u16 fam_port[2] = {};

	if (name && bpf_probe_read_kernel(fam_port, sizeof(fam_port), name) == 0 &&
	    (fam_port[0] == 2 /* AF_INET */ || fam_port[0] == 10 /* AF_INET6 */))
		return fam_port[1];
	return BPF_CORE_READ(sk, __sk_common.skc_dport);
}

static __always_inline int dns_event(struct sock *sk, struct msghdr *msg, u64 dir, long n)
{
	struct event *e;

	if (!is_tracked((u32)bpf_get_current_pid_tgid()))
		return 0;
	if (peer_port(sk, msg) != bpf_htons(dns_port))
		return 0;
	e = reserve(EV_DNS);
	if (!e)
		return 0;
	e->a = dir;
	e->b = n;
	submit(e);
	return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(on_udp_send, struct sock *sk, struct msghdr *msg, size_t len)
{
	return dns_event(sk, msg, 0, len);
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(on_udp6_send, struct sock *sk, struct msghdr *msg, size_t len)
{
	return dns_event(sk, msg, 0, len);
}

// udp_recvmsg takes 4 arguments on 7.0 and more on older kernels.
SEC("fexit/udp_recvmsg")
int BPF_PROG(on_udp_recv, struct sock *sk, struct msghdr *msg)
{
	u64 ret = 0;

	bpf_get_func_ret(ctx, &ret);
	if ((int)ret <= 0)
		return 0;
	return dns_event(sk, msg, 1, (int)ret);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(on_udp6_recv, struct sock *sk, struct msghdr *msg)
{
	u64 ret = 0;

	bpf_get_func_ret(ctx, &ret);
	if ((int)ret <= 0)
		return 0;
	return dns_event(sk, msg, 1, (int)ret);
}
