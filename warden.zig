//! Warden seccomp user-notification probe
//!
//! Requires seccomp user-notif with the CONTINUE flag (kernel >= 5.5)
//!
//! Author: Benjamin MacLeod

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const SECCOMP = linux.SECCOMP;
const BPF = linux.BPF;

fn failed(rc: usize) bool {
    return @as(isize, @bitCast(rc)) < 0;
}

const sock_filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
const sock_fprog = extern struct { len: u16, filter: [*]const sock_filter };

// Sizing for a one-fd SCM_RIGHTS payload. The header layout is std's
// (linux.cmsghdr) but the CMSG_* macros around it are not in std, so the
// alignment arithmetic is ours: CMSG_ALIGN rounds up to a usize.
const cmsg = struct {
    const fd_len = @sizeOf(i32);
    const data_off = std.mem.alignForward(usize, @sizeOf(linux.cmsghdr), @alignOf(usize));
    const len_fd = data_off + fd_len; // CMSG_LEN(sizeof(int))
    const space_fd = data_off + std.mem.alignForward(usize, fd_len, @alignOf(usize)); // CMSG_SPACE
};


const AT_FDCWD: usize = @bitCast(@as(isize, linux.AT.FDCWD));

// The ABI tag the kernel reports in seccomp_data.arch. std.os.linux.AUDIT.ARCH
// is unusable in 0.16.0 (its FRV member names an elf.EM that does not exist, so
// touching the enum at all is a compile error) so derive it the way the kernel
// does: ELF machine id, plus the 64-bit and endian bits.
const AUDIT_ARCH: u32 = blk: {
    const bit64: u32 = 0x8000_0000;
    const le: u32 = 0x4000_0000;
    const em: std.elf.EM = switch (builtin.cpu.arch) {
        .x86_64 => .X86_64,
        .aarch64 => .AARCH64,
        else => @compileError("warden: no AUDIT_ARCH for this target"),
    };
    break :blk @as(u32, @intFromEnum(em)) | bit64 | le;
};

fn sendFd(sock: i32, fd: i32) void {
    var byte = [_]u8{'x'};
    var iov = [_]std.posix.iovec{.{ .base = &byte, .len = 1 }};
    var cbuf = std.mem.zeroes([cmsg.space_fd]u8);
    const cm: *linux.cmsghdr = @ptrCast(@alignCast(&cbuf));
    cm.len = cmsg.len_fd;
    cm.level = linux.SOL.SOCKET;
    cm.type = linux.SCM.RIGHTS;
    @memcpy(cbuf[cmsg.data_off..][0..cmsg.fd_len], std.mem.asBytes(&fd));

    var msg = linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &cbuf,
        .controllen = cbuf.len,
        .flags = 0
    };
    if (failed(linux.syscall3(.sendmsg, @intCast(sock), @intFromPtr(&msg), 0)))
        std.debug.print("[workload] sendmsg failed\n", .{});
}

fn recvFd(sock: i32) i32 {
    var byte: [1]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &byte, .len = 1 }};
    var cbuf = std.mem.zeroes([cmsg.space_fd]u8);
    var msg = linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &cbuf,
        .controllen = cbuf.len,
        .flags = 0
    };
    if (failed(linux.syscall3(.recvmsg, @intCast(sock), @intFromPtr(&msg), 0)))
        return -1;

    const cm: *linux.cmsghdr = @ptrCast(@alignCast(&cbuf));
    if (cm.level != linux.SOL.SOCKET or cm.type != linux.SCM.RIGHTS or cm.len < cmsg.len_fd)
        return -1;
    var fd: i32 = -1;
    @memcpy(std.mem.asBytes(&fd), cbuf[cmsg.data_off..][0..cmsg.fd_len]);
    return fd;
}

// Demo supervisor, just reads a frozen syscall and allow/deny
fn supervise(io: std.Io, nfd: i32, deny: bool) !void {
    var req = std.mem.zeroes(SECCOMP.notif);
    if (failed(linux.ioctl(nfd, SECCOMP.IOCTL_NOTIF.RECV, @intFromPtr(&req)))) {
        std.debug.print("[supervisor] NOTIF_RECV failed\n", .{});
        return;
    }
    std.debug.print("[supervisor] INTERCEPT [nr={d}, pid={d}] (freeze 2s) \n", .{ req.data.nr, req.pid });
    try std.Io.sleep(io, std.Io.Duration.fromSeconds(2), std.Io.Clock.awake);

    var resp = std.mem.zeroes(SECCOMP.notif_resp);
    resp.id = req.id;
    if (deny) {
        resp.@"error" = -@as(i32, @intFromEnum(linux.E.PERM));
        std.debug.print("[supervisor] DENY\n", .{});
    } else {
        resp.flags = SECCOMP.USER_NOTIF_FLAG_CONTINUE;
        std.debug.print("[supervisor] ALLOW\n", .{});
    }
    if (failed(linux.ioctl(nfd, SECCOMP.IOCTL_NOTIF.SEND, @intFromPtr(&resp))))
        std.debug.print("[supervisor] NOTIF_SEND failed\n", .{});
}

// Make mkdirat filter & return listener file descriptor
fn installFilter() i32 {
    const mkdirat_nr: u32 = @intFromEnum(linux.SYS.mkdirat);
    // Syscall numbers are per-ABI, so a filter compiled for one arch reads a
    // different call under another. Reject anything that is not ours before
    // trusting nr, otherwise a 32-bit call slips past under a number we match.
    const arch_off = @offsetOf(SECCOMP.data, "arch");
    const nr_off = @offsetOf(SECCOMP.data, "nr");
    const filter = [_]sock_filter{
        .{ .code = BPF.LD | BPF.W | BPF.ABS, .jt = 0, .jf = 0, .k = arch_off },
        .{ .code = BPF.JMP | BPF.JEQ | BPF.K, .jt = 1, .jf = 0, .k = AUDIT_ARCH },
        .{ .code = BPF.RET | BPF.K, .jt = 0, .jf = 0, .k = SECCOMP.RET.KILL_PROCESS },
        .{ .code = BPF.LD | BPF.W | BPF.ABS, .jt = 0, .jf = 0, .k = nr_off },
        .{ .code = BPF.JMP | BPF.JEQ | BPF.K, .jt = 0, .jf = 1, .k = mkdirat_nr },
        .{ .code = BPF.RET | BPF.K, .jt = 0, .jf = 0, .k = SECCOMP.RET.USER_NOTIF },
        .{ .code = BPF.RET | BPF.K, .jt = 0, .jf = 0, .k = SECCOMP.RET.ALLOW },
    };
    const prog = sock_fprog{ .len = filter.len, .filter = &filter };

    if (failed(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0))) return -1;

    const rc = linux.seccomp(SECCOMP.SET_MODE_FILTER, SECCOMP.FILTER_FLAG.NEW_LISTENER, &prog);
    if (failed(rc)) return -1;

    return @intCast(@as(isize, @bitCast(rc)));
}

fn workloadRoot(sock: i32) noreturn {
    const nfd = installFilter();
    if (nfd < 0) std.process.exit(1);
    sendFd(sock, nfd);
    _ = linux.close(@intCast(nfd)); // supervisor holds live copy now
    _ = linux.close(@intCast(sock));

    // Fork grandchild that makes governed call (which inherited the filter)
    const gpid: isize = @bitCast(linux.fork());
    if (gpid == 0) {
        std.debug.print("[grandchild] MKDIRAT(/tmp/warden_probe)\n", .{});
        const path = "/tmp/warden_probe";
        const r: isize = @bitCast(linux.syscall3(.mkdirat, AT_FDCWD, @intFromPtr(path.ptr), 0o755));
        if (r < 0) {
            std.debug.print("[grandchild] ERRNO {d}\n", .{-r});
        } else {
            std.debug.print("[grandchild] OK\n", .{});
        }
        std.process.exit(0);
    }
    _ = linux.syscall4(.wait4, @bitCast(gpid), 0, 0, 0);
    std.process.exit(0);
}

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    _ = args.skip(); // Program name
    const deny = if (args.next()) |a| std.mem.eql(u8, a, "deny") else false;

    var sv: [2]i32 = undefined;
    if (failed(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &sv)))
        return error.SocketPair;

    const pid: isize = @bitCast(linux.fork());
    if (pid < 0) return error.Fork;

    if (pid == 0) {
        _ = linux.close(@intCast(sv[0]));
        workloadRoot(sv[1]); // noreturn
    }

    // Supervisor state (not in the workload tree)
    _ = linux.close(@intCast(sv[1]));

    const nfd = recvFd(sv[0]);
    if (nfd < 0) return error.RecvFd;

    try supervise(init.io, nfd, deny);

    _ = linux.syscall4(.wait4, @bitCast(pid), 0, 0, 0);
    std.debug.print("[supervisor] DONE\n", .{});
}

test "AUDIT_ARCH matches the kernel's tag for this target" {
    try std.testing.expectEqual(@as(u32, switch (builtin.cpu.arch) {
        .x86_64 => 0xC000_003E, // AUDIT_ARCH_X86_64
        .aarch64 => 0xC000_00B7, // AUDIT_ARCH_AARCH64
        else => unreachable,
    }), AUDIT_ARCH);
}

test "cmsg sizing matches CMSG_LEN/CMSG_SPACE for one fd" {
    // What the C macros produce on a 64-bit target, where CMSG_ALIGN is 8.
    try std.testing.expectEqual(@as(usize, 16), cmsg.data_off);
    try std.testing.expectEqual(@as(usize, 20), cmsg.len_fd);
    try std.testing.expectEqual(@as(usize, 24), cmsg.space_fd);
}
