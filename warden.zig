/// Warden's seccomp & BPF core utility with kernel structs + constants baked in.
/// Note: Needs kernel with seccomp user-notif and CONTINUE flag (>5.5)

// Author: Benjamin MacLeod

const std = @import("std");
const linux = std.os.linux;

fn failed(rc: usize) bool {
    return @as(isize, @bitCast(rc)) < 0;
}

// prtcl constant
const PR_SET_NO_NEW_PRIVS = 38;

// secure computing constants
const SECCOMP_SET_MODE_FILTER = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1 << 0;

// cBPF opcodes
const BPF_LD = 0x00;
const BPF_W = 0x00;
const BPF_ABS = 0x20;
const BPF_JMP = 0x05;
const BPF_JEQ = 0x10;
const BPF_K = 0x00;
const BPF_RET = 0x06;

const sock_filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
const sock_fprog = extern struct { len: u16, filter: [*]const sock_filter };

// notification structs
const seccomp_data = extern struct {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [6]u64,
};
const seccomp_notif = extern struct {
    id: u64,
    pid: u32,
    flags: u32,
    data: seccomp_data,
};
const seccomp_notif_resp = extern struct {
    id: u64,
    val: i64,
    err: i32,
    flags: u32,
};

// _IOWR('!', nr, size)
fn iowr(nr: u32, size: u32) u32 {
    return (3 << 30) | (size << 16) | (@as(u32, '!') << 8) | nr;
}
const SECCOMP_IOCTL_NOTIF_RECV = iowr(0, @sizeOf(seccomp_notif));
const SECCOMP_IOCTL_NOTIF_SEND = iowr(1, @sizeOf(seccomp_notif_resp));

// message headers for SCM_RIGHTS fd passing
const iovec = extern struct { base: [*]u8, len: usize };
const msghdr = extern struct {
    name: ?*anyopaque = null,
    namelen: u32 = 0,
    iov: [*]iovec,
    iovlen: usize,
    control: ?*anyopaque = null,
    controllen: usize = 0,
    flags: i32 = 0,
};
const cmsghdr = extern struct {
    len: usize,
    level: i32,
    type: i32,
};

const SOL_SOCKET = 1;
const SCM_RIGHTS = 1;
const CMSG_HDR_LEN = @sizeOf(cmsghdr);
const CMSG_DATA_OFF = CMSG_HDR_LEN;
const CMSG_LEN_4 = CMSG_HDR_LEN + 4;
const CMSG_SPACE_4 = CMSG_HDR_LEN + 8;

const AT_FDCWD: usize = @bitCast(@as(isize, -100));

fn send_fd(sock: i32, fd: i32) void {
    var byte = [_]u8{'x'};
    var iov = [_]iovec{.{ .base = &byte, .len = 1 }};
    var cbuf = std.mem.zeroes([CMSG_SPACE_4]u8);
    const cm: *cmsghdr = @ptrCast(@alignCast(&cbuf));
    cm.len = CMSG_LEN_4;
    cm.level = SOL_SOCKET;
    cm.type = SCM_RIGHTS;
    @memcpy(cbuf[CMSG_DATA_OFF..][0..4], std.mem.asBytes(&fd));

    var msg = msghdr{ .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len };
    if (failed(linux.syscall3(.sendmsg, @intCast(sock), @intFromPtr(&msg), 0)))
        std.debug.print("[workload] sendmsg failed\n", .{});
}

fn recv_fd(sock: i32) i32 {
    var byte: [1]u8 = undefined;
    var iov = [_]iovec{.{ .base = &byte, .len = 1 }};
    var cbuf = std.mem.zeroes([CMSG_SPACE_4]u8);
    var msg = msghdr{ .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len };
    if (failed(linux.syscall3(.recvmsg, @intCast(sock), @intFromPtr(&msg), 0)))
        return -1;

    const cm: *cmsghdr = @ptrCast(@alignCast(&cbuf));
    if (cm.level != SOL_SOCKET or cm.type != SCM_RIGHTS or cm.len < CMSG_LEN_4)
        return -1;
    var fd: i32 = -1;
    @memcpy(std.mem.asBytes(&fd), cbuf[CMSG_DATA_OFF..][0..4]);
    return fd;
}

// Demo supervisor, just reads a frozen syscall and allow/deny
fn supervise(io: std.Io, nfd: i32, deny: bool) !void {
    var req = std.mem.zeroes(seccomp_notif);
    if (failed(linux.ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, @intFromPtr(&req)))) {
        std.debug.print("[supervisor] NOTIF_RECV failed\n", .{});
        return;
    }
    std.debug.print("[supervisor] INTERCEPT [nr={d}, pid={d}] (freeze 2s) \n", .{ req.data.nr, req.pid });
    try std.Io.sleep(io, std.Io.Duration.fromSeconds(2), std.Io.Clock.awake);

    var resp = std.mem.zeroes(seccomp_notif_resp);
    resp.id = req.id;
    if (deny) {
        resp.err = -@as(i32, @intFromEnum(linux.E.PERM));
        std.debug.print("[supervisor] DENY\n", .{});
    } else {
        resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        std.debug.print("[supervisor] ALLOW\n", .{});
    }
    if (failed(linux.ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, @intFromPtr(&resp))))
        std.debug.print("[supervisor] NOTIF_SEND failed\n", .{});
}

// Make mkdirat filter & return listener file descriptor
fn install_filter() i32 {
    const mkdirat_nr: u32 = @intFromEnum(linux.SYS.mkdirat);
    const filter = [_]sock_filter{
        .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 0 }, // A will be at seccomp_data.nr
        .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = 0, .jf = 1, .k = mkdirat_nr },
        .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_USER_NOTIF },
        .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW },
    };
    const prog = sock_fprog{ .len = filter.len, .filter = &filter };

    if (failed(linux.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))) return -1;

    const rc = linux.seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    if (failed(rc)) return -1;

    return @intCast(@as(isize, @bitCast(rc)));
}

fn workload_root(sock: i32) noreturn {
    const nfd = install_filter();
    if (nfd < 0) std.process.exit(1);
    send_fd(sock, nfd);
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
    if (failed(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &sv))))
        return error.SocketPair;

    const pid: isize = @bitCast(linux.fork());
    if (pid < 0) return error.Fork;

    if (pid == 0) {
        _ = linux.close(@intCast(sv[0]));
        workload_root(sv[1]); // noreturn
    }

    // Supervisor state (not in the workload tree)
    _ = linux.close(@intCast(sv[1]));

    const nfd = recv_fd(sv[0]);
    if (nfd < 0) return error.RecvFd;

    try supervise(init.io, nfd, deny);

    _ = linux.syscall4(.wait4, @bitCast(pid), 0, 0, 0);
    std.debug.print("[supervisor] DONE\n", .{});
}
