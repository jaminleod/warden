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

// ---------------------------------------------------------------------------
// Name tables
//
// A policy names syscalls and flags as text. Resolving those names out of the
// stdlib rather than a table typed by hand keeps them correct per target:
// mkdirat is 34 on arm64 and 258 on x86_64, and the O_* bits sit in different
// positions on each. A hand-written table is a table that is wrong on the
// other machine.

/// Syscall name to number for this ABI. Null if the target has no such call:
/// arm64 has openat but no open, clone but no fork, so a policy written against
/// x86_64 names will not resolve here. Callers report that, they do not guess.
fn syscallNumber(name: []const u8) ?u32 {
    const sys = std.meta.stringToEnum(linux.SYS, name) orelse return null;
    return @intCast(@intFromEnum(sys));
}

/// A named flag. `mask` is the field it occupies, `value` what that field must
/// equal. Single-bit flags have mask == value; a multi-bit field like O_ACCMODE
/// carries the whole field, which is what makes O_RDONLY (zero) testable at all
/// rather than silently unsatisfiable under a plain bit test.
const Flag = struct {
    name: []const u8,
    mask: u64,
    value: u64,

    fn holds(f: Flag, arg: u64) bool {
        return arg & f.mask == f.value;
    }
};

/// Flag table from a packed struct of bools and enums, e.g. linux.O.
fn packedFlags(comptime T: type, comptime prefix: []const u8) []const Flag {
    comptime {
        var out: []const Flag = &.{};
        for (@typeInfo(T).@"struct".fields) |f| {
            if (f.name[0] == '_') continue; // reserved padding
            const off = @bitOffsetOf(T, f.name);
            switch (@typeInfo(f.type)) {
                .bool => out = out ++ &[_]Flag{.{
                    .name = prefix ++ f.name,
                    .mask = @as(u64, 1) << off,
                    .value = @as(u64, 1) << off,
                }},
                .@"enum" => |e| {
                    const field_mask = ((@as(u64, 1) << @bitSizeOf(f.type)) - 1) << off;
                    for (e.fields) |ef| out = out ++ &[_]Flag{.{
                        .name = prefix ++ ef.name,
                        .mask = field_mask,
                        .value = @as(u64, ef.value) << off,
                    }};
                },
                else => {},
            }
        }
        return out;
    }
}

/// Named integer constants from a namespace of decls, e.g. linux.AF. These are
/// enumerated values rather than bits, so they are compared with eq as scalars,
/// not tested with the flag ops.
const Scalar = struct { name: []const u8, value: u64 };

fn constScalars(comptime T: type, comptime prefix: []const u8) []const Scalar {
    comptime {
        var out: []const Scalar = &.{};
        for (@typeInfo(T).@"struct".decls) |d| {
            const v = @field(T, d.name);
            switch (@typeInfo(@TypeOf(v))) {
                .int, .comptime_int => {
                    if (v < 0) continue;
                    out = out ++ &[_]Scalar{.{ .name = prefix ++ d.name, .value = @as(u64, v) }};
                },
                else => {},
            }
        }
        return out;
    }
}

fn mapOf(comptime V: type, comptime entries: anytype) std.StaticStringMap(V) {
    comptime {
        var kvs: [entries.len]struct { []const u8, V } = undefined;
        for (entries, 0..) |e, i| kvs[i] = .{ e.name, e };
        return std.StaticStringMap(V).initComptime(kvs);
    }
}

// Built once at comptime; the generators above are comptime-only, so bind them
// here rather than calling them from anywhere else.
const open_flags: []const Flag = packedFlags(linux.O, "O_");
const named_scalars: []const Scalar = constScalars(linux.AF, "AF_") ++
    constScalars(linux.SOCK, "SOCK_");

const flags_by_name = mapOf(Flag, open_flags);
const scalars_by_name = mapOf(Scalar, named_scalars);

fn flagByName(name: []const u8) ?Flag {
    return flags_by_name.get(name);
}

/// Named constant, or a plain integer literal, as a scalar operand.
fn scalarByName(name: []const u8) ?u64 {
    const s = scalars_by_name.get(name) orelse return null;
    return s.value;
}

// ---------------------------------------------------------------------------
// Policy
//
// The JSON shape from the readme, parsed into types. Nothing here interprets a
// policy; it only reads one. Names are still text at this point (a syscall the
// target ABI lacks parses fine and fails later, in validation, by name).

const Filter = enum { allow, deny };

const Kind = enum { scalar, flags, path, fd };

/// Every op across every kind. Which ops are legal for which kind is a
/// validation question, not a parsing one.
const Op = enum {
    // scalar / fd
    eq,
    ne,
    lt,
    le,
    gt,
    ge,
    in,
    // flags
    has_all,
    has_any,
    has_none,
    // path
    prefix,
    glob,
    under,
    not_under,
};

/// Read arg N as a KIND, apply OP, compare to VALUE. `value` stays dynamic
/// because its type follows `kind`: an int or name for scalar, a list of flag
/// names for flags, a string for path.
const Predicate = struct {
    arg: u8,
    kind: Kind,
    op: Op,
    value: std.json.Value,
};

/// A rule holds when every predicate in it holds.
const Rule = struct {
    args: []const Predicate,
};

/// An entry matches when any of its rules holds. No rules means every
/// occurrence halts.
const Entry = struct {
    syscall: []const u8,
    filter: Filter = .allow,
    reason: ?[]const u8 = null,
    rules: ?[]const Rule = null,
};

const Policy = struct {
    describe: []const u8,
    watchlist: []const Entry,
};

/// Where a policy failed to parse, for a message the author can act on.
const ParseSite = struct { line: u64 = 0, column: u64 = 0 };

/// Parse a policy. The returned arena owns every string, so `src` may be freed
/// immediately; without alloc_always the parser would alias it and the policy
/// would dangle the moment the file buffer went away.
fn parsePolicy(gpa: std.mem.Allocator, src: []const u8, site: ?*ParseSite) !std.json.Parsed(Policy) {
    var scanner = std.json.Scanner.initCompleteInput(gpa, src);
    defer scanner.deinit();
    var diag: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&diag);

    // Unknown and duplicate fields are errors by std's defaults, which is what
    // a policy file wants: a misspelled "filtr" must not silently mean "allow".
    return std.json.parseFromTokenSource(Policy, gpa, &scanner, .{
        .allocate = .alloc_always,
    }) catch |e| {
        if (site) |sp| sp.* = .{ .line = diag.getLine(), .column = diag.getColumn() };
        return e;
    };
}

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

test "syscall names resolve against the target ABI" {
    try std.testing.expectEqual(@as(?u32, @intFromEnum(linux.SYS.mkdirat)), syscallNumber("mkdirat"));
    try std.testing.expectEqual(@as(?u32, @intFromEnum(linux.SYS.openat)), syscallNumber("openat"));
    try std.testing.expectEqual(@as(?u32, null), syscallNumber("not_a_syscall"));
    // The number is the target's, not x86_64's: arm64 mkdirat is 34, not 258.
    if (builtin.cpu.arch == .aarch64) try std.testing.expectEqual(@as(?u32, 34), syscallNumber("mkdirat"));
    if (builtin.cpu.arch == .x86_64) try std.testing.expectEqual(@as(?u32, 258), syscallNumber("mkdirat"));
}

test "flag table agrees with the stdlib bit layout" {
    // Cross-check every generated bit against what linux.O actually produces,
    // so the table cannot drift from the struct it was generated from.
    const append = flagByName("O_APPEND").?;
    try std.testing.expectEqual(@as(u64, @as(u32, @bitCast(linux.O{ .APPEND = true }))), append.mask);
    try std.testing.expectEqual(append.mask, append.value);

    const cloexec = flagByName("O_CLOEXEC").?;
    try std.testing.expectEqual(@as(u64, @as(u32, @bitCast(linux.O{ .CLOEXEC = true }))), cloexec.mask);

    try std.testing.expectEqual(@as(?Flag, null), flagByName("O_NOPE"));
}

test "accmode is a masked field, not a bit" {
    const rdonly = flagByName("O_RDONLY").?;
    const wronly = flagByName("O_WRONLY").?;
    const rdwr = flagByName("O_RDWR").?;

    // All three share the accmode field as their mask.
    try std.testing.expectEqual(rdonly.mask, wronly.mask);
    try std.testing.expectEqual(rdonly.mask, rdwr.mask);
    try std.testing.expectEqual(@as(u64, 0), rdonly.value);

    // O_RDONLY is zero, so a plain `arg & bit` test could never see it. Under
    // mask/value it reads correctly, and does not falsely match a write.
    const ro: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .RDONLY }));
    const wo: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .WRONLY, .APPEND = true }));
    try std.testing.expect(rdonly.holds(ro));
    try std.testing.expect(!rdonly.holds(wo));
    try std.testing.expect(wronly.holds(wo));
    try std.testing.expect(flagByName("O_APPEND").?.holds(wo));
    try std.testing.expect(!flagByName("O_TRUNC").?.holds(wo));
}

test "named scalars resolve" {
    try std.testing.expectEqual(@as(?u64, linux.AF.INET), scalarByName("AF_INET"));
    try std.testing.expectEqual(@as(?u64, linux.AF.UNIX), scalarByName("AF_UNIX"));
    try std.testing.expectEqual(@as(?u64, linux.SOCK.STREAM), scalarByName("SOCK_STREAM"));
    try std.testing.expectEqual(@as(?u64, null), scalarByName("AF_NOPE"));
}

// The readme's worked example, as a policy author would copy it. Kept literal
// so the spec and the parser cannot drift apart without a test failing.
const example_policy =
    \\{
    \\  "describe": "Rotates logs. Only touches files under /var/log, execs only the toolchain, opens no sockets.",
    \\  "watchlist": [
    \\    {
    \\      "syscall": "openat",
    \\      "filter": "allow",
    \\      "reason": "log files only",
    \\      "rules": [
    \\        { "args": [
    \\            { "arg": 1, "kind": "path",  "op": "under",   "value": "/var/log" },
    \\            { "arg": 2, "kind": "flags", "op": "has_any", "value": ["O_WRONLY", "O_APPEND"] }
    \\        ] }
    \\      ]
    \\    },
    \\    {
    \\      "syscall": "execve",
    \\      "filter": "allow",
    \\      "reason": "only the rotation toolchain should exec",
    \\      "rules": [
    \\        { "args": [ { "arg": 0, "kind": "path", "op": "eq", "value": "/usr/bin/gzip" } ] }
    \\      ]
    \\    },
    \\    { "syscall": "connect", "reason": "no network expected" }
    \\  ]
    \\}
;

test "parses the readme example" {
    var parsed = try parsePolicy(std.testing.allocator, example_policy, null);
    defer parsed.deinit();
    const pol = parsed.value;

    try std.testing.expectEqual(@as(usize, 3), pol.watchlist.len);
    try std.testing.expect(std.mem.startsWith(u8, pol.describe, "Rotates logs."));

    const openat = pol.watchlist[0];
    try std.testing.expectEqualStrings("openat", openat.syscall);
    try std.testing.expectEqual(Filter.allow, openat.filter);
    try std.testing.expectEqualStrings("log files only", openat.reason.?);
    try std.testing.expectEqual(@as(usize, 1), openat.rules.?.len);

    // Predicates within one rule are ANDed: path under /var/log AND write flags.
    const preds = openat.rules.?[0].args;
    try std.testing.expectEqual(@as(usize, 2), preds.len);
    try std.testing.expectEqual(@as(u8, 1), preds[0].arg);
    try std.testing.expectEqual(Kind.path, preds[0].kind);
    try std.testing.expectEqual(Op.under, preds[0].op);
    try std.testing.expectEqualStrings("/var/log", preds[0].value.string);

    try std.testing.expectEqual(Kind.flags, preds[1].kind);
    try std.testing.expectEqual(Op.has_any, preds[1].op);
    try std.testing.expectEqual(@as(usize, 2), preds[1].value.array.items.len);
    try std.testing.expectEqualStrings("O_WRONLY", preds[1].value.array.items[0].string);

    // A bare entry: no rules means every occurrence halts, filter defaults.
    const connect = pol.watchlist[2];
    try std.testing.expectEqualStrings("connect", connect.syscall);
    try std.testing.expectEqual(Filter.allow, connect.filter);
    try std.testing.expectEqual(@as(?[]const Rule, null), connect.rules);
}

test "policy strings outlive the source buffer" {
    const gpa = std.testing.allocator;
    const src = try gpa.dupe(u8, example_policy);
    var parsed = try parsePolicy(gpa, src, null);
    defer parsed.deinit();
    @memset(src, 'x'); // scribble on it before freeing, to catch aliasing
    gpa.free(src);

    // If the parser had aliased src, these would now be garbage.
    try std.testing.expect(std.mem.startsWith(u8, parsed.value.describe, "Rotates logs."));
    try std.testing.expectEqualStrings("openat", parsed.value.watchlist[0].syscall);
    try std.testing.expectEqualStrings("/var/log", parsed.value.watchlist[0].rules.?[0].args[0].value.string);
}

test "malformed policies are rejected, with a location" {
    const gpa = std.testing.allocator;
    const cases = .{
        // A misspelled key must not silently take the default.
        .{ "{\"describe\":\"d\",\"watchlist\":[{\"syscall\":\"openat\",\"filtr\":\"deny\"}]}", error.UnknownField },
        .{ "{\"describe\":\"d\",\"watchlist\":[],\"describe\":\"e\"}", error.DuplicateField },
        .{ "{\"watchlist\":[]}", error.MissingField },
        .{ "{\"describe\":\"d\"}", error.MissingField },
        // An op or kind that is not in the spec at all.
        .{ "{\"describe\":\"d\",\"watchlist\":[{\"syscall\":\"openat\",\"filter\":\"maybe\"}]}", error.InvalidEnumTag },
        .{ "{\"describe\":\"d\",\"watchlist\":[{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":0,\"kind\":\"sclar\",\"op\":\"eq\",\"value\":1}]}]}]}", error.InvalidEnumTag },
        .{ "{\"describe\": ", error.UnexpectedEndOfInput },
    };
    inline for (cases) |c| {
        var site: ParseSite = .{};
        try std.testing.expectError(c[1], parsePolicy(gpa, c[0], &site));
        try std.testing.expect(site.line >= 1);
    }
}
