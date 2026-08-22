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

const syscall_names: []const []const u8 = blk: {
    const fields = @typeInfo(linux.SYS).@"enum".fields;
    var names: [fields.len][]const u8 = undefined;
    for (fields, 0..) |f, i| names[i] = f.name;
    const frozen = names;
    break :blk &frozen;
};

/// Damerau-Levenshtein, capped: past `limit` the true distance does not matter.
/// Transpositions count as one, because "ptraec" is one slip, not two.
fn editDistance(a: []const u8, b: []const u8, limit: usize) usize {
    if (a.len > 64 or b.len > 64) return limit + 1;
    if (a.len -| b.len > limit or b.len -| a.len > limit) return limit + 1;

    var prev2: [65]usize = undefined;
    var prev: [65]usize = undefined;
    var curr: [65]usize = undefined;
    for (0..b.len + 1) |j| prev[j] = j;

    for (a, 0..) |ca, i| {
        curr[0] = i + 1;
        var row_best = curr[0];
        for (b, 0..) |cb, j| {
            const sub = prev[j] + @intFromBool(ca != cb);
            var best = @min(@min(curr[j] + 1, prev[j + 1] + 1), sub);
            if (i > 0 and j > 0 and ca == b[j - 1] and a[i - 1] == cb)
                best = @min(best, prev2[j - 1] + 1);
            curr[j + 1] = best;
            row_best = @min(row_best, best);
        }
        if (row_best > limit) return limit + 1;
        prev2 = prev;
        prev = curr;
    }
    return prev[b.len];
}

/// The nearest name this target actually has, for a syscall that did not
/// resolve. A suggestion is only worth making when it is plausibly the same
/// call: a family member (open -> openat, recv -> recvfrom) or a single slip
/// (conect -> connect). Anything looser suggests an unrelated syscall, and
/// pointing someone at the wrong call to watch is worse than saying nothing.
fn nearestSyscall(name: []const u8) ?[]const u8 {
    if (name.len < 3) return null;

    // Same family: the typed name is a prefix of a real one.
    var best: ?[]const u8 = null;
    for (syscall_names) |cand| {
        if (cand.len <= name.len or !std.mem.startsWith(u8, cand, name)) continue;
        if (best == null or cand.len < best.?.len) best = cand;
    }
    if (best != null) return best;

    // Otherwise only a single slip counts.
    for (syscall_names) |cand| {
        if (editDistance(name, cand, 1) > 1) continue;
        if (best == null or cand.len < best.?.len) best = cand;
    }
    return best;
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
                    // Negative constants (AT_FDCWD) are bitcast, because that
                    // is how they arrive in the kernel's u64 argument slot.
                    const bits: u64 = if (v < 0) @bitCast(@as(i64, v)) else @as(u64, v);
                    out = out ++ &[_]Scalar{.{ .name = prefix ++ d.name, .value = bits }};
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

// ---------------------------------------------------------------------------
// Validation
//
// A parsed policy is still just text. Compiling it resolves every name against
// this target and rejects anything that cannot mean what it says, so that a
// watchlist entry either governs the call it names or refuses to load. The
// failure this guards against is the quiet one: an entry that parses, installs,
// and never matches.

/// A predicate's operand, resolved. After compilation nothing looks up a name
/// or reads a json.Value again.
const Operand = union(enum) {
    int: u64,
    ints: []const u64,
    flags: []const Flag,
    text: []const u8,
};

/// A compiled predicate.
const Check = struct {
    arg: u3,
    kind: Kind,
    op: Op,
    operand: Operand,
};

/// A compiled rule: every check must hold.
const Clause = struct { checks: []const Check };

/// A compiled watchlist entry. Any clause holding matches the entry.
const Watch = struct {
    nr: u32,
    syscall: []const u8,
    filter: Filter,
    reason: ?[]const u8,
    clauses: []const Clause,
};

const Program = struct {
    arena: *std.heap.ArenaAllocator,
    describe: []const u8,
    /// Sorted by nr, so the filter can binary search and lookup is a bisect.
    watches: []const Watch,

    fn deinit(p: Program) void {
        const child = p.arena.child_allocator;
        p.arena.deinit();
        child.destroy(p.arena);
    }

    fn find(p: Program, nr: u32) ?*const Watch {
        var lo: usize = 0;
        var hi: usize = p.watches.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const at = p.watches[mid].nr;
            if (at == nr) return &p.watches[mid];
            if (at < nr) lo = mid + 1 else hi = mid;
        }
        return null;
    }
};

/// Why a policy was refused, in terms the author can act on.
const Fault = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,

    fn msg(f: *const Fault) []const u8 {
        return f.buf[0..f.len];
    }

    fn set(f: *Fault, comptime fmt: []const u8, args: anytype) error{InvalidPolicy} {
        const w = std.fmt.bufPrint(&f.buf, fmt, args) catch f.buf[0..f.buf.len];
        f.len = w.len;
        return error.InvalidPolicy;
    }
};

/// Which ops read which kind. The spec groups them; this is that grouping.
fn opSuitsKind(kind: Kind, op: Op) bool {
    return switch (kind) {
        .scalar, .fd => switch (op) {
            .eq, .ne, .lt, .le, .gt, .ge, .in => true,
            else => false,
        },
        .flags => switch (op) {
            .has_all, .has_any, .has_none => true,
            else => false,
        },
        .path => switch (op) {
            .eq, .prefix, .glob, .under, .not_under => true,
            else => false,
        },
    };
}

/// An integer literal, or the name of a constant, as a scalar operand.
fn scalarOperand(v: std.json.Value, f: *Fault) error{InvalidPolicy}!u64 {
    return switch (v) {
        .integer => |i| @bitCast(@as(i64, i)),
        .string => |name| scalarByName(name) orelse
            f.set("unknown constant \"{s}\"", .{name}),
        else => f.set("expected an integer or a constant name", .{}),
    };
}

fn compile(gpa: std.mem.Allocator, policy: Policy, fault: *Fault) !Program {
    const arena = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena);
    arena.* = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const watches = try a.alloc(Watch, policy.watchlist.len);
    for (policy.watchlist, 0..) |entry, ei| {
        const nr = syscallNumber(entry.syscall) orelse {
            if (nearestSyscall(entry.syscall)) |near| return fault.set(
                "watchlist[{d}]: no syscall \"{s}\" on this target ({s}); did you mean \"{s}\"?",
                .{ ei, entry.syscall, @tagName(builtin.cpu.arch), near },
            );
            return fault.set(
                "watchlist[{d}]: no syscall \"{s}\" on this target ({s})",
                .{ ei, entry.syscall, @tagName(builtin.cpu.arch) },
            );
        };

        const rules = entry.rules orelse &[_]Rule{};
        if (entry.rules != null and rules.len == 0) return fault.set(
            "watchlist[{d}] ({s}): \"rules\": [] never matches; omit the key to halt every call",
            .{ ei, entry.syscall },
        );

        const clauses = try a.alloc(Clause, rules.len);
        for (rules, 0..) |rule, ri| {
            if (rule.args.len == 0) return fault.set(
                "watchlist[{d}] ({s}) rule {d}: no predicates, which would match every call",
                .{ ei, entry.syscall, ri },
            );

            const checks = try a.alloc(Check, rule.args.len);
            for (rule.args, 0..) |pred, pi| {
                if (pred.arg > 5) return fault.set(
                    "watchlist[{d}] ({s}) rule {d} arg {d}: index {d} is out of range, a syscall has args 0-5",
                    .{ ei, entry.syscall, ri, pi, pred.arg },
                );
                if (!opSuitsKind(pred.kind, pred.op)) return fault.set(
                    "watchlist[{d}] ({s}) rule {d} arg {d}: op \"{s}\" does not apply to kind \"{s}\"",
                    .{ ei, entry.syscall, ri, pi, @tagName(pred.op), @tagName(pred.kind) },
                );

                const operand: Operand = switch (pred.kind) {
                    .scalar, .fd => blk: {
                        if (pred.op != .in) break :blk .{ .int = try scalarOperand(pred.value, fault) };
                        const arr = switch (pred.value) {
                            .array => |arr| arr.items,
                            else => return fault.set(
                                "watchlist[{d}] ({s}) rule {d} arg {d}: \"in\" wants a list",
                                .{ ei, entry.syscall, ri, pi },
                            ),
                        };
                        if (arr.len == 0) return fault.set(
                            "watchlist[{d}] ({s}) rule {d} arg {d}: \"in\" with an empty list never matches",
                            .{ ei, entry.syscall, ri, pi },
                        );
                        const ints = try a.alloc(u64, arr.len);
                        for (arr, 0..) |item, k| ints[k] = try scalarOperand(item, fault);
                        break :blk .{ .ints = ints };
                    },
                    .flags => blk: {
                        const arr = switch (pred.value) {
                            .array => |arr| arr.items,
                            else => return fault.set(
                                "watchlist[{d}] ({s}) rule {d} arg {d}: flags wants a list of flag names",
                                .{ ei, entry.syscall, ri, pi },
                            ),
                        };
                        if (arr.len == 0) return fault.set(
                            "watchlist[{d}] ({s}) rule {d} arg {d}: empty flag list",
                            .{ ei, entry.syscall, ri, pi },
                        );
                        const names = try a.alloc(Flag, arr.len);
                        for (arr, 0..) |item, k| {
                            const name = switch (item) {
                                .string => |t| t,
                                else => return fault.set(
                                    "watchlist[{d}] ({s}) rule {d} arg {d}: flag names must be strings",
                                    .{ ei, entry.syscall, ri, pi },
                                ),
                            };
                            names[k] = flagByName(name) orelse return fault.set(
                                "watchlist[{d}] ({s}) rule {d} arg {d}: unknown flag \"{s}\"",
                                .{ ei, entry.syscall, ri, pi, name },
                            );
                        }
                        break :blk .{ .flags = names };
                    },
                    .path => blk: {
                        const text = switch (pred.value) {
                            .string => |t| t,
                            else => return fault.set(
                                "watchlist[{d}] ({s}) rule {d} arg {d}: path wants a string",
                                .{ ei, entry.syscall, ri, pi },
                            ),
                        };
                        if (text.len == 0) return fault.set(
                            "watchlist[{d}] ({s}) rule {d} arg {d}: empty path",
                            .{ ei, entry.syscall, ri, pi },
                        );
                        // A relative operand cannot be compared against the
                        // absolute path the daemon resolves, so it would never
                        // match. Refuse rather than silently never fire.
                        if ((pred.op == .under or pred.op == .not_under) and text[0] != '/')
                            return fault.set(
                                "watchlist[{d}] ({s}) rule {d} arg {d}: \"{s}\" must be absolute for \"{s}\"",
                                .{ ei, entry.syscall, ri, pi, text, @tagName(pred.op) },
                            );
                        break :blk .{ .text = try a.dupe(u8, text) };
                    },
                };

                checks[pi] = .{
                    .arg = @intCast(pred.arg),
                    .kind = pred.kind,
                    .op = pred.op,
                    .operand = operand,
                };
            }
            clauses[ri] = .{ .checks = checks };
        }

        watches[ei] = .{
            .nr = nr,
            .syscall = try a.dupe(u8, entry.syscall),
            .filter = entry.filter,
            .reason = if (entry.reason) |r| try a.dupe(u8, r) else null,
            .clauses = clauses,
        };
    }

    std.mem.sort(Watch, watches, {}, struct {
        fn lt(_: void, x: Watch, y: Watch) bool {
            return x.nr < y.nr;
        }
    }.lt);

    // After sorting, duplicates are adjacent. Two entries for one call have no
    // defined precedence, so refuse instead of picking one.
    for (watches[1..], 1..) |w, i| {
        if (w.nr == watches[i - 1].nr) return fault.set(
            "\"{s}\" is watched twice (also as \"{s}\"); one entry per syscall",
            .{ w.syscall, watches[i - 1].syscall },
        );
    }

    return .{
        .arena = arena,
        .describe = try a.dupe(u8, policy.describe),
        .watches = watches,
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

/// A one-entry policy around `entry`, for the rejection cases below.
fn oneEntry(comptime entry: []const u8) []const u8 {
    return "{\"describe\":\"d\",\"watchlist\":[" ++ entry ++ "]}";
}

fn expectFault(src: []const u8, needle: []const u8) !void {
    const gpa = std.testing.allocator;
    var parsed = try parsePolicy(gpa, src, null);
    defer parsed.deinit();
    var fault: Fault = .{};
    try std.testing.expectError(error.InvalidPolicy, compile(gpa, parsed.value, &fault));
    std.testing.expect(std.mem.indexOf(u8, fault.msg(), needle) != null) catch |e| {
        std.debug.print("\n  fault: {s}\n  wanted substring: {s}\n", .{ fault.msg(), needle });
        return e;
    };
}

test "compiles the readme example" {
    const gpa = std.testing.allocator;
    var parsed = try parsePolicy(gpa, example_policy, null);
    defer parsed.deinit();
    var fault: Fault = .{};
    const prog = try compile(gpa, parsed.value, &fault);
    defer prog.deinit();

    try std.testing.expectEqual(@as(usize, 3), prog.watches.len);

    // Sorted by number, not by the order they were written.
    for (prog.watches[1..], 1..) |w, i| try std.testing.expect(prog.watches[i - 1].nr < w.nr);

    const openat = prog.find(@intFromEnum(linux.SYS.openat)).?;
    try std.testing.expectEqualStrings("openat", openat.syscall);
    try std.testing.expectEqual(Filter.allow, openat.filter);
    try std.testing.expectEqual(@as(usize, 1), openat.clauses.len);

    // Names are gone: the path is text, the flags are resolved masks.
    const checks = openat.clauses[0].checks;
    try std.testing.expectEqualStrings("/var/log", checks[0].operand.text);
    try std.testing.expectEqual(@as(usize, 2), checks[1].operand.flags.len);
    try std.testing.expectEqual(flagByName("O_WRONLY").?.mask, checks[1].operand.flags[0].mask);
    try std.testing.expectEqual(flagByName("O_APPEND").?.value, checks[1].operand.flags[1].value);

    // An entry with no rules compiles to no clauses: every call halts.
    const connect = prog.find(@intFromEnum(linux.SYS.connect)).?;
    try std.testing.expectEqual(@as(usize, 0), connect.clauses.len);
    try std.testing.expectEqualStrings("no network expected", connect.reason.?);

    // A call nobody watches is absent, which is what passes in-kernel.
    try std.testing.expectEqual(@as(?*const Watch, null), prog.find(@intFromEnum(linux.SYS.write)));
}

test "the program owns its strings" {
    const gpa = std.testing.allocator;
    var fault: Fault = .{};
    const prog = blk: {
        var parsed = try parsePolicy(gpa, example_policy, null);
        defer parsed.deinit(); // policy text is gone before the program is used
        break :blk try compile(gpa, parsed.value, &fault);
    };
    defer prog.deinit();
    try std.testing.expectEqualStrings("openat", prog.find(@intFromEnum(linux.SYS.openat)).?.syscall);
    try std.testing.expect(std.mem.startsWith(u8, prog.describe, "Rotates logs."));
}

test "policies that cannot mean what they say are refused" {
    // A call this target does not have. Naming it beats dropping the entry.
    try expectFault(oneEntry("{\"syscall\":\"frobnicate\"}"), "no syscall \"frobnicate\"");

    // An entry that parses but could never fire.
    try expectFault(oneEntry("{\"syscall\":\"openat\",\"rules\":[]}"), "never matches");
    try expectFault(oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[]}]}"), "match every call");

    // Out of range register slot.
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":6,\"kind\":\"scalar\",\"op\":\"eq\",\"value\":1}]}]}"),
        "args 0-5",
    );

    // Ops are grouped by kind: a path op on a scalar is meaningless.
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":0,\"kind\":\"scalar\",\"op\":\"under\",\"value\":1}]}]}"),
        "does not apply to kind",
    );
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":0,\"kind\":\"flags\",\"op\":\"eq\",\"value\":[\"O_APPEND\"]}]}]}"),
        "does not apply to kind",
    );

    // Operand shapes.
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":2,\"kind\":\"flags\",\"op\":\"has_any\",\"value\":[\"O_NOPE\"]}]}]}"),
        "unknown flag \"O_NOPE\"",
    );
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":2,\"kind\":\"flags\",\"op\":\"has_any\",\"value\":\"O_APPEND\"}]}]}"),
        "wants a list of flag names",
    );
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":1,\"kind\":\"path\",\"op\":\"eq\",\"value\":7}]}]}"),
        "path wants a string",
    );
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":0,\"kind\":\"scalar\",\"op\":\"in\",\"value\":[]}]}]}"),
        "empty list never matches",
    );
    try expectFault(
        oneEntry("{\"syscall\":\"socket\",\"rules\":[{\"args\":[{\"arg\":0,\"kind\":\"scalar\",\"op\":\"eq\",\"value\":\"AF_NOPE\"}]}]}"),
        "unknown constant \"AF_NOPE\"",
    );

    // "under var/log" would resolve against nothing and never fire.
    try expectFault(
        oneEntry("{\"syscall\":\"openat\",\"rules\":[{\"args\":[{\"arg\":1,\"kind\":\"path\",\"op\":\"under\",\"value\":\"var/log\"}]}]}"),
        "must be absolute",
    );

    // Two entries for one call have no defined precedence.
    try expectFault(
        "{\"describe\":\"d\",\"watchlist\":[{\"syscall\":\"openat\"},{\"syscall\":\"openat\",\"filter\":\"deny\"}]}",
        "watched twice",
    );
}

test "named constants and negative literals resolve as operands" {
    const gpa = std.testing.allocator;
    const src = oneEntry(
        \\{"syscall":"socket","rules":[{"args":[
        \\  {"arg":0,"kind":"scalar","op":"eq","value":"AF_INET"},
        \\  {"arg":1,"kind":"scalar","op":"in","value":["SOCK_STREAM","SOCK_DGRAM"]},
        \\  {"arg":2,"kind":"fd","op":"eq","value":-100}
        \\]}]}
    );
    var parsed = try parsePolicy(gpa, src, null);
    defer parsed.deinit();
    var fault: Fault = .{};
    const prog = try compile(gpa, parsed.value, &fault);
    defer prog.deinit();

    const checks = prog.watches[0].clauses[0].checks;
    try std.testing.expectEqual(@as(u64, linux.AF.INET), checks[0].operand.int);
    try std.testing.expectEqual(@as(u64, linux.SOCK.STREAM), checks[1].operand.ints[0]);
    try std.testing.expectEqual(@as(u64, linux.SOCK.DGRAM), checks[1].operand.ints[1]);
    // AT_FDCWD arrives in the register as a sign-extended u64, so that is how
    // a negative literal has to be stored to ever compare equal.
    try std.testing.expectEqual(@as(u64, @bitCast(@as(i64, -100))), checks[2].operand.int);
}

test "unresolved syscalls suggest the nearest real name" {
    // A wrong name for the right idea: arm64 has openat, not open.
    if (builtin.cpu.arch == .aarch64) {
        try std.testing.expectEqualStrings("openat", nearestSyscall("open").?);
    }
    // Family members: the name is a prefix of the real call.
    try std.testing.expectEqualStrings("mkdirat", nearestSyscall("mkdir").?);
    try std.testing.expectEqualStrings("execve", nearestSyscall("execv").?);
    // Several recv* calls qualify equally; any of them is a useful nudge.
    try std.testing.expect(std.mem.startsWith(u8, nearestSyscall("recv").?, "recv"));
    // Single slips, including a transposition.
    try std.testing.expectEqualStrings("connect", nearestSyscall("conect").?);
    try std.testing.expectEqualStrings("ptrace", nearestSyscall("ptraec").?);
    // Nothing plausibly the same call. Silence beats naming an unrelated one:
    // fork's real replacement is clone, which no string metric will find.
    try std.testing.expectEqual(@as(?[]const u8, null), nearestSyscall("fork"));
    try std.testing.expectEqual(@as(?[]const u8, null), nearestSyscall("frobnicate"));
    try std.testing.expectEqual(@as(?[]const u8, null), nearestSyscall("xy"));

    try expectFault(oneEntry("{\"syscall\":\"conect\"}"), "did you mean \"connect\"?");
}

test "edit distance" {
    try std.testing.expectEqual(@as(usize, 0), editDistance("openat", "openat", 2));
    try std.testing.expectEqual(@as(usize, 2), editDistance("open", "openat", 2));
    try std.testing.expectEqual(@as(usize, 1), editDistance("conect", "connect", 2));
    try std.testing.expectEqual(@as(usize, 1), editDistance("ptraec", "ptrace", 2));
    // Past the cap it only has to report "too far", not the true distance.
    try std.testing.expect(editDistance("open", "socketpair", 2) > 2);
}
