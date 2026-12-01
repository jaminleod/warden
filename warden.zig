// Copyright 2026 Benjamin MacLeod
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Warden: syscall-level process supervisor using seccomp user notifications.
//!
//! Requires Linux >= 5.5 for SECCOMP_USER_NOTIF_FLAG_CONTINUE.

const std = @import("std");
const builtin = @import("builtin");
const htz = @import("htz.zig");
const linux = std.os.linux;
const SECCOMP = linux.SECCOMP;
const BPF = linux.BPF;

const frontend_html = @embedFile("ui/dist/index.html");

/// Local HTTP server address shared by the daemon UI/API and `warden run` status messages.
const ui_port = 7878;
const ui_url = "http://127.0.0.1:7878";

fn failed(rc: usize) bool {
    return @as(isize, @bitCast(rc)) < 0;
}

const sock_filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
const sock_fprog = extern struct { len: u16, filter: [*]const sock_filter };

/// Control-message layout for sending a single file descriptor over SCM_RIGHTS.
/// `std.os.linux` provides `cmsghdr` but not the CMSG_LEN/CMSG_SPACE macros.
const cmsg = struct {
    const fd_len = @sizeOf(i32);
    const data_off = std.mem.alignForward(usize, @sizeOf(linux.cmsghdr), @alignOf(usize));
    const len_fd = data_off + fd_len; // CMSG_LEN(sizeof(int))
    const space_fd = data_off + std.mem.alignForward(usize, fd_len, @alignOf(usize)); // CMSG_SPACE
};

test cmsg {
    // 64-bit CMSG_LEN/CMSG_SPACE offsets for passing one file descriptor.
    try std.testing.expectEqual(@as(usize, 16), cmsg.data_off);
    try std.testing.expectEqual(@as(usize, 20), cmsg.len_fd);
    try std.testing.expectEqual(@as(usize, 24), cmsg.space_fd);
}


const AT_FDCWD: usize = @bitCast(@as(isize, linux.AT.FDCWD));

/// Target `AUDIT_ARCH_*` tag checked against `seccomp_data.arch`.
/// Derived from `std.elf.EM` directly because `std.os.linux.AUDIT.ARCH` fails
/// to compile in Zig 0.16 (its FRV variant references a missing `std.elf.EM`).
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

test AUDIT_ARCH {
    // Matches the kernel's AUDIT_ARCH tag in seccomp_data.arch for this CPU.
    try std.testing.expectEqual(@as(u32, switch (builtin.cpu.arch) {
        .x86_64 => 0xC000_003E,
        .aarch64 => 0xC000_00B7,
        else => unreachable,
    }), AUDIT_ARCH);
}

// ---------------------------------------------------------------------------
// Name tables
//
// Syscall numbers and O_* flag bits are derived at comptime from `std.os.linux`
// so policies stay portable across target architectures (e.g. aarch64 vs x86_64).

/// Resolves a syscall name to its number for the compiled target ABI, or null
/// if the target kernel lacks that syscall (such as `open` or `fork` on arm64).
fn syscallNumber(name: []const u8) ?u32 {
    const sys = std.meta.stringToEnum(linux.SYS, name) orelse return null;
    return @intCast(@intFromEnum(sys));
}

test syscallNumber {
    // Resolves syscall names against the current target's linux.SYS table.
    if (builtin.cpu.arch == .aarch64) try std.testing.expectEqual(@as(?u32, 34), syscallNumber("mkdirat"));
    if (builtin.cpu.arch == .x86_64) try std.testing.expectEqual(@as(?u32, 258), syscallNumber("mkdirat"));
    try std.testing.expectEqual(@as(?u32, null), syscallNumber("not_a_syscall"));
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

/// Suggests the closest valid syscall name on this target for an unresolved
/// entry, restricted to prefix matches (open -> openat) or single-character
/// edits (conect -> connect) to avoid misleading suggestions.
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

test nearestSyscall {
    // Suggests same-family prefixes or single-character typos, staying quiet on unrelated names.
    if (builtin.cpu.arch == .aarch64) {
        try std.testing.expectEqualStrings("openat", nearestSyscall("open").?);
        try std.testing.expectEqual(@as(?[]const u8, null), nearestSyscall("fork"));
    }
    try std.testing.expectEqualStrings("connect", nearestSyscall("conect").?);
    try std.testing.expectEqualStrings("mkdirat", nearestSyscall("mkdir").?);
}

/// Named flag bitfield (`arg & mask == value`). Single-bit flags have
/// `mask == value`; multi-bit fields like `O_ACCMODE` use the full field mask
/// so `O_RDONLY` (value 0) can still be tested accurately.
///
/// Display-only lookup of which register slot carries the path argument for
/// bare watchlist entries that have no path predicates. Never affects verdicts.
const path_args = std.StaticStringMap(u3).initComptime(.{
    .{ "execve", 0 },       .{ "execveat", 1 },
    .{ "open", 0 },         .{ "openat", 1 },
    .{ "openat2", 1 },      .{ "creat", 0 },
    .{ "stat", 0 },         .{ "lstat", 0 },
    .{ "newfstatat", 1 },   .{ "statx", 1 },
    .{ "access", 0 },       .{ "faccessat", 1 },
    .{ "faccessat2", 1 },   .{ "readlink", 0 },
    .{ "readlinkat", 1 },   .{ "mkdir", 0 },
    .{ "mkdirat", 1 },      .{ "rmdir", 0 },
    .{ "unlink", 0 },       .{ "unlinkat", 1 },
    .{ "rename", 0 },       .{ "renameat", 1 },
    .{ "renameat2", 1 },    .{ "link", 0 },
    .{ "linkat", 1 },       .{ "symlink", 1 },
    .{ "symlinkat", 2 },    .{ "chdir", 0 },
    .{ "chroot", 0 },       .{ "chmod", 0 },
    .{ "fchmodat", 1 },     .{ "chown", 0 },
    .{ "lchown", 0 },       .{ "fchownat", 1 },
    .{ "truncate", 0 },     .{ "mknod", 0 },
    .{ "mknodat", 1 },      .{ "utimensat", 1 },
    .{ "statfs", 0 },       .{ "getxattr", 0 },
    .{ "lgetxattr", 0 },    .{ "setxattr", 0 },
    .{ "lsetxattr", 0 },    .{ "listxattr", 0 },
    .{ "removexattr", 0 },  .{ "swapon", 0 },
    .{ "swapoff", 0 },      .{ "acct", 0 },
    .{ "pivot_root", 0 },   .{ "umount2", 0 },
    .{ "inotify_add_watch", 1 },
    .{ "name_to_handle_at", 1 },
});

/// Register slot holding the directory fd against which relative paths resolve
/// for `*at` syscalls (explicit table because e.g. `symlink` arg0 is target).
const dir_args = std.StaticStringMap(u3).initComptime(.{
    .{ "execveat", 0 },   .{ "openat", 0 },
    .{ "openat2", 0 },    .{ "newfstatat", 0 },
    .{ "statx", 0 },      .{ "faccessat", 0 },
    .{ "faccessat2", 0 }, .{ "readlinkat", 0 },
    .{ "mkdirat", 0 },    .{ "unlinkat", 0 },
    .{ "renameat", 0 },   .{ "renameat2", 0 },
    .{ "linkat", 0 },     .{ "symlinkat", 1 },
    .{ "fchmodat", 0 },   .{ "fchownat", 0 },
    .{ "mknodat", 0 },    .{ "utimensat", 0 },
    .{ "name_to_handle_at", 0 },
});

/// Display-only lookup of which register slot holds a `struct sockaddr *`
/// for bare `connect`/`bind` entries with no `addr` predicates.
const addr_args = std.StaticStringMap(u3).initComptime(.{
    .{ "connect", 1 }, .{ "bind", 1 },
});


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

test flagByName {
    // Verifies O_* bitmasks and multi-bit O_ACCMODE matching (where O_RDONLY is zero).
    const rdonly = flagByName("O_RDONLY").?;
    const wronly = flagByName("O_WRONLY").?;
    const ro_bits: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .RDONLY }));
    const wo_bits: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .WRONLY, .APPEND = true }));
    try std.testing.expect(rdonly.holds(ro_bits));
    try std.testing.expect(!rdonly.holds(wo_bits));
    try std.testing.expect(wronly.holds(wo_bits));
    try std.testing.expect(flagByName("O_APPEND").?.holds(wo_bits));
}

/// Named constant, or a plain integer literal, as a scalar operand.
fn scalarByName(name: []const u8) ?u64 {
    const s = scalars_by_name.get(name) orelse return null;
    return s.value;
}

test scalarByName {
    // Resolves named AF_* and SOCK_* integer constants from std.os.linux.
    try std.testing.expectEqual(@as(?u64, linux.AF.INET), scalarByName("AF_INET"));
    try std.testing.expectEqual(@as(?u64, linux.SOCK.STREAM), scalarByName("SOCK_STREAM"));
    try std.testing.expectEqual(@as(?u64, null), scalarByName("AF_NOPE"));
}

// ---------------------------------------------------------------------------
// Policy
//
// The JSON shape from the readme, parsed into types. Nothing here interprets a
// policy; it only reads one. Names are still text at this point (a syscall the
// target ABI lacks parses fine and fails later, in validation, by name).

const Filter = enum { allow, deny };

const Kind = enum { scalar, flags, path, fd, addr };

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
    // addr
    in_subnet,
    not_in_subnet,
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
    /// The handle `warden run <name>` uses. Absent on PUT, where the path
    /// carries it, so the store supplies it rather than the body.
    name: ?[]const u8 = null,
    describe: []const u8,
    /// Validate and compile, store nothing. For an editor asking "does this
    /// compile" without saving half-written policies.
    dry_run: bool = false,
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

test parsePolicy {
    // Copies strings out of the input slice and records line numbers on malformed JSON.
    const gpa = std.testing.allocator;
    const raw =
        \\{"describe":"logs only","watchlist":[
        \\  {"syscall":"openat","rules":[{"args":[{"arg":1,"kind":"path","op":"under","value":"/var/log"}]}]},
        \\  {"syscall":"connect","reason":"no network"}
        \\]}
    ;
    const owned = try gpa.dupe(u8, raw);
    var parsed = try parsePolicy(gpa, owned, null);
    defer parsed.deinit();
    @memset(owned, 'x');
    gpa.free(owned);

    try std.testing.expectEqualStrings("logs only", parsed.value.describe);
    try std.testing.expectEqual(Filter.allow, parsed.value.watchlist[1].filter);
    try std.testing.expectEqual(@as(?[]const Rule, null), parsed.value.watchlist[1].rules);

    var site: ParseSite = .{};
    try std.testing.expectError(
        error.UnknownField,
        parsePolicy(gpa, "{\"describe\":\"d\",\"watchlist\":[{\"syscall\":\"openat\",\"filtr\":\"deny\"}]}", &site),
    );
    try std.testing.expect(site.line >= 1);
}

// ---------------------------------------------------------------------------
// Validation
//
// Resolves names in a parsed `Policy` against the target ABI and rejects any
// rule that cannot match or would silently fail to trigger.

/// Resolved operand value after validation; runtime evaluation never reads JSON.
const Operand = union(enum) {
    int: u64,
    ints: []const u64,
    flags: []const Flag,
    text: []const u8,
    subnet: Subnet,
};

/// A CIDR block, resolved once at compile time. `net` holds the network
/// address left-justified in the low `prefix_len` bits that matter; family
/// decides how many bytes of it (and of a resolved Addr) are meaningful, so a
/// v4 subnet never accidentally matches a v6 address padded into the same
/// 16-byte layout.
const Subnet = struct {
    family: u16,
    net: [16]u8,
    prefix_len: u8,
};

/// A socket address, resolved from the target's memory. `bytes` follows
/// `family`'s convention: 4 bytes for AF_INET, 16 for AF_INET6, unused
/// otherwise. AF_UNIX carries its path separately, borrowed from the same
/// scratch buffer path reads already use.
const Addr = struct {
    family: u16,
    bytes: [16]u8 = @splat(0),
    port: u16 = 0,
    unix_path: ?[]const u8 = null,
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
    /// The slot to resolve for display when no rule asks for one. See
    /// `path_args`.
    shows: ?u3,
    /// The slot holding the directory a relative path resolves against. See
    /// `dir_args`.
    dir: ?u3 = null,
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

/// Where in the authored JSON a fault sits. The UI paints a message onto the
/// row that caused it, so a location has to be a path into the document the
/// author wrote, not prose inside the message. These are the shapes protocol
/// names, and there are no others.
const Loc = union(enum) {
    /// A top-level key: "name", "describe", "watchlist".
    field: []const u8,
    /// A key on one entry: watchlist[3].syscall.
    entry: struct { at: usize, field: []const u8 },
    /// One rule: watchlist[3].rules[0].
    rule: struct { at: usize, rule: usize },
    /// One predicate: watchlist[3].rules[0].args[2].
    pred: struct { at: usize, rule: usize, arg: usize },

    fn render(l: Loc, buf: []u8) []const u8 {
        var w = std.Io.Writer.fixed(buf);
        (switch (l) {
            .field => |f| w.writeAll(f),
            .entry => |e| w.print("watchlist[{d}].{s}", .{ e.at, e.field }),
            .rule => |r| w.print("watchlist[{d}].rules[{d}]", .{ r.at, r.rule }),
            .pred => |p| w.print("watchlist[{d}].rules[{d}].args[{d}]", .{ p.at, p.rule, p.arg }),
        }) catch {};
        return w.buffered();
    }
};

/// Why a policy was refused, in terms the author can act on. Compilation
/// records every problem it finds and keeps going, because an editor that
/// surfaces one error per save makes fixing a watchlist a round trip per typo.
/// A faulty entry is dropped rather than half-compiled, so the rest of the
/// policy is still checked against a program that never runs.
const Faults = struct {
    /// Far past the point where a policy is worth reading back. Anything
    /// beyond this is dropped, not reported as passing.
    const capacity = 32;
    const path_bytes = 64;
    const message_bytes = 192;

    paths: [capacity][path_bytes]u8 = undefined,
    path_lens: [capacity]u8 = @splat(0),
    messages: [capacity][message_bytes]u8 = undefined,
    message_lens: [capacity]u8 = @splat(0),
    len: usize = 0,

    fn add(f: *Faults, loc: Loc, comptime fmt: []const u8, args: anytype) void {
        if (f.len == capacity) return;
        const i = f.len;
        f.path_lens[i] = @intCast(loc.render(&f.paths[i]).len);
        var w = std.Io.Writer.fixed(&f.messages[i]);
        // A name out of the policy can be any length, so a message that does
        // not fit is truncated at the boundary rather than lost.
        w.print(fmt, args) catch {};
        f.message_lens[i] = @intCast(w.buffered().len);
        f.len += 1;
    }

    fn path(f: *const Faults, i: usize) []const u8 {
        return f.paths[i][0..f.path_lens[i]];
    }

    fn message(f: *const Faults, i: usize) []const u8 {
        return f.messages[i][0..f.message_lens[i]];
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
        .addr => switch (op) {
            .in_subnet, .not_in_subnet => true,
            // A subnet describes an IP; a Unix socket has a path instead, so
            // the path ops apply here too, against that path — not a second
            // kind, since arg and slot are still the same sockaddr.
            .eq, .prefix, .glob, .under, .not_under => true,
            else => false,
        },
    };
}

/// "10.0.0.0/8" or "::1/128" into network bytes and a prefix length. The
/// bare address alone (no "/") is a /32 or /128: an exact host, expressed as
/// the same predicate rather than a second op.
fn parseCidr(text: []const u8, loc: Loc, f: *Faults) ?Subnet {
    const slash = std.mem.indexOfScalar(u8, text, '/');
    const addr_text = if (slash) |i| text[0..i] else text;

    if (std.Io.net.Ip6Address.parse(addr_text, 0)) |ip6| {
        const max: u8 = 128;
        const prefix_len = if (slash) |i|
            std.fmt.parseInt(u8, text[i + 1 ..], 10) catch {
                f.add(loc, "\"{s}\" is not a valid prefix length", .{text[i + 1 ..]});
                return null;
            }
        else
            max;
        if (prefix_len > max) {
            f.add(loc, "/{d} is wider than an IPv6 address", .{prefix_len});
            return null;
        }
        return maskedSubnet(linux.AF.INET6, ip6.bytes, prefix_len);
    } else |_| {}

    if (std.Io.net.Ip4Address.parse(addr_text, 0)) |ip4| {
        const max: u8 = 32;
        const prefix_len = if (slash) |i|
            std.fmt.parseInt(u8, text[i + 1 ..], 10) catch {
                f.add(loc, "\"{s}\" is not a valid prefix length", .{text[i + 1 ..]});
                return null;
            }
        else
            max;
        if (prefix_len > max) {
            f.add(loc, "/{d} is wider than an IPv4 address", .{prefix_len});
            return null;
        }
        var padded: [16]u8 = @splat(0);
        @memcpy(padded[0..4], &ip4.bytes);
        return maskedSubnet(linux.AF.INET, padded, prefix_len);
    } else |_| {}

    f.add(loc, "\"{s}\" is not an IPv4 or IPv6 address", .{addr_text});
    return null;
}

/// Zero every bit past `prefix_len`, so a containment check is a plain
/// byte-for-byte compare over exactly the bytes that matter instead of a
/// bit-shift at every comparison.
fn maskedSubnet(family: u16, bytes: [16]u8, prefix_len: u8) Subnet {
    var net = bytes;
    var bit: u16 = 0;
    while (bit < 16 * 8) : (bit += 1) {
        if (bit >= prefix_len) net[bit / 8] &= ~(@as(u8, 0x80) >> @intCast(bit % 8));
    }
    return .{ .family = family, .net = net, .prefix_len = prefix_len };
}

/// An integer literal, or the name of a constant, as a scalar operand.
fn scalarOperand(v: std.json.Value, loc: Loc, f: *Faults) ?u64 {
    return switch (v) {
        .integer => |i| @bitCast(@as(i64, i)),
        .string => |name| scalarByName(name) orelse {
            f.add(loc, "unknown constant \"{s}\"", .{name});
            return null;
        },
        else => {
            f.add(loc, "expected an integer or a constant name", .{});
            return null;
        },
    };
}

/// Policy names double as `~/.warden/policies/<name>.json` basenames, so
/// restrict to lowercase `[a-z0-9-]` to avoid case-sensitivity surprises.
const max_policy_name = 64;

fn validateName(name: []const u8, faults: *Faults) void {
    const loc: Loc = .{ .field = "name" };
    if (name.len == 0) return faults.add(loc, "required, and must not be empty", .{});
    if (name.len > max_policy_name)
        return faults.add(loc, "at most {d} characters", .{max_policy_name});
    for (name) |c| switch (c) {
        'a'...'z', '0'...'9', '-' => {},
        else => return faults.add(loc, "must be lower-case a-z, 0-9 and - only", .{}),
    };
}

/// Compiles a parsed `Policy` into a `Program`, recording every validation fault
/// in `faults` so the UI can highlight all errors in one pass.
fn compile(gpa: std.mem.Allocator, policy: Policy, faults: *Faults) !Program {
    const arena = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena);
    arena.* = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    if (policy.name) |n| validateName(n, faults);
    if (policy.describe.len == 0) faults.add(
        .{ .field = "describe" },
        "required, and must not be empty; it is what the AI is told the program is for",
        .{},
    );
    if (policy.watchlist.len == 0) faults.add(
        .{ .field = "watchlist" },
        "required, and must not be empty",
        .{},
    );

    // Entries that fault are dropped, so what compiles is a prefix of this.
    const room = try a.alloc(Watch, policy.watchlist.len);
    var kept: usize = 0;

    for (policy.watchlist, 0..) |entry, ei| {
        const before = faults.len;

        const nr = syscallNumber(entry.syscall);
        if (nr == null) {
            if (nearestSyscall(entry.syscall)) |near| faults.add(
                .{ .entry = .{ .at = ei, .field = "syscall" } },
                "no syscall \"{s}\" on this target ({s}); did you mean \"{s}\"?",
                .{ entry.syscall, @tagName(builtin.cpu.arch), near },
            ) else faults.add(
                .{ .entry = .{ .at = ei, .field = "syscall" } },
                "no syscall \"{s}\" on this target ({s})",
                .{ entry.syscall, @tagName(builtin.cpu.arch) },
            );
        }

        // Two entries for one call have no defined precedence, so refuse
        // instead of picking one. Different names can land on the same number,
        // so this compares what they resolve to, not how they are spelled.
        if (nr) |want| for (policy.watchlist[0..ei], 0..) |prior, pi| {
            if ((syscallNumber(prior.syscall) orelse continue) != want) continue;
            faults.add(
                .{ .entry = .{ .at = ei, .field = "syscall" } },
                "\"{s}\" is already watched at watchlist[{d}] (as \"{s}\"); one entry per syscall",
                .{ entry.syscall, pi, prior.syscall },
            );
            break;
        };

        // Omitted and empty mean the same thing: no rules, so nothing matches
        // and every occurrence halts. An editor with an "add rule" button
        // serialises [] for a row the author left bare, and that row is a
        // legitimate policy: watch this call, halt on all of it.
        const rules = entry.rules orelse &[_]Rule{};
        // Under deny, though, nothing matching means nothing ever halts: a
        // watch that notifies on every call and always continues.
        if (rules.len == 0 and entry.filter == .deny) faults.add(
            .{ .entry = .{ .at = ei, .field = "filter" } },
            "\"deny\" with no rules never halts",
            .{},
        );

        const clauses = try a.alloc(Clause, rules.len);
        for (rules, 0..) |rule, ri| {
            if (rule.args.len == 0) {
                faults.add(
                    .{ .rule = .{ .at = ei, .rule = ri } },
                    "no predicates, which would match every call",
                    .{},
                );
                clauses[ri] = .{ .checks = &.{} };
                continue;
            }

            const checks = try a.alloc(Check, rule.args.len);
            var held: usize = 0;
            pred: for (rule.args, 0..) |pred, pi| {
                const loc: Loc = .{ .pred = .{ .at = ei, .rule = ri, .arg = pi } };

                if (pred.arg > 5) {
                    faults.add(loc, "index {d} is out of range, a syscall has args 0-5", .{pred.arg});
                    continue;
                }
                if (!opSuitsKind(pred.kind, pred.op)) {
                    faults.add(loc, "op \"{s}\" does not apply to kind \"{s}\"", .{
                        @tagName(pred.op), @tagName(pred.kind),
                    });
                    continue;
                }

                const operand: Operand = switch (pred.kind) {
                    .scalar, .fd => blk: {
                        if (pred.op != .in)
                            break :blk .{ .int = scalarOperand(pred.value, loc, faults) orelse continue };
                        const arr = switch (pred.value) {
                            .array => |arr| arr.items,
                            else => {
                                faults.add(loc, "\"in\" wants a list", .{});
                                continue;
                            },
                        };
                        if (arr.len == 0) {
                            faults.add(loc, "\"in\" with an empty list never matches", .{});
                            continue;
                        }
                        const ints = try a.alloc(u64, arr.len);
                        for (arr, 0..) |item, k|
                            ints[k] = scalarOperand(item, loc, faults) orelse continue :pred;
                        break :blk .{ .ints = ints };
                    },
                    .flags => blk: {
                        const arr = switch (pred.value) {
                            .array => |arr| arr.items,
                            else => {
                                faults.add(loc, "flags wants a list of flag names", .{});
                                continue;
                            },
                        };
                        if (arr.len == 0) {
                            faults.add(loc, "empty flag list", .{});
                            continue;
                        }
                        const names = try a.alloc(Flag, arr.len);
                        for (arr, 0..) |item, k| {
                            const name = switch (item) {
                                .string => |t| t,
                                else => {
                                    faults.add(loc, "flag names must be strings", .{});
                                    continue :pred;
                                },
                            };
                            names[k] = flagByName(name) orelse {
                                faults.add(loc, "unknown flag \"{s}\"", .{name});
                                continue :pred;
                            };
                        }
                        break :blk .{ .flags = names };
                    },
                    .path => blk: {
                        const text = switch (pred.value) {
                            .string => |t| t,
                            else => {
                                faults.add(loc, "path wants a string", .{});
                                continue;
                            },
                        };
                        if (text.len == 0) {
                            faults.add(loc, "empty path", .{});
                            continue;
                        }
                        // A relative operand cannot be compared against the
                        // absolute path the daemon resolves, so it would never
                        // match. Refuse rather than silently never fire.
                        if ((pred.op == .under or pred.op == .not_under) and text[0] != '/') {
                            faults.add(loc, "\"{s}\" must be absolute for \"{s}\"", .{ text, @tagName(pred.op) });
                            continue;
                        }
                        break :blk .{ .text = try a.dupe(u8, text) };
                    },
                    .addr => blk: {
                        const text = switch (pred.value) {
                            .string => |t| t,
                            else => {
                                faults.add(loc, "addr wants a string: \"ip/prefix\" for in_subnet, a path for anything else", .{});
                                continue;
                            },
                        };
                        break :blk switch (pred.op) {
                            .in_subnet, .not_in_subnet => .{ .subnet = parseCidr(text, loc, faults) orelse continue },
                            // A Unix socket's address is a path, matched the
                            // same way openat's is, down to the same
                            // absolute-operand rule for under/not_under.
                            else => operand: {
                                if (text.len == 0) {
                                    faults.add(loc, "empty path", .{});
                                    continue;
                                }
                                if ((pred.op == .under or pred.op == .not_under) and text[0] != '/') {
                                    faults.add(loc, "\"{s}\" must be absolute for \"{s}\"", .{ text, @tagName(pred.op) });
                                    continue;
                                }
                                break :operand .{ .text = try a.dupe(u8, text) };
                            },
                        };
                    },
                };

                checks[held] = .{
                    .arg = @intCast(pred.arg),
                    .kind = pred.kind,
                    .op = pred.op,
                    .operand = operand,
                };
                held += 1;
            }
            clauses[ri] = .{ .checks = checks[0..held] };
        }

        // A faulty entry is dropped whole. Installing part of one would watch
        // a call under a rule the author did not write.
        if (faults.len != before) continue;

        room[kept] = .{
            .nr = nr.?,
            .syscall = try a.dupe(u8, entry.syscall),
            .filter = entry.filter,
            .reason = if (entry.reason) |r| try a.dupe(u8, r) else null,
            .clauses = clauses,
            .shows = path_args.get(entry.syscall) orelse addr_args.get(entry.syscall),
            .dir = dir_args.get(entry.syscall),
        };
        kept += 1;
    }

    if (faults.len != 0) return error.InvalidPolicy;

    const watches = room[0..kept];
    std.mem.sort(Watch, watches, {}, struct {
        fn lt(_: void, x: Watch, y: Watch) bool {
            return x.nr < y.nr;
        }
    }.lt);

    return .{
        .arena = arena,
        .describe = try a.dupe(u8, policy.describe),
        .watches = watches,
    };
}

test compile {
    // Sorts watches by syscall number and collects every validation fault in one pass.
    const gpa = std.testing.allocator;
    const good_src =
        \\{"describe":"rotates logs","watchlist":[
        \\  {"syscall":"connect","reason":"no network"},
        \\  {"syscall":"openat","rules":[{"args":[
        \\    {"arg":1,"kind":"path","op":"under","value":"/var/log"},
        \\    {"arg":2,"kind":"flags","op":"has_any","value":["O_WRONLY","O_APPEND"]}
        \\  ]}]}
        \\]}
    ;
    var parsed = try parsePolicy(gpa, good_src, null);
    defer parsed.deinit();
    var ok_faults: Faults = .{};
    const prog = try compile(gpa, parsed.value, &ok_faults);
    defer prog.deinit();

    try std.testing.expectEqual(@as(usize, 2), prog.watches.len);
    try std.testing.expect(prog.watches[0].nr < prog.watches[1].nr);
    try std.testing.expectEqual(@as(?*const Watch, null), prog.find(@intFromEnum(linux.SYS.write)));

    const bad_src =
        \\{"describe":"d","watchlist":[
        \\  {"syscall":"conect"},
        \\  {"syscall":"openat","rules":[{"args":[
        \\    {"arg":1,"kind":"path","op":"under","value":"var/log"},
        \\    {"arg":2,"kind":"flags","op":"has_any","value":["O_NOPE"]}
        \\  ]}]},
        \\  {"syscall":"execve","filter":"deny"}
        \\]}
    ;
    var bad_parsed = try parsePolicy(gpa, bad_src, null);
    defer bad_parsed.deinit();
    var faults: Faults = .{};
    try std.testing.expectError(error.InvalidPolicy, compile(gpa, bad_parsed.value, &faults));
    try std.testing.expectEqual(@as(usize, 4), faults.len);
    try std.testing.expectEqualStrings("watchlist[0].syscall", faults.path(0));
    try std.testing.expectEqualStrings("watchlist[1].rules[0].args[0]", faults.path(1));
    try std.testing.expectEqualStrings("watchlist[1].rules[0].args[1]", faults.path(2));
    try std.testing.expectEqualStrings("watchlist[2].filter", faults.path(3));
}

// ---------------------------------------------------------------------------
// Evaluation
//
// Whether a call matches an entry. Everything here is arithmetic and string
// work over values already resolved: scalars come straight off the notify,
// paths are read from the target's memory by the caller, because cBPF cannot
// follow a pointer and the filter has no way to.

/// Tri-state match result. Keeping `.unknown` distinct from `.no` ensures an
/// unreadable pointer argument halts even under `filter: deny`.
const Match = enum { yes, no, unknown };

const Verdict = enum { cont, halt };

/// What the daemon knows about a frozen call. Path arguments are resolved by
/// the caller; a null path means it could not be read.
const CallView = struct {
    args: [6]u64,
    paths: [6]?[]const u8 = @splat(null),
    /// The raw form of an addr-kind read, for matching. `paths[i]` carries the
    /// same slot's formatted text ("93.184.216.34:80") for display, so a
    /// resolved addr fills in both — one array is what a rule compares
    /// against, the other is what a human reads.
    addrs: [6]?Addr = @splat(null),
    /// Which slots a path or addr predicate asked about. A slot nobody asked
    /// about is not the same fact as one that could not be read, and connect,
    /// socket and bind have no C-string path at all; without this the two
    /// share an encoding.
    wanted: [6]bool = @splat(false),

    /// The slot to show when no rule asked for one. Never decides anything.
    shown: ?u3 = null,

    /// The path this call is about: the first slot a rule asked for and the
    /// daemon could read, falling back to the one the syscall is known to
    /// carry. Which slot it is follows the policy where there is one, since
    /// execve carries it in arg0 and openat in arg1.
    fn path(v: CallView) ?[]const u8 {
        for (v.wanted, 0..) |w, i| {
            if (w) if (v.paths[i]) |p| return p;
        }
        if (v.shown) |i| return v.paths[i];
        return null;
    }

    /// A path was asked for and could not be read. That is why the call is on
    /// screen at all: unreadable is neither match nor miss, and halts under
    /// either filter.
    fn unread(v: CallView) bool {
        for (v.wanted, 0..) |w, i| {
            if (w and v.paths[i] == null) return true;
        }
        return false;
    }
};

fn argsOf(d: SECCOMP.data) [6]u64 {
    return .{ d.arg0, d.arg1, d.arg2, d.arg3, d.arg4, d.arg5 };
}

fn scalarHolds(op: Op, arg: u64, operand: Operand) bool {
    return switch (op) {
        .eq => arg == operand.int,
        .ne => arg != operand.int,
        .lt => arg < operand.int,
        .le => arg <= operand.int,
        .gt => arg > operand.int,
        .ge => arg >= operand.int,
        .in => for (operand.ints) |v| {
            if (arg == v) break true;
        } else false,
        else => unreachable, // validation rejected this pairing
    };
}

fn flagsHold(op: Op, arg: u64, flags: []const Flag) bool {
    return switch (op) {
        .has_all => for (flags) |f| {
            if (!f.holds(arg)) break false;
        } else true,
        .has_any => for (flags) |f| {
            if (f.holds(arg)) break true;
        } else false,
        .has_none => for (flags) |f| {
            if (f.holds(arg)) break false;
        } else true,
        else => unreachable,
    };
}

/// Lexical normalisation: collapse repeated slashes, drop ".", and pop on
/// "..". Without this "/var/log/../../etc/shadow" is textually under /var/log
/// and every path rule is one traversal away from meaningless.
///
/// Lexical only. Symlinks are not resolved, and cannot be safely: the target
/// can swap one between our check and the kernel's use of the path.
fn normalizePath(buf: []u8, path: []const u8) []const u8 {
    const absolute = path.len > 0 and path[0] == '/';
    var w: usize = 0;
    // Byte offsets in buf where each kept segment starts, for popping.
    var starts: [128]usize = undefined;
    var depth: usize = 0;

    var it = std.mem.tokenizeScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            if (depth > 0) {
                depth -= 1;
                w = starts[depth];
                continue;
            }
            // Above the root is still the root; for a relative path ".." is
            // meaningful and has to be kept.
            if (absolute) continue;
        }
        if (depth == starts.len) return path; // absurdly deep, compare raw
        starts[depth] = w;
        depth += 1;
        if (w != 0 or absolute) {
            buf[w] = '/';
            w += 1;
        }
        @memcpy(buf[w..][0..seg.len], seg);
        w += seg.len;
    }
    if (w == 0) return if (absolute) "/" else ".";
    return buf[0..w];
}

test normalizePath {
    // Collapses repeated slashes, ".", and ".." segments lexically.
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("/a/b", normalizePath(&buf, "/a//b/"));
    try std.testing.expectEqualStrings("/etc", normalizePath(&buf, "/a/../../etc"));
    try std.testing.expectEqualStrings("../x", normalizePath(&buf, "../x"));
}

/// Shell-style glob. `*` and `?` do not cross a path separator, so
/// "/var/log/*" does not reach into a subdirectory; `under` is how you say
/// that deliberately.
fn globMatches(pattern: []const u8, text: []const u8) bool {
    if (pattern.len == 0) return text.len == 0;
    switch (pattern[0]) {
        '*' => {
            var i: usize = 0;
            while (true) {
                if (globMatches(pattern[1..], text[i..])) return true;
                if (i == text.len or text[i] == '/') return false;
                i += 1;
            }
        },
        '?' => {
            if (text.len == 0 or text[0] == '/') return false;
            return globMatches(pattern[1..], text[1..]);
        },
        else => {
            if (text.len == 0 or text[0] != pattern[0]) return false;
            return globMatches(pattern[1..], text[1..]);
        },
    }
}

/// Is `path` at or below directory `dir`? A plain prefix test would put
/// /var/logger under /var/log, so the character after the prefix has to be a
/// separator or the end.
fn isUnder(path: []const u8, dir: []const u8) bool {
    const d = if (dir.len > 1 and dir[dir.len - 1] == '/') dir[0 .. dir.len - 1] else dir;
    if (!std.mem.startsWith(u8, path, d)) return false;
    if (path.len == d.len) return true;
    if (std.mem.eql(u8, d, "/")) return true;
    return path[d.len] == '/';
}

fn pathHolds(op: Op, raw: []const u8, operand: []const u8) bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = if (raw.len <= buf.len) normalizePath(&buf, raw) else raw;
    return switch (op) {
        .eq => std.mem.eql(u8, path, operand),
        .prefix => std.mem.startsWith(u8, path, operand),
        .glob => globMatches(operand, path),
        .under => isUnder(path, operand),
        .not_under => !isUnder(path, operand),
        else => unreachable,
    };
}

/// Containment: does `a` fall inside `s`? A family mismatch (a v4 address
/// against a v6 subnet) is a plain miss, not unknown — the address WAS read,
/// it just is not the kind of thing this rule is about. Unix sockets, having
/// no subnet at all, miss every addr predicate the same way.
fn addrInSubnet(a: Addr, s: Subnet) bool {
    if (a.family != s.family) return false;
    const nbytes = s.prefix_len / 8;
    if (!std.mem.eql(u8, a.bytes[0..nbytes], s.net[0..nbytes])) return false;
    const rem = s.prefix_len % 8;
    if (rem == 0) return true;
    const mask = @as(u8, 0xff) << @intCast(8 - rem);
    return a.bytes[nbytes] & mask == s.net[nbytes] & mask;
}

fn addrHolds(op: Op, a: Addr, s: Subnet) bool {
    const in = addrInSubnet(a, s);
    return switch (op) {
        .in_subnet => in,
        .not_in_subnet => !in,
        else => unreachable,
    };
}

test addrInSubnet {
    // Checks IPv4/IPv6 CIDR parsing and bitmask containment at subnet boundaries.
    var faults: Faults = .{};
    const slash12 = parseCidr("172.16.0.0/12", .{ .field = "test" }, &faults).?;
    var inside = Addr{ .family = linux.AF.INET };
    inside.bytes[0..4].* = .{ 172, 31, 0, 1 };
    var outside = Addr{ .family = linux.AF.INET };
    outside.bytes[0..4].* = .{ 172, 32, 0, 1 };
    try std.testing.expect(addrInSubnet(inside, slash12));
    try std.testing.expect(!addrInSubnet(outside, slash12));
    try std.testing.expect(!addrInSubnet(.{ .family = linux.AF.INET6 }, slash12));
    try std.testing.expectEqual(@as(?Subnet, null), parseCidr("10.0.0.0/99", .{ .field = "test" }, &faults));
}

fn checkHolds(c: Check, view: CallView) Match {
    return switch (c.kind) {
        .scalar, .fd => if (scalarHolds(c.op, view.args[c.arg], c.operand)) .yes else .no,
        .flags => if (flagsHold(c.op, view.args[c.arg], c.operand.flags)) .yes else .no,
        .addr => {
            const a = view.addrs[c.arg] orelse return .unknown;
            return switch (c.op) {
                .in_subnet, .not_in_subnet => if (addrHolds(c.op, a, c.operand.subnet)) .yes else .no,
                // A path-style op on a non-Unix address is read successfully
                // and simply is not what the rule is about — a miss, not an
                // unknown, same as a family mismatch under in_subnet.
                else => if (a.unix_path) |p|
                    (if (pathHolds(c.op, p, c.operand.text)) .yes else .no)
                else
                    .no,
            };
        },
        .path => {
            const p = view.paths[c.arg] orelse return .unknown;
            return if (pathHolds(c.op, p, c.operand.text)) .yes else .no;
        },
    };
}

/// A clause holds when every check in it holds.
fn clauseHolds(cl: Clause, view: CallView) Match {
    var result: Match = .yes;
    for (cl.checks) |c| switch (checkHolds(c, view)) {
        .no => return .no, // a definite miss settles it, unknowns or not
        .unknown => result = .unknown,
        .yes => {},
    };
    return result;
}

/// An entry matches when any clause holds.
fn entryMatches(w: Watch, view: CallView) Match {
    var result: Match = .no;
    for (w.clauses) |cl| switch (clauseHolds(cl, view)) {
        .yes => return .yes, // a definite match settles it
        .unknown => result = .unknown,
        .no => {},
    };
    return result;
}

/// filter: allow means matched calls continue and everything else halts;
/// filter: deny is the mirror. A call we could not decide always halts, under
/// either, because the alternative is passing a call nobody judged.
fn verdictFor(w: Watch, m: Match) Verdict {
    if (m == .unknown) return .halt;
    const matched = m == .yes;
    return switch (w.filter) {
        .allow => if (matched) .cont else .halt,
        .deny => if (matched) .halt else .cont,
    };
}

/// Evaluates a watched syscall (`w`) against a resolved `CallView`.
fn decide(w: Watch, view: CallView) Verdict {
    return verdictFor(w, entryMatches(w, view));
}

test decide {
    // Unreadable/unknown arguments halt under both allow and deny filters.
    const check = Check{ .arg = 1, .kind = .path, .op = .under, .operand = .{ .text = "/var/log" } };
    const clause = Clause{ .checks = &.{check} };
    var w = Watch{ .nr = 0, .syscall = "openat", .filter = .allow, .reason = null, .clauses = &.{clause}, .shows = 1 };

    var known_in = CallView{ .args = @splat(0) };
    known_in.paths[1] = "/var/log/syslog";
    var known_out = CallView{ .args = @splat(0) };
    known_out.paths[1] = "/var/log/../../etc/shadow";
    const unreadable = CallView{ .args = @splat(0) };

    try std.testing.expectEqual(Verdict.cont, decide(w, known_in));
    try std.testing.expectEqual(Verdict.halt, decide(w, known_out));
    try std.testing.expectEqual(Verdict.halt, decide(w, unreadable));

    w.filter = .deny;
    try std.testing.expectEqual(Verdict.halt, decide(w, known_in));
    try std.testing.expectEqual(Verdict.cont, decide(w, known_out));
    try std.testing.expectEqual(Verdict.halt, decide(w, unreadable));
}

// ---------------------------------------------------------------------------
// Session feed
//
// Watched calls become JSON the moment they are decided, and every reader gets
// the same bytes: the SSE stream, and (later) the session log on disk. Events
// are serialised once, on the supervisor thread, so a slow reader cannot hold
// up a frozen syscall.

const max_event = 2048;
const feed_capacity = 512;

/// Spinlock used on bounded in-memory ring/table copies (`std.Thread.Mutex`
/// was removed in Zig 0.16 and `std.Io.Mutex` requires an `Io` handle).
const SpinLock = struct {
    held: std.atomic.Value(bool) = .init(false),

    fn lock(l: *SpinLock) void {
        while (l.held.swap(true, .acquire)) std.atomic.spinLoopHint();
    }

    fn unlock(l: *SpinLock) void {
        l.held.store(false, .release);
    }
};

const Feed = struct {
    mutex: SpinLock = .{},
    slots: [feed_capacity][max_event]u8 = undefined,
    lens: [feed_capacity]u16 = @splat(0),
    published: u64 = 0,

    fn publish(f: *Feed, json: []const u8) void {
        if (json.len == 0 or json.len > max_event) return;
        f.mutex.lock();
        defer f.mutex.unlock();
        const i: usize = @intCast(f.published % feed_capacity);
        @memcpy(f.slots[i][0..json.len], json);
        f.lens[i] = @intCast(json.len);
        f.published += 1;
    }

    fn count(f: *Feed) u64 {
        f.mutex.lock();
        defer f.mutex.unlock();
        return f.published;
    }

    /// Event `seq`, if it is still in the ring. A reader that falls more than
    /// feed_capacity behind loses the events it skipped; the session log is
    /// what backfills those, not this.
    fn get(f: *Feed, seq: u64, out: []u8) ?[]const u8 {
        f.mutex.lock();
        defer f.mutex.unlock();
        if (seq >= f.published) return null;
        if (f.published - seq > feed_capacity) return null;
        const i: usize = @intCast(seq % feed_capacity);
        const n = f.lens[i];
        @memcpy(out[0..n], f.slots[i][0..n]);
        return out[0..n];
    }
};

/// JSON string escaping. Paths come from the target and can hold anything a
/// filename can, quotes and control bytes included.
fn writeJsonString(w: *std.Io.Writer, text: []const u8) !void {
    try w.writeByte('"');
    for (text) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        '\t' => try w.writeAll("\\t"),
        0...8, 11, 12, 14...31 => try w.print("\\u{x:0>4}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// Wire event payload (`protocol`). `notif_id` is a small per-session counter
/// rather than the kernel's random 64-bit cookie (which exceeds JS's 2^53
/// safe-integer limit and gets rounded by `JSON.parse`).
const EventInput = struct {
    session: u64,
    notif_id: u64,
    pid: u32,
    nr: u32,
    syscall: []const u8,
    verdict: []const u8,
    path: ?[]const u8,
    /// A path argument was asked for and could not be read out of the target.
    /// Distinct from a call that has no path argument, where both are null.
    path_unread: bool = false,
    reason: ?[]const u8,
    ai_reason: ?[]const u8 = null,
    human_reason: ?[]const u8 = null,
};

fn writeJsonOptional(w: *std.Io.Writer, text: ?[]const u8) !void {
    if (text) |t| try writeJsonString(w, t) else try w.writeAll("null");
}

fn writeEvent(w: *std.Io.Writer, io: std.Io, e: EventInput) !void {
    try w.print("{{\"session\":{d},\"notif_id\":{d},\"time_ms\":{d},\"pid\":{d},\"nr\":{d},\"syscall\":", .{
        e.session, e.notif_id, nowMs(io), e.pid, e.nr,
    });
    try writeJsonString(w, e.syscall);
    try w.print(",\"verdict\":\"{s}\",\"path\":", .{e.verdict});
    try writeJsonOptional(w, e.path);
    try w.print(",\"path_unread\":{s},\"reason\":", .{if (e.path_unread) "true" else "false"});
    try writeJsonOptional(w, e.reason);
    try w.writeAll(",\"ai_reason\":");
    try writeJsonOptional(w, e.ai_reason);
    try w.writeAll(",\"human_reason\":");
    try writeJsonOptional(w, e.human_reason);
    try w.writeByte('}');
}

fn formatEvent(io: std.Io, buf: []u8, e: EventInput) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    writeEvent(&w, io, e) catch return buf[0..0];
    return w.buffered();
}

// ---------------------------------------------------------------------------
// Transport
//
// One SSE stream carrying every session, each frame tagged with its session id,
// demuxed into tabs by the UI. Readers poll the ring rather than waiting on a
// condition variable: a reader must never be able to stall the supervisor, and
// the supervisor holds a frozen syscall while it runs.

// A halted call is frozen in the kernel with no deadline, so what parks is the
// reply, not a thread: the supervisor records the call, goes back to its poll
// loop, and answers the kernel when the verdict arrives on an HTTP thread.
// Only a supervisor claims or frees a slot, so every critical section here is
// a bounded scan and nothing ever waits holding the lock.

const max_pending = 16;
const max_path_slot = 512;
const max_note = 256;

/// A syscall halted in the kernel while waiting for an operator verdict.
const Halt = struct {
    live: bool = false,
    decided: bool = false,
    allow: bool = false,
    session: u64 = 0,
    /// Per-session wire ID safe for JS numbers.
    notif_id: u64 = 0,
    /// Internal kernel cookie passed only to NOTIF_SEND / NOTIF_ID_VALID.
    kernel_id: u64 = 0,
    pid: u32 = 0,
    nr: u32 = 0,
    /// Into the compiled program's arena, which outlives every session on it.
    syscall: []const u8 = "",
    reason: ?[]const u8 = null,
    /// The path is read into per-call scratch that the next notification
    /// reuses, so a frozen call has to keep its own copy.
    path_buf: [max_path_slot]u8 = @splat(0),
    path_len: usize = 0,
    path_known: bool = false,
    path_unread: bool = false,
    note_buf: [max_note]u8 = @splat(0),
    note_len: usize = 0,

    fn path(h: *const Halt) ?[]const u8 {
        return if (h.path_known) h.path_buf[0..h.path_len] else null;
    }

    fn note(h: *const Halt) ?[]const u8 {
        return if (h.note_len == 0) null else h.note_buf[0..h.note_len];
    }

    /// The call as an event. ai_reason and human_reason are the caller's to
    /// fill: they follow the operator's action, not the frozen call.
    fn event(h: *const Halt, verdict: []const u8) EventInput {
        return .{
            .session = h.session,
            .notif_id = h.notif_id,
            .pid = h.pid,
            .nr = h.nr,
            .syscall = h.syscall,
            .verdict = verdict,
            .path = h.path(),
            .path_unread = h.path_unread,
            .reason = h.reason,
        };
    }
};

const max_sessions = 32;
const max_cwd = 256;
const max_argv_json = 512;
const max_describe = 512;
const max_history_bytes = 4096;

/// A governed run. The stream names a session on every event and nothing else,
/// so this is where what a session actually is lives: which policy governs it,
/// what was run, and how it ended.
const Session = struct {
    live: bool = false,
    id: u64 = 0,
    root_pid: u32 = 0,
    started_ms: i64 = 0,
    ended: bool = false,
    ended_ms: i64 = 0,
    exit_known: bool = false,
    exit_code: i32 = 0,
    policy_buf: [max_policy_name]u8 = @splat(0),
    policy_len: usize = 0,
    describe_buf: [max_describe]u8 = @splat(0),
    describe_len: usize = 0,
    cwd_buf: [max_cwd]u8 = @splat(0),
    cwd_len: usize = 0,
    /// argv as a JSON array, rendered once at attach so the endpoint can hand
    /// it straight back without re-escaping.
    argv_buf: [max_argv_json]u8 = @splat(0),
    argv_len: usize = 0,
    /// Rolling newline-delimited summary of watched calls for /analyze context.
    history_buf: [max_history_bytes]u8 = @splat(0),
    history_len: usize = 0,

    fn policy(x: *const Session) []const u8 {
        return x.policy_buf[0..x.policy_len];
    }

    fn describe(x: *const Session) []const u8 {
        return x.describe_buf[0..x.describe_len];
    }

    fn history(x: *const Session) []const u8 {
        return x.history_buf[0..x.history_len];
    }

    /// Appends one newline-terminated call summary, dropping the oldest whole
    /// lines when full so the most recent session context stays intact.
    fn appendHistory(x: *Session, line: []const u8) void {
        const capped = @min(line.len, max_history_bytes - 1);
        const need = capped + 1;
        while (x.history_len + need > max_history_bytes) {
            if (std.mem.indexOfScalar(u8, x.history_buf[0..x.history_len], '\n')) |nl| {
                const drop = nl + 1;
                const keep = x.history_len - drop;
                std.mem.copyForwards(u8, x.history_buf[0..keep], x.history_buf[drop..x.history_len]);
                x.history_len = keep;
            } else {
                x.history_len = 0;
            }
        }
        @memcpy(x.history_buf[x.history_len..][0..capped], line[0..capped]);
        x.history_buf[x.history_len + capped] = '\n';
        x.history_len += need;
    }
};

test Session {
    // Drops oldest complete lines once the rolling history buffer fills.
    var s = Session{};
    var i: usize = 0;
    while (i < 160) : (i += 1) {
        var line: [64]u8 = undefined;
        const text = std.fmt.bufPrint(&line, "[{d}] cont openat /usr/lib/item_{d}.so", .{ i, i }) catch unreachable;
        s.appendHistory(text);
    }
    try std.testing.expect(s.history_len <= max_history_bytes);
    try std.testing.expect(std.mem.indexOf(u8, s.history(), "[159] cont openat") != null);
    try std.testing.expect(std.mem.indexOf(u8, s.history(), "[0] cont openat") == null);
}

const Daemon = struct {
    io: std.Io,
    /// Separate scheduler for outbound AI HTTP/TLS calls so long-lived `htz`
    /// SSE/keep-alive connections never starve `HostName.connect`'s async pool.
    ai_io: ?std.Io = null,
    gpa: std.mem.Allocator,
    store: Store,
    ai_endpoint: ?[]const u8 = null,
    ai_model: ?[]const u8 = null,
    ai_key: ?[]const u8 = null,
    feed: Feed = .{},
    sessions: std.atomic.Value(u64) = .init(0),
    halts_lock: SpinLock = .{},
    halts: [max_pending]Halt = @splat(.{}),
    session_lock: SpinLock = .{},
    session_table: [max_sessions]Session = @splat(.{}),

    fn nextSession(d: *Daemon) u64 {
        return d.sessions.fetchAdd(1, .monotonic) + 1;
    }

    /// Record a run. The oldest ended session is evicted when the table is
    /// full: a live one is never dropped, since something still refers to it.
    fn openSession(
        d: *Daemon,
        id: u64,
        root_pid: u32,
        policy: []const u8,
        describe: []const u8,
        cwd: []const u8,
        argv_json: []const u8,
    ) void {
        d.session_lock.lock();
        defer d.session_lock.unlock();

        var slot: ?*Session = null;
        for (&d.session_table) |*x| {
            if (!x.live) {
                slot = x;
                break;
            }
        }
        if (slot == null) for (&d.session_table) |*x| {
            if (x.ended) {
                slot = x;
                break;
            }
        };
        const x = slot orelse return;

        x.* = .{ .live = true, .id = id, .root_pid = root_pid, .started_ms = nowMs(d.io) };
        x.policy_len = @min(policy.len, max_policy_name);
        @memcpy(x.policy_buf[0..x.policy_len], policy[0..x.policy_len]);
        x.describe_len = @min(describe.len, max_describe);
        @memcpy(x.describe_buf[0..x.describe_len], describe[0..x.describe_len]);
        x.cwd_len = @min(cwd.len, max_cwd);
        @memcpy(x.cwd_buf[0..x.cwd_len], cwd[0..x.cwd_len]);
        x.argv_len = @min(argv_json.len, max_argv_json);
        @memcpy(x.argv_buf[0..x.argv_len], argv_json[0..x.argv_len]);
    }

    /// Publishes an event on the live SSE feed and appends a compact line to
    /// the owning session's rolling history.
    fn emitEvent(d: *Daemon, e: EventInput) void {
        var ebuf: [max_event]u8 = undefined;
        d.feed.publish(formatEvent(d.io, &ebuf, e));

        var lbuf: [320]u8 = undefined;
        var lw = std.Io.Writer.fixed(&lbuf);
        lw.print("[{d}] {s} {s}", .{ e.notif_id, e.verdict, e.syscall }) catch return;
        if (e.path) |p| {
            lw.print(" {s}", .{p}) catch {};
        } else if (e.path_unread) {
            lw.writeAll(" <unreadable>") catch {};
        }
        if (e.human_reason) |r| lw.print(" (operator: {s})", .{r}) catch {};
        const line = lw.buffered();

        d.session_lock.lock();
        defer d.session_lock.unlock();
        for (&d.session_table) |*x| {
            if (!x.live or x.id != e.session) continue;
            x.appendHistory(line);
            return;
        }
    }

    fn closeSession(d: *Daemon, id: u64, exit_code: ?i32) void {
        d.session_lock.lock();
        defer d.session_lock.unlock();
        for (&d.session_table) |*x| {
            if (!x.live or x.id != id) continue;
            x.ended = true;
            x.ended_ms = nowMs(d.io);
            if (exit_code) |code| {
                x.exit_known = true;
                x.exit_code = code;
            }
            return;
        }
    }

    fn sessionSnapshot(d: *Daemon, id: u64) ?Session {
        d.session_lock.lock();
        defer d.session_lock.unlock();
        for (&d.session_table) |*x| {
            if (x.live and x.id == id) return x.*;
        }
        return null;
    }

    /// The session still running under this policy, if any. A policy in use
    /// cannot be deleted: the run would keep going with nothing to name it.
    fn policyInUse(d: *Daemon, name: []const u8) ?u64 {
        d.session_lock.lock();
        defer d.session_lock.unlock();
        for (&d.session_table) |*x| {
            if (x.live and !x.ended and std.mem.eql(u8, x.policy(), name)) return x.id;
        }
        return null;
    }

    /// Track a call about to freeze. False when all 16 slots are taken, which
    /// protocol answers with a denial rather than a queue: with nowhere to
    /// record the call there is no way to ask a human about it.
    fn claim(d: *Daemon, session: u64, call_id: u64, req: SECCOMP.notif, w: Watch, view: CallView) bool {
        d.halts_lock.lock();
        defer d.halts_lock.unlock();
        for (&d.halts) |*h| {
            if (h.live) continue;
            h.* = .{
                .live = true,
                .session = session,
                .notif_id = call_id,
                .kernel_id = req.id,
                .pid = req.pid,
                .nr = @intCast(req.data.nr),
                .syscall = w.syscall,
                .reason = w.reason,
                .path_unread = view.unread(),
            };
            if (view.path()) |resolved| {
                const n = @min(resolved.len, max_path_slot);
                @memcpy(h.path_buf[0..n], resolved[0..n]);
                h.path_len = n;
                h.path_known = true;
            }
            return true;
        }
        return false;
    }

    /// Record a verdict. False when nothing is waiting under that id: someone
    /// else resolved it, or it was never halted. protocol calls that a stale
    /// click rather than an error.
    fn decideHalt(d: *Daemon, session: u64, notif_id: u64, allow: bool, text: ?[]const u8) bool {
        d.halts_lock.lock();
        defer d.halts_lock.unlock();
        for (&d.halts) |*h| {
            if (!h.live or h.decided) continue;
            if (h.session != session or h.notif_id != notif_id) continue;
            h.allow = allow;
            if (text) |t| {
                const n = @min(t.len, max_note);
                @memcpy(h.note_buf[0..n], t[0..n]);
                h.note_len = n;
            }
            h.decided = true;
            return true;
        }
        return false;
    }

    /// A copy of a call still frozen under this id, for a reader that must not
    /// resolve it. notif_id is unique within a session, not across them.
    fn snapshot(d: *Daemon, session: u64, notif_id: u64) ?Halt {
        d.halts_lock.lock();
        defer d.halts_lock.unlock();
        for (&d.halts) |*h| {
            if (!h.live or h.decided) continue;
            if (h.session == session and h.notif_id == notif_id) return h.*;
        }
        return null;
    }

    fn pendingCount(d: *Daemon) usize {
        d.halts_lock.lock();
        defer d.halts_lock.unlock();
        var n: usize = 0;
        for (&d.halts) |*h| {
            if (h.live and !h.decided) n += 1;
        }
        return n;
    }

    /// The target tree is gone, so its frozen calls went with it.
    fn releaseSession(d: *Daemon, session: u64) void {
        d.halts_lock.lock();
        defer d.halts_lock.unlock();
        for (&d.halts) |*h| {
            if (h.live and h.session == session) h.* = .{};
        }
    }
};

test Daemon {
    // Keeps kernel notification IDs internal while exposing JS-safe per-session notif_ids.
    const kernel_id: u64 = 939990451395828796; // > 2^53, loses precision in JSON doubles
    try std.testing.expect(@as(u64, @intFromFloat(@as(f64, @floatFromInt(kernel_id)))) != kernel_id);

    var d = Daemon{ .io = undefined, .gpa = std.testing.allocator, .store = undefined };
    var req = std.mem.zeroes(SECCOMP.notif);
    req.id = kernel_id;
    const watch = Watch{ .nr = 0, .syscall = "openat", .filter = .allow, .reason = null, .clauses = &.{}, .shows = null };
    const call_id: u64 = 3;

    try std.testing.expect(d.claim(1, call_id, req, watch, .{ .args = @splat(0) }));
    try std.testing.expect(!d.decideHalt(1, kernel_id, true, null));
    try std.testing.expect(d.decideHalt(1, call_id, true, null));
    try std.testing.expectEqual(kernel_id, d.halts[0].kernel_id);
}

// ---------------------------------------------------------------------------
// Policy store
//
// The daemon is the source of truth: it validates, compiles, and persists, and
// the UI renders whatever comes back. What goes to disk is the authored JSON.
// The compiled filter never does, because syscall numbers belong to the kernel
// that is running and not to the one that stored the file, so every policy is
// recompiled on load.

const max_policies = 64;
const max_policy_bytes = 64 * 1024;

const Stored = struct {
    live: bool = false,
    /// Reserved but not yet written. A name is claimed before the file is
    /// written so a second save of it conflicts, and the entry only becomes
    /// readable once what is on disk matches what the API would report.
    ready: bool = false,
    name_buf: [max_policy_name]u8 = @splat(0),
    name_len: usize = 0,
    /// Exactly what was authored, and exactly what is on disk.
    text: []const u8 = &.{},
    /// Null when the policy is stored but does not compile against this
    /// kernel, which is a policy that loads and cannot run.
    prog: ?Program = null,
    /// Heap-allocated (`Faults` is ~8KB and only present for invalid policies).
    faults: ?*Faults = null,

    fn name(p: *const Stored) []const u8 {
        return p.name_buf[0..p.name_len];
    }

    fn setName(p: *Stored, text: []const u8) void {
        const n = @min(text.len, max_policy_name);
        @memcpy(p.name_buf[0..n], text[0..n]);
        p.name_len = n;
    }
};

const Store = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    lock: SpinLock = .{},
    items: [max_policies]Stored = @splat(.{}),
    /// ~/.warden/policies, or empty when there is no HOME to put it under, in
    /// which case policies live for as long as the daemon does.
    dir_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    dir_len: usize = 0,

    fn dir(s: *const Store) ?[]const u8 {
        return if (s.dir_len == 0) null else s.dir_buf[0..s.dir_len];
    }

    /// Caller holds the lock.
    fn lookup(s: *Store, name: []const u8) ?*Stored {
        for (&s.items) |*p| {
            if (p.live and std.mem.eql(u8, p.name(), name)) return p;
        }
        return null;
    }

    /// Claim a name. Null when it is taken or the store is full; the caller
    /// fills the entry in and marks it ready once the file is written.
    fn reserve(s: *Store, name: []const u8) ?*Stored {
        s.lock.lock();
        defer s.lock.unlock();
        if (s.lookup(name) != null) return null;
        for (&s.items) |*p| {
            if (p.live) continue;
            p.* = .{ .live = true };
            p.setName(name);
            return p;
        }
        return null;
    }

    fn release(s: *Store, p: *Stored) void {
        s.lock.lock();
        defer s.lock.unlock();
        if (p.prog) |prog| prog.deinit();
        if (p.faults) |f| s.gpa.destroy(f);
        if (p.text.len != 0) s.gpa.free(p.text);
        p.* = .{};
    }

    fn writeText(s: *Store, name: []const u8, text: []const u8) bool {
        const d = s.dir() orelse return true; // memory-only store, nothing to write
        var dh = std.Io.Dir.cwd().openDir(s.io, d, .{}) catch return false;
        defer dh.close(s.io);
        var buf: [max_policy_name + 8]u8 = undefined;
        const file = std.fmt.bufPrint(&buf, "{s}.json", .{name}) catch return false;
        dh.writeFile(s.io, .{ .sub_path = file, .data = text }) catch return false;
        return true;
    }

    fn removeText(s: *Store, name: []const u8) void {
        const d = s.dir() orelse return;
        var dh = std.Io.Dir.cwd().openDir(s.io, d, .{}) catch return;
        defer dh.close(s.io);
        var buf: [max_policy_name + 8]u8 = undefined;
        const file = std.fmt.bufPrint(&buf, "{s}.json", .{name}) catch return;
        dh.deleteFile(s.io, file) catch {};
    }

    /// Recompile everything on disk. A policy that no longer compiles here
    /// loads anyway, marked, because refusing to start over one stored file
    /// would take the whole daemon down with it.
    fn loadAll(s: *Store) void {
        const d = s.dir() orelse return;
        var dh = std.Io.Dir.cwd().openDir(s.io, d, .{ .iterate = true }) catch return;
        defer dh.close(s.io);

        var it = dh.iterate();
        while (it.next(s.io) catch null) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.endsWith(u8, entry.name, ".json")) continue;
            const name = entry.name[0 .. entry.name.len - ".json".len];

            var probe: Faults = .{};
            validateName(name, &probe);
            if (probe.len != 0) {
                std.debug.print("[store] skipping \"{s}\": {s}\n", .{ name, probe.message(0) });
                continue;
            }

            const text = dh.readFileAlloc(s.io, entry.name, s.gpa, .limited(max_policy_bytes)) catch {
                std.debug.print("[store] could not read \"{s}\"\n", .{name});
                continue;
            };

            const slot = s.reserve(name) orelse {
                s.gpa.free(text);
                continue;
            };
            slot.text = text;
            var outcome: Outcome = .{};
            if (compileText(s.gpa, text, name, &outcome)) |prog| {
                slot.prog = prog;
            } else |_| {
                slot.faults = outcome.faults;
                std.debug.print(
                    "[store] \"{s}\" does not compile on this kernel; stored, unusable\n",
                    .{name},
                );
            }
            slot.ready = true;
        }
    }
};

/// What compiling one authored policy produced, whether or not it worked: the
/// name it is addressed by, whether it asked to be stored, and on failure the
/// faults the API answers with. The name is filled as soon as it is known, so
/// a refusal can still say which policy it was about.
const Outcome = struct {
    faults: ?*Faults = null,
    name_buf: [max_policy_name]u8 = @splat(0),
    name_len: usize = 0,
    dry_run: bool = false,

    fn name(o: *const Outcome) []const u8 {
        return o.name_buf[0..o.name_len];
    }

    fn setName(o: *Outcome, text: []const u8) void {
        o.name_len = @min(text.len, max_policy_name);
        @memcpy(o.name_buf[0..o.name_len], text[0..o.name_len]);
    }
};

/// Parse and compile one authored policy. On failure `out.faults` holds every
/// problem found, which is what the API answers with.
fn compileText(
    gpa: std.mem.Allocator,
    text: []const u8,
    name: ?[]const u8,
    out: *Outcome,
) !Program {
    // No errdefer: every failure path below hands this to `out`, which is what
    // the caller renders and then frees. Freeing it here as well is a dangling
    // pointer at exactly the moment there is something to report.
    const faults = try gpa.create(Faults);
    faults.* = .{};

    if (name) |n| out.setName(n);

    var site: ParseSite = .{};
    var parsed = parsePolicy(gpa, text, &site) catch |e| {
        // A document that does not parse has no field to blame, so the path is
        // empty and the UI reports it against the policy as a whole.
        faults.add(.{ .field = "" }, "{s} at line {d}, column {d}", .{
            @errorName(e), site.line, site.column,
        });
        out.faults = faults;
        return error.InvalidPolicy;
    };
    defer parsed.deinit();
    out.dry_run = parsed.value.dry_run;
    if (name == null) {
        if (parsed.value.name) |given| out.setName(given);
    }

    // PUT carries the name in the path, so the body may leave it out; a body
    // that names something else is refused rather than quietly renamed.
    var policy = parsed.value;
    if (name) |want| {
        if (policy.name) |given| {
            if (!std.mem.eql(u8, given, want)) {
                faults.add(.{ .field = "name" }, "body says \"{s}\" but the address is \"{s}\"", .{ given, want });
                out.faults = faults;
                return error.InvalidPolicy;
            }
        }
        policy.name = want;
    } else if (policy.name == null) {
        faults.add(.{ .field = "name" }, "required", .{});
        out.faults = faults;
        return error.InvalidPolicy;
    }

    const prog = compile(gpa, policy, faults) catch |e| {
        if (faults.len == 0) faults.add(.{ .field = "" }, "{s}", .{@errorName(e)});
        out.faults = faults;
        return e;
    };
    gpa.destroy(faults);
    return prog;
}

test compileText {
    // Hands caller-owned Faults back on validation errors and name mismatches.
    const gpa = std.testing.allocator;
    var out: Outcome = .{};
    try std.testing.expectError(
        error.InvalidPolicy,
        compileText(gpa, "{\"name\":\"a\",\"describe\":\"d\",\"watchlist\":[{\"syscall\":\"openat\"}]}", "b", &out),
    );
    const f = out.faults.?;
    defer gpa.destroy(f);
    try std.testing.expectEqualStrings("b", out.name());
    try std.testing.expectEqualStrings("name", f.path(0));
}

fn nowMs(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toMilliseconds();
}

fn sleepMs(io: std.Io, ms: i64) void {
    std.Io.sleep(io, .fromMilliseconds(ms), .awake) catch {};
}

fn queryValue(target: []const u8, key: []const u8) ?[]const u8 {
    const q = std.mem.indexOfScalar(u8, target, '?') orelse return null;
    var it = std.mem.tokenizeScalar(u8, target[q + 1 ..], '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
    }
    return null;
}

fn pathOf(target: []const u8) []const u8 {
    const q = std.mem.indexOfScalar(u8, target, '?') orelse return target;
    return target[0..q];
}

fn streamEvents(d: *Daemon, req: *htz.Request, res: *htz.Response) !void {
    // ?after=N resumes from a position in the ring. Without it the client is
    // new, and what it needs is not history but the calls still frozen: those
    // are replayed below and the stream then starts at the live edge.
    const resuming = queryValue(req.path, "after");
    var seq: u64 = if (resuming) |v|
        (std.fmt.parseInt(u64, v, 10) catch 0)
    else
        d.feed.count();

    try res.status(.ok);
    try res.header("Content-Type", "text/event-stream");
    try res.header("Cache-Control", "no-cache");
    // The UI is served separately during development.
    try res.header("Access-Control-Allow-Origin", "*");
    try res.beginChunked();

    var payload: [max_event]u8 = undefined;
    var frame: [max_event + 64]u8 = undefined;

    // Replay every halt still waiting on a human, as a fresh halt event. This
    // is idempotent: notif_id dedups, so a client reconciles its pending set
    // against it. Resolved calls are deliberately absent, because a decision
    // already made is history and belongs in the session log, not here.
    if (resuming == null) {
        var i: usize = 0;
        while (i < max_pending) : (i += 1) {
            const snap: ?Halt = blk: {
                d.halts_lock.lock();
                defer d.halts_lock.unlock();
                const h = &d.halts[i];
                break :blk if (h.live and !h.decided) h.* else null;
            };
            const h = snap orelse continue;
            const json = formatEvent(d.io, &payload, h.event("halt"));
            const text = std.fmt.bufPrint(&frame, "data: {s}\n\n", .{json}) catch continue;
            try res.writeChunk(text);
        }
        try res.writer.flush();
    }

    var idle: usize = 0;
    while (true) {
        const total = d.feed.count();
        var sent = false;
        while (seq < total) : (seq += 1) {
            const json = d.feed.get(seq, &payload) orelse continue;
            const text = std.fmt.bufPrint(&frame, "id: {d}\ndata: {s}\n\n", .{ seq, json }) catch continue;
            try res.writeChunk(text);
            sent = true;
        }
        if (sent) {
            try res.writer.flush();
            idle = 0;
            continue;
        }
        idle += 1;
        if (idle >= 100) { // roughly every five seconds
            try res.writeChunk(": ping\n\n"); // also how a dead client is noticed
            try res.writer.flush();
            idle = 0;
        }
        sleepMs(d.io, 50);
    }
}

/// protocol caps request bodies at 1KB. Nothing the UI posts is close, and a
/// body this small can be read into a stack buffer with no allocation.
const max_body = 1024;

fn readBody(req: *htz.Request, buf: []u8) ?[]const u8 {
    const raw = req.header("content-length") orelse return null;
    const n = std.fmt.parseInt(usize, std.mem.trim(u8, raw, " \t"), 10) catch return null;
    if (n > buf.len) return null;
    req.body.readSliceAll(buf[0..n]) catch return null;
    return buf[0..n];
}

/// The UI is served from vite in development and reaches the daemon
/// cross-origin. Served from here it is same-origin and these are inert, which
/// is why sending them always costs nothing.
fn cors(res: *htz.Response) !void {
    try res.header("Access-Control-Allow-Origin", "*");
    try res.header("Access-Control-Allow-Headers", "content-type");
    try res.header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
}

fn replyJson(res: *htz.Response, code: htz.Status, body: []const u8) !void {
    try res.status(code);
    try res.contentType(.JSON);
    try cors(res);
    try res.body(body);
}

fn writeSession(w: *std.Io.Writer, x: *const Session) !void {
    try w.print("{{\"session\":{d},\"root_pid\":{d},\"started_ms\":{d},\"policy\":", .{
        x.id, x.root_pid, x.started_ms,
    });
    try writeJsonString(w, x.policy());
    try w.writeAll(",\"cwd\":");
    try writeJsonString(w, x.cwd_buf[0..x.cwd_len]);
    // Rendered as an array at attach, so it goes back out as written.
    try w.writeAll(",\"argv\":");
    try w.writeAll(if (x.argv_len == 0) "[]" else x.argv_buf[0..x.argv_len]);
    try w.writeAll(",\"ended_ms\":");
    if (x.ended) try w.print("{d}", .{x.ended_ms}) else try w.writeAll("null");
    try w.writeAll(",\"exit\":");
    if (x.exit_known) try w.print("{d}", .{x.exit_code}) else try w.writeAll("null");
    try w.writeByte('}');
}

/// Both bodies name a frozen call and nothing else.
const CallRef = struct { session: u64, notif_id: u64 };

const DecisionBody = struct {
    session: u64,
    notif_id: u64,
    action: enum { allow, deny },
    reason: ?[]const u8 = null,
};

fn writeFault(w: *std.Io.Writer, f: *const Faults, i: usize) !void {
    try w.writeAll("{\"path\":");
    try writeJsonString(w, f.path(i));
    try w.writeAll(",\"message\":");
    try writeJsonString(w, f.message(i));
    try w.writeByte('}');
}

fn writeErrors(w: *std.Io.Writer, name: []const u8, f: *const Faults) !void {
    try w.writeAll("{\"name\":");
    try writeJsonString(w, name);
    try w.writeAll(",\"status\":\"error\",\"errors\":[");
    for (0..f.len) |i| {
        if (i != 0) try w.writeByte(',');
        try writeFault(w, f, i);
    }
    try w.writeAll("]}");
}

/// One row of the list: what a policy watches, or why it will not run.
fn writeSummary(w: *std.Io.Writer, p: *const Stored) !void {
    if (p.prog) |prog| {
        try w.writeAll("{\"name\":");
        try writeJsonString(w, p.name());
        try w.writeAll(",\"status\":\"ok\",\"watched_syscalls\":[");
        for (prog.watches, 0..) |watch, i| {
            if (i != 0) try w.writeByte(',');
            try writeJsonString(w, watch.syscall);
        }
        try w.writeAll("]}");
    } else if (p.faults) |f| {
        try writeErrors(w, p.name(), f);
    } else {
        try w.writeAll("{\"name\":");
        try writeJsonString(w, p.name());
        try w.writeAll(",\"status\":\"error\",\"errors\":[]}");
    }
}

/// The success body, built before anything is stored: it only describes the
/// compile, and after the commit the program belongs to the store.
fn writeCompiled(w: *std.Io.Writer, gpa: std.mem.Allocator, name: []const u8, prog: Program) !void {
    try w.writeAll("{\"name\":");
    try writeJsonString(w, name);
    try w.writeAll(",\"status\":\"ok\",\"watched_syscalls\":[");
    for (prog.watches, 0..) |watch, i| {
        if (i != 0) try w.writeByte(',');
        try writeJsonString(w, watch.syscall);
    }
    try w.writeAll("],\"filter_instructions\":");
    // Assembling here is also the last check that the watchlist fits a filter
    // at all, which compile() has no reason to know about.
    if (assemble(gpa, prog)) |filter| {
        defer gpa.free(filter);
        try w.print("{d}", .{filter.len});
    } else |_| {
        try w.writeAll("null");
    }
    try w.writeByte('}');
}

fn readBodyAlloc(gpa: std.mem.Allocator, req: *htz.Request, limit: usize) ?[]u8 {
    const raw = req.header("content-length") orelse return null;
    const n = std.fmt.parseInt(usize, std.mem.trim(u8, raw, " \t"), 10) catch return null;
    if (n == 0 or n > limit) return null;
    const buf = gpa.alloc(u8, n) catch return null;
    req.body.readSliceAll(buf) catch {
        gpa.free(buf);
        return null;
    };
    return buf;
}

/// POST /api/policies, and PUT /api/policies/<name>. Compile, write the file,
/// commit in memory, then answer: on-disk is never behind what the API reports.
fn savePolicy(d: *Daemon, req: *htz.Request, res: *htz.Response, addressed: ?[]const u8, out: []u8) !void {
    const body = readBodyAlloc(d.gpa, req, max_policy_bytes) orelse return res.fail(.bad_request);
    var keep_body = false;
    defer if (!keep_body) d.gpa.free(body);

    var outcome: Outcome = .{};
    const prog = compileText(d.gpa, body, addressed, &outcome) catch {
        defer if (outcome.faults) |f| d.gpa.destroy(f);
        var w = std.Io.Writer.fixed(out);
        writeErrors(&w, outcome.name(), outcome.faults orelse return res.fail(.internal_error)) catch
            return res.fail(.internal_error);
        return replyJson(res, .bad_request, w.buffered());
    };
    var keep_prog = false;
    defer if (!keep_prog) prog.deinit();

    var w = std.Io.Writer.fixed(out);
    writeCompiled(&w, d.gpa, outcome.name(), prog) catch return res.fail(.internal_error);
    const ok_body = w.buffered();

    // dry_run stores nothing, on either verb. A conflict is about storing, so
    // an existing name is not one here; an editor asking "does this compile"
    // must be able to ask about the policy it already has.
    if (outcome.dry_run) {
        if (addressed) |n| {
            d.store.lock.lock();
            const known = d.store.lookup(n) != null;
            d.store.lock.unlock();
            if (!known) return res.fail(.not_found);
        }
        return replyJson(res, .ok, ok_body);
    }

    if (addressed) |n| {
        {
            d.store.lock.lock();
            defer d.store.lock.unlock();
            if (d.store.lookup(n) == null) return res.fail(.not_found);
        }
        if (!d.store.writeText(n, body)) return res.fail(.internal_error);

        var old_text: []const u8 = &.{};
        var old_prog: ?Program = null;
        var old_faults: ?*Faults = null;
        {
            d.store.lock.lock();
            defer d.store.lock.unlock();
            const p = d.store.lookup(n) orelse return res.fail(.not_found);
            old_text = p.text;
            old_prog = p.prog;
            old_faults = p.faults;
            p.text = body;
            p.prog = prog;
            p.faults = null;
            p.ready = true;
        }
        keep_body = true;
        keep_prog = true;
        if (old_text.len != 0) d.gpa.free(old_text);
        if (old_prog) |op| op.deinit();
        if (old_faults) |f| d.gpa.destroy(f);
        return replyJson(res, .ok, ok_body);
    }

    // An existing name is a conflict, not an overwrite: editing is PUT.
    const slot = d.store.reserve(outcome.name()) orelse {
        var cw = std.Io.Writer.fixed(out);
        cw.writeAll("{\"status\":\"error\",\"errors\":[{\"path\":\"name\",\"message\":\"policy \'") catch
            return res.fail(.internal_error);
        cw.writeAll(outcome.name()) catch return res.fail(.internal_error);
        cw.writeAll("\' already exists\"}]}") catch return res.fail(.internal_error);
        return replyJson(res, .conflict, cw.buffered());
    };
    if (!d.store.writeText(outcome.name(), body)) {
        d.store.release(slot);
        return res.fail(.internal_error);
    }
    {
        d.store.lock.lock();
        defer d.store.lock.unlock();
        slot.text = body;
        slot.prog = prog;
        slot.ready = true;
    }
    keep_body = true;
    keep_prog = true;
    return replyJson(res, .ok, ok_body);
}

const policy_api = "/api/policies";

fn policyApi(d: *Daemon, req: *htz.Request, res: *htz.Response, path: []const u8) !void {
    const rest = path[policy_api.len..];
    const named = rest.len > 1 and rest[0] == '/';
    var out: [32 * 1024]u8 = undefined;

    if (!named) {
        if (req.method == .POST) return savePolicy(d, req, res, null, &out);
        if (req.method != .GET) return res.fail(.method_not_allowed);

        var w = std.Io.Writer.fixed(&out);
        w.writeByte('[') catch return res.fail(.internal_error);
        {
            d.store.lock.lock();
            defer d.store.lock.unlock();
            var n: usize = 0;
            for (&d.store.items) |*p| {
                if (!p.live or !p.ready) continue;
                if (n != 0) w.writeByte(',') catch break;
                writeSummary(&w, p) catch break;
                n += 1;
            }
        }
        w.writeByte(']') catch return res.fail(.internal_error);
        return replyJson(res, .ok, w.buffered());
    }

    // A name that could never have been stored cannot address anything, and
    // this is also what keeps a path segment from reaching the filesystem.
    const name = rest[1..];
    var probe: Faults = .{};
    validateName(name, &probe);
    if (probe.len != 0) return res.fail(.not_found);

    switch (req.method) {
        // The authored JSON, verbatim, for repopulating the editor.
        .GET => {
            const copy: ?[]u8 = blk: {
                d.store.lock.lock();
                defer d.store.lock.unlock();
                const p = d.store.lookup(name) orelse break :blk null;
                if (!p.ready) break :blk null;
                break :blk d.gpa.dupe(u8, p.text) catch break :blk null;
            };
            const text = copy orelse return res.fail(.not_found);
            defer d.gpa.free(text);
            return replyJson(res, .ok, text);
        },
        .PUT => return savePolicy(d, req, res, name, &out),
        .DELETE => {
            // A run in flight is named by its policy, and its filter is what
            // this file compiled to. Removing it under the run would leave the
            // session referring to something that is not there.
            if (d.policyInUse(name)) |session| {
                var w = std.Io.Writer.fixed(&out);
                w.print(
                    "{{\"status\":\"error\",\"errors\":[{{\"path\":\"name\",\"message\":\"session {d} is running under this policy\"}}]}}",
                    .{session},
                ) catch return res.fail(.internal_error);
                return replyJson(res, .conflict, w.buffered());
            }
            var old_text: []const u8 = &.{};
            var old_prog: ?Program = null;
            var old_faults: ?*Faults = null;
            {
                d.store.lock.lock();
                defer d.store.lock.unlock();
                const p = d.store.lookup(name) orelse return res.fail(.not_found);
                old_text = p.text;
                old_prog = p.prog;
                old_faults = p.faults;
                p.* = .{};
            }
            if (old_text.len != 0) d.gpa.free(old_text);
            if (old_prog) |op| op.deinit();
            if (old_faults) |f| d.gpa.destroy(f);
            d.store.removeText(name);
            return replyJson(res, .ok, "{\"deleted\":true}");
        },
        else => return res.fail(.method_not_allowed),
    }
}

// ---------------------------------------------------------------------------
// AI advisory client (/analyze)
//
// Sends frozen call context to any OpenAI-compatible chat-completions endpoint
// over pure-Zig HTTP/TLS (`std.http.Client`) when the operator clicks Analyze.
// Fails open to the human: any error emits an `advice` event so the halted call
// stays frozen until resolved via /decision.

const ai_system_prompt =
    "You are Warden, a Linux syscall security advisor. A process is frozen on " ++
    "a seccomp user-notify halt waiting for a human Allow/Deny verdict. Inspect " ++
    "the policy description, rule reason, command, halted call, and prior call " ++
    "history. Reply in 2-4 concise plain-text sentences explaining what the call " ++
    "does, whether it fits the policy, any risk, and a clear Allow or Deny " ++
    "recommendation.";

fn envNonEmpty(environ: std.process.Environ, name: [:0]const u8) ?[]const u8 {
    const val = std.mem.trim(u8, environ.getPosix(name) orelse return null, " \r\n\t");
    return if (val.len == 0) null else val;
}

fn truncateUtf8(s: []const u8, max_bytes: usize) []const u8 {
    if (s.len <= max_bytes) return s;
    var end = max_bytes;
    var step: usize = 0;
    while (end > 0 and step < 3 and (s[end] & 0xC0) == 0x80) : (step += 1) end -= 1;
    if ((s[end] & 0xC0) == 0x80) return s[0..max_bytes];
    return s[0..end];
}

fn copyTruncated(out: []u8, text: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, text, " \r\n\t");
    if (trimmed.len <= out.len) {
        @memcpy(out[0..trimmed.len], trimmed);
        return out[0..trimmed.len];
    }
    if (out.len < 4) {
        const n = @min(trimmed.len, out.len);
        @memcpy(out[0..n], trimmed[0..n]);
        return out[0..n];
    }
    const head = truncateUtf8(trimmed, out.len - 3);
    @memcpy(out[0..head.len], head);
    @memcpy(out[head.len..][0..3], "...");
    return out[0 .. head.len + 3];
}

fn publishAdvice(d: *Daemon, halt: *const Halt, raw: []const u8) void {
    const trimmed = std.mem.trim(u8, raw, " \r\n\t");
    const src = if (trimmed.len == 0) "empty AI response" else trimmed;

    var abuf: [1204]u8 = undefined;
    var limit: usize = @min(src.len, 1200);
    while (true) {
        const snippet: []const u8 = if (limit >= src.len)
            src
        else blk: {
            const head = truncateUtf8(src, limit);
            @memcpy(abuf[0..head.len], head);
            @memcpy(abuf[head.len..][0..3], "...");
            break :blk abuf[0 .. head.len + 3];
        };
        var e = halt.event("advice");
        e.ai_reason = snippet;
        var ebuf: [max_event]u8 = undefined;
        if (formatEvent(d.io, &ebuf, e).len != 0) {
            d.emitEvent(e);
            return;
        }
        if (limit <= 64) {
            e.ai_reason = "AI advice too large for event buffer";
            d.emitEvent(e);
            return;
        }
        limit -= 64;
    }
}

test publishAdvice {
    // Emits an advice event within max_event even when raw text exceeds the buffer.
    var d = Daemon{ .io = std.testing.io, .gpa = std.testing.allocator, .store = undefined };
    var big: [1500]u8 = undefined;
    @memset(&big, 'x');
    const h = Halt{
        .live = true,
        .session = 1,
        .notif_id = 5,
        .pid = 77,
        .nr = 203,
        .syscall = "connect",
        .reason = "outbound",
    };
    publishAdvice(&d, &h, &big);
    try std.testing.expectEqual(@as(u64, 1), d.feed.count());
    var out: [max_event]u8 = undefined;
    const ev = d.feed.get(0, &out).?;
    try std.testing.expect(std.mem.indexOf(u8, ev, "\"verdict\":\"advice\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "...") != null);
}

fn formatAnalyzePrompt(w: *std.Io.Writer, halt: *const Halt, sess: ?*const Session) !void {
    if (sess) |s| {
        try w.print("policy: {s}\n", .{s.policy()});
        if (s.describe().len != 0) try w.print("policy_describe: {s}\n", .{s.describe()});
        if (s.cwd_len != 0) try w.print("cwd: {s}\n", .{s.cwd_buf[0..s.cwd_len]});
        if (s.argv_len != 0) try w.print("argv: {s}\n", .{s.argv_buf[0..s.argv_len]});
    }
    try w.print("halted_call: {s} (nr={d}, pid={d}, notif_id={d})\n", .{
        halt.syscall, halt.nr, halt.pid, halt.notif_id,
    });
    if (halt.path()) |p| {
        try w.print("target: {s}\n", .{p});
    } else if (halt.path_unread) {
        try w.writeAll("target: <unreadable from target memory>\n");
    }
    if (halt.reason) |r| try w.print("rule_reason: {s}\n", .{r});
    if (sess) |s| {
        if (s.history().len != 0) {
            try w.writeAll("recent_calls:\n");
            try w.writeAll(s.history());
        }
    }
}

fn formatAnalyzeBody(
    w: *std.Io.Writer,
    model: []const u8,
    halt: *const Halt,
    sess: ?*const Session,
) !void {
    var pbuf: [8192]u8 = undefined;
    var pw = std.Io.Writer.fixed(&pbuf);
    formatAnalyzePrompt(&pw, halt, sess) catch |err| switch (err) {
        error.WriteFailed => {},
    };

    try w.writeAll("{\"model\":");
    try writeJsonString(w, model);
    try w.writeAll(",\"messages\":[{\"role\":\"system\",\"content\":");
    try writeJsonString(w, ai_system_prompt);
    try w.writeAll("},{\"role\":\"user\",\"content\":");
    try writeJsonString(w, pw.buffered());
    try w.writeAll("}]}");
}

test formatAnalyzeBody {
    // Escapes model, policy description, target, rule reason, and session history cleanly.
    var s = Session{ .live = true, .id = 1 };
    const pol = "web";
    @memcpy(s.policy_buf[0..pol.len], pol);
    s.policy_len = pol.len;
    const desc = "serves \"static\" files; no outbound shell";
    @memcpy(s.describe_buf[0..desc.len], desc);
    s.describe_len = desc.len;
    const argv = "[\"/usr/bin/node\",\"app.js\"]";
    @memcpy(s.argv_buf[0..argv.len], argv);
    s.argv_len = argv.len;
    s.appendHistory("[1] cont openat /srv/index.html");

    var h = Halt{
        .live = true,
        .session = 1,
        .notif_id = 2,
        .pid = 42,
        .nr = 203,
        .syscall = "connect",
        .reason = "unexpected outbound connect",
    };
    const tgt = "1.2.3.4:443";
    @memcpy(h.path_buf[0..tgt.len], tgt);
    h.path_len = tgt.len;
    h.path_known = true;

    var buf: [16384]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try formatAnalyzeBody(&w, "gpt-test", &h, &s);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, w.buffered(), .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("gpt-test", obj.get("model").?.string);
    const prompt = obj.get("messages").?.array.items[1].object.get("content").?.string;
    try std.testing.expect(std.mem.indexOf(u8, prompt, desc) != null);
    try std.testing.expect(std.mem.indexOf(u8, prompt, "1.2.3.4:443") != null);
    try std.testing.expect(std.mem.indexOf(u8, prompt, "unexpected outbound connect") != null);
    try std.testing.expect(std.mem.indexOf(u8, prompt, "[1] cont openat /srv/index.html") != null);
}

fn jsonStringField(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const val = obj.get(key) orelse return null;
    return if (val == .string) val.string else null;
}

fn extractErrorText(root: std.json.ObjectMap) ?[]const u8 {
    const err_val = root.get("error") orelse return null;
    return switch (err_val) {
        .string => |s| s,
        .object => |eo| jsonStringField(eo, "message"),
        else => null,
    };
}

fn parseAiReply(
    gpa: std.mem.Allocator,
    status: std.http.Status,
    body: []const u8,
    out: []u8,
) []const u8 {
    const code = @intFromEnum(status);
    const is_ok = code >= 200 and code < 300;

    var parsed = std.json.parseFromSlice(std.json.Value, gpa, body, .{}) catch {
        const snippet = std.mem.trim(u8, body, " \r\n\t");
        if (snippet.len != 0) {
            return std.fmt.bufPrint(out, "AI endpoint HTTP {d}: {s}", .{
                code, truncateUtf8(snippet, @min(snippet.len, 180)),
            }) catch "AI endpoint returned non-JSON error";
        }
        return std.fmt.bufPrint(out, "AI endpoint returned HTTP {d}", .{code}) catch "AI endpoint error";
    };
    defer parsed.deinit();

    const root: std.json.ObjectMap = switch (parsed.value) {
        .object => |o| o,
        .array => |a| if (a.items.len > 0 and a.items[0] == .object)
            a.items[0].object
        else
            return std.fmt.bufPrint(out, "unexpected AI response (HTTP {d})", .{code}) catch "unexpected AI response",
        else => return std.fmt.bufPrint(out, "unexpected AI response (HTTP {d})", .{code}) catch "unexpected AI response",
    };

    if (extractErrorText(root)) |emsg| {
        return std.fmt.bufPrint(out, "AI error (HTTP {d}): {s}", .{
            code, truncateUtf8(std.mem.trim(u8, emsg, " \r\n\t"), out.len -| 32),
        }) catch "AI endpoint returned an error";
    }

    if (!is_ok) {
        return std.fmt.bufPrint(out, "AI endpoint returned HTTP {d}", .{code}) catch "AI endpoint error";
    }

    if (root.get("choices")) |choices| {
        if (choices == .array and choices.array.items.len > 0 and choices.array.items[0] == .object) {
            const c0 = choices.array.items[0].object;
            if (c0.get("message")) |msg| {
                if (msg == .object) {
                    if (jsonStringField(msg.object, "content")) |content| return copyTruncated(out, content);
                    if (jsonStringField(msg.object, "refusal")) |refusal| return copyTruncated(out, refusal);
                }
            }
            if (jsonStringField(c0, "text")) |text| return copyTruncated(out, text);
        }
    }
    return "AI response missing choices[0].message.content";
}

test parseAiReply {
    // Extracts OpenAI content and reports JSON/HTTP errors without leaking to caller.
    var out: [512]u8 = undefined;
    const ok_body =
        "{\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"  Deny: unauthorized curl socket.  \"}}]}";
    try std.testing.expectEqualStrings(
        "Deny: unauthorized curl socket.",
        parseAiReply(std.testing.allocator, .ok, ok_body, &out),
    );

    const err_body = "{\"error\":{\"message\":\"invalid api key\",\"type\":\"auth_error\"}}";
    try std.testing.expectEqualStrings(
        "AI error (HTTP 401): invalid api key",
        parseAiReply(std.testing.allocator, .unauthorized, err_body, &out),
    );

    const arr_err = "[{\"error\":{\"code\":503,\"message\":\"model overloaded\"}}]";
    try std.testing.expectEqualStrings(
        "AI error (HTTP 503): model overloaded",
        parseAiReply(std.testing.allocator, .service_unavailable, arr_err, &out),
    );
}

fn fetchAiAdvice(
    gpa: std.mem.Allocator,
    io: std.Io,
    endpoint: []const u8,
    model: []const u8,
    api_key: ?[]const u8,
    halt: *const Halt,
    sess: ?*const Session,
    out: []u8,
) []const u8 {
    const req_buf = gpa.alloc(u8, 16384) catch return "out of memory building AI request";
    defer gpa.free(req_buf);
    var req_writer = std.Io.Writer.fixed(req_buf);
    formatAnalyzeBody(&req_writer, model, halt, sess) catch
        return "failed to serialize AI request body";

    const auth_hdr: ?[]u8 = if (api_key) |key|
        (std.fmt.allocPrint(gpa, "Bearer {s}", .{key}) catch return "out of memory allocating auth header")
    else
        null;
    defer if (auth_hdr) |h| gpa.free(h);

    const resp_buf = gpa.alloc(u8, 32 * 1024) catch return "out of memory for AI response";
    defer gpa.free(resp_buf);
    var resp_writer = std.Io.Writer.fixed(resp_buf);

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();

    const result = client.fetch(.{
        .location = .{ .url = endpoint },
        .method = .POST,
        .payload = req_writer.buffered(),
        .keep_alive = false,
        .headers = .{
            .accept_encoding = .omit,
            .content_type = .{ .override = "application/json" },
            .authorization = if (auth_hdr) |h| .{ .override = h } else .default,
        },
        .response_writer = &resp_writer,
    }) catch |err| {
        const partial = std.mem.trim(u8, resp_writer.buffered(), " \r\n\t");
        if (partial.len != 0) {
            return std.fmt.bufPrint(out, "AI request failed ({s}): {s}", .{
                @errorName(err), truncateUtf8(partial, 160),
            }) catch "AI request failed";
        }
        return std.fmt.bufPrint(out, "AI request failed ({s})", .{@errorName(err)}) catch "AI request failed";
    };

    return parseAiReply(gpa, result.status, resp_writer.buffered(), out);
}

test fetchAiAdvice {
    // Sends POST JSON + Bearer auth over HTTP and parses choices[0].message.content.
    const io = std.testing.io;
    const bind_addr = std.Io.net.IpAddress.parseIp4("127.0.0.1", 0) catch unreachable;
    var server = try bind_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = server.socket.address.getPort();

    const State = struct {
        srv: *std.Io.net.Server,
        io: std.Io,
        raw_buf: [16384]u8 = undefined,
        raw_len: usize = 0,

        fn serveOne(st: *@This()) void {
            const stream = st.srv.accept(st.io) catch return;
            defer stream.close(st.io);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var sr = stream.reader(st.io, &rbuf);
            var sw = stream.writer(st.io, &wbuf);

            var content_len: usize = 0;
            while (sr.interface.takeDelimiter('\n') catch null) |line| {
                const tr = std.mem.trimEnd(u8, line, "\r");
                const add = tr.len + 1;
                if (st.raw_len + add <= st.raw_buf.len) {
                    @memcpy(st.raw_buf[st.raw_len..][0..tr.len], tr);
                    st.raw_buf[st.raw_len + tr.len] = '\n';
                    st.raw_len += add;
                }
                if (tr.len == 0) break;
                if (std.ascii.startsWithIgnoreCase(tr, "content-length:")) {
                    const v = std.mem.trim(u8, tr["content-length:".len..], " \t");
                    content_len = std.fmt.parseInt(usize, v, 10) catch 0;
                }
            }
            var got: usize = 0;
            while (got < content_len) {
                const b = sr.interface.takeByte() catch break;
                if (st.raw_len < st.raw_buf.len) {
                    st.raw_buf[st.raw_len] = b;
                    st.raw_len += 1;
                }
                got += 1;
            }
            const resp_json = "{\"choices\":[{\"message\":{\"content\":\"Deny: unexpected outbound connect.\"}}]}";
            sw.interface.print(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ resp_json.len, resp_json },
            ) catch return;
            sw.interface.flush() catch return;
        }
    };

    var st = State{ .srv = &server, .io = io };
    const t = try std.Thread.spawn(.{}, State.serveOne, .{&st});

    var url_buf: [64]u8 = undefined;
    const url = std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1/chat/completions", .{port}) catch unreachable;

    var s = Session{ .live = true, .id = 1 };
    const pol = "web";
    @memcpy(s.policy_buf[0..pol.len], pol);
    s.policy_len = pol.len;
    const desc = "read-only web server";
    @memcpy(s.describe_buf[0..desc.len], desc);
    s.describe_len = desc.len;
    s.appendHistory("[1] cont openat /etc/ld.so.cache");

    const h = Halt{
        .live = true,
        .session = 1,
        .notif_id = 2,
        .pid = 99,
        .nr = 203,
        .syscall = "connect",
        .reason = "no network expected",
    };
    var out: [512]u8 = undefined;
    const advice = fetchAiAdvice(std.testing.allocator, io, url, "gpt-mock", "sk-test-123", &h, &s, &out);
    t.join();

    try std.testing.expectEqualStrings("Deny: unexpected outbound connect.", advice);
    const req_text = st.raw_buf[0..st.raw_len];
    try std.testing.expect(std.ascii.indexOfIgnoreCase(req_text, "authorization: Bearer sk-test-123") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_text, "gpt-mock") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_text, "read-only web server") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_text, "[1] cont openat /etc/ld.so.cache") != null);
}

const AnalyzeJob = struct {
    d: *Daemon,
    endpoint: []const u8,
    model: []const u8,
    api_key: ?[]const u8,
    halt: Halt,
    session: Session,
    has_session: bool,
};

fn analyzeThread(job: *AnalyzeJob) void {
    const d = job.d;
    defer d.gpa.destroy(job);

    std.debug.print("[ai] querying {s} (session {d}, notif {d})\n", .{
        job.model, job.halt.session, job.halt.notif_id,
    });
    var out: [1200]u8 = undefined;
    const text = fetchAiAdvice(
        d.gpa,
        d.ai_io orelse d.io,
        job.endpoint,
        job.model,
        job.api_key,
        &job.halt,
        if (job.has_session) &job.session else null,
        &out,
    );
    std.debug.print("[ai] advice (session {d}, notif {d}): {s}\n", .{
        job.halt.session, job.halt.notif_id, text,
    });
    publishAdvice(d, &job.halt, text);
}

fn httpHandler(d: *Daemon, req: *htz.Request, res: *htz.Response) !void {
    const path = pathOf(req.path);

    // Preflight. The browser asks about a path before a POST carrying a JSON
    // content-type, and it asks before knowing whether the route exists, so
    // this answers ahead of the routing below.
    if (req.method == .OPTIONS) {
        try res.status(.ok);
        try cors(res);
        try res.header("Access-Control-Max-Age", "600");
        return res.body("");
    }

    if (std.mem.startsWith(u8, path, policy_api)) return policyApi(d, req, res, path);

    if (std.mem.eql(u8, path, "/events")) {
        if (req.method != .GET) return res.fail(.method_not_allowed);
        return streamEvents(d, req, res);
    }

    if (std.mem.eql(u8, path, "/health")) {
        var buf: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&buf, "{{\"ok\":true,\"sessions\":{d},\"pending\":{d}}}", .{
            d.sessions.load(.monotonic), d.pendingCount(),
        }) catch return res.fail(.internal_error);
        return replyJson(res, .ok, body);
    }

    // Calls frozen right now. Redundant with the connect-time replay on
    // /events, and kept because a client reconnecting has no other way to know
    // when the replay is complete.
    if (std.mem.eql(u8, path, "/pending")) {
        if (req.method != .GET) return res.fail(.method_not_allowed);
        var buf: [32 + max_pending * 64]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        w.writeAll("{\"pending\":[") catch return res.fail(.internal_error);
        {
            d.halts_lock.lock();
            defer d.halts_lock.unlock();
            var n: usize = 0;
            for (&d.halts) |*h| {
                if (!h.live or h.decided) continue;
                w.print("{s}{{\"session\":{d},\"notif_id\":{d}}}", .{
                    if (n == 0) "" else ",", h.session, h.notif_id,
                }) catch break;
                n += 1;
            }
        }
        w.writeAll("]}") catch return res.fail(.internal_error);
        return replyJson(res, .ok, w.buffered());
    }

    // What a session is, which the event stream cannot say: the policy
    // governing it, what was run, and how it ended. The stream stays a stream
    // of calls; a tab reads this once when it first sees a session id.
    if (std.mem.eql(u8, path, "/sessions")) {
        if (req.method != .GET) return res.fail(.method_not_allowed);
        var buf: [max_sessions * (max_argv_json + max_cwd + 256)]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        w.writeAll("{\"sessions\":[") catch return res.fail(.internal_error);
        {
            d.session_lock.lock();
            defer d.session_lock.unlock();
            var n: usize = 0;
            for (&d.session_table) |*x| {
                if (!x.live) continue;
                if (n != 0) w.writeByte(',') catch break;
                writeSession(&w, x) catch break;
                n += 1;
            }
        }
        w.writeAll("]}") catch return res.fail(.internal_error);
        return replyJson(res, .ok, w.buffered());
    }

    if (std.mem.eql(u8, path, "/decision")) {
        if (req.method != .POST) return res.fail(.method_not_allowed);
        var buf: [max_body]u8 = undefined;
        const body = readBody(req, &buf) orelse return res.fail(.bad_request);
        var parsed = std.json.parseFromSlice(DecisionBody, d.gpa, body, .{}) catch
            return res.fail(.bad_request);
        defer parsed.deinit();

        const v = parsed.value;
        const applied = d.decideHalt(v.session, v.notif_id, v.action == .allow, v.reason);
        // Not an error: someone else resolved it, or it was never halted. The
        // UI answers a false by re-reading /pending.
        return replyJson(
            res,
            if (applied) .ok else .not_found,
            if (applied) "{\"applied\":true}" else "{\"applied\":false}",
        );
    }

    // Explicit operator action, never automatic: nothing about the call leaves
    // for the AI endpoint until this is asked for. It does not resolve the
    // halt, which stays frozen and still needs a /decision.
    if (std.mem.eql(u8, path, "/analyze")) {
        if (req.method != .POST) return res.fail(.method_not_allowed);
        var buf: [max_body]u8 = undefined;
        const body = readBody(req, &buf) orelse return res.fail(.bad_request);
        var parsed = std.json.parseFromSlice(CallRef, d.gpa, body, .{}) catch
            return res.fail(.bad_request);
        defer parsed.deinit();

        const snap = d.snapshot(parsed.value.session, parsed.value.notif_id) orelse
            return replyJson(res, .not_found, "{\"requested\":false}");

        const endpoint = d.ai_endpoint orelse {
            publishAdvice(d, &snap, "no AI endpoint configured (WARDEN_AI_ENDPOINT); nothing was sent");
            return replyJson(res, .ok, "{\"requested\":true}");
        };
        const model = d.ai_model orelse {
            publishAdvice(d, &snap, "no AI model configured (WARDEN_AI_MODEL); nothing was sent");
            return replyJson(res, .ok, "{\"requested\":true}");
        };

        const job = d.gpa.create(AnalyzeJob) catch {
            publishAdvice(d, &snap, "out of memory queuing AI request");
            return replyJson(res, .ok, "{\"requested\":true}");
        };
        const sess_opt = d.sessionSnapshot(snap.session);
        job.* = .{
            .d = d,
            .endpoint = endpoint,
            .model = model,
            .api_key = d.ai_key,
            .halt = snap,
            .session = sess_opt orelse .{},
            .has_session = sess_opt != null,
        };
        const t = std.Thread.spawn(.{}, analyzeThread, .{job}) catch |err| {
            d.gpa.destroy(job);
            var msg_buf: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &msg_buf,
                "failed to start AI request thread ({s})",
                .{@errorName(err)},
            ) catch "failed to start AI request thread";
            publishAdvice(d, &snap, msg);
            return replyJson(res, .ok, "{\"requested\":true}");
        };
        t.detach();

        return replyJson(res, .ok, "{\"requested\":true}");
    }

    // The UI is one file: vite inlines every asset, the build embeds the
    // result, so a warden binary is the whole product. Serving it here also
    // puts it on the daemon's own origin, which is what the CORS headers above
    // exist to work around while it is served from vite in development.
    if (std.mem.eql(u8, path, "/") or std.mem.eql(u8, path, "/index.html")) {
        if (req.method != .GET) return res.fail(.method_not_allowed);
        try res.status(.ok);
        try res.contentType(.HTML);
        return res.body(frontend_html);
    }

    return res.fail(.not_found);
}

// ---------------------------------------------------------------------------
// Argument resolution
//
// A path argument is a pointer into the target's address space. cBPF cannot
// follow it, so the daemon reads it out of /proc/<pid>/mem while the thread
// sits frozen in the call.

/// Is this notification still live? The target may have died while we were
/// reading, and its pid may already have been reused by an unrelated process,
/// in which case what we just read came out of someone else's memory. Checking
/// after the read is what makes the read meaningful.
///
/// This does not close the other race: the readme's own model has sibling
/// threads still running during a halt, and one of them may rewrite the buffer
/// between our read and the kernel's use of it. A path rule constrains the
/// name a call passed, not the name the kernel ultimately sees.
fn notifIdValid(nfd: i32, id: u64) bool {
    var cookie = id;
    return !failed(linux.ioctl(nfd, SECCOMP.IOCTL_NOTIF.ID_VALID, @intFromPtr(&cookie)));
}

fn openTargetMem(pid: u32) ?i32 {
    var path: [32]u8 = undefined;
    const name = std.fmt.bufPrintZ(&path, "/proc/{d}/mem", .{pid}) catch return null;
    const rc = linux.openat(linux.AT.FDCWD, name.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (failed(rc)) return null;
    return @intCast(@as(isize, @bitCast(rc)));
}

/// Reads a symlink under `/proc/<pid>/` to find the base directory for a
/// relative path (either `fd/<n>` for `*at` calls or `cwd`).
fn baseDir(pid: u32, dirfd: ?u64, buf: []u8) ?[]const u8 {
    var name: [64]u8 = undefined;
    const link = if (dirfd) |fd|
        std.fmt.bufPrintZ(&name, "/proc/{d}/fd/{d}", .{ pid, @as(i64, @bitCast(fd)) }) catch return null
    else
        std.fmt.bufPrintZ(&name, "/proc/{d}/cwd", .{pid}) catch return null;

    const rc = linux.readlinkat(linux.AT.FDCWD, link.ptr, buf.ptr, buf.len);
    if (failed(rc)) return null;
    const n: usize = rc;
    // readlink does not terminate, and a full buffer means it was truncated
    // into something that is not the directory the kernel will use.
    if (n == 0 or n == buf.len) return null;
    return buf[0..n];
}

/// Reads exactly `buf.len` bytes from `/proc/<pid>/mem`, split at page
/// boundaries so a struct near an unmapped page edge does not fail a single
/// cross-page `pread`.
fn readExactAt(fd: i32, addr: u64, buf: []u8) bool {
    const page = std.heap.pageSize();
    var w: usize = 0;
    while (w < buf.len) {
        const at = addr + w;
        const to_page_end = page - (at % page);
        const want = @min(to_page_end, buf.len - w);
        const rc = linux.pread(fd, buf[w..].ptr, want, @bitCast(at));
        if (failed(rc)) return false;
        const got: usize = rc;
        if (got == 0) return false;
        w += got;
    }
    return true;
}

/// A `struct sockaddr *` out of the target's memory. Family decides layout —
/// sockaddr_in, sockaddr_in6 and sockaddr_un are different shapes wearing the
/// same pointer type — so the family field is read first, alone, before
/// deciding how many more bytes the rest of the struct needs. An address kind
/// this does not know how to unpack still names its family, so a policy can
/// see the call happened even if it cannot judge where to.
fn readSockaddrAt(fd: i32, addr: u64, scratch: []u8) ?Addr {
    var head: [2]u8 = undefined;
    if (!readExactAt(fd, addr, &head)) return null;
    const family: u16 = @bitCast(head);

    switch (family) {
        linux.AF.INET => {
            var buf: [16]u8 = undefined; // sizeof(struct sockaddr_in)
            if (!readExactAt(fd, addr, &buf)) return null;
            var bytes: [16]u8 = @splat(0);
            @memcpy(bytes[0..4], buf[4..8]);
            return .{ .family = family, .port = std.mem.readInt(u16, buf[2..4], .big), .bytes = bytes };
        },
        linux.AF.INET6 => {
            var buf: [28]u8 = undefined; // sizeof(struct sockaddr_in6)
            if (!readExactAt(fd, addr, &buf)) return null;
            return .{ .family = family, .port = std.mem.readInt(u16, buf[2..4], .big), .bytes = buf[8..24].* };
        },
        linux.AF.UNIX => {
            const room = @min(@as(usize, 108), scratch.len);
            var buf: [110]u8 = undefined; // 2 family + up to 108 sun_path
            const want = @min(2 + room, buf.len);
            if (!readExactAt(fd, addr, buf[0..want])) return .{ .family = family };
            const raw = buf[2..want];
            // A leading NUL is Linux's abstract-namespace convention: the name
            // that follows is not a path and has embedded NULs of its own, so
            // it is named but not rendered as one.
            if (raw.len == 0 or raw[0] == 0) return .{ .family = family };
            const z = std.mem.indexOfScalar(u8, raw, 0) orelse raw.len;
            @memcpy(scratch[0..z], raw[0..z]);
            return .{ .family = family, .unix_path = scratch[0..z] };
        },
        else => return .{ .family = family },
    }
}

/// The human-readable form of a resolved address: "1.2.3.4:80", an IPv6
/// literal, "unix:/run/foo.sock", or "family:N" for anything else. This is
/// display only; matching runs on the raw form in `Addr`.
fn formatAddr(a: Addr, buf: []u8) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    switch (a.family) {
        linux.AF.INET => w.print("{f}", .{std.Io.net.Ip4Address{ .bytes = a.bytes[0..4].*, .port = a.port }}) catch {},
        linux.AF.INET6 => w.print("{f}", .{std.Io.net.Ip6Address{ .bytes = a.bytes, .port = a.port }}) catch {},
        linux.AF.UNIX => w.print("unix:{s}", .{a.unix_path orelse "<abstract>"}) catch {},
        else => w.print("family:{d}", .{a.family}) catch {},
    }
    return w.buffered();
}

test formatAddr {
    // Renders AF_INET, AF_UNIX, and unknown address families for UI display.
    var buf: [64]u8 = undefined;
    var v4 = Addr{ .family = linux.AF.INET, .port = 80 };
    v4.bytes[0..4].* = .{ 93, 184, 216, 34 };
    try std.testing.expectEqualStrings("93.184.216.34:80", formatAddr(v4, &buf));
    try std.testing.expectEqualStrings("unix:/run/foo.sock", formatAddr(.{ .family = linux.AF.UNIX, .unix_path = "/run/foo.sock" }, &buf));
    try std.testing.expectEqualStrings("family:99", formatAddr(.{ .family = 99 }, &buf));
}

/// Reads a NUL-terminated string from `/proc/<pid>/mem`, stopping at page
/// boundaries so adjacent unmapped pages do not cause a spurious failure.
fn readCStringAt(fd: i32, addr: u64, buf: []u8) ?[]const u8 {
    const page = std.heap.pageSize();
    var w: usize = 0;
    while (w < buf.len) {
        const at = addr + w;
        const to_page_end = page - (at % page);
        const want = @min(@min(to_page_end, buf.len - w), 4096);

        const rc = linux.pread(fd, buf[w..].ptr, want, @bitCast(at));
        if (failed(rc)) return null;
        const got: usize = rc;
        if (got == 0) return null; // no terminator before the mapping ended

        if (std.mem.indexOfScalar(u8, buf[w..][0..got], 0)) |z| return buf[0 .. w + z];
        w += got;
    }
    return null; // longer than we are willing to hold
}

/// Fill in the path arguments this entry's rules actually reference. Arguments
/// nothing asks about are not read: every read is a syscall against a frozen
/// process, and reading memory nobody will look at is pure cost.
fn copyInto(dest: []u8, text: []const u8) ?[]const u8 {
    if (text.len > dest.len) return null;
    @memcpy(dest[0..text.len], text);
    return dest[0..text.len];
}

/// A relative path joined to the directory the kernel will resolve it against.
/// Null when that directory cannot be read, which leaves the path unresolved
/// and so halts the call: a path rule must never pass on a guess.
fn absolutize(pid: u32, dir: ?u3, args: [6]u64, rel: []const u8, dest: []u8) ?[]const u8 {
    var base_buf: [std.fs.max_path_bytes]u8 = undefined;
    // AT_FDCWD in the dirfd slot means the working directory, which is also
    // where every call with no dirfd at all starts from.
    const dirfd: ?u64 = if (dir) |d| (if (args[d] == AT_FDCWD) null else args[d]) else null;
    const base = baseDir(pid, dirfd, &base_buf) orelse return null;

    var joined: [std.fs.max_path_bytes]u8 = undefined;
    var w = std.Io.Writer.fixed(&joined);
    w.writeAll(base) catch return null;
    if (base.len == 0 or base[base.len - 1] != '/') w.writeByte('/') catch return null;
    w.writeAll(rel) catch return null;

    // Normalised on the way in, so the operator is shown the path the kernel
    // will act on rather than the join that produced it. Matching normalises
    // anyway, so this changes what is displayed, not what holds.
    var flat: [std.fs.max_path_bytes]u8 = undefined;
    return copyInto(dest, normalizePath(&flat, w.buffered()));
}

fn resolveView(nfd: i32, req: SECCOMP.notif, w: Watch, scratch: []u8) CallView {
    var view = CallView{ .args = argsOf(req.data) };

    var wanted: [6]bool = @splat(false);
    // Which of the wanted slots are a sockaddr rather than a C-string path.
    // Parallel to `wanted` instead of folded into it: a slot is either kind,
    // never both, but the two need different readers below.
    var is_addr: [6]bool = @splat(false);
    var any = false;
    for (w.clauses) |cl| for (cl.checks) |c| {
        if (c.kind == .path or c.kind == .addr) {
            wanted[c.arg] = true;
            if (c.kind == .addr) is_addr[c.arg] = true;
            any = true;
        }
    };
    view.wanted = wanted;

    // Resolve the display slot as well, so a bare entry still says what the
    // call was about. It is read like any other argument and judged like
    // none. Which reader that slot needs follows the syscall, the same table
    // that picked the slot in the first place (see `addr_args`).
    var read = wanted;
    if (w.shows) |i| {
        view.shown = i;
        read[i] = true;
        if (addr_args.get(w.syscall) != null) is_addr[i] = true;
        any = true;
    }
    if (!any) return view;

    const memfd = openTargetMem(req.pid) orelse return view;
    defer _ = linux.close(memfd);

    var used: usize = 0;
    for (read, 0..) |need, i| {
        if (!need) continue;
        if (used >= scratch.len) break;

        if (is_addr[i]) {
            const room = @min(scratch.len - used, 108);
            const a = readSockaddrAt(memfd, view.args[i], scratch[used..][0..room]) orelse continue;
            // AF_UNIX borrows scratch for its raw path; reserve those bytes
            // before writing the display string below, or the render would
            // overwrite the very bytes `a.unix_path` still points at.
            used += if (a.unix_path) |p| p.len else 0;
            view.addrs[i] = a;
            var fbuf: [64]u8 = undefined;
            const rendered = formatAddr(a, &fbuf);
            const dest_room = @min(scratch.len - used, rendered.len);
            if (dest_room < rendered.len) continue;
            const shown = copyInto(scratch[used..][0..dest_room], rendered) orelse continue;
            view.paths[i] = shown;
            used += shown.len;
            continue;
        }

        var raw: [std.fs.max_path_bytes]u8 = undefined;
        const got = readCStringAt(memfd, view.args[i], &raw) orelse continue;

        // A relative path judged as written matches no rule about where it
        // points, so it would halt every time — and the operator would be
        // shown "postinstall.sh" and asked where that is. The kernel resolves
        // it against a directory, and so does this.
        const room = @min(scratch.len - used, std.fs.max_path_bytes);
        const full = if (got.len != 0 and got[0] == '/')
            copyInto(scratch[used..][0..room], got) orelse continue
        else
            absolutize(req.pid, w.dir, view.args, got, scratch[used..][0..room]) orelse continue;

        view.paths[i] = full;
        used += full.len;
    }

    // Everything above is only trustworthy if the notification is still the
    // one we were answering. If it is not, discard the reads and let the call
    // resolve as undecidable, which halts.
    if (!notifIdValid(nfd, req.id)) {
        view.paths = @splat(null);
        view.addrs = @splat(null);
    }
    return view;
}

// ---------------------------------------------------------------------------
// Filter
//
// The watchlist as a cBPF program. seccomp only accepts cBPF, and the filter
// runs on every syscall the target makes, including the hot ones nobody
// watches, so what matters is not how many instructions the program holds but
// how many it executes to reject an unwatched call. A linear chain of compares
// is O(n) on that path; a balanced search over the sorted numbers is O(log n),
// which is what "everything else passes near-native" has to mean.

fn ldAbs(off: u32) sock_filter {
    return .{ .code = BPF.LD | BPF.W | BPF.ABS, .jt = 0, .jf = 0, .k = off };
}

fn jeqK(k: u32, jt: u8, jf: u8) sock_filter {
    return .{ .code = BPF.JMP | BPF.JEQ | BPF.K, .jt = jt, .jf = jf, .k = k };
}

fn jgeK(k: u32, jt: u8, jf: u8) sock_filter {
    return .{ .code = BPF.JMP | BPF.JGE | BPF.K, .jt = jt, .jf = jf, .k = k };
}

fn jgtK(k: u32, jt: u8, jf: u8) sock_filter {
    return .{ .code = BPF.JMP | BPF.JGT | BPF.K, .jt = jt, .jf = jf, .k = k };
}

fn retK(k: u32) sock_filter {
    return .{ .code = BPF.RET | BPF.K, .jt = 0, .jf = 0, .k = k };
}

/// Unconditional jump. jt/jf are 8-bit, but JA takes its offset in k, which is
/// 32 bits, so this is how a subtree wider than 255 instructions is skipped.
fn ja(offset: u32) sock_filter {
    return .{ .code = BPF.JMP | BPF.JA, .jt = 0, .jf = 0, .k = offset };
}

/// x86_64 reports AUDIT_ARCH_X86_64 for the x32 ABI too; the two are told
/// apart by this bit in the syscall number. Without rejecting it, an x32 call
/// carries a number from a different table past a filter that just checked
/// arch. Not reachable on arm64, so not emitted there.
const x32_syscall_bit: u32 = 0x4000_0000;
const has_x32 = builtin.cpu.arch == .x86_64;

const preamble_len: usize = if (has_x32) 6 else 4;

/// Instructions a subtree over `n` watches occupies: four per node, plus a
/// terminating allow for each of the n+1 gaps between and around them.
fn treeSize(n: usize) usize {
    return 5 * n + 1;
}

const AssembleError = error{ WatchlistTooLarge, OutOfMemory };

/// Emit a balanced search over `ws`, which must be sorted by nr, into `buf`
/// starting at `at`. Returns the index just past what was written.
fn emitSearch(buf: []sock_filter, at: usize, ws: []const Watch) AssembleError!usize {
    if (ws.len == 0) {
        buf[at] = retK(SECCOMP.RET.ALLOW);
        return at + 1;
    }

    const mid = ws.len / 2;
    const left = ws[0..mid];
    const right = ws[mid + 1 ..];

    buf[at] = jeqK(ws[mid].nr, 0, 1); // equal: fall into the notify below
    buf[at + 1] = retK(SECCOMP.RET.USER_NOTIF);
    buf[at + 2] = jgtK(ws[mid].nr, 0, 1); // greater: fall into the jump below
    buf[at + 3] = ja(@intCast(treeSize(left.len))); // over the left subtree

    const after_left = try emitSearch(buf, at + 4, left);
    return try emitSearch(buf, after_left, right);
}

/// The watchlist as a filter. Caller owns the returned slice.
fn assemble(gpa: std.mem.Allocator, prog: Program) AssembleError![]sock_filter {
    const len = preamble_len + treeSize(prog.watches.len);
    if (len > BPF.MAXINSNS) return error.WatchlistTooLarge;

    const buf = try gpa.alloc(sock_filter, len);
    errdefer gpa.free(buf);

    // Syscall numbers are per-ABI, so nr means nothing until arch is known.
    buf[0] = ldAbs(@offsetOf(SECCOMP.data, "arch"));
    buf[1] = jeqK(AUDIT_ARCH, 1, 0);
    buf[2] = retK(SECCOMP.RET.KILL_PROCESS);
    buf[3] = ldAbs(@offsetOf(SECCOMP.data, "nr"));
    if (has_x32) {
        buf[4] = jgeK(x32_syscall_bit, 0, 1);
        buf[5] = retK(SECCOMP.RET.KILL_PROCESS);
    }

    const end = try emitSearch(buf, preamble_len, prog.watches);
    std.debug.assert(end == len); // sizing and emission must agree exactly
    return buf;
}

test assemble {
    // Emits ABI/x32 guards and a binary-search cBPF tree returning USER_NOTIF/ALLOW/KILL_PROCESS.
    const eval = struct {
        fn run(filter: []const sock_filter, arch: u32, nr: u32) u32 {
            var d = std.mem.zeroes(SECCOMP.data);
            d.arch = arch;
            d.nr = @bitCast(nr);
            const bytes = std.mem.asBytes(&d);
            var acc: u32 = 0;
            var pc: usize = 0;
            while (pc < filter.len) {
                const ins = filter[pc];
                switch (ins.code) {
                    BPF.LD | BPF.W | BPF.ABS => {
                        acc = std.mem.readInt(u32, bytes[ins.k..][0..4], builtin.cpu.arch.endian());
                        pc += 1;
                    },
                    BPF.JMP | BPF.JEQ | BPF.K => pc += 1 + if (acc == ins.k) ins.jt else ins.jf,
                    BPF.JMP | BPF.JGT | BPF.K => pc += 1 + if (acc > ins.k) ins.jt else ins.jf,
                    BPF.JMP | BPF.JGE | BPF.K => pc += 1 + if (acc >= ins.k) ins.jt else ins.jf,
                    BPF.JMP | BPF.JA => pc += 1 + ins.k,
                    BPF.RET | BPF.K => return ins.k,
                    else => unreachable,
                }
            }
            unreachable;
        }
    }.run;

    const gpa = std.testing.allocator;
    var parsed = try parsePolicy(gpa, "{\"describe\":\"t\",\"watchlist\":[{\"syscall\":\"openat\"},{\"syscall\":\"connect\"}]}", null);
    defer parsed.deinit();
    var faults: Faults = .{};
    const prog = try compile(gpa, parsed.value, &faults);
    defer prog.deinit();
    const filter = try assemble(gpa, prog);
    defer gpa.free(filter);

    const openat_nr: u32 = @intFromEnum(linux.SYS.openat);
    const connect_nr: u32 = @intFromEnum(linux.SYS.connect);
    const write_nr: u32 = @intFromEnum(linux.SYS.write);

    try std.testing.expectEqual(SECCOMP.RET.USER_NOTIF, eval(filter, AUDIT_ARCH, openat_nr));
    try std.testing.expectEqual(SECCOMP.RET.USER_NOTIF, eval(filter, AUDIT_ARCH, connect_nr));
    try std.testing.expectEqual(SECCOMP.RET.ALLOW, eval(filter, AUDIT_ARCH, write_nr));

    const foreign_arch: u32 = if (AUDIT_ARCH == 0xC000_003E) 0xC000_00B7 else 0xC000_003E;
    try std.testing.expectEqual(SECCOMP.RET.KILL_PROCESS, eval(filter, foreign_arch, openat_nr));
    if (has_x32) {
        try std.testing.expectEqual(SECCOMP.RET.KILL_PROCESS, eval(filter, AUDIT_ARCH, openat_nr | x32_syscall_bit));
    }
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

fn pathBasename(path: []const u8) []const u8 {
    const trimmed = std.mem.trimEnd(u8, path, "/");
    const sep = std.mem.lastIndexOfScalar(u8, trimmed, '/') orelse return trimmed;
    return trimmed[sep + 1 ..];
}

/// Remembers recent operator-denied `execve` `(pid, basename)` pairs per
/// session so a shell's `$PATH` sweep (`sh` / `dash`) does not prompt again on
/// every directory after the user already rejected that command.
const ExecDenyCache = struct {
    const Slot = struct {
        pid: u32 = 0,
        len: usize = 0,
        buf: [128]u8 = @splat(0),
    };

    slots: [8]Slot = @splat(.{}),
    next: usize = 0,

    fn record(c: *ExecDenyCache, pid: u32, path: ?[]const u8) void {
        const p = path orelse return;
        const base = pathBasename(p);
        if (base.len == 0 or base.len > 128) return;
        for (&c.slots) |*s| {
            if (s.pid != pid) continue;
            @memcpy(s.buf[0..base.len], base);
            s.len = base.len;
            return;
        }
        var slot = &c.slots[c.next % c.slots.len];
        slot.pid = pid;
        @memcpy(slot.buf[0..base.len], base);
        slot.len = base.len;
        c.next += 1;
    }

    fn clearPid(c: *ExecDenyCache, pid: u32) void {
        for (&c.slots) |*s| {
            if (s.pid == pid) s.pid = 0;
        }
    }

    fn matches(c: *const ExecDenyCache, pid: u32, path: ?[]const u8) bool {
        const p = path orelse return false;
        const base = pathBasename(p);
        for (&c.slots) |*s| {
            if (s.pid == pid and std.mem.eql(u8, s.buf[0..s.len], base)) return true;
        }
        return false;
    }
};

test ExecDenyCache {
    // Suppresses repeated $PATH execve retries for the same (pid, basename) once denied.
    var cache = ExecDenyCache{};
    cache.record(20531, "/usr/bin/curl");
    try std.testing.expect(cache.matches(20531, "/sbin/curl"));
    try std.testing.expect(cache.matches(20531, "/mnt/c/Windows/System32/curl"));
    try std.testing.expect(!cache.matches(20531, "/usr/bin/wget"));
    try std.testing.expect(!cache.matches(20532, "/sbin/curl"));
    cache.clearPid(20531);
    try std.testing.expect(!cache.matches(20531, "/sbin/curl"));
}

fn notifySend(nfd: i32, kernel_id: u64, allow: bool) void {
    var resp = std.mem.zeroes(SECCOMP.notif_resp);
    // The kernel's id, not the event's: what the UI is shown never reaches an
    // ioctl, and what an ioctl needs is never shown.
    resp.id = kernel_id;
    if (allow) {
        resp.flags = SECCOMP.USER_NOTIF_FLAG_CONTINUE;
    } else {
        resp.@"error" = -@as(i32, @intFromEnum(linux.E.PERM));
    }
    if (failed(linux.ioctl(nfd, SECCOMP.IOCTL_NOTIF.SEND, @intFromPtr(&resp))))
        std.debug.print("[supervisor] NOTIF_SEND failed\n", .{});
}

/// Answer the kernel for every call whose verdict has arrived. Only this
/// thread may reply on this listener, so a decision recorded on an HTTP thread
/// is applied here, on the next turn of the poll loop.
fn sendVerdicts(d: *Daemon, session: u64, nfd: i32, exec_denies: *ExecDenyCache) void {
    while (true) {
        var snap: Halt = undefined;
        var found = false;
        {
            d.halts_lock.lock();
            defer d.halts_lock.unlock();
            for (&d.halts) |*h| {
                if (!h.live or !h.decided or h.session != session) continue;
                snap = h.*;
                h.* = .{}; // free it here: only a supervisor claims a slot
                found = true;
                break;
            }
        }
        if (!found) return;

        notifySend(nfd, snap.kernel_id, snap.allow);
        if (std.mem.eql(u8, snap.syscall, "execve")) {
            if (snap.allow) {
                exec_denies.clearPid(snap.pid);
            } else {
                exec_denies.record(snap.pid, snap.path());
            }
        }

        var e = snap.event(if (snap.allow) "allow" else "deny");
        e.human_reason = snap.note();
        d.emitEvent(e);
    }
}

/// Answer one notification without freezing: the call continues, or it is
/// refused outright because there was nowhere to park it.
fn replyNow(d: *Daemon, nfd: i32, kernel_id: u64, e: EventInput, allow: bool) void {
    notifySend(nfd, kernel_id, allow);
    d.emitEvent(e);
}

// The notify loop. Policy decides continue or halt; a halt is recorded and
// left frozen, and the human answers it through the UI.
fn supervise(
    d: *Daemon,
    session: u64,
    nfd: i32,
    ctl: i32,
    prog: Program,
    /// The target, when this daemon forked it. Zero for the probe, whose tree
    /// belongs to a process that only closes the socket on its way out.
    child: i32,
    exit_code: *?i32,
) !void {
    var scratch: [std.fs.max_path_bytes]u8 = undefined;
    defer d.releaseSession(session);

    // The listener can die before the launcher has finished speaking. When it
    // does there is nothing left to supervise, but the session is not over
    // until the control socket says how the target ended, so polling carries
    // on with the listener dropped rather than returning here.
    var listening = true;

    // Names calls on the wire. Per-session and starting at one, because the
    // kernel's own ids are random 64-bit values that a browser cannot hold.
    var next_call: u64 = 1;

    // Whether the entrypoint exec — the command the operator named on the
    // command line — has been seen yet. See its use below.
    var launched_root = false;
    var exec_denies = ExecDenyCache{};

    while (true) {
        // Watch the control socket alongside the listener. Not every kernel
        // wakes a seccomp listener when the last task using the filter exits
        // (this WSL2 6.6 does not), so the session's lifetime comes from the
        // socket the launcher holds: when the target tree is gone it closes,
        // and that is the session ending.
        var pfd = [_]linux.pollfd{
            .{ .fd = if (listening) nfd else -1, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = ctl, .events = linux.POLL.IN, .revents = 0 },
        };
        // The timeout is what makes verdicts land: a decision arrives on an
        // HTTP thread, and only this one may answer the kernel.
        var tick: linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
        if (failed(linux.ppoll(&pfd, 2, &tick, null))) return;

        sendVerdicts(d, session, nfd, &exec_denies);

        // The target is this daemon's own child, so its exit status comes from
        // wait4 rather than from anything on the wire. This is also what ends
        // the session: the listener hangs up first (see `listening`), and a
        // process that has stopped making calls is not the same as one that
        // has finished.
        if (child != 0) {
            var status: u32 = 0;
            const rc = linux.syscall4(.wait4, @bitCast(@as(isize, child)), @intFromPtr(&status), WNOHANG, 0);
            if (!failed(rc) and rc != 0) {
                exit_code.* = if (status & 0x7f != 0)
                    // Killed by a signal. 128+n is what a shell reports, and an
                    // operator reading the number knows that convention.
                    128 + @as(i32, @intCast(status & 0x7f))
                else
                    @intCast((status >> 8) & 0xff);
                return;
            }
        }

        // A closed peer shows up as HUP, or as readable with nothing to read.
        const dead = linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL;
        if (pfd[1].revents & (linux.POLL.IN | dead) != 0) {
            // The caller went away: it never writes after the handover, so
            // anything readable here is the socket closing. With no one left to
            // read the target's output or answer its halts, the run ends — and
            // it is a tree, so the whole process group goes.
            if (child == 0) return;
            _ = linux.kill(-child, linux.SIG.KILL);
            // Round again: wait4 above turns the kill into a reported status
            // rather than a session that just stops.
            continue;
        }
        if (pfd[0].revents & dead != 0) {
            listening = false;
            continue;
        }
        if (pfd[0].revents & linux.POLL.IN == 0) continue;

        var req = std.mem.zeroes(SECCOMP.notif);
        if (failed(linux.ioctl(nfd, SECCOMP.IOCTL_NOTIF.RECV, @intFromPtr(&req)))) return;

        const watch = prog.find(@intCast(req.data.nr)) orelse continue;
        const view = resolveView(nfd, req, watch.*, &scratch);
        const call_id = next_call;
        next_call += 1;
        const base = EventInput{
            .session = session,
            .notif_id = call_id,
            .pid = req.pid,
            .nr = @intCast(req.data.nr),
            .syscall = watch.syscall,
            .verdict = "cont",
            .path = view.path(),
            .path_unread = view.unread(),
            .reason = watch.reason,
        };

        // The first exec made by the child this daemon forked is the command
        // the operator named on the command line to `warden run`. Halting on
        // it and then asking the operator to approve it is asking permission
        // to do the thing they already, explicitly, asked for — it teaches
        // nothing and blocks every run on a foregone conclusion. It still
        // appears on the stream as an ordinary continued call; only this one
        // call, once per session, skips the policy's own verdict. Anything it
        // execs after this — a child process, or replacing itself again — is
        // judged normally.
        const is_execve = std.mem.eql(u8, watch.syscall, "execve");
        const is_entrypoint = !launched_root and child != 0 and
            req.pid == @as(u32, @intCast(child)) and is_execve;
        if (is_entrypoint) launched_root = true;

        if (!is_entrypoint and is_execve) {
            if (exec_denies.matches(req.pid, view.path())) {
                notifySend(nfd, req.id, false);
                continue;
            }
            exec_denies.clearPid(req.pid);
        }

        if (is_entrypoint or decide(watch.*, view) == .cont) {
            replyNow(d, nfd, req.id, base, true);
            continue;
        }

        // Freeze it. With every slot taken there is nowhere to record the call
        // and so no way to ask about it, and a call nobody judged must never
        // be continued.
        if (!d.claim(session, call_id, req, watch.*, view)) {
            var refused = base;
            refused.verdict = "deny";
            refused.reason = "denied without review: 16 calls are already frozen";
            replyNow(d, nfd, req.id, refused, false);
            continue;
        }

        var frozen = base;
        frozen.verdict = "halt";
        d.emitEvent(frozen);
    }
}

// ---------------------------------------------------------------------------
// Attachment
//
// `warden run` sends HELLO + stdio (fds 0, 1, 2) over a Unix socket and waits.
// The daemon forks the target itself so it stays the real ancestor of the
// entire child tree — under Yama `ptrace_scope=1`, only an ancestor can read
// `/proc/<pid>/mem` across subsequent forks (`PR_SET_PTRACER` does not survive
// fork). The child installs the cBPF filter, sends the notify fd back over a
// socketpair via SCM_RIGHTS, closes its copy, and calls `execve`.
//
// If the operator closes `warden run` early (e.g. Ctrl-C), the daemon kills
// the target's process group so frozen calls are not left hanging forever.

// The HELLO carries the caller's whole environment, so this is sized for a
// large one rather than for a short greeting.
const control_frame_max = 64 * 1024;

fn controlPath(environ: std.process.Environ, buf: []u8) []const u8 {
    const dir = environ.getPosix("XDG_RUNTIME_DIR") orelse "/tmp";
    return std.fmt.bufPrint(buf, "{s}/warden.sock", .{dir}) catch "/tmp/warden.sock";
}

fn unixAddr(path: []const u8) ?linux.sockaddr.un {
    var addr = std.mem.zeroes(linux.sockaddr.un);
    addr.family = linux.AF.UNIX;
    if (path.len + 1 > addr.path.len) return null;
    @memcpy(addr.path[0..path.len], path);
    return addr;
}

fn openSocket() i32 {
    // CLOEXEC so a target can never inherit the channel that governs it.
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (failed(rc)) return -1;
    return @intCast(@as(isize, @bitCast(rc)));
}

fn listenControl(path: []const u8) i32 {
    var addr = unixAddr(path) orelse return -1;
    const fd = openSocket();
    if (fd < 0) return -1;
    // Nothing else owns this name, so a socket left by a daemon that did not
    // exit cleanly is ours to clear; bind would fail against it otherwise.
    _ = linux.unlink(@ptrCast(&addr.path));
    if (failed(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))) or
        failed(linux.listen(fd, 16)))
    {
        _ = linux.close(fd);
        return -1;
    }
    return fd;
}

fn connectControl(path: []const u8) i32 {
    var addr = unixAddr(path) orelse return -1;
    const fd = openSocket();
    if (fd < 0) return -1;
    if (failed(linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)))) {
        _ = linux.close(fd);
        return -1;
    }
    return fd;
}

fn writeAllFd(fd: i32, bytes: []const u8) bool {
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = linux.write(fd, bytes.ptr + off, bytes.len - off);
        if (failed(rc)) return false;
        const n: usize = @bitCast(rc);
        if (n == 0) return false;
        off += n;
    }
    return true;
}

fn readAllFd(fd: i32, buf: []u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const rc = linux.read(fd, buf.ptr + off, buf.len - off);
        if (failed(rc)) return false;
        const n: usize = @bitCast(rc);
        if (n == 0) return false; // peer closed
        off += n;
    }
    return true;
}

fn writeFrame(fd: i32, body: []const u8) bool {
    var head: [4]u8 = undefined;
    std.mem.writeInt(u32, &head, @intCast(body.len), .little);
    return writeAllFd(fd, &head) and writeAllFd(fd, body);
}

fn readFrame(fd: i32, buf: []u8) ?[]const u8 {
    var head: [4]u8 = undefined;
    if (!readAllFd(fd, &head)) return null;
    const n = std.mem.readInt(u32, &head, .little);
    if (n > buf.len) return null;
    if (n == 0) return buf[0..0];
    if (!readAllFd(fd, buf[0..n])) return null;
    return buf[0..n];
}

/// What `warden run` asks the daemon to launch on its behalf. cwd and env
/// travel explicitly because the daemon does the fork: a target must not
/// inherit the daemon's working directory or the daemon's environment, and
/// neither can be recovered from the caller afterwards (reading
/// /proc/<pid>/environ needs the very ptrace permission this design exists to
/// avoid needing).
const Hello = struct {
    policy: []const u8,
    cwd: []const u8,
    pid: u32,
    argv: []const []const u8,
    env: []const []const u8,
};

/// The daemon's last word before it closes the socket: how the target ended.
const Farewell = struct { exit: i32 };

/// `wait4` flag to return immediately if no child has exited (omitted in std).
const WNOHANG = 1;

/// Writes directly to stderr without taking `std.debug`'s mutex, which may be
/// held by another thread across `fork()` in a multithreaded daemon.
fn childSays(text: []const u8) void {
    _ = linux.write(2, text.ptr, text.len);
}

/// Returns the conflicting syscall name if a policy watches `sendmsg` or
/// `close`. Between installing the filter and `execve`, the child calls both
/// to hand back the notify fd, so watching them would deadlock launch.
fn handoverConflict(prog: Program) ?[]const u8 {
    for ([_][]const u8{ "sendmsg", "close" }) |name| {
        const nr = syscallNumber(name) orelse continue;
        if (prog.find(nr) != null) return name;
    }
    return null;
}

// Install a filter & return listener file descriptor
fn installFilter(filter: []const sock_filter) i32 {
    const prog = sock_fprog{ .len = @intCast(filter.len), .filter = filter.ptr };

    if (failed(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0))) return -1;

    const rc = linux.seccomp(SECCOMP.SET_MODE_FILTER, SECCOMP.FILTER_FLAG.NEW_LISTENER, &prog);
    if (failed(rc)) return -1;

    return @intCast(@as(isize, @bitCast(rc)));
}

// The probe's policy, run through the same path a real one takes: directory
// creation under /tmp continues, anything else halts for a human.
const probe_policy =
    \\{"describe":"probe: only makes directories under /tmp",
    \\ "watchlist":[{"syscall":"mkdirat","filter":"allow","reason":"scratch dirs only",
    \\   "rules":[{"args":[{"arg":1,"kind":"path","op":"under","value":"/tmp"}]}]}]}
;

fn probeProgram(gpa: std.mem.Allocator, who: []const u8) !Program {
    var parsed = try parsePolicy(gpa, probe_policy, null);
    defer parsed.deinit();
    var faults: Faults = .{};
    return compile(gpa, parsed.value, &faults) catch |e| {
        for (0..faults.len) |i|
            std.debug.print("[{s}] policy: {s}: {s}\n", .{ who, faults.path(i), faults.message(i) });
        return e;
    };
}

fn workloadRoot(gpa: std.mem.Allocator, sock: i32) noreturn {
    const prog = probeProgram(gpa, "workload") catch std.process.exit(1);
    const filter = assemble(gpa, prog) catch std.process.exit(1);
    prog.deinit();
    std.debug.print("[workload] filter is {d} instructions\n", .{filter.len});
    const nfd = installFilter(filter);
    if (nfd < 0) std.process.exit(1);
    sendFd(sock, nfd);
    _ = linux.close(@intCast(nfd)); // supervisor holds live copy now
    // `sock` stays open deliberately. It closes when this process and every
    // descendant that inherited it is gone, which is what tells the supervisor
    // the session is over.

    // Fork grandchild that makes governed calls (it inherited the filter)
    const gpid: isize = @bitCast(linux.fork());
    if (gpid == 0) {
        // The second path is textually under /tmp and is not under /tmp.
        for ([_][:0]const u8{ "/tmp/warden_probe", "/tmp/../etc/warden_probe" }) |path| {
            std.debug.print("[grandchild] MKDIRAT({s})\n", .{path});
            const r: isize = @bitCast(linux.syscall3(.mkdirat, AT_FDCWD, @intFromPtr(path.ptr), 0o755));
            if (r < 0) {
                std.debug.print("[grandchild] ERRNO {d}\n", .{-r});
            } else {
                std.debug.print("[grandchild] OK\n", .{});
            }
        }
        std.process.exit(0);
    }
    _ = linux.syscall4(.wait4, @bitCast(gpid), 0, 0, 0);
    std.process.exit(0);
}

/// Daemon side of an attach: hand over the filter, take the notify fd, and
/// start governing. Runs on the accept thread; supervision gets its own.
fn attach(d: *Daemon, conn: i32) void {
    var frame: [control_frame_max]u8 = undefined;
    const body = readFrame(conn, &frame) orelse {
        _ = linux.close(conn);
        return;
    };

    var parsed = std.json.parseFromSlice(Hello, d.gpa, body, .{}) catch {
        _ = writeFrame(conn, "{\"error\":\"malformed HELLO\"}");
        _ = linux.close(conn);
        return;
    };
    defer parsed.deinit();
    const hello = parsed.value;

    // The policy is resolved against the in-memory set, which is already
    // compiled for this kernel. The session gets its own program rather than a
    // reference into the store, so an overwrite cannot reach a live run: its
    // filter is fixed at exec, and this is that moment.
    const text: ?[]u8 = blk: {
        d.store.lock.lock();
        defer d.store.lock.unlock();
        const p = d.store.lookup(hello.policy) orelse break :blk null;
        if (!p.ready or p.prog == null) break :blk null;
        break :blk d.gpa.dupe(u8, p.text) catch null;
    };
    const authored = text orelse {
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "{{\"error\":\"no policy \\\"{s}\\\" ready to run\"}}", .{hello.policy}) catch
            "{\"error\":\"no such policy\"}";
        _ = writeFrame(conn, msg);
        _ = linux.close(conn);
        return;
    };
    defer d.gpa.free(authored);

    var outcome: Outcome = .{};
    const prog = compileText(d.gpa, authored, hello.policy, &outcome) catch {
        if (outcome.faults) |f| d.gpa.destroy(f);
        _ = writeFrame(conn, "{\"error\":\"policy no longer compiles\"}");
        _ = linux.close(conn);
        return;
    };
    var keep = false;
    defer if (!keep) prog.deinit();

    if (handoverConflict(prog)) |name| {
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(
            &buf,
            "{{\"error\":\"policy watches {s}, which the handover itself uses; the launch would freeze before exec\"}}",
            .{name},
        ) catch "{\"error\":\"policy watches a call the handover needs\"}";
        _ = writeFrame(conn, msg);
        _ = linux.close(conn);
        return;
    }

    const filter = assemble(d.gpa, prog) catch {
        _ = writeFrame(conn, "{\"error\":\"watchlist does not fit a filter\"}");
        _ = linux.close(conn);
        return;
    };
    defer d.gpa.free(filter);

    const session = d.nextSession();
    var reply: [128]u8 = undefined;
    const head = std.fmt.bufPrint(&reply, "{{\"session\":{d}}}", .{session}) catch {
        _ = linux.close(conn);
        return;
    };
    if (!writeFrame(conn, head)) {
        _ = linux.close(conn);
        return;
    }

    // The caller's stdin, stdout and stderr, in that order. They arrive only
    // after the reply above, so a refusal never races the handover.
    var stdio: [3]i32 = .{ -1, -1, -1 };
    for (&stdio) |*fd| fd.* = recvFd(conn);
    defer for (stdio) |fd| {
        if (fd >= 0) _ = linux.close(fd);
    };
    if (stdio[0] < 0 or stdio[1] < 0 or stdio[2] < 0) {
        _ = writeFrame(conn, "{\"error\":\"no stdio from the caller\"}");
        _ = linux.close(conn);
        return;
    }

    // Render argv once, here, so /sessions can hand it back untouched.
    var argv_json: [max_argv_json]u8 = undefined;
    var aw = std.Io.Writer.fixed(&argv_json);
    aw.writeByte('[') catch {};
    for (hello.argv, 0..) |arg, i| {
        if (i != 0) aw.writeByte(',') catch break;
        writeJsonString(&aw, arg) catch break;
    }
    aw.writeByte(']') catch {};

    // Everything the child needs as C strings, built before the fork: a child
    // of a multithreaded process must not allocate, and after the fork this
    // one is also running under its own filter.
    var arena = std.heap.ArenaAllocator.init(d.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const cargv, const cenv, const cwd_z = launchStrings(a, hello) catch {
        _ = writeFrame(conn, "{\"error\":\"argv or environment too large\"}");
        _ = linux.close(conn);
        return;
    };

    // CLOEXEC on both ends: the child hands the listener over this pair and
    // then execs, and the pair must not survive into the target.
    var sv: [2]i32 = undefined;
    if (failed(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv))) {
        _ = writeFrame(conn, "{\"error\":\"no socketpair for the handover\"}");
        _ = linux.close(conn);
        return;
    }

    const child: isize = @bitCast(linux.fork());
    if (child < 0) {
        _ = linux.close(sv[0]);
        _ = linux.close(sv[1]);
        _ = writeFrame(conn, "{\"error\":\"fork failed\"}");
        _ = linux.close(conn);
        return;
    }

    if (child == 0) {
        // Nothing here may allocate, take a lock, or return.
        _ = linux.close(sv[0]);

        // The caller's terminal becomes the target's. The received descriptors
        // are above 2 because this process holds its own 0, 1 and 2, so the
        // duplication cannot clobber a source.
        for (stdio, 0..) |fd, i| {
            if (failed(linux.dup3(fd, @intCast(i), 0))) {
                childSays("[warden] could not attach the caller's stdio\n");
                std.process.exit(126);
            }
            _ = linux.close(fd);
        }

        // The target runs where the caller ran, not where the daemon was
        // started. A relative path in argv means nothing otherwise.
        if (failed(linux.chdir(cwd_z))) {
            childSays("[warden] could not enter the caller's directory\n");
            std.process.exit(126);
        }

        // Its own process group, so the whole tree can be ended together when
        // the caller goes away. The daemon is not a terminal's foreground job,
        // so the target was never going to receive the caller's Ctrl-C.
        _ = linux.setpgid(0, 0);

        // The filter starts here. Only sendmsg, close and execve run under it,
        // which is what handoverConflict refuses a policy for watching.
        const nfd = installFilter(filter);
        if (nfd < 0) {
            childSays("[warden] could not install the filter\n");
            std.process.exit(126);
        }
        sendFd(sv[1], nfd);
        // Required, not optional: a target holding its own listener could
        // answer its own notifications, which is the whole wall gone.
        _ = linux.close(nfd);

        const rc = linux.execve(cargv[0].?, cargv.ptr, cenv.ptr);
        // Why it failed matters more here than anywhere else. A policy that
        // denied the exec and a file that was never executable both end the run
        // before it starts, and only one of them is warden's doing; an operator
        // reading "cannot exec" goes looking in the wrong place.
        // execve only returns on failure, and only as -errno.
        const errno: linux.E = @enumFromInt(@as(u16, @intCast(-@as(isize, @bitCast(rc)))));
        const why: []const u8 = switch (errno) {
            .PERM => "denied: the policy refused this exec",
            .ACCES => "not executable: chmod +x it, or run its interpreter",
            .NOENT => "no such file: not found on PATH or relative to cwd",
            .NOEXEC => "not an executable format, and it has no #! line",
            else => |e| @tagName(e),
        };
        var msg: [512]u8 = undefined;
        childSays(std.fmt.bufPrint(&msg, "[warden] cannot exec {s}: {s}\n", .{
            hello.argv[0], why,
        }) catch "[warden] cannot exec\n");
        std.process.exit(127);
    }

    d.openSession(session, @intCast(child), hello.policy, prog.describe, hello.cwd, aw.buffered());

    _ = linux.close(sv[1]);
    const nfd = recvFd(sv[0]);
    _ = linux.close(sv[0]);
    if (nfd < 0) {
        d.closeSession(session, null);
        _ = writeFrame(conn, "{\"error\":\"the target never handed over its listener\"}");
        _ = linux.close(conn);
        return;
    }

    const notifier = std.Thread.spawn(.{}, superviseThread, .{
        d, session, nfd, conn, prog, @as(i32, @intCast(child)),
    }) catch {
        d.closeSession(session, null);
        _ = linux.close(nfd);
        _ = linux.close(conn);
        return;
    };
    notifier.detach();
    keep = true;
}

/// argv, environment and working directory as the C strings execve wants. Built
/// in the parent: a forked child of a multithreaded process must not allocate.
fn launchStrings(
    a: std.mem.Allocator,
    hello: Hello,
) !struct { [:null]const ?[*:0]const u8, [:null]const ?[*:0]const u8, [*:0]const u8 } {
    const cargv = try a.allocSentinel(?[*:0]const u8, hello.argv.len, null);
    for (hello.argv, 0..) |arg, i| cargv[i] = (try a.dupeZ(u8, arg)).ptr;

    const cenv = try a.allocSentinel(?[*:0]const u8, hello.env.len, null);
    for (hello.env, 0..) |entry, i| cenv[i] = (try a.dupeZ(u8, entry)).ptr;

    return .{ cargv, cenv, (try a.dupeZ(u8, hello.cwd)).ptr };
}

fn acceptLoop(d: *Daemon, lfd: i32) void {
    while (true) {
        const rc = linux.accept(lfd, null, null);
        if (failed(rc)) continue;
        attach(d, @intCast(@as(isize, @bitCast(rc))));
    }
}

fn usage() noreturn {
    std.debug.print(
        \\warden - syscall-level supervision for untrusted processes
        \\
        \\  warden start                  run the daemon: policies, verdicts, UI
        \\  warden run <policy> <cmd>...  run <cmd> governed by <policy>
        \\  warden probe                  self-contained demo, no daemon needed
        \\
    , .{});
    std.process.exit(2);
}

/// Shared by start and probe: the store, the policies on disk, the HTTP server.
fn newDaemon(init: std.process.Init) Daemon {
    var d = Daemon{
        .io = init.io,
        .gpa = init.gpa,
        .store = .{ .gpa = init.gpa, .io = init.io },
    };
    // Policies live under HOME. Without one the store still works, it just
    // does not outlive the daemon, and saying so beats writing somewhere the
    // operator did not ask for.
    if (init.minimal.environ.getPosix("HOME")) |home| {
        const dir = std.fmt.bufPrint(&d.store.dir_buf, "{s}/.warden/policies", .{home}) catch "";
        if (dir.len != 0) {
            if (std.Io.Dir.cwd().createDirPath(init.io, dir)) {
                d.store.dir_len = dir.len;
            } else |e| std.debug.print("[store] {s}: {s}; policies will not persist\n", .{ dir, @errorName(e) });
        }
    } else std.debug.print("[store] no HOME; policies will not persist\n", .{});

    d.ai_endpoint = envNonEmpty(init.minimal.environ, "WARDEN_AI_ENDPOINT");
    d.ai_model = envNonEmpty(init.minimal.environ, "WARDEN_AI_MODEL");
    d.ai_key = envNonEmpty(init.minimal.environ, "WARDEN_AI_KEY");

    return d;
}

fn startDaemon(init: std.process.Init) !void {
    var ai_io: std.Io.Threaded = .init(init.gpa, .{ .async_limit = .limited(8) });
    defer ai_io.deinit();

    var daemon = newDaemon(init);
    daemon.ai_io = ai_io.io();
    daemon.store.loadAll();

    var pbuf: [max_cwd]u8 = undefined;
    const sock = controlPath(init.minimal.environ, &pbuf);
    const lfd = listenControl(sock);
    if (lfd < 0) {
        std.debug.print("cannot listen on {s}\n", .{sock});
        std.process.exit(1);
    }
    std.debug.print("listening on: {s}\n", .{sock});

    const acceptor = try std.Thread.spawn(.{}, acceptLoop, .{ &daemon, lfd });
    acceptor.detach();

    const addr = std.Io.net.IpAddress.parseIp4("127.0.0.1", ui_port) catch unreachable;
    try htz.serve(*Daemon, init.io, addr, &daemon, httpHandler);
}

/// Resolves a bare command name against `path_env` (like a shell's PATH lookup),
/// returning the first executable regular file found. Commands containing `/`
/// are returned unchanged.
fn resolveCommand(cmd: []const u8, path_env: ?[]const u8, buf: []u8) []const u8 {
    if (std.mem.indexOfScalar(u8, cmd, '/') != null) return cmd;
    const path = path_env orelse return cmd;
    var it = std.mem.splitScalar(u8, path, ':');
    while (it.next()) |dir| {
        const base = if (dir.len == 0) "." else dir;
        const cand = std.fmt.bufPrintZ(buf, "{s}/{s}", .{ base, cmd }) catch continue;
        if (failed(linux.access(cand.ptr, linux.X_OK))) continue;
        var stx: linux.Statx = undefined;
        if (failed(linux.statx(linux.AT.FDCWD, cand.ptr, 0, .{ .TYPE = true }, &stx))) continue;
        if (stx.mode & linux.S.IFMT == linux.S.IFREG) return cand;
    }
    return cmd;
}

test resolveCommand {
    // Leaves slash paths untouched and finds executable regular files on PATH.
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    try std.testing.expectEqualStrings("./postinstall.sh", resolveCommand("./postinstall.sh", "/bin", &buf));
    const sh = resolveCommand("sh", "/nonexistent:/bin:/usr/bin", &buf);
    try std.testing.expect(sh[0] == '/' and std.mem.endsWith(u8, sh, "/sh"));
    try std.testing.expectEqualStrings("no_such_warden_bin", resolveCommand("no_such_warden_bin", "/bin", &buf));
}

/// Connects to the daemon's Unix control socket, sends `HELLO` (policy, cwd,
/// argv, env) and stdio descriptors, and blocks until the target exits.
fn runTarget(init: std.process.Init, args: *std.process.Args.Iterator) !void {
    const policy = args.next() orelse usage();

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(init.gpa);
    while (args.next()) |a| try argv.append(init.gpa, a);
    if (argv.items.len == 0) usage();

    var cmd_buf: [std.fs.max_path_bytes]u8 = undefined;
    argv.items[0] = resolveCommand(argv.items[0], init.minimal.environ.getPosix("PATH"), &cmd_buf);

    var pbuf: [max_cwd]u8 = undefined;
    const sock = controlPath(init.minimal.environ, &pbuf);
    const ctl = connectControl(sock);
    if (ctl < 0) {
        std.debug.print("no daemon at {s}; start one with `warden start`\n", .{sock});
        std.process.exit(1);
    }

    var cwd_buf: [max_cwd]u8 = undefined;
    const cwd_len = std.process.currentPath(init.io, &cwd_buf) catch 0;

    const hello = try init.gpa.alloc(u8, control_frame_max);
    defer init.gpa.free(hello);
    var hw = std.Io.Writer.fixed(hello);
    try hw.writeAll("{\"policy\":");
    try writeJsonString(&hw, policy);
    try hw.writeAll(",\"cwd\":");
    try writeJsonString(&hw, cwd_buf[0..cwd_len]);
    try hw.print(",\"pid\":{d},\"argv\":[", .{linux.getpid()});
    for (argv.items, 0..) |a, i| {
        if (i != 0) try hw.writeByte(',');
        try writeJsonString(&hw, a);
    }
    // The target's environment is this process's, not the daemon's. A daemon
    // started from another shell has a different PATH, no NODE_ENV and no
    // HOME, and a build script that inherited it would behave differently
    // under warden than without it — which is the one thing a supervisor must
    // never do.
    try hw.writeAll("],\"env\":[");
    for (init.minimal.environ.block.slice, 0..) |entry, i| {
        if (i != 0) try hw.writeByte(',');
        try writeJsonString(&hw, std.mem.span(entry.?));
    }
    try hw.writeAll("]}");
    if (!writeFrame(ctl, hw.buffered())) {
        std.debug.print("daemon closed the connection\n", .{});
        std.process.exit(1);
    }

    var frame: [1024]u8 = undefined;
    const body = readFrame(ctl, &frame) orelse {
        std.debug.print("daemon closed the connection\n", .{});
        std.process.exit(1);
    };
    const Reply = struct { session: u64 };
    var parsed = std.json.parseFromSlice(Reply, init.gpa, body, .{}) catch {
        // The only other frame the daemon sends here is a refusal, and it says
        // why.
        std.debug.print("{s}\n", .{body});
        std.process.exit(1);
    };
    defer parsed.deinit();

    // The target's stdio is this terminal's, handed over as three descriptors.
    // Nothing else would do: the daemon's own stdout goes wherever the daemon
    // was started, and a build script's output belongs to whoever ran it.
    sendFd(ctl, 0);
    sendFd(ctl, 1);
    sendFd(ctl, 2);

    // Say where the decisions happen. A halted call makes the target look hung
    // with nothing on stdout to explain it, and the operator is the one holding
    // it up: a run that is waiting must say what it is waiting for.
    std.debug.print("[warden] session {d}, {s}\n[warden] frozen calls wait for a decision at {s}\n", .{
        parsed.value.session, policy, ui_url,
    });

    // From here this process exists only to hold the socket open and to carry
    // the exit status back. Closing it is what tells the daemon the operator
    // has gone, and the daemon ends the run when that happens.
    var fbuf: [64]u8 = undefined;
    const bye = readFrame(ctl, &fbuf) orelse {
        std.debug.print("[warden] the daemon ended the session without saying how\n", .{});
        std.process.exit(1);
    };
    var farewell = std.json.parseFromSlice(Farewell, init.gpa, bye, .{}) catch {
        std.debug.print("{s}\n", .{bye});
        std.process.exit(1);
    };
    defer farewell.deinit();
    _ = linux.close(ctl);
    std.process.exit(@intCast(@as(u8, @truncate(@as(u32, @bitCast(farewell.value.exit))))));
}

/// The self-contained demo, and the only end-to-end check that needs no
/// daemon, no policy on disk and no second terminal.
fn runProbe(init: std.process.Init) !void {
    var sv: [2]i32 = undefined;
    if (failed(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &sv)))
        return error.SocketPair;

    // Fork before anything else exists. Once the HTTP server is running this
    // process is multithreaded, and forking then would carry over locks held
    // by threads that do not exist in the child.
    const pid: isize = @bitCast(linux.fork());
    if (pid < 0) return error.Fork;

    if (pid == 0) {
        _ = linux.close(@intCast(sv[0]));
        workloadRoot(init.gpa, sv[1]); // noreturn
    }

    // Supervisor state (not in the workload tree)
    _ = linux.close(@intCast(sv[1]));

    const nfd = recvFd(sv[0]);
    if (nfd < 0) return error.RecvFd;

    const prog = try probeProgram(init.gpa, "supervisor");

    var ai_io: std.Io.Threaded = .init(init.gpa, .{ .async_limit = .limited(8) });
    defer ai_io.deinit();

    var daemon = newDaemon(init);
    daemon.ai_io = ai_io.io();
    daemon.store.loadAll();
    const session = daemon.nextSession();
    daemon.openSession(session, 0, "probe", prog.describe, "/tmp", "[\"warden probe\"]");

    // The notify loop runs on its own OS thread: it blocks in ppoll and in
    // ioctl against a frozen process, and must not share a scheduler with the
    // HTTP server.
    const notifier = try std.Thread.spawn(.{}, superviseThread, .{ &daemon, session, nfd, sv[0], prog, 0 });
    notifier.detach();

    const addr = std.Io.net.IpAddress.parseIp4("127.0.0.1", ui_port) catch unreachable;
    try htz.serve(*Daemon, init.io, addr, &daemon, httpHandler);
}

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    _ = args.skip(); // program name
    const cmd = args.next() orelse usage();

    if (std.mem.eql(u8, cmd, "start")) return startDaemon(init);
    if (std.mem.eql(u8, cmd, "run")) return runTarget(init, &args);
    if (std.mem.eql(u8, cmd, "probe")) return runProbe(init);
    usage();
}

fn superviseThread(d: *Daemon, session: u64, nfd: i32, ctl: i32, prog: Program, child: i32) void {
    var exit_code: ?i32 = null;
    supervise(d, session, nfd, ctl, prog, child, &exit_code) catch {};
    d.closeSession(session, exit_code);

    // The caller is holding the socket open waiting for exactly this, and it
    // is the only thing it will ever hear back.
    if (child != 0) {
        var bye: [64]u8 = undefined;
        const text = std.fmt.bufPrint(&bye, "{{\"exit\":{d}}}", .{exit_code orelse -1}) catch "{\"exit\":-1}";
        _ = writeFrame(ctl, text);
    }
    _ = linux.close(nfd);
    _ = linux.close(ctl);
    prog.deinit();
    if (exit_code) |code| {
        std.debug.print("[supervisor] session {d} ended, exit {d}\n", .{ session, code });
    } else {
        std.debug.print("[supervisor] session {d} ended\n", .{session});
    }
}

