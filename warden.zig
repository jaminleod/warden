//! Warden seccomp user-notification probe
//!
//! Requires seccomp user-notif with the CONTINUE flag (kernel >= 5.5)
//!
//! Author: Benjamin MacLeod

const std = @import("std");
const builtin = @import("builtin");
const htz = @import("htz.zig");
const linux = std.os.linux;
const SECCOMP = linux.SECCOMP;
const BPF = linux.BPF;

const frontend_html = @embedFile("ui/dist/index.html");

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
    };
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

fn compile(gpa: std.mem.Allocator, policy: Policy, faults: *Faults) !Program {
    const arena = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena);
    arena.* = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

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

        const rules = entry.rules orelse &[_]Rule{};
        // "no rules" means nothing matches, which under deny means nothing
        // ever halts: a watch that notifies on every call and always continues.
        if (rules.len == 0 and entry.filter == .deny) faults.add(
            .{ .entry = .{ .at = ei, .field = "filter" } },
            "\"deny\" with no rules never halts",
            .{},
        );
        if (entry.rules != null and rules.len == 0) faults.add(
            .{ .entry = .{ .at = ei, .field = "rules" } },
            "\"rules\": [] never matches; omit the key to halt every call",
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

// ---------------------------------------------------------------------------
// Evaluation
//
// Whether a call matches an entry. Everything here is arithmetic and string
// work over values already resolved: scalars come straight off the notify,
// paths are read from the target's memory by the caller, because cBPF cannot
// follow a pointer and the filter has no way to.

/// A predicate can fail to be answerable: a path argument the daemon could not
/// read is neither a match nor a miss. Keeping that distinct from `no` is what
/// stops an unreadable path from being silently treated as "did not match",
/// which under filter: deny would mean continue.
const Match = enum { yes, no, unknown };

const Verdict = enum { cont, halt };

/// What the daemon knows about a frozen call. Path arguments are resolved by
/// the caller; a null path means it could not be read.
const CallView = struct {
    args: [6]u64,
    paths: [6]?[]const u8 = @splat(null),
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

fn checkHolds(c: Check, view: CallView) Match {
    return switch (c.kind) {
        .scalar, .fd => if (scalarHolds(c.op, view.args[c.arg], c.operand)) .yes else .no,
        .flags => if (flagsHold(c.op, view.args[c.arg], c.operand.flags)) .yes else .no,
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

fn decide(w: Watch, view: CallView) Verdict {
    return verdictFor(w, entryMatches(w, view));
}

// ---------------------------------------------------------------------------
// Session feed
//
// Watched calls become JSON the moment they are decided, and every reader gets
// the same bytes: the SSE stream, and (later) the session log on disk. Events
// are serialised once, on the supervisor thread, so a slow reader cannot hold
// up a frozen syscall.

const max_event = 1024;
const feed_capacity = 512;

/// std.Thread.Mutex is gone in 0.16 and std.Io.Mutex wants an Io, which the
/// supervisor thread deliberately does not carry. Every critical section here
/// is a bounded memcpy with no syscall in it, so spinning is honest.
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
        if (json.len > max_event) return;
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

const EventInput = struct {
    session: u64,
    seq: u64,
    pid: u32,
    nr: u32,
    syscall: []const u8,
    verdict: []const u8,
    path: ?[]const u8,
    reason: ?[]const u8,
};

fn formatEvent(io: std.Io, buf: []u8, e: EventInput) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    w.print("{{\"session\":{d},\"seq\":{d},\"time_ms\":{d},\"pid\":{d},\"nr\":{d},\"syscall\":", .{
        e.session, e.seq, nowMs(io), e.pid, e.nr,
    }) catch return buf[0..0];
    writeJsonString(&w, e.syscall) catch return buf[0..0];
    w.print(",\"verdict\":\"{s}\",\"path\":", .{e.verdict}) catch return buf[0..0];
    if (e.path) |pp| writeJsonString(&w, pp) catch return buf[0..0] else w.writeAll("null") catch return buf[0..0];
    w.writeAll(",\"reason\":") catch return buf[0..0];
    if (e.reason) |r| writeJsonString(&w, r) catch return buf[0..0] else w.writeAll("null") catch return buf[0..0];
    w.writeByte('}') catch return buf[0..0];
    return w.buffered();
}

// ---------------------------------------------------------------------------
// Transport
//
// One SSE stream carrying every session, each frame tagged with its session id,
// demuxed into tabs by the UI. Readers poll the ring rather than waiting on a
// condition variable: a reader must never be able to stall the supervisor, and
// the supervisor holds a frozen syscall while it runs.

const Daemon = struct {
    io: std.Io,
    feed: Feed = .{},
    sessions: std.atomic.Value(u64) = .init(0),

    fn nextSession(d: *Daemon) u64 {
        return d.sessions.fetchAdd(1, .monotonic) + 1;
    }
};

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
    // ?after=N resumes; without it the client gets whatever the ring still holds.
    var seq: u64 = if (queryValue(req.path, "after")) |v|
        (std.fmt.parseInt(u64, v, 10) catch 0)
    else
        0;

    try res.status(.ok);
    try res.header("Content-Type", "text/event-stream");
    try res.header("Cache-Control", "no-cache");
    // The UI is served separately during development.
    try res.header("Access-Control-Allow-Origin", "*");
    try res.beginChunked();

    var payload: [max_event]u8 = undefined;
    var frame: [max_event + 64]u8 = undefined;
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

fn httpHandler(d: *Daemon, req: *htz.Request, res: *htz.Response) !void {
    const path = pathOf(req.path);

    if (std.mem.eql(u8, path, "/events")) {
        if (req.method != .GET) return res.fail(.method_not_allowed);
        return streamEvents(d, req, res);
    }

    if (std.mem.eql(u8, path, "/health")) {
        var buf: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&buf, "{{\"ok\":true,\"sessions\":{d},\"events\":{d}}}", .{
            d.sessions.load(.monotonic), d.feed.count(),
        }) catch return res.fail(.internal_error);
        try res.status(.ok);
        try res.contentType(.JSON);
        try res.header("Access-Control-Allow-Origin", "*");
        return res.body(body);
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

/// Read a NUL-terminated string at `addr`. Reads stop at a page boundary so a
/// string near the end of a mapping does not fail because the next page is
/// unmapped.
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
fn resolveView(nfd: i32, req: SECCOMP.notif, w: Watch, scratch: []u8) CallView {
    var view = CallView{ .args = argsOf(req.data) };

    var wanted = [_]bool{false} ** 6;
    var any = false;
    for (w.clauses) |cl| for (cl.checks) |c| {
        if (c.kind == .path) {
            wanted[c.arg] = true;
            any = true;
        }
    };
    if (!any) return view;

    const memfd = openTargetMem(req.pid) orelse return view;
    defer _ = linux.close(memfd);

    var used: usize = 0;
    for (wanted, 0..) |need, i| {
        if (!need) continue;
        if (used >= scratch.len) break;
        const room = @min(scratch.len - used, std.fs.max_path_bytes);
        const got = readCStringAt(memfd, view.args[i], scratch[used..][0..room]) orelse continue;
        view.paths[i] = got;
        used += got.len;
    }

    // Everything above is only trustworthy if the notification is still the
    // one we were answering. If it is not, discard the paths and let the call
    // resolve as undecidable, which halts.
    if (!notifIdValid(nfd, req.id)) view.paths = @splat(null);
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

// Demo supervisor: policy decides continue or halt, a human decides a halt.
fn supervise(d: *Daemon, session: u64, nfd: i32, ctl: i32, prog: Program, deny: bool) !void {
    var scratch: [std.fs.max_path_bytes]u8 = undefined;
    var seq: u64 = 0;
    while (true) {
        // Watch the control socket alongside the listener. Not every kernel
        // wakes a seccomp listener when the last task using the filter exits
        // (this WSL2 6.6 does not), so the session's lifetime comes from the
        // socket the launcher holds: when the target tree is gone it closes,
        // and that is the session ending.
        var pfd = [_]linux.pollfd{
            .{ .fd = nfd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = ctl, .events = linux.POLL.IN, .revents = 0 },
        };
        if (failed(linux.ppoll(&pfd, 2, null, null))) return;

        // A closed peer shows up as HUP, or as readable with nothing to read.
        const dead = linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL;
        if (pfd[1].revents & (dead | linux.POLL.IN) != 0) return;
        if (pfd[0].revents & dead != 0) return;
        if (pfd[0].revents & linux.POLL.IN == 0) continue;

        var req = std.mem.zeroes(SECCOMP.notif);
        if (failed(linux.ioctl(nfd, SECCOMP.IOCTL_NOTIF.RECV, @intFromPtr(&req)))) return;

        const watch = prog.find(@intCast(req.data.nr)) orelse continue;
        const view = resolveView(nfd, req, watch.*, &scratch);
        const verdict = decide(watch.*, view);

        var ebuf: [max_event]u8 = undefined;
        const base = EventInput{
            .session = session,
            .seq = seq,
            .pid = req.pid,
            .nr = @intCast(req.data.nr),
            .syscall = watch.syscall,
            .verdict = @tagName(verdict),
            .path = view.paths[1],
            .reason = watch.reason,
        };
        d.feed.publish(formatEvent(d.io, &ebuf, base));
        seq += 1;

        std.debug.print("[supervisor] {s}({s}) pid={d} -> {s}\n", .{
            watch.syscall,
            view.paths[1] orelse "<unreadable>",
            req.pid,
            @tagName(verdict),
        });

        var resp = std.mem.zeroes(SECCOMP.notif_resp);
        resp.id = req.id;
        if (verdict == .halt) {
            // Where the UI asks. The freeze costs the target nothing: the
            // thread is in interruptible sleep until the verdict arrives, so
            // the pause here stands in for however long a human takes.
            sleepMs(d.io, 1500);

            var resolved = base;
            resolved.seq = seq;
            if (deny) {
                resp.@"error" = -@as(i32, @intFromEnum(linux.E.PERM));
                resolved.verdict = "deny";
            } else {
                resp.flags = SECCOMP.USER_NOTIF_FLAG_CONTINUE;
                resolved.verdict = "allow";
            }
            d.feed.publish(formatEvent(d.io, &ebuf, resolved));
            seq += 1;
            std.debug.print("[supervisor]   {s}\n", .{resolved.verdict});
        } else {
            resp.flags = SECCOMP.USER_NOTIF_FLAG_CONTINUE;
        }
        if (failed(linux.ioctl(nfd, SECCOMP.IOCTL_NOTIF.SEND, @intFromPtr(&resp))))
            std.debug.print("[supervisor] NOTIF_SEND failed\n", .{});
    }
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

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    _ = args.skip(); // Program name
    const deny = if (args.next()) |a| std.mem.eql(u8, a, "deny") else false;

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
    defer prog.deinit();

    var daemon = Daemon{ .io = init.io };
    const session = daemon.nextSession();

    // The notify loop runs on its own OS thread: it blocks in ppoll and in
    // ioctl against a frozen process, and must not share a scheduler with the
    // HTTP server.
    const notifier = try std.Thread.spawn(.{}, superviseThread, .{ &daemon, session, nfd, sv[0], prog, deny });
    notifier.detach();

    const addr = std.Io.net.IpAddress.parseIp4("127.0.0.1", 7878) catch unreachable;
    try htz.serve(*Daemon, init.io, addr, &daemon, httpHandler);
}

fn superviseThread(d: *Daemon, session: u64, nfd: i32, ctl: i32, prog: Program, deny: bool) void {
    supervise(d, session, nfd, ctl, prog, deny) catch {};
    std.debug.print("[supervisor] session {d} ended\n", .{session});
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

/// The policy is refused, and some fault says `needle`. Which fault it is does
/// not matter here; the one-pass test below is where the paths are the point.
fn expectFault(src: []const u8, needle: []const u8) !void {
    const gpa = std.testing.allocator;
    var parsed = try parsePolicy(gpa, src, null);
    defer parsed.deinit();
    var faults: Faults = .{};
    try std.testing.expectError(error.InvalidPolicy, compile(gpa, parsed.value, &faults));
    for (0..faults.len) |i| {
        if (std.mem.indexOf(u8, faults.message(i), needle) != null) return;
    }
    std.debug.print("\n  wanted a fault containing: {s}\n", .{needle});
    for (0..faults.len) |i|
        std.debug.print("  got: {s}: {s}\n", .{ faults.path(i), faults.message(i) });
    return error.TestExpectedFault;
}

test "compiles the readme example" {
    const gpa = std.testing.allocator;
    var parsed = try parsePolicy(gpa, example_policy, null);
    defer parsed.deinit();
    var faults: Faults = .{};
    const prog = try compile(gpa, parsed.value, &faults);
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
    var faults: Faults = .{};
    const prog = blk: {
        var parsed = try parsePolicy(gpa, example_policy, null);
        defer parsed.deinit(); // policy text is gone before the program is used
        break :blk try compile(gpa, parsed.value, &faults);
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
        "{\"describe\":\"d\",\"watchlist\":[{\"syscall\":\"openat\"}," ++
            "{\"syscall\":\"openat\",\"filter\":\"deny\",\"rules\":[{\"args\":" ++
            "[{\"arg\":0,\"kind\":\"scalar\",\"op\":\"eq\",\"value\":1}]}]}]}",
        "already watched at watchlist[0]",
    );
}

test "every fault in one pass, each addressed to the field that caused it" {
    const gpa = std.testing.allocator;
    // Four separate mistakes across three entries, one of them in an entry
    // that also failed to resolve: an author fixing these should see all four
    // on one save, and the UI should be able to paint each onto its own row.
    const src =
        \\{"describe":"d","watchlist":[
        \\  {"syscall":"conect"},
        \\  {"syscall":"openat","rules":[{"args":[
        \\    {"arg":1,"kind":"path","op":"under","value":"var/log"},
        \\    {"arg":2,"kind":"flags","op":"has_any","value":["O_NOPE"]}
        \\  ]}]},
        \\  {"syscall":"execve","filter":"deny"}
        \\]}
    ;
    var parsed = try parsePolicy(gpa, src, null);
    defer parsed.deinit();
    var faults: Faults = .{};
    try std.testing.expectError(error.InvalidPolicy, compile(gpa, parsed.value, &faults));

    const want = [_][]const u8{
        "watchlist[0].syscall",
        "watchlist[1].rules[0].args[0]",
        "watchlist[1].rules[0].args[1]",
        "watchlist[2].filter",
    };
    try std.testing.expectEqual(want.len, faults.len);
    for (want, 0..) |path, i| try std.testing.expectEqualStrings(path, faults.path(i));

    // The location is the path, so it is not repeated in the prose.
    for (0..faults.len) |i|
        try std.testing.expect(std.mem.indexOf(u8, faults.message(i), "watchlist[1]") == null);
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
    var faults: Faults = .{};
    const prog = try compile(gpa, parsed.value, &faults);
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

// ---------------------------------------------------------------------------
// Filter tests
//
// Enough of the cBPF machine to run a seccomp filter: word loads from
// seccomp_data, immediate compares, returns. Running the real filter against
// synthetic calls is the only way to check it without root, a fork, and a
// kernel, so the assembler is tested against its own semantics rather than
// against a picture of the instructions it emitted.

const Run = struct { ret: u32, steps: usize };

fn runFilter(filter: []const sock_filter, data: SECCOMP.data) Run {
    const bytes = std.mem.asBytes(&data);
    var acc: u32 = 0;
    var pc: usize = 0;
    var steps: usize = 0;
    while (true) {
        if (pc >= filter.len) @panic("ran off the end of the filter");
        steps += 1;
        if (steps > BPF.MAXINSNS) @panic("filter did not terminate");
        const in = filter[pc];
        switch (in.code) {
            BPF.LD | BPF.W | BPF.ABS => {
                acc = std.mem.readInt(u32, bytes[in.k..][0..4], builtin.cpu.arch.endian());
                pc += 1;
            },
            BPF.JMP | BPF.JEQ | BPF.K => pc += 1 + if (acc == in.k) in.jt else in.jf,
            BPF.JMP | BPF.JGT | BPF.K => pc += 1 + if (acc > in.k) in.jt else in.jf,
            BPF.JMP | BPF.JGE | BPF.K => pc += 1 + if (acc >= in.k) in.jt else in.jf,
            BPF.JMP | BPF.JA => pc += 1 + in.k,
            BPF.RET | BPF.K => return .{ .ret = in.k, .steps = steps },
            else => @panic("interpreter does not implement this opcode"),
        }
    }
}

fn callOf(nr: u32) SECCOMP.data {
    var d = std.mem.zeroes(SECCOMP.data);
    d.nr = @intCast(nr);
    d.arch = AUDIT_ARCH;
    return d;
}

/// A policy watching exactly `names`, for building filters in tests.
fn policyWatching(buf: []u8, names: []const []const u8) []const u8 {
    const head = "{\"describe\":\"t\",\"watchlist\":[";
    @memcpy(buf[0..head.len], head);
    var w: usize = head.len;
    for (names, 0..) |n, i| {
        const part = std.fmt.bufPrint(buf[w..], "{s}{{\"syscall\":\"{s}\"}}", .{
            if (i == 0) "" else ",",
            n,
        }) catch unreachable;
        w += part.len;
    }
    buf[w] = ']';
    buf[w + 1] = '}';
    return buf[0 .. w + 2];
}

fn buildFilter(gpa: std.mem.Allocator, names: []const []const u8) !struct { Program, []sock_filter } {
    var buf: [16384]u8 = undefined;
    var parsed = try parsePolicy(gpa, policyWatching(&buf, names), null);
    defer parsed.deinit();
    var faults: Faults = .{};
    const prog = try compile(gpa, parsed.value, &faults);
    errdefer prog.deinit();
    return .{ prog, try assemble(gpa, prog) };
}

test "the filter notifies on exactly the watchlist" {
    const gpa = std.testing.allocator;
    const names = [_][]const u8{
        "openat", "execve", "execveat", "connect", "socket",
        "bind",   "ptrace", "mkdirat",  "sendto",  "clone",
    };
    const prog, const filter = try buildFilter(gpa, &names);
    defer prog.deinit();
    defer gpa.free(filter);

    // Every syscall number the target has, checked against the watchlist. This
    // is the property that matters: the tree and the list agree everywhere.
    for (0..600) |n| {
        const nr: u32 = @intCast(n);
        const want: u32 = if (prog.find(nr) != null) SECCOMP.RET.USER_NOTIF else SECCOMP.RET.ALLOW;
        const got = runFilter(filter, callOf(nr));
        if (got.ret != want) {
            std.debug.print("\n  nr={d}: filter said 0x{x}, watchlist says 0x{x}\n", .{ nr, got.ret, want });
            return error.TestUnexpectedResult;
        }
    }
}

test "an empty watchlist passes everything" {
    const gpa = std.testing.allocator;
    const prog, const filter = try buildFilter(gpa, &[_][]const u8{});
    defer prog.deinit();
    defer gpa.free(filter);
    for ([_]u32{ 0, 34, 56, 221, 599 }) |nr|
        try std.testing.expectEqual(SECCOMP.RET.ALLOW, runFilter(filter, callOf(nr)).ret);
}

test "a foreign ABI is killed, not trusted" {
    const gpa = std.testing.allocator;
    const prog, const filter = try buildFilter(gpa, &[_][]const u8{"openat"});
    defer prog.deinit();
    defer gpa.free(filter);

    // The watched call under another ABI, where that number means something
    // else entirely.
    var foreign = callOf(@intFromEnum(linux.SYS.openat));
    foreign.arch = if (AUDIT_ARCH == 0xC000_003E) 0xC000_00B7 else 0xC000_003E;
    try std.testing.expectEqual(SECCOMP.RET.KILL_PROCESS, runFilter(filter, foreign).ret);

    // And the x32 ABI, which reports the same arch as x86_64.
    if (has_x32) {
        var x32 = callOf(@intFromEnum(linux.SYS.openat) | x32_syscall_bit);
        x32.arch = AUDIT_ARCH;
        try std.testing.expectEqual(SECCOMP.RET.KILL_PROCESS, runFilter(filter, x32).ret);
    }
}

test "rejecting an unwatched call stays cheap as the watchlist grows" {
    const gpa = std.testing.allocator;
    // Take a wide spread of real names off this target.
    var names: [128][]const u8 = undefined;
    for (0..names.len) |i| names[i] = syscall_names[i * (syscall_names.len / names.len)];

    const prog, const filter = try buildFilter(gpa, &names);
    defer prog.deinit();
    defer gpa.free(filter);

    // log2(128) is 7, so a handful of compares per level and nothing like the
    // 128 a linear chain would walk.
    var worst: usize = 0;
    for (0..600) |n| worst = @max(worst, runFilter(filter, callOf(@intCast(n))).steps);
    try std.testing.expect(worst <= 5 * std.math.log2_int_ceil(usize, names.len + 1) + preamble_len);
}

test "the whole syscall table compiles and stays correct" {
    const gpa = std.testing.allocator;
    var names: [512][]const u8 = undefined;
    var n: usize = 0;
    for (syscall_names) |cand| {
        if (n == names.len) break;
        if (syscallNumber(cand) == null) continue;
        names[n] = cand;
        n += 1;
    }
    const built = buildFilter(gpa, names[0..n]);
    if (built) |ok| {
        const prog, const filter = ok;
        defer prog.deinit();
        defer gpa.free(filter);
        // If it did fit, it still has to be correct.
        for (0..600) |i| {
            const nr: u32 = @intCast(i);
            const want: u32 = if (prog.find(nr) != null) SECCOMP.RET.USER_NOTIF else SECCOMP.RET.ALLOW;
            try std.testing.expectEqual(want, runFilter(filter, callOf(nr)).ret);
        }
    } else |e| {
        // Only MAXINSNS can turn it down now; the 8-bit jump ceiling is gone.
        try std.testing.expectEqual(error.WatchlistTooLarge, e);
    }
}

fn viewOf(args: [6]u64, path: ?[]const u8) CallView {
    var v = CallView{ .args = args };
    v.paths[1] = path;
    return v;
}

test "path predicates hold at the boundary and after traversal" {
    // The prefix bug: /var/logger is not under /var/log.
    try std.testing.expect(pathHolds(.under, "/var/log/syslog", "/var/log"));
    try std.testing.expect(pathHolds(.under, "/var/log", "/var/log"));
    try std.testing.expect(!pathHolds(.under, "/var/logger/x", "/var/log"));

    // Traversal, which is the whole reason paths are normalised first.
    try std.testing.expect(!pathHolds(.under, "/var/log/../../etc/shadow", "/var/log"));
    try std.testing.expect(pathHolds(.under, "/var/log/../log/syslog", "/var/log"));
    try std.testing.expect(!pathHolds(.not_under, "/var/log/./a//b", "/var/log"));

    // eq compares the normalised path, so these are the same file.
    try std.testing.expect(pathHolds(.eq, "/usr//bin/./gzip", "/usr/bin/gzip"));

    // glob does not cross a separator; under is how you say "and below".
    try std.testing.expect(pathHolds(.glob, "/var/log/syslog.1", "/var/log/*"));
    try std.testing.expect(!pathHolds(.glob, "/var/log/nginx/access", "/var/log/*"));
    try std.testing.expect(pathHolds(.glob, "/var/log/a.log", "/var/log/*.log"));
}

test "normalizePath" {
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("/a/b", normalizePath(&buf, "/a//b/"));
    try std.testing.expectEqualStrings("/a", normalizePath(&buf, "/a/b/.."));
    try std.testing.expectEqualStrings("/", normalizePath(&buf, "/.."));
    try std.testing.expectEqualStrings("/etc", normalizePath(&buf, "/a/../../etc"));
    try std.testing.expectEqualStrings("../x", normalizePath(&buf, "../x"));
}

test "scalar and flag predicates" {
    const wronly_append: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .WRONLY, .APPEND = true }));
    const rdonly: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .RDONLY }));

    const wr = flagByName("O_WRONLY").?;
    const ap = flagByName("O_APPEND").?;
    const tr = flagByName("O_TRUNC").?;

    try std.testing.expect(flagsHold(.has_all, wronly_append, &.{ wr, ap }));
    try std.testing.expect(!flagsHold(.has_all, wronly_append, &.{ wr, tr }));
    try std.testing.expect(flagsHold(.has_any, wronly_append, &.{ tr, ap }));
    try std.testing.expect(flagsHold(.has_none, wronly_append, &.{tr}));
    // O_RDONLY is zero, so this only works because flags carry a mask.
    try std.testing.expect(flagsHold(.has_all, rdonly, &.{flagByName("O_RDONLY").?}));
    try std.testing.expect(!flagsHold(.has_all, wronly_append, &.{flagByName("O_RDONLY").?}));

    try std.testing.expect(scalarHolds(.eq, 2, .{ .int = 2 }));
    try std.testing.expect(scalarHolds(.in, 3, .{ .ints = &.{ 1, 3, 5 } }));
    try std.testing.expect(!scalarHolds(.in, 4, .{ .ints = &.{ 1, 3, 5 } }));
    // AT_FDCWD survives the round trip as an unsigned slot.
    try std.testing.expect(scalarHolds(.eq, @bitCast(@as(i64, -100)), .{ .int = @bitCast(@as(i64, -100)) }));
}

test "verdicts, including calls that could not be decided" {
    const gpa = std.testing.allocator;
    var parsed = try parsePolicy(gpa, example_policy, null);
    defer parsed.deinit();
    var faults: Faults = .{};
    const prog = try compile(gpa, parsed.value, &faults);
    defer prog.deinit();

    const openat = prog.find(@intFromEnum(linux.SYS.openat)).?;
    const wronly: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .WRONLY }));
    const rdonly: u64 = @as(u32, @bitCast(linux.O{ .ACCMODE = .RDONLY }));

    // filter: allow -> a matching call continues, anything else halts.
    try std.testing.expectEqual(Verdict.cont, decide(openat.*, viewOf(.{ 0, 0, wronly, 0, 0, 0 }, "/var/log/syslog")));
    try std.testing.expectEqual(Verdict.halt, decide(openat.*, viewOf(.{ 0, 0, wronly, 0, 0, 0 }, "/etc/shadow")));
    try std.testing.expectEqual(Verdict.halt, decide(openat.*, viewOf(.{ 0, 0, rdonly, 0, 0, 0 }, "/var/log/syslog")));

    // An unreadable path halts under either filter. Treating it as "did not
    // match" would let a deny entry continue a call nobody ever judged.
    try std.testing.expectEqual(Verdict.halt, decide(openat.*, viewOf(.{ 0, 0, wronly, 0, 0, 0 }, null)));

    var denying = openat.*;
    denying.filter = .deny;
    try std.testing.expectEqual(Verdict.halt, decide(denying, viewOf(.{ 0, 0, wronly, 0, 0, 0 }, "/var/log/syslog")));
    try std.testing.expectEqual(Verdict.cont, decide(denying, viewOf(.{ 0, 0, wronly, 0, 0, 0 }, "/etc/shadow")));
    try std.testing.expectEqual(Verdict.halt, decide(denying, viewOf(.{ 0, 0, wronly, 0, 0, 0 }, null)));

    // No rules: every occurrence halts.
    try std.testing.expectEqual(Verdict.halt, decide(prog.find(@intFromEnum(linux.SYS.connect)).?.*, viewOf(@splat(0), null)));

    try expectFault(oneEntry("{\"syscall\":\"connect\",\"filter\":\"deny\"}"), "never halts");
}
