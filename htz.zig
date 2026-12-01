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

//! Simple HTTP library

const std = @import("std");

const HEADER_LIMIT = 64;

pub const Method = enum { GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, OTHER };

pub const Status = enum(u16) {
    ok = 200,
    not_modified = 304,
    bad_request = 400,
    forbidden = 403,
    not_found = 404,
    method_not_allowed = 405,
    conflict = 409,
    header_fields_too_large = 431,
    internal_error = 500,

    pub fn reason(s: Status) []const u8 {
        return switch (s) {
            .ok => "OK",
            .not_modified => "Not Modified",
            .bad_request => "Bad Request",
            .forbidden => "Forbidden",
            .not_found => "Not Found",
            .method_not_allowed => "Method Not Allowed",
            .conflict => "Conflict",
            .header_fields_too_large => "Request Header Fields Too Large",
            .internal_error => "Internal Error",
        };
    }
};

pub const ContentType = enum {
    HTML, CSS, JS, JSON, SVG, PNG, JPG, ICO, WASM, TEXT, BINARY,

    pub fn forExtension(ext: []const u8) ContentType {
        const e = if (ext.len > 0 and ext[0] == '.') ext[1..] else ext;
        const map = std.StaticStringMap(ContentType).initComptime(.{
            .{ "html", .HTML }, .{ "htm", .HTML },
            .{ "css", .CSS },
            .{ "js", .JS },
            .{ "json", .JSON },
            .{ "svg", .SVG },
            .{ "png", .PNG },
            .{ "jpg", .JPG }, .{ "jpeg", .JPG },
            .{ "ico", .ICO },
            .{ "wasm", .WASM },
            .{ "txt", .TEXT },
        });
        return map.get(e) orelse .TEXT;
    }
    pub fn forFile(name: []const u8) ContentType {
        return forExtension(std.fs.path.extension(name));
    }
    pub fn string(ct: ContentType) []const u8 {
        return switch (ct) {
            .HTML => "text/html",
            .CSS => "text/css",
            .JS => "application/javascript",
            .JSON => "application/json",
            .SVG => "image/svg+xml",
            .PNG => "image/png",
            .JPG => "image/jpeg",
            .ICO => "image/x-icon",
            .WASM => "application/wasm",
            .TEXT => "text/plain",
            .BINARY => "application/octet-stream",
        };
    }
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const Request = struct {
    method: Method,
    path: []const u8,
    headers: []const Header,
    body: *std.Io.Reader,

    pub fn header(req: *const Request, name: []const u8) ?[]const u8 {
        for (req.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name))
                return h.value;
        }
        return null;
    }
};

pub const Response = struct {
    const BodyMode = enum { none, fixed, chunked, done };

    mode: BodyMode = .none,
    writer: *std.Io.Writer,

    pub fn status(res: *Response, code: Status) !void {
        std.debug.assert(res.mode != .done);
        try res.writer.print("HTTP/1.1 {d} {s}\r\n",
            .{ @intFromEnum(code), code.reason() });
    }
    pub fn header(res: *Response, name: []const u8, value: []const u8) !void {
        std.debug.assert(res.mode != .done);
        try res.writer.print("{s}: {s}\r\n", .{ name, value });
    }
    pub fn finish(res: *Response) !void {
        std.debug.assert(res.mode != .done);
        try res.writer.writeAll("\r\n");
        res.mode = .done;
    }
    pub fn contentType(res: *Response, ct: ContentType) !void {
        std.debug.assert(res.mode != .done);
        try res.writer.print("Content-Type: {s}\r\n", .{ ct.string() });
    }
    pub fn body(res: *Response, bytes: []const u8) !void {
        std.debug.assert(res.mode == .none);
        res.mode = .fixed;
        try res.writer.print("Content-Length: {d}\r\n", .{ bytes.len });
        try res.writer.writeAll("\r\n");
        try res.writer.writeAll(bytes);
    }
    pub fn bodyWriter(res: *Response, len: usize) !*std.Io.Writer {
        std.debug.assert(res.mode == .none);
        res.mode = .fixed;
        try res.writer.print("Content-Length: {d}\r\n", .{ len });
        try res.writer.writeAll("\r\n");
        return res.writer;
    }
    pub fn beginChunked(res: *Response) !void {
        std.debug.assert(res.mode == .none);
        res.mode = .chunked;
        try res.writer.writeAll("Transfer-Encoding: chunked\r\n\r\n");
    }
    pub fn writeChunk(res: *Response, bytes: []const u8) !void {
        std.debug.assert(res.mode == .chunked);
        try res.writer.print("{x}\r\n", .{ bytes.len });
        try res.writer.writeAll(bytes);
        try res.writer.writeAll("\r\n");
    }
    pub fn endChunked(res: *Response) !void {
        std.debug.assert(res.mode == .chunked);
        try res.writer.writeAll("0\r\n\r\n");
    }
    pub fn fail(res: *Response, code: Status) !void {
        std.debug.assert(res.mode == .none);
        try res.status(code);
        try res.contentType(.TEXT);
        const phrase = code.reason();
        try res.body(phrase);
    }
};

pub fn Handler(comptime Ctx: type) type {
    return *const fn(ctx: Ctx, req: *Request, res: *Response) anyerror!void;
}

pub fn serve(
    comptime Ctx: type,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    ctx: Ctx,
    handler: Handler(Ctx)
) !void {
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    std.debug.print("serving on: http://{f}\n", .{ addr });

    var group: std.Io.Group = .init;
    defer group.await(io) catch {};

    const Runner = struct {
        fn run(i: std.Io, s: std.Io.net.Stream, c: Ctx, h: Handler(Ctx)) void {
            dispatch(Ctx, i, s, c, h) catch |err|
                std.debug.print("err: {}\n", .{err});
        }
    };

    while (true) {
        const stream = try server.accept(io);
        try group.concurrent(io, Runner.run, .{ io, stream, ctx, handler });
    }
}

fn dispatch(
    comptime Ctx: type,
    io: std.Io,
    stream: std.Io.net.Stream,
    ctx: Ctx,
    handler: Handler(Ctx)
) !void {
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    var writer = stream.writer(io, &wbuf);

    while (true) {
        const line = reader.interface.takeDelimiter('\n') catch break orelse break;
        const trimmed = std.mem.trimEnd(u8, line, "\r");
        const method, const path = parseRequestLine(trimmed) catch break;

        var headers: [HEADER_LIMIT]Header = undefined;
        var n: usize = 0;
        while (reader.interface.takeDelimiter('\n')) |maybe_header| {
            const header_line = maybe_header orelse break;
            if (std.mem.trimEnd(u8, header_line, "\r").len == 0) break;
            if (n >= HEADER_LIMIT) return error.TooManyHeaders;
            headers[n] = try parseHeaderLine(header_line);
            n += 1;
        }
        else |_| break;

        var req: Request = .{
            .method = method,
            .path = path,
            .headers = headers[0..n],
            .body = &reader.interface
        };
        var res: Response = .{ .writer = &writer.interface };

        try handler(ctx, &req, &res);
        try writer.interface.flush();

        if (wantsClose(&req)) break;
    }
}

fn wantsClose(req: *const Request) bool {
    const c = req.header("connection") orelse return false;
    return std.ascii.eqlIgnoreCase(c, "close");
}

fn parseRequestLine(line: []const u8) !struct { Method, []const u8 } {
    var it = std.mem.splitScalar(u8, line, ' ');
    const method_str = it.next() orelse return error.MalformedRequest;
    const path = it.next() orelse return error.MalformedRequest;
    const method = std.meta.stringToEnum(Method, method_str) orelse .OTHER;
    return .{ method, path };
}

fn parseHeaderLine(line: []const u8) !Header {
    const i = std.mem.indexOfScalar(u8, line, ':') orelse
        return error.MalformedRequest;
    const name = line[0..i];
    const value = std.mem.trim(u8, line[i+1..], " \r");
    return .{ .name = name, .value = value };
}
