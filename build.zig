const std = @import("std");

/// Step to print a message during execution
const PrintStep = struct {
    step: std.Build.Step,
    msg: []const u8,

    pub fn create(b: *std.Build, msg: []const u8) *PrintStep {
        const self = b.allocator.create(PrintStep) catch @panic("OOM");
        self.* = .{
            .step = std.Build.Step.init(.{
                .id = .custom,
                .name = "print",
                .owner = b,
                .makeFn = make,
            }),
            .msg = msg,
        };
        return self;
    }

    fn make(step: *std.Build.Step, _: std.Build.Step.MakeOptions) anyerror!void {
        const self: *PrintStep = @fieldParentPtr("step", step);
        std.debug.print("{s}\n", .{self.msg});
    }
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const start_frontend = PrintStep.create(b, "Building Svelte frontend...");

    // Run npm install first to ensure dependencies are present
    const npm_install = b.addSystemCommand(&.{
        "npm", "install",
        "--silent",
        "--no-audit", "--no-fund"
    });
    npm_install.cwd = b.path("ui");
    npm_install.step.dependOn(&start_frontend.step);

    // Run npm run build
    const npm_build = b.addSystemCommand(&.{
        "npm", "run", "build",
        "--silent", "--", "--logLevel", "error"
    });
    npm_build.cwd = b.path("ui");
    npm_build.step.dependOn(&npm_install.step);

    const finished_frontend = PrintStep.create(b, "Svelte frontend compiled successfully");
    finished_frontend.step.dependOn(&npm_build.step);

    const start_binary = PrintStep.create(b, "Compiling Warden binary...");
    start_binary.step.dependOn(&finished_frontend.step);

    // Define Zig executable
    const exe = b.addExecutable(.{
        .name = "warden",
        .root_module = b.createModule(.{
            .root_source_file = b.path("warden.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    exe.step.dependOn(&start_binary.step);
    b.installArtifact(exe);

    const finished_binary = PrintStep.create(b, "Warden binary compiled successfully");
    finished_binary.step.dependOn(&exe.step);
    b.getInstallStep().dependOn(&finished_binary.step);

    // Run command setup
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());

    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    const run_step = b.step("run", "Run the warden supervisor");
    run_step.dependOn(&run_cmd.step);
}
