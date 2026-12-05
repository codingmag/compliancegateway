using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ComplianceGate.Checks;

public sealed record TargetFile(string RelativePath, string Content);

public static class TargetFiles
{
    public const int MaxFileBytes = 1024 * 1024;
    public const int MaxTotalBytes = 20 * 1024 * 1024;

    public static IReadOnlyList<TargetFile> Read(string targetDirectory)
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("Secure directory traversal requires macOS or Linux.");
        if (RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64))
            throw new PlatformNotSupportedException("Secure directory traversal is unavailable on this architecture.");

        var root = Path.GetFullPath(targetDirectory);
        // Linux arm64 inherits the ARM open flags. Linux x64 and macOS use different values.
        var (directoryFlag, noFollowFlag, nonBlockFlag) = (OperatingSystem.IsMacOS(), RuntimeInformation.ProcessArchitecture) switch
        {
            (true, _) => (0x100000, 0x100, 4),
            (false, Architecture.Arm64) => (0x4000, 0x8000, 0x800),
            _ => (0x10000, 0x20000, 0x800)
        };
        using var rootHandle = OpenAt(-100, root, directoryFlag | noFollowFlag | nonBlockFlag, rootPath: true);
        var files = new List<TargetFile>();
        long total = 0;
        Visit(rootHandle, "");
        return files.OrderBy(f => f.RelativePath, StringComparer.Ordinal).ToArray();

        void Visit(SafeFileHandle directory, string relativeDirectory)
        {
            var duplicate = Native.dup(directory.DangerousGetHandle().ToInt32());
            if (duplicate < 0) throw new IOException("Unable to duplicate directory handle.");
            var stream = Native.fdopendir(duplicate);
            if (stream == IntPtr.Zero)
            {
                Native.close(duplicate);
                throw new IOException("Unable to enumerate target directory.");
            }
            var entries = new List<(string Name, byte Type)>();
            try
            {
                while (true)
                {
                    Marshal.WriteInt32(OperatingSystem.IsMacOS() ? Native.__error() : Native.__errno_location(), 0);
                    var entry = Native.readdir(stream);
                    if (entry == IntPtr.Zero)
                    {
                        if (Marshal.ReadInt32(OperatingSystem.IsMacOS() ? Native.__error() : Native.__errno_location()) != 0)
                            throw new IOException("Unable to enumerate target directory.");
                        break;
                    }
                    var typeOffset = OperatingSystem.IsMacOS() ? 20 : 18;
                    var nameOffset = OperatingSystem.IsMacOS() ? 21 : 19;
                    var name = Marshal.PtrToStringUTF8(IntPtr.Add(entry, nameOffset));
                    if (string.IsNullOrEmpty(name) || name is "." or "..") continue;
                    if (name.Contains('/') || name.Contains('\0')) throw new IOException("Invalid directory entry.");
                    entries.Add((name, Marshal.ReadByte(entry, typeOffset)));
                }
            }
            finally { Native.closedir(stream); }

            foreach (var (name, type) in entries.OrderBy(e => e.Name, StringComparer.Ordinal))
            {
                if (type == 10) continue; // Symbolic link.
                var relative = relativeDirectory.Length == 0 ? name : relativeDirectory + "/" + name;
                var directoryFd = Native.openat(directory.DangerousGetHandle().ToInt32(), name, directoryFlag | noFollowFlag | nonBlockFlag);
                if (directoryFd >= 0)
                {
                    using var childDirectory = new SafeFileHandle((IntPtr)directoryFd, ownsHandle: true);
                    if (name is not (".git" or "bin" or "obj" or "node_modules" or "__pycache__")) Visit(childDirectory, relative);
                    continue;
                }
                if (Marshal.GetLastPInvokeError() != 20) throw new IOException("Unable to safely open target entry.");
                using var file = OpenAt(directory.DangerousGetHandle().ToInt32(), name, noFollowFlag | nonBlockFlag);
                if (!IsRegularFile(file)) throw new IOException("Target contains a non-regular file.");
                using var input = new FileStream(file, FileAccess.Read);
                if (input.Length > MaxFileBytes || total + input.Length > MaxTotalBytes) throw new IOException("Target exceeds scan size limits.");
                using var buffer = new MemoryStream();
                var chunk = new byte[8192];
                int count;
                while ((count = input.Read(chunk, 0, chunk.Length)) > 0)
                {
                    if (buffer.Length + count > MaxFileBytes || total + buffer.Length + count > MaxTotalBytes)
                        throw new IOException("Target exceeds scan size limits.");
                    buffer.Write(chunk, 0, count);
                }
                total += buffer.Length;
                files.Add(new TargetFile(relative, Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length)));
            }
        }
    }

    private static SafeFileHandle OpenAt(int parent, string path, int flags, bool rootPath = false)
    {
        var fd = rootPath ? Native.open(path, flags) : Native.openat(parent, path, flags);
        if (fd < 0) throw new IOException("Unable to safely open target path.");
        return new SafeFileHandle((IntPtr)fd, ownsHandle: true);
    }

    private static bool IsRegularFile(SafeFileHandle file)
    {
        var buffer = Marshal.AllocHGlobal(512);
        try
        {
            if (Native.fstat(file.DangerousGetHandle().ToInt32(), buffer) != 0) throw new IOException("Unable to inspect target file.");
            var offset = OperatingSystem.IsMacOS() ? 4 : RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 16 : 24;
            var mode = OperatingSystem.IsMacOS() ? (uint)(ushort)Marshal.ReadInt16(buffer, offset) : (uint)Marshal.ReadInt32(buffer, offset);
            return (mode & 0xF000) == 0x8000;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static class Native
    {
        [DllImport("libc", SetLastError = true)] internal static extern int open(string path, int flags);
        [DllImport("libc", SetLastError = true)] internal static extern int openat(int directory, string path, int flags);
        [DllImport("libc", SetLastError = true)] internal static extern int fstat(int file, IntPtr stat);
        [DllImport("libc", SetLastError = true)] internal static extern int dup(int file);
        [DllImport("libc", SetLastError = true)] internal static extern int close(int file);
        [DllImport("libc", SetLastError = true)] internal static extern IntPtr fdopendir(int file);
        [DllImport("libc", SetLastError = true)] internal static extern IntPtr readdir(IntPtr directory);
        [DllImport("libc", SetLastError = true)] internal static extern int closedir(IntPtr directory);
        [DllImport("libc")] internal static extern IntPtr __error();
        [DllImport("libc")] internal static extern IntPtr __errno_location();
    }
}
