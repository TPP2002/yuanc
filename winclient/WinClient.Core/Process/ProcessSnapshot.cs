using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace WinClient.Core.Process;

public sealed record ProcessEntry(int Pid, int ParentPid, long StartTicks, string? Path);
public interface IProcessSnapshot { IReadOnlyList<ProcessEntry> Snapshot(); }

public sealed class SystemProcessSnapshot : IProcessSnapshot
{
    private Dictionary<(int, long), string?> paths = [];
    private int size = 1024 * 1024; // 记住上次够用的大小,不必每轮先试小的
    public IReadOnlyList<ProcessEntry> Snapshot()
    {
        if (IntPtr.Size != 8) return [];
        for (var attempt = 0; attempt < 8; attempt++)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                var status = NtQuerySystemInformation(5, buffer, size, out var required);
                if (status == unchecked((int)0xC0000004)) { size = Math.Max(size * 2, required); continue; }
                if (status != 0) throw new Win32Exception(status);
                var result = new List<ProcessEntry>();
                var nextPaths = new Dictionary<(int, long), string?>();
                var offset = 0;
                while (true)
                {
                    var entry = IntPtr.Add(buffer, offset);
                    var pid = (int)Marshal.ReadInt64(entry, 0x50);
                    var parent = (int)Marshal.ReadInt64(entry, 0x58);
                    var start = Marshal.ReadInt64(entry, 0x20);
                    var key = (pid, start);
                    if (!paths.TryGetValue(key, out var path)) path = pid is 0 or 4 ? null : ReadPath(pid);
                    nextPaths[key] = path;
                    result.Add(new(pid, parent, start, path));
                    var next = Marshal.ReadInt32(entry);
                    if (next == 0) break;
                    offset += next;
                }
                paths = nextPaths;
                return result;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new Win32Exception(unchecked((int)0xC0000004));
    }
    private static string? ReadPath(int pid)
    {
        var handle = OpenProcess(0x1000, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var value = new StringBuilder(32767); var length = value.Capacity;
            return QueryFullProcessImageName(handle, 0, value, ref length) ? value.ToString() : null;
        }
        finally { CloseHandle(handle); }
    }
    [DllImport("ntdll.dll")] private static extern int NtQuerySystemInformation(int type, IntPtr buffer, int length, out int required);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
