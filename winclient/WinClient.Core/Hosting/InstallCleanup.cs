using System.Text.RegularExpressions;
using WinClient.Core.Update;

namespace WinClient.Core.Hosting;

public static class InstallCleanup
{
    public static IReadOnlyList<string> Select(string appRoot, string keepExecutable, IEnumerable<string> appDirectories, string binRoot, string keepKernelVersion, IEnumerable<string> binDirectories)
    {
        var keep = Path.GetDirectoryName(Path.GetFullPath(keepExecutable))!;
        if (!UpdatePlanner.IsVersionDirectory(appRoot, keep)) return [];
        var selected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var directory in appDirectories)
        {
            var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
            if (UpdatePlanner.IsVersionDirectory(appRoot, path) && !string.Equals(path, keep, StringComparison.OrdinalIgnoreCase)) selected.Add(path);
        }
        if (!string.IsNullOrWhiteSpace(keepKernelVersion))
        {
            var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(binRoot));
            foreach (var directory in binDirectories)
            {
                var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
                var name = Path.GetFileName(path);
                if (string.Equals(Path.GetDirectoryName(path), root, StringComparison.OrdinalIgnoreCase) &&
                    Regex.IsMatch(name, @"^[0-9]+(\.[0-9]+){1,3}$") && !string.Equals(name, keepKernelVersion, StringComparison.OrdinalIgnoreCase)) selected.Add(path);
            }
        }
        return selected.ToArray();
    }
}
