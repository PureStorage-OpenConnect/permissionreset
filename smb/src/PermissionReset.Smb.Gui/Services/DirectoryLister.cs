using System.IO;
using System.IO.Enumeration;

namespace PermissionReset.Smb.Gui.Services;

// One name in a folder. Only names and the directory bit: descriptors come from `inspect`, never
// from here (the console reads no ACL itself).
public sealed record DirEntry(string Name, string FullPath, bool IsDirectory, bool IsReparse);

public interface IDirectoryLister
{
    // Lists the folder's entries, folders first then by name, or throws IOException or
    // UnauthorizedAccessException.
    IReadOnlyList<DirEntry> List(string path);
}

public sealed class FileSystemLister : IDirectoryLister
{
    public IReadOnlyList<DirEntry> List(string path)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = false, AttributesToSkip = 0, RecurseSubdirectories = false };
        var entries = new FileSystemEnumerable<DirEntry>(path,
            (ref FileSystemEntry e) => new DirEntry(e.FileName.ToString(), e.ToFullPath(), e.IsDirectory,
                (e.Attributes & FileAttributes.ReparsePoint) != 0), options);
        return Sort(entries);
    }

    public static IReadOnlyList<DirEntry> Sort(IEnumerable<DirEntry> entries) =>
        entries.OrderByDescending(e => e.IsDirectory).ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase).ToList();
}
