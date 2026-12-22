// Uses the .NET Framework supplied with Windows. No installer network access here.
using System;
using System.IO;
using System.IO.Compression;

class Unpack {
    static long budget = 1500L * 1024 * 1024;
    static void Expand(string archive, string root) {
        // Validate relative components before joining. GetFullPath may
        // expand a short TEMP alias differently as directories appear.
        char[] invalid = Path.GetInvalidFileNameChars();
        using (var zip = ZipFile.OpenRead(archive)) {
            foreach (var entry in zip.Entries) {
                string name = entry.FullName;
                if (name.Contains(":") || name.Contains("\\") || name.StartsWith("/")
                    || name.Contains("../") || (budget -= entry.Length) < 0)
                    throw new InvalidDataException("Invalid archive member");
                foreach (string part in name.TrimEnd('/').Split('/')) {
                    if (part.Length == 0 || part.EndsWith(".") || part.EndsWith(" ")
                        || part.IndexOfAny(invalid) >= 0)
                        throw new InvalidDataException("Invalid archive path");
                }
                if (name.EndsWith("/")) continue;
                // All archives are digest-pinned before this process starts.
                if (archive == "python.zip" && name == "sqlite3.dll") continue;
                if (archive == "sqlite.zip" && name != "sqlite3.dll") continue;
                if (name == "PySide6/vcomp140.dll" || name == "shiboken6/vcomp140.dll")
                    continue;
                string target = Path.Combine(root, name);
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                entry.ExtractToFile(target, false);
            }
        }
    }

    static void CheckFile(string path, string expected) {
        using (var hash = System.Security.Cryptography.SHA256.Create())
        using (var input = File.OpenRead(path)) {
            var value = BitConverter.ToString(hash.ComputeHash(input)).Replace("-", "");
            if (!String.Equals(value, expected, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unexpected native runtime digest");
        }
    }

    public static int Main() {
        try {
            Directory.CreateDirectory("stage");
            Expand("python.zip", "stage");
            Expand("sqlite.zip", "stage");
            const string packages = @"stage\packages";
            Expand("project.whl", packages);
            for (int i = 0; i < 22; i++)
                Expand("vendor" + i + ".whl", packages);
            var copies = Directory.GetFiles("stage", "vcomp140.dll", SearchOption.AllDirectories);
            if (copies.Length != 1 || !String.Equals(copies[0],
                @"stage\packages\sklearn\.libs\vcomp140.dll", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unexpected OpenMP library");
            CheckFile(copies[0], "294397f642d824a97de354aa625f993a97f34d729eca1bde56d5a897ae574888");
            CheckFile(@"stage\sqlite3.dll", "1f6993a4eb45403b6bf7145a1f08193634aea21b69b84ee8ce5ce2861e7ac94d");
            File.WriteAllText(@"stage\python314._pth", "python314.zip\r\n.\r\npackages\r\n");
            return 0;
        } catch (Exception error) {
            Console.Error.WriteLine(error);
            return 1;
        }
    }
}
