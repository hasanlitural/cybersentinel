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
                string target = Path.Combine(root, name);
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                entry.ExtractToFile(target, false);
            }
        }
    }

    public static int Main() {
        try {
            Directory.CreateDirectory("stage");
            Expand("python.zip", "stage");
            const string packages = @"stage\packages";
            Expand("project.whl", packages);
            for (int i = 0; i < 24; i++)
                Expand("vendor" + i + ".whl", packages);
            File.WriteAllText(@"stage\python314._pth", "python314.zip\r\n.\r\npackages\r\n");
            return 0;
        } catch (Exception error) {
            Console.Error.WriteLine(error);
            return 1;
        }
    }
}
