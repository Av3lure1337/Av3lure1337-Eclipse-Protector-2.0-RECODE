using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Eclipse_2._0_Recode.Modules;

namespace Eclipse_2._0_Recode;

public static class TestRunner
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate void VoidDelegate();

    public static void RunTests()
    {
        Console.WriteLine("========================================");
        Console.WriteLine("  ECLIPSE-PROTECTOR END-TO-END SUITE");
        Console.WriteLine("========================================");

        var whoamiSource = Path.Combine(Environment.SystemDirectory, "whoami.exe");
        var tempDir = Path.Combine(Path.GetTempPath(), "EclipseProtectorTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var features = new ProtectionFeature[]
            {
                new("IAT Mutate", isImplemented: true),
                new("String Obfuscation", isImplemented: true),
                new("Function Resolve", isImplemented: true),
                new("Custom Entry-Point", isImplemented: true),
                new("Anti-Tamper Check", isImplemented: true),
                new("Segments", isImplemented: true)
            };

            var builder = new BuildEngine();

            // Test 1: Test each feature individually
            for (var i = 0; i < features.Length; i++)
            {
                foreach (var f in features) f.IsEnabled = false;
                features[i].IsEnabled = true;

                Console.WriteLine($"\n[Test] Testing individual feature: '{features[i].Name}'...");
                var targetFile = Path.Combine(tempDir, $"test_{i}.exe");
                File.Copy(whoamiSource, targetFile, true);

                builder.Build(targetFile, features);

                var protectedFile = BuildEngine.BuildOutputPath(targetFile);
                if (!File.Exists(protectedFile))
                    throw new FileNotFoundException($"Protected output not found: {protectedFile}");

                var (exitCode, stdout, stderr) = RunProcess(protectedFile);
                if (exitCode != 0)
                {
                    Console.WriteLine($"  [FAIL] Feature '{features[i].Name}' failed with exit code 0x{exitCode:X8} ({exitCode}). Stderr: {stderr}");
                }
                else
                {
                    Console.WriteLine($"  [PASS] Feature '{features[i].Name}' succeeded! Output: {stdout.Trim()}");
                }
            }

            // Test 2: Test ALL features combined together!
            Console.WriteLine("\n[Test] Testing ALL features combined simultaneously...");
            foreach (var f in features) f.IsEnabled = true;

            var allTargetFile = Path.Combine(tempDir, "test_all.exe");
            File.Copy(whoamiSource, allTargetFile, true);

            builder.Build(allTargetFile, features);

            var allProtectedFile = BuildEngine.BuildOutputPath(allTargetFile);
            var (allExitCode, allStdout, allStderr) = RunProcess(allProtectedFile);
            if (allExitCode != 0)
            {
                Console.WriteLine($"  [FAIL] All combined features failed with exit code 0x{allExitCode:X8} ({allExitCode}). Stderr: {allStderr}");
            }
            else
            {
                Console.WriteLine($"  [PASS] All combined features succeeded! Output: {allStdout.Trim()}");
            }
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, true);
            }
            catch
            {
            }
        }
    }

    private static (int ExitCode, string Stdout, string Stderr) RunProcess(string exePath)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        using var process = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start process: {exePath}");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        return (process.ExitCode, stdout, stderr);
    }
}
