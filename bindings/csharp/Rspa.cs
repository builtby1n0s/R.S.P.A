using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Rspa {
    public sealed class RecordException : Exception {
        public int Status { get; }
        internal RecordException(int status) : base("R.S.P.A status " + status) { Status = status; }
    }

    internal static class Native {
        const string Dll = "rspa_record.dll";
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern uint rspa_v1_abi_version();
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int rspa_v1_initialize();
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int rspa_v1_sealer_generate(out SenderHandle handle, [Out] byte[] master, nuint size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int rspa_v1_opener_import(out ReceiverHandle handle, [In] byte[] master, nuint size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern void rspa_v1_sealer_free(IntPtr handle);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern void rspa_v1_opener_free(IntPtr handle);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int rspa_v1_seal(SenderHandle handle, byte[] aad, nuint a, byte[] clear, nuint n, [Out] byte[] wire, nuint cap, out nuint written);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int rspa_v1_open(ReceiverHandle handle, byte[] aad, nuint a, byte[] wire, nuint n, [Out] byte[] clear, nuint cap, out nuint written);

        internal static void Check(int code) { if (code != 0) throw new RecordException(code); }
        internal static void Initialize() {
            if (rspa_v1_abi_version() != 1) throw new InvalidOperationException("incompatible R.S.P.A ABI");
            Check(rspa_v1_initialize());
        }
    }
    internal sealed class SenderHandle : SafeHandleZeroOrMinusOneIsInvalid {
        public SenderHandle() : base(true) {}
        protected override bool ReleaseHandle() { Native.rspa_v1_sealer_free(handle); return true; }
    }
    internal sealed class ReceiverHandle : SafeHandleZeroOrMinusOneIsInvalid {
        public ReceiverHandle() : base(true) {}
        protected override bool ReleaseHandle() { Native.rspa_v1_opener_free(handle); return true; }
    }

    public sealed class Sealer : IDisposable {
        readonly SenderHandle handle;
        readonly object gate = new object();
        public Sealer(byte[] freshMaster) {
            if (freshMaster.Length != 32) throw new ArgumentException("Expected 32 bytes", nameof(freshMaster));
            Native.Initialize();
            Native.Check(Native.rspa_v1_sealer_generate(out handle, freshMaster, 32));
        }
        public byte[] Seal(byte[] aad, byte[] clear) {
            if (clear.Length > 65536 || aad.Length > 4096) throw new RecordException(1);
            var wire = new byte[clear.Length + 73];
            lock (gate)
                Native.Check(Native.rspa_v1_seal(handle, aad, (nuint)aad.Length, clear, (nuint)clear.Length, wire, (nuint)wire.Length, out _));
            return wire;
        }
        public void Dispose() { handle.Dispose(); }
    }
    public sealed class Opener : IDisposable {
        readonly ReceiverHandle handle;
        public Opener(byte[] master) {
            if (master.Length != 32) throw new ArgumentException("Expected 32 bytes", nameof(master));
            Native.Initialize();
            Native.Check(Native.rspa_v1_opener_import(out handle, master, 32));
        }
        public byte[] Open(byte[] aad, byte[] wire) {
            if (wire.Length < 73 || wire.Length > 65609) throw new RecordException(2);
            var clear = new byte[wire.Length - 73];
            Native.Check(Native.rspa_v1_open(handle, aad, (nuint)aad.Length, wire, (nuint)wire.Length, clear, (nuint)clear.Length, out _));
            return clear;
        }
        public void Dispose() { handle.Dispose(); }
    }
}
