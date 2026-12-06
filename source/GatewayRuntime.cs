using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace UfiGateway
{
    /// <summary>
    /// NDIS x86 runtime for the private adapter only. It deliberately has no API
    /// path that changes, reads packets from, or sends packets through the public adapter.
    /// </summary>
    public sealed class NdisRuntime : IDisposable
    {
#if !UFI_STANDALONE
        private const string RequiredDllPath = @"D:\MyPublicWiFi\ndisapi.dll";
#endif
        internal static string InstalledDllPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "UfiGateway", "ndisapi.dll"); }
        }
        private readonly string _dllPath;
        private const string RequiredDllSha256 = "392fee3c79ba251ed3e9fdd0a0b06bbd9421bf51f97e185a8854ee03714c05e2";

        // PE32 TCP_AdapterList layout confirmed in the pinned DLL's WOW64 conversion.
        private const int TcpAdapterListSize = 0x2204;
        private const int AdapterCountOffset = 0x0000;
        private const int AdapterNamesOffset = 0x0004;
        private const int AdapterNameSize = 256;
        private const int AdapterCapacity = 32;
        private const int AdapterTokensOffset = 0x2004;
        private const int AdapterMediumOffset = 0x2084;
        private const int AdapterMacsOffset = 0x2104;
        private const int AdapterMtuOffset = 0x21c4;
        private const int AdapterMacSize = 6;

        // PE32 ADAPTER_MODE is two DWORDs. ETH_REQUEST is token DWORD + pointer;
        // ETH_M_REQUEST is token, count, count-read, and a pointer array.
        private const int AdapterModeSize = 8;
        private const int EthRequestSize = 8;
        private const int EthRequestTokenOffset = 0;
        private const int EthRequestBufferOffset = 4;
        private const int EthMRequestTokenOffset = 0;
        private const int EthMRequestCountOffset = 4;
        private const int EthMRequestCountReadOffset = 8;
        private const int EthMRequestBuffersOffset = 12;
        private const int ReadBatchSize = 256;
        private const int EthMRequestSize = EthMRequestBuffersOffset + ReadBatchSize * 4;

        // Current DLL's ReadPacket/SendPacket code uses these INTERMEDIATE_BUFFER offsets.
        // It writes/reads the direction flags at +0x08, frame length at +0x0c,
        // and frame bytes at +0x2c; ReadPackets uses a 0x61e-byte stride.
        private const int IntermediateBufferSize = 0x61e;
        private const int IntermediateDeviceFlagsOffset = 0x08;
        private const int IntermediateLengthOffset = 0x0c;
        private const int IntermediateFrameOffset = 0x2c;
        private const int IntermediateFrameCapacity = IntermediateBufferSize - IntermediateFrameOffset;
        private const int MaxEthernetFrameLength = 1514;
        // DEVICE_FLAGS values 1=ON_SEND and 2=ON_RECEIVE are confirmed by static review
        // of the existing MPW batch-dispatch path; no runtime verification is performed.
        private const uint PacketFlagOnSend = 0x00000001;
        private const uint PacketFlagOnReceive = 0x00000002;
        private const uint PrivateTunnelMode = 0x00000003;

        private const uint LoadLibrarySearchDllLoadDir = 0x00000100;
        private const uint LoadLibrarySearchSystem32 = 0x00000800;
        private const int MaxPendingFrames = 1024;
        private const int MaxFramesPerDrain = ReadBatchSize;
        private const uint WaitObject0 = 0x00000000;
        private const uint WaitTimeout = 0x00000102;
        private const uint WaitFailed = 0xFFFFFFFF;
        private const uint Infinite = 0xFFFFFFFF;

        // NdisApi C-export allowlist. All delegates use the x86 StdCall ABI.
        // No C++-decorated export is resolved.
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
        private delegate IntPtr OpenFilterDriverDelegate([MarshalAs(UnmanagedType.LPStr)] string deviceName);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate void CloseFilterDriverDelegate(IntPtr driverObject);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int GetTcpipBoundAdaptersInfoDelegate(IntPtr driverObject, IntPtr adapterList);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int GetAdapterModeDelegate(IntPtr driverObject, IntPtr adapterMode);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int SetAdapterModeDelegate(IntPtr driverObject, IntPtr adapterMode);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int SetPacketEventDelegate(IntPtr driverObject, uint adapterToken, IntPtr packetEvent);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int ReadPacketsDelegate(IntPtr driverObject, IntPtr ethMRequest);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int SendPacketDelegate(IntPtr driverObject, IntPtr ethRequest);

        private sealed class AdapterEntry
        {
            public string Name;
            public uint Token;
            public byte[] Mac;
        }

        private sealed class CapturedPacket
        {
            public byte[] IntermediateBuffer;
            public byte[] Frame;
            public bool IsReceive;
        }

        private static class NativeMethods
        {
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "LoadLibraryExW")]
            internal static extern IntPtr LoadLibraryExW(string fileName, IntPtr file, uint flags);

            [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true, EntryPoint = "GetProcAddress")]
            internal static extern IntPtr GetProcAddress(IntPtr module, string name);

            [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "FreeLibrary")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool FreeLibrary(IntPtr module);

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateEventW")]
            internal static extern IntPtr CreateEventW(IntPtr attributes,
                [MarshalAs(UnmanagedType.Bool)] bool manualReset,
                [MarshalAs(UnmanagedType.Bool)] bool initialState,
                string name);

            [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "SetEvent")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool SetEvent(IntPtr handle);

            [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "WaitForSingleObject")]
            internal static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

            [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "CloseHandle")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CloseHandle(IntPtr handle);
        }

        private readonly object _lifecycleLock = new object();
        private readonly object _incomingLock = new object();
        private readonly object _outgoingLock = new object();
        private readonly Queue<CapturedPacket> _incoming = new Queue<CapturedPacket>();
        private readonly Queue<byte[]> _outgoing = new Queue<byte[]>();
        private readonly AutoResetEvent _readerWake = new AutoResetEvent(false);
        private readonly ManualResetEvent _runCompleted = new ManualResetEvent(true);
        private readonly Action<string> _log;

        private IntPtr _module;
        private IntPtr _driverObject;
        private IntPtr _packetEvent;
        private OpenFilterDriverDelegate _openFilterDriver;
        private CloseFilterDriverDelegate _closeFilterDriver;
        private GetTcpipBoundAdaptersInfoDelegate _getAdapters;
        private GetAdapterModeDelegate _getAdapterMode;
        private SetAdapterModeDelegate _setAdapterMode;
        private SetPacketEventDelegate _setPacketEvent;
        private ReadPacketsDelegate _readPackets;
        private SendPacketDelegate _sendPacketToAdapter;
        private SendPacketDelegate _sendPacketToMstcp;

        private Guid _privateGuid;
        private Guid _publicGuid;
        private uint _privateToken;
        private byte[] _privateMac;
        private bool _privateTokenKnown;
        private bool _eventRegistrationAttempted;
        private bool _eventUnregistrationFailed;
        private bool _modeChangeAttempted;
        private bool _resourcesCleaned;
        private bool _cleanupSucceeded = true;
        private bool _readerJoinTimedOut;
        private bool _runStarted;
        private int _disposeRequested;
        private int _stopRequested;
        private volatile bool _readerActive;
        private volatile string _readerFatalError;
        private Thread _readerThread;
        private Thread _runThread;

        private long _windowRx;
        private long _windowTx;
        private long _windowConsumed;
        private long _windowForwarded;
        private long _windowInjected;
        private long _windowFailures;
        private long _queueRejectedTotal;

        public NdisRuntime(string dllPath, string privateGuid, string publicGuid, Action<string> log)
        {
            _log = log ?? delegate(string message) { };

            if (IntPtr.Size != 4)
                throw new PlatformNotSupportedException("NdisRuntime requires a 32-bit process and the x86 NdisApi DLL.");

            ValidateManagedAbi();
            EnsureMyPublicWiFiStopped();
            _dllPath = ValidateDllPath(dllPath);

            try
            {
                _privateGuid = new Guid(privateGuid);
                _publicGuid = new Guid(publicGuid);
                if (_privateGuid == _publicGuid)
                    throw new ArgumentException("Private and public adapter GUIDs must differ.");

                VerifyPinnedDll();
                LoadApi();
                _driverObject = _openFilterDriver("NDISRD");
                if (_driverObject == IntPtr.Zero)
                    throw new InvalidOperationException("OpenFilterDriver(\"NDISRD\") returned NULL.");

                AdapterEntry privateAdapter;
                AdapterEntry publicAdapter;
                EnumerateTargetAdapters(out privateAdapter, out publicAdapter);
                _privateToken = privateAdapter.Token;
                _privateTokenKnown = true;
                _privateMac = (byte[])privateAdapter.Mac.Clone();

                uint publicMode = QueryAdapterMode(publicAdapter.Token);
                if (publicMode != 0)
                    throw new InvalidOperationException("Public adapter mode is not 0; startup refused without changing it.");

                uint privateMode = QueryAdapterMode(privateAdapter.Token);
                if (privateMode != 0)
                    throw new InvalidOperationException("Private adapter mode is not 0; startup refused without changing it.");

                _packetEvent = NativeMethods.CreateEventW(IntPtr.Zero, false, false, null);
                if (_packetEvent == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateEventW failed.");

                _eventRegistrationAttempted = true;
                if (_setPacketEvent(_driverObject, _privateToken, _packetEvent) == 0)
                    throw new InvalidOperationException("SetPacketEvent failed for the private adapter.");

                _modeChangeAttempted = true;
                if (SetPrivateMode(PrivateTunnelMode) == 0)
                    throw new InvalidOperationException("SetAdapterMode(3) failed for the private adapter.");

                SafeLog("NDIS_READY private=" + _privateGuid.ToString("B") +
                    " public=" + _publicGuid.ToString("B") +
                    " privateMode=3 publicMode=0");
            }
            catch (Exception ex)
            {
                CleanupResources();
                if (!CleanupSucceeded) throw new GatewayCleanupException("Private adapter cleanup failed during startup.", ex);
                throw;
            }
        }

        public bool CleanupSucceeded
        {
            get
            {
                lock (_lifecycleLock) return _cleanupSucceeded;
            }
        }

        public byte[] PrivateMac
        {
            get
            {
                if (_privateMac == null)
                    return new byte[0];
                return (byte[])_privateMac.Clone();
            }
        }

        public void QueueFrame(byte[] frame)
        {
            TryQueueFrame(frame);
        }

        internal bool TryQueueFrame(byte[] frame)
        {
            if (frame == null || frame.Length < 14 || frame.Length > MaxEthernetFrameLength)
            {
                CountFailure();
                SafeLog("NDIS_INJECT_REJECTED invalid Ethernet frame length.");
                return false;
            }

            lock (_outgoingLock)
            {
                if (_resourcesCleaned || Thread.VolatileRead(ref _disposeRequested) != 0)
                {
                    CountFailure();
                    return false;
                }
                if (_outgoing.Count >= MaxPendingFrames)
                {
                    Interlocked.Increment(ref _queueRejectedTotal);
                    CountFailure();
                    SafeLog("NDIS_INJECT_REJECTED outgoing queue full.");
                    return false;
                }
                _outgoing.Enqueue((byte[])frame.Clone());
            }
            SignalReaderWake();
            return true;
        }

        internal static long DeadlineTicks(long start, long frequency, int? seconds)
        {
            if (frequency < 1 || (seconds.HasValue && seconds.Value < 1)) throw new ArgumentOutOfRangeException("seconds");
            return seconds.HasValue ? checked(start + seconds.Value * frequency) : Int64.MaxValue;
        }

        internal void Run(GatewayCore core, int? seconds, WaitHandle stop, Func<bool> environmentIsCurrent)
        {
            if (core == null) throw new ArgumentNullException("core");
            if (seconds.HasValue && seconds.Value <= 0) throw new ArgumentOutOfRangeException("seconds");
            if (!seconds.HasValue && stop == null) throw new ArgumentNullException("stop");

            lock (_lifecycleLock)
            {
                if (_resourcesCleaned || Thread.VolatileRead(ref _disposeRequested) != 0)
                    throw new ObjectDisposedException("NdisRuntime");
                if (_runStarted)
                    throw new InvalidOperationException("NdisRuntime.Run may be called only once.");
                _runStarted = true;
                _runThread = Thread.CurrentThread;
                _runCompleted.Reset();
            }

            ConsoleCancelEventHandler cancelHandler = delegate(object sender, ConsoleCancelEventArgs args)
            {
                args.Cancel = true;
                RequestStop();
            };
            bool cancelHandlerRegistered = false;

            try
            {
                if (stop == null)
                {
                    try { Console.CancelKeyPress += cancelHandler; cancelHandlerRegistered = true; }
                    catch (Exception ex) { SafeLog("NDIS_CTRL_C_HANDLER unavailable: " + ex.Message); }
                }

                _readerThread = new Thread(ReadLoop);
                _readerThread.IsBackground = true;
                _readerThread.Name = "UfiGateway-NdisPrivateReader";
                _readerThread.Start();

                RunMainLoop(core, seconds, stop, environmentIsCurrent);
                if (_readerFatalError != null)
                    throw new InvalidOperationException("Private adapter reader stopped unexpectedly: " + _readerFatalError);
            }
            finally
            {
                RequestStop();
                if (_readerThread != null && _readerThread != Thread.CurrentThread)
                {
                    try
                    {
                        if (!_readerThread.Join(5000))
                        {
                            _readerJoinTimedOut = true;
                            SafeLog("NDIS_READER_JOIN timed out; native packet buffer will remain owned by reader until it returns.");
                        }
                    }
                    catch (Exception ex)
                    {
                        _readerJoinTimedOut = true;
                        SafeLog("NDIS_READER_JOIN failed: " + ex.Message);
                    }
                }
                if (cancelHandlerRegistered)
                {
                    try { Console.CancelKeyPress -= cancelHandler; }
                    catch { }
                }

                CleanupResources();
                lock (_lifecycleLock)
                {
                    _runThread = null;
                    _runCompleted.Set();
                }
                if (!CleanupSucceeded)
                    throw new GatewayCleanupException("NDIS cleanup did not complete safely; automatic reacquisition is inhibited.");
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposeRequested, 1) != 0)
                return;

            RequestStop();
            if (_runStarted && Thread.CurrentThread != _runThread)
                _runCompleted.WaitOne();
            else if (_runStarted && Thread.CurrentThread == _runThread)
                return;

            CleanupResources();
        }

        private void ValidateManagedAbi()
        {
            if (TcpAdapterListSize != 0x2204 || AdapterTokensOffset != 0x2004 ||
                AdapterMediumOffset != 0x2084 || AdapterMacsOffset != 0x2104 ||
                AdapterMtuOffset != 0x21c4 || AdapterModeSize != 8 || EthRequestSize != 8 ||
                EthMRequestTokenOffset != 0 || EthMRequestCountOffset != 4 ||
                EthMRequestCountReadOffset != 8 || EthMRequestBuffersOffset != 12 ||
                EthMRequestSize != 1036 ||
                IntermediateDeviceFlagsOffset != 0x08 || IntermediateLengthOffset != 0x0c ||
                IntermediateFrameOffset != 0x2c || IntermediateFrameCapacity != 1522 ||
                MaxEthernetFrameLength != 1514)
                throw new InvalidOperationException("NdisApi ABI constants do not match the verified PE32 layout.");

            if (Marshal.SizeOf(typeof(IntPtr)) != 4)
                throw new PlatformNotSupportedException("Native pointer size is not x86.");
        }

        private static string ValidateDllPath(string dllPath)
        {
            if (String.IsNullOrEmpty(dllPath) || !Path.IsPathRooted(dllPath))
                throw new ArgumentException("An absolute NdisApi DLL path is required.", "dllPath");
            string fullPath = Path.GetFullPath(dllPath);
#if UFI_STANDALONE
            if (!String.Equals(fullPath, InstalledDllPath, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Only the installed, pinned NdisApi DLL is permitted.", "dllPath");
#else
            if (!String.Equals(fullPath, RequiredDllPath, StringComparison.OrdinalIgnoreCase) &&
                !String.Equals(fullPath, InstalledDllPath, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Only the pinned original or installed NdisApi DLL is permitted.", "dllPath");
#endif
            return fullPath;
        }

        private static void EnsureMyPublicWiFiStopped()
        {
            string[] names = new string[] { "MyPublicWiFi", "PublicWiFiService", "MyPublicWiFiService" };
            int i;
            for (i = 0; i < names.Length; i++)
            {
                Process[] processes = Process.GetProcessesByName(names[i]);
                try
                {
                    if (processes.Length != 0)
                        throw new InvalidOperationException("MPW process is still running (" + names[i] + "); startup refused.");
                }
                finally
                {
                    int p;
                    for (p = 0; p < processes.Length; p++)
                        processes[p].Dispose();
                }
            }
        }

        private void VerifyPinnedDll()
        {
            using (FileStream stream = new FileStream(_dllPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] digest = sha.ComputeHash(stream);
                string actual = BitConverter.ToString(digest).Replace("-", String.Empty).ToLowerInvariant();
                if (!String.Equals(actual, RequiredDllSha256, StringComparison.Ordinal))
                    throw new InvalidOperationException("NdisApi DLL SHA-256 does not match the verified x86 image.");
            }
        }

        private void LoadApi()
        {
            _module = NativeMethods.LoadLibraryExW(_dllPath, IntPtr.Zero,
                LoadLibrarySearchDllLoadDir | LoadLibrarySearchSystem32);
            if (_module == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "LoadLibraryExW failed for the pinned NdisApi DLL.");

            _openFilterDriver = Resolve<OpenFilterDriverDelegate>("OpenFilterDriver");
            _closeFilterDriver = Resolve<CloseFilterDriverDelegate>("CloseFilterDriver");
            _getAdapters = Resolve<GetTcpipBoundAdaptersInfoDelegate>("GetTcpipBoundAdaptersInfo");
            _getAdapterMode = Resolve<GetAdapterModeDelegate>("GetAdapterMode");
            _setAdapterMode = Resolve<SetAdapterModeDelegate>("SetAdapterMode");
            _setPacketEvent = Resolve<SetPacketEventDelegate>("SetPacketEvent");
            _readPackets = Resolve<ReadPacketsDelegate>("ReadPackets");
            _sendPacketToAdapter = Resolve<SendPacketDelegate>("SendPacketToAdapter");
            _sendPacketToMstcp = Resolve<SendPacketDelegate>("SendPacketToMstcp");
        }

        private T Resolve<T>(string exportName) where T : class
        {
            IntPtr address = NativeMethods.GetProcAddress(_module, exportName);
            if (address == IntPtr.Zero)
                throw new EntryPointNotFoundException("Required NdisApi C export not found: " + exportName);
            return Marshal.GetDelegateForFunctionPointer(address, typeof(T)) as T;
        }

        private void EnumerateTargetAdapters(out AdapterEntry privateAdapter, out AdapterEntry publicAdapter)
        {
            IntPtr list = Marshal.AllocHGlobal(TcpAdapterListSize);
            try
            {
                Marshal.Copy(new byte[TcpAdapterListSize], 0, list, TcpAdapterListSize);
                if (_getAdapters(_driverObject, list) == 0)
                    throw new InvalidOperationException("GetTcpipBoundAdaptersInfo failed.");

                int count = Marshal.ReadInt32(list, AdapterCountOffset);
                if (count < 0 || count > AdapterCapacity)
                    throw new InvalidOperationException("Adapter count exceeds the verified TCP_AdapterList bounds.");

                List<AdapterEntry> entries = new List<AdapterEntry>(count);
                int i;
                for (i = 0; i < count; i++)
                {
                    byte[] nameBytes = new byte[AdapterNameSize];
                    Marshal.Copy(IntPtr.Add(list, AdapterNamesOffset + i * AdapterNameSize),
                        nameBytes, 0, nameBytes.Length);
                    string name = Encoding.ASCII.GetString(nameBytes).TrimEnd('\0');
                    uint token = unchecked((uint)Marshal.ReadInt32(list, AdapterTokensOffset + i * 4));
                    byte[] mac = new byte[AdapterMacSize];
                    Marshal.Copy(IntPtr.Add(list, AdapterMacsOffset + i * AdapterMacSize), mac, 0, mac.Length);
                    entries.Add(new AdapterEntry { Name = name, Token = token, Mac = mac });
                }

                privateAdapter = FindUniqueAdapter(entries, _privateGuid, "private");
                publicAdapter = FindUniqueAdapter(entries, _publicGuid, "public");
                if (privateAdapter.Token == UInt32.MaxValue || publicAdapter.Token == UInt32.MaxValue)
                    throw new InvalidOperationException("An adapter entry contains an invalid NDIS token.");
                if (privateAdapter.Token == publicAdapter.Token)
                    throw new InvalidOperationException("Private and public adapters resolved to the same NDIS token.");
            }
            finally
            {
                Marshal.FreeHGlobal(list);
            }
        }

        private static AdapterEntry FindUniqueAdapter(List<AdapterEntry> entries, Guid guid, string role)
        {
            string needle = guid.ToString("D");
            AdapterEntry found = null;
            int i;
            for (i = 0; i < entries.Count; i++)
            {
                if (entries[i].Name.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    if (found != null)
                        throw new InvalidOperationException("More than one " + role + " adapter name contains GUID " + guid.ToString("B") + ".");
                    found = entries[i];
                }
            }
            if (found == null)
                throw new InvalidOperationException("No " + role + " adapter name contains GUID " + guid.ToString("B") + ".");
            return found;
        }

        private uint QueryAdapterMode(uint token)
        {
            IntPtr mode = Marshal.AllocHGlobal(AdapterModeSize);
            try
            {
                Marshal.WriteInt32(mode, 0, unchecked((int)token));
                Marshal.WriteInt32(mode, 4, 0);
                if (_getAdapterMode(_driverObject, mode) == 0)
                    throw new InvalidOperationException("GetAdapterMode failed for an enumerated adapter token.");
                uint returnedToken = unchecked((uint)Marshal.ReadInt32(mode, 0));
                if (returnedToken != token)
                    throw new InvalidOperationException("GetAdapterMode changed the adapter token in its input structure.");
                return unchecked((uint)Marshal.ReadInt32(mode, 4));
            }
            finally
            {
                Marshal.FreeHGlobal(mode);
            }
        }

        private int SetPrivateMode(uint flags)
        {
            IntPtr mode = Marshal.AllocHGlobal(AdapterModeSize);
            try
            {
                Marshal.WriteInt32(mode, 0, unchecked((int)_privateToken));
                Marshal.WriteInt32(mode, 4, unchecked((int)flags));
                return _setAdapterMode(_driverObject, mode);
            }
            finally
            {
                Marshal.FreeHGlobal(mode);
            }
        }

        private void ReadLoop()
        {
            _readerActive = true;
            IntPtr request = IntPtr.Zero;
            IntPtr[] buffers = null;
            List<IntPtr> allocatedBuffers = new List<IntPtr>();
            try
            {
                request = Marshal.AllocHGlobal(EthMRequestSize);
                buffers = new IntPtr[ReadBatchSize];
                byte[] zeroBuffer = new byte[IntermediateBufferSize];
                int i;
                for (i = 0; i < ReadBatchSize; i++)
                {
                    IntPtr buffer = Marshal.AllocHGlobal(IntermediateBufferSize);
                    allocatedBuffers.Add(buffer);
                    buffers[i] = buffer;
                    Marshal.WriteIntPtr(request, EthMRequestBuffersOffset + i * 4, buffer);
                }
                Marshal.WriteInt32(request, EthMRequestTokenOffset, unchecked((int)_privateToken));
                Marshal.WriteInt32(request, EthMRequestCountOffset, ReadBatchSize);
                Marshal.WriteInt32(request, EthMRequestCountReadOffset, 0);

                while (Thread.VolatileRead(ref _stopRequested) == 0)
                {
                    uint waitResult = NativeMethods.WaitForSingleObject(_packetEvent, 1000);
                    if (waitResult == WaitTimeout)
                        continue;
                    if (waitResult == WaitFailed)
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "WaitForSingleObject(packet event) failed.");
                    if (waitResult != WaitObject0)
                        throw new InvalidOperationException("Unexpected packet-event wait result: " + waitResult.ToString(CultureInfo.InvariantCulture));
                    if (Thread.VolatileRead(ref _stopRequested) != 0)
                        break;

                    for (i = 0; i < allocatedBuffers.Count; i++)
                        Marshal.Copy(zeroBuffer, 0, allocatedBuffers[i], IntermediateBufferSize);
                    Marshal.WriteInt32(request, EthMRequestCountOffset, ReadBatchSize);
                    Marshal.WriteInt32(request, EthMRequestCountReadOffset, 0);

                    if (_readPackets(_driverObject, request) == 0)
                    {
                        CountFailure();
                        continue;
                    }
                    if (Thread.VolatileRead(ref _stopRequested) != 0)
                        break;

                    int countRead = Marshal.ReadInt32(request, EthMRequestCountReadOffset);
                    if (countRead < 0 || countRead > ReadBatchSize)
                        throw new InvalidOperationException("ReadPackets returned an out-of-range packet count.");

                    for (i = 0; i < countRead; i++)
                    {
                        IntPtr nativeBuffer = Marshal.ReadIntPtr(request, EthMRequestBuffersOffset + i * 4);
                        if (nativeBuffer == IntPtr.Zero)
                        {
                            CountFailure();
                            continue;
                        }

                        int length = Marshal.ReadInt32(nativeBuffer, IntermediateLengthOffset);
                        uint deviceFlags = unchecked((uint)Marshal.ReadInt32(nativeBuffer, IntermediateDeviceFlagsOffset));
                        if (length < 14 || length > MaxEthernetFrameLength ||
                            (deviceFlags != PacketFlagOnReceive && deviceFlags != PacketFlagOnSend))
                        {
                            CountFailure();
                            continue;
                        }

                        byte[] raw = new byte[IntermediateBufferSize];
                        Marshal.Copy(nativeBuffer, raw, 0, raw.Length);
                        byte[] frame = new byte[length];
                        Buffer.BlockCopy(raw, IntermediateFrameOffset, frame, 0, length);
                        CapturedPacket packet = new CapturedPacket();
                        packet.IntermediateBuffer = raw;
                        packet.Frame = frame;
                        packet.IsReceive = deviceFlags == PacketFlagOnReceive;

                        lock (_incomingLock)
                        {
                            if (_incoming.Count >= MaxPendingFrames)
                                CountFailure();
                            else
                                _incoming.Enqueue(packet);
                        }
                    }
                    SignalReaderWake();
                }
            }
            catch (Exception ex)
            {
                CountFailure();
                _readerFatalError = ex.Message;
                SafeLog("NDIS_READER_FATAL " + ex.Message);
                Interlocked.Exchange(ref _stopRequested, 1);
                SignalReaderWake();
            }
            finally
            {
                int i;
                for (i = 0; i < allocatedBuffers.Count; i++)
                    Marshal.FreeHGlobal(allocatedBuffers[i]);
                if (request != IntPtr.Zero)
                    Marshal.FreeHGlobal(request);
                _readerActive = false;
                SignalReaderWake();
            }
        }

        private void RunMainLoop(GatewayCore core, int? seconds, WaitHandle stop, Func<bool> environmentIsCurrent)
        {
            IntPtr request = IntPtr.Zero;
            IntPtr sendBuffer = IntPtr.Zero;
            byte[] clearBuffer = new byte[IntermediateBufferSize];
            long frequency = Stopwatch.Frequency;
            long start = Stopwatch.GetTimestamp();
            long deadline = DeadlineTicks(start, frequency, seconds);
            long nextTick = start + frequency;
            long nextLog = nextTick;
            long nextMpwCheck = start, nextEnvironmentCheck = start + 5 * frequency;

            try
            {
                request = Marshal.AllocHGlobal(EthRequestSize);
                sendBuffer = Marshal.AllocHGlobal(IntermediateBufferSize);
                Marshal.WriteInt32(request, EthRequestTokenOffset, unchecked((int)_privateToken));
                Marshal.WriteIntPtr(request, EthRequestBufferOffset, sendBuffer);

                while (Thread.VolatileRead(ref _stopRequested) == 0 && (stop == null || !stop.WaitOne(0)) && Stopwatch.GetTimestamp() < deadline)
                {
                    long checkNow = Stopwatch.GetTimestamp();
                    if (environmentIsCurrent != null && checkNow >= nextEnvironmentCheck)
                    {
                        try
                        {
                            if (!environmentIsCurrent()) throw new InvalidOperationException("Active adapter configuration changed.");
                        }
                        catch
                        {
                            SafeLog("GATEWAY_ENVIRONMENT_CHANGED");
                            throw;
                        }
                        nextEnvironmentCheck = checkNow + 5 * frequency;
                    }
                    if (checkNow >= nextMpwCheck)
                    {
                        try
                        {
                            EnsureMyPublicWiFiStopped();
                        }
                        catch (Exception ex)
                        {
                            SafeLog("NDIS_MPW_CONFLICT " + ex.Message + "; requesting safe stop.");
                            RequestStop();
                            throw;
                        }
                        nextMpwCheck = checkNow + frequency;
                    }

                    DrainIncoming(core, request, sendBuffer, clearBuffer);
                    DrainOutgoing(request, sendBuffer, clearBuffer);

                    long now = Stopwatch.GetTimestamp();
                    if (now >= nextTick)
                    {
                        try
                        {
                            core.Tick();
                        }
                        catch (Exception ex)
                        {
                            CountFailure();
                            SafeLog("GATEWAY_TICK_FAILED " + ex.Message);
                        }
                        DrainOutgoing(request, sendBuffer, clearBuffer);
                        nextTick = now + frequency;
                    }

                    now = Stopwatch.GetTimestamp();
                    if (now >= nextLog)
                    {
                        LogCounters(core, false);
                        nextLog = now + frequency;
                    }

                    long untilNext = Math.Min(deadline, Math.Min(nextTick, nextLog)) - Stopwatch.GetTimestamp();
                    int waitMs = (int)Math.Max(1.0, Math.Min(100.0,
                        Math.Ceiling((double)untilNext * 1000.0 / (double)frequency)));
                    _readerWake.WaitOne(waitMs);
                }

                DrainIncoming(core, request, sendBuffer, clearBuffer);
                DrainOutgoing(request, sendBuffer, clearBuffer);
                LogCounters(core, true);
            }
            finally
            {
                if (sendBuffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(sendBuffer);
                if (request != IntPtr.Zero)
                    Marshal.FreeHGlobal(request);
            }
        }

        private void DrainIncoming(GatewayCore core, IntPtr request, IntPtr sendBuffer, byte[] clearBuffer)
        {
            int processed = 0;
            while (processed < MaxFramesPerDrain)
            {
                CapturedPacket packet;
                lock (_incomingLock)
                {
                    if (_incoming.Count == 0)
                        break;
                    packet = _incoming.Dequeue();
                }
                processed++;

                if (packet.IsReceive)
                {
                    Interlocked.Increment(ref _windowRx);
                    bool consumed = false;
                    try
                    {
                        consumed = core.HandleFrame(packet.Frame);
                    }
                    catch (Exception ex)
                    {
                        CountFailure();
                        SafeLog("GATEWAY_FRAME_FAILED " + ex.Message);
                    }

                    if (consumed)
                    {
                        Interlocked.Increment(ref _windowConsumed);
                    }
                    else
                    {
                        if (SendCapturedPacket(_sendPacketToMstcp, request, sendBuffer, packet.IntermediateBuffer))
                            Interlocked.Increment(ref _windowForwarded);
                        else
                            CountFailure();
                    }
                }
                else
                {
                    Interlocked.Increment(ref _windowTx);
                    if (!SendCapturedPacket(_sendPacketToAdapter, request, sendBuffer, packet.IntermediateBuffer))
                        CountFailure();
                }

                DrainOutgoing(request, sendBuffer, clearBuffer);
            }
        }

        private bool SendCapturedPacket(SendPacketDelegate send, IntPtr request, IntPtr sendBuffer, byte[] rawBuffer)
        {
            try
            {
                Marshal.Copy(rawBuffer, 0, sendBuffer, IntermediateBufferSize);
                return send(_driverObject, request) != 0;
            }
            catch (Exception ex)
            {
                SafeLog("NDIS_SEND_EXCEPTION " + ex.Message);
                return false;
            }
        }

        private void DrainOutgoing(IntPtr request, IntPtr sendBuffer, byte[] clearBuffer)
        {
            int sent = 0;
            while (sent < MaxFramesPerDrain)
            {
                byte[] frame;
                lock (_outgoingLock)
                {
                    if (_outgoing.Count == 0)
                        break;
                    frame = _outgoing.Dequeue();
                }
                sent++;

                try
                {
                    Array.Clear(clearBuffer, 0, clearBuffer.Length);
                    WriteUInt32LittleEndian(clearBuffer, IntermediateDeviceFlagsOffset, PacketFlagOnSend);
                    WriteUInt32LittleEndian(clearBuffer, IntermediateLengthOffset, (uint)frame.Length);
                    Buffer.BlockCopy(frame, 0, clearBuffer, IntermediateFrameOffset, frame.Length);
                    Marshal.Copy(clearBuffer, 0, sendBuffer, clearBuffer.Length);
                    if (_sendPacketToAdapter(_driverObject, request) != 0)
                        Interlocked.Increment(ref _windowInjected);
                    else
                        CountFailure();
                }
                catch (Exception ex)
                {
                    CountFailure();
                    SafeLog("NDIS_INJECT_FAILED " + ex.Message);
                }
            }
        }

        private static void WriteUInt32LittleEndian(byte[] bytes, int offset, uint value)
        {
            bytes[offset] = (byte)(value & 0xff);
            bytes[offset + 1] = (byte)((value >> 8) & 0xff);
            bytes[offset + 2] = (byte)((value >> 16) & 0xff);
            bytes[offset + 3] = (byte)((value >> 24) & 0xff);
        }

        private void LogCounters(GatewayCore core, bool final)
        {
            string coreStats = "unavailable";
            try { coreStats = Convert.ToString(core.GetStats(), CultureInfo.InvariantCulture); }
            catch (Exception ex)
            {
                CountFailure();
                coreStats = "error:" + ex.Message;
            }

            long rx = Interlocked.Exchange(ref _windowRx, 0);
            long tx = Interlocked.Exchange(ref _windowTx, 0);
            long consumed = Interlocked.Exchange(ref _windowConsumed, 0);
            long forwarded = Interlocked.Exchange(ref _windowForwarded, 0);
            long injected = Interlocked.Exchange(ref _windowInjected, 0);
            long failures = Interlocked.Exchange(ref _windowFailures, 0);
            SafeLog((final ? "NDIS_FINAL" : "NDIS_1S") +
                " RX=" + rx.ToString(CultureInfo.InvariantCulture) +
                " TX=" + tx.ToString(CultureInfo.InvariantCulture) +
                " consumed=" + consumed.ToString(CultureInfo.InvariantCulture) +
                " forwarded=" + forwarded.ToString(CultureInfo.InvariantCulture) +
                " injected=" + injected.ToString(CultureInfo.InvariantCulture) +
                " failures=" + failures.ToString(CultureInfo.InvariantCulture) +
                " queueRejectedTotal=" + Interlocked.Read(ref _queueRejectedTotal).ToString(CultureInfo.InvariantCulture) +
                " core=" + coreStats);
        }

        private void CountFailure()
        {
            Interlocked.Increment(ref _windowFailures);
        }

        private void RequestStop()
        {
            Interlocked.Exchange(ref _stopRequested, 1);
            SignalReaderWake();
            if (_packetEvent != IntPtr.Zero)
            {
                try
                {
                    if (!NativeMethods.SetEvent(_packetEvent))
                        SafeLog("NDIS_STOP_SIGNAL_FAILED " + new Win32Exception(Marshal.GetLastWin32Error()).Message);
                }
                catch (Exception ex)
                {
                    SafeLog("NDIS_STOP_SIGNAL_EXCEPTION " + ex.Message);
                }
            }
        }

        private void SignalReaderWake()
        {
            try { _readerWake.Set(); }
            catch (ObjectDisposedException) { }
        }

        private void SafeLog(string message)
        {
            try { _log(message); }
            catch { }
        }

        private void CleanupResources()
        {
            lock (_lifecycleLock)
            {
                if (_resourcesCleaned)
                    return;

                if (_readerJoinTimedOut || (_readerThread != null && _readerThread.IsAlive))
                {
                    _cleanupSucceeded = false;
                    _resourcesCleaned = true;
                    _eventUnregistrationFailed = true;
                    SafeLog("NDIS_CLEANUP aborted: reader is still alive; preserving native event, driver object, DLL and packet buffers to avoid use-after-free.");
                    return;
                }

                _resourcesCleaned = true;
                if (_driverObject != IntPtr.Zero && _privateTokenKnown)
                {
                    if (_modeChangeAttempted && _setAdapterMode != null)
                    {
                        try
                        {
                            if (SetPrivateMode(0) == 0)
                            {
                                _cleanupSucceeded = false;
                                SafeLog("NDIS_CLEANUP mode restore to private mode 0 failed.");
                            }
                            else if (QueryAdapterMode(_privateToken) != 0)
                            {
                                _cleanupSucceeded = false;
                                SafeLog("NDIS_CLEANUP private adapter mode readback was not 0.");
                            }
                        }
                        catch (Exception ex)
                        {
                            _cleanupSucceeded = false;
                            SafeLog("NDIS_CLEANUP mode restore exception: " + ex.Message);
                        }
                    }

                    if (_eventRegistrationAttempted && _setPacketEvent != null)
                    {
                        try
                        {
                            if (_setPacketEvent(_driverObject, _privateToken, IntPtr.Zero) == 0)
                            {
                                _cleanupSucceeded = false;
                                _eventUnregistrationFailed = true;
                                SafeLog("NDIS_CLEANUP cancel private packet event failed.");
                            }
                        }
                        catch (Exception ex)
                        {
                            _cleanupSucceeded = false;
                            _eventUnregistrationFailed = true;
                            SafeLog("NDIS_CLEANUP cancel event exception: " + ex.Message);
                        }
                    }
                }

                if (_eventUnregistrationFailed)
                {
                    _cleanupSucceeded = false;
                    _resourcesCleaned = true;
                    SafeLog("NDIS_CLEANUP aborted after event deregistration failure; preserving event handle, driver object and DLL until process exit.");
                    return;
                }

                if (_packetEvent != IntPtr.Zero)
                {
                    IntPtr eventHandle = _packetEvent;
                    _packetEvent = IntPtr.Zero;
                    try
                    {
                        if (!NativeMethods.CloseHandle(eventHandle))
                        {
                            _cleanupSucceeded = false;
                            SafeLog("NDIS_CLEANUP CloseHandle(event) failed.");
                        }
                    }
                    catch (Exception ex)
                    {
                        _cleanupSucceeded = false;
                        SafeLog("NDIS_CLEANUP close event exception: " + ex.Message);
                    }
                }

                if (_driverObject != IntPtr.Zero)
                {
                    IntPtr driver = _driverObject;
                    _driverObject = IntPtr.Zero;
                    try
                    {
                        if (_closeFilterDriver != null)
                            _closeFilterDriver(driver);
                    }
                    catch (Exception ex)
                    {
                        _cleanupSucceeded = false;
                        SafeLog("NDIS_CLEANUP CloseFilterDriver exception: " + ex.Message);
                    }
                }

                if (_module != IntPtr.Zero)
                {
                    IntPtr module = _module;
                    _module = IntPtr.Zero;
                    try
                    {
                        if (!NativeMethods.FreeLibrary(module))
                        {
                            _cleanupSucceeded = false;
                            SafeLog("NDIS_CLEANUP FreeLibrary failed.");
                        }
                    }
                    catch (Exception ex)
                    {
                        _cleanupSucceeded = false;
                        SafeLog("NDIS_CLEANUP FreeLibrary exception: " + ex.Message);
                    }
                }
            }
        }
    }
}
