using System;
using System.ComponentModel;
using System.Diagnostics;
using System.ServiceProcess;
using System.Threading;

namespace UfiGateway
{
    internal sealed class GatewayCleanupException : InvalidOperationException
    {
        internal GatewayCleanupException(string message) : base(message) { }
        internal GatewayCleanupException(string message, Exception inner) : base(message, inner) { }
    }

    // SCM owns this process. It never installs itself, modifies adapter settings, or starts MPW.
    internal sealed class GatewayWindowsService : ServiceBase
    {
        internal const string NameInScm = "UfiGatewaySvc";
        private readonly ManualResetEvent stop = new ManualResetEvent(false);
        private Thread worker;
        private bool ready;
        private bool unsafeCleanup;
        private string lastReason;
        private DateTime lastReport;
        private long nextHealthReport;

        private GatewayWindowsService()
        {
            ServiceName = NameInScm;
            AutoLog = false;
            CanStop = true;
            CanShutdown = true;
        }

        internal static int Dispatch()
        {
            using (GatewayWindowsService service = new GatewayWindowsService()) ServiceBase.Run(service);
            return 0;
        }

        private static void Report(int id, string message, EventLogEntryType type)
        {
            // Source registered by the installer, not by normal network processing.
            System.Diagnostics.EventLog.WriteEntry(NameInScm, message, type, id);
        }

        private static void TryReport(int id, string message, EventLogEntryType type)
        {
            try { Report(id, message, type); } catch (Exception) { }
        }

        protected override void OnStart(string[] args)
        {
            if (worker != null && worker.IsAlive) throw new InvalidOperationException("Gateway worker is already active.");
            if (unsafeCleanup) throw new InvalidOperationException("A previous cleanup was not confirmed.");
            stop.Reset(); ready = false; lastReason = null; lastReport = DateTime.MinValue;
#if UFI_STANDALONE
            // At boot the Application log may not be ready yet. Do not prevent the retry worker from starting.
            TryReport(100, "Persistent UFI gateway worker starting (no session deadline).", EventLogEntryType.Information);
#else
            Report(100, "Persistent UFI gateway worker starting (no session deadline).", EventLogEntryType.Information);
#endif
            worker = new Thread(Work); worker.IsBackground = true; worker.Name = "UFI private gateway";
            worker.Start();
        }

        internal static bool HealthReportDue(string message, long now, ref long next)
        {
            if (message == null) return false;
            bool final = message.StartsWith("NDIS_FINAL ", StringComparison.Ordinal);
            if (!final && !message.StartsWith("NDIS_1S ", StringComparison.Ordinal)) return false;
            if (!final && now < next) return false;
            next = now + 15 * Stopwatch.Frequency;
            return true;
        }

        private void RuntimeLog(string s)
        {
            if (s.StartsWith("NDIS_READY ", StringComparison.Ordinal))
            {
                ready = true; lastReason = null; nextHealthReport = 0;
                TryReport(110, "Private gateway ready. No deadline. RNDIS is active; AX101 was read-only.", EventLogEntryType.Information);
            }
            else if (s.StartsWith("GATEWAY_ENVIRONMENT_CHANGED", StringComparison.Ordinal))
                TryReport(121, "Interface conditions changed; releasing the private session and rechecking current addresses.", EventLogEntryType.Warning);
            else if (HealthReportDue(s, Stopwatch.GetTimestamp(), ref nextHealthReport))
                TryReport(112, s, EventLogEntryType.Information);
            // Only a 15-second counter snapshot is retained: no frames, MACs, URLs or remote endpoints.
        }

        private void Work()
        {
            int delay = 3;
            while (!stop.WaitOne(0))
            {
                ready = false;
                string reason = "Private session ended; waiting for a new session.";
                try { Program.RunGateway(null, stop, RuntimeLog); }
                catch (GatewayCleanupException)
                {
                    unsafeCleanup = true; ExitCode = 1066;
                    TryReport(190, "Private cleanup could not be confirmed. Automatic reacquisition is inhibited; check the private adapter before restarting.", EventLogEntryType.Error);
                    return;
                }
                catch (Exception ex)
                {
                    // RunGateway throws infrastructure/preflight errors, never packet payloads.
                    reason = ex.GetType().Name + ": " + ex.Message;
                    Win32Exception native = ex as Win32Exception;
                    if (native != null) reason += " (Win32 " + native.NativeErrorCode + ")";
                    if (reason.Length > 260) reason = reason.Substring(0, 260);
                }
                if (stop.WaitOne(0)) break;
                if (ready) delay = 3;
                if (lastReason != reason || (DateTime.UtcNow - lastReport).TotalMinutes >= 10)
                {
                    TryReport(120, reason + " Retrying; delay bounded to 30 seconds.", EventLogEntryType.Warning);
                    lastReason = reason; lastReport = DateTime.UtcNow;
                }
                if (stop.WaitOne(delay * 1000)) break;
                delay = Math.Min(30, delay * 2);
            }
        }

        private void StopWorker()
        {
            stop.Set();
            try { RequestAdditionalTime(24000); } catch (InvalidOperationException) { }
            if (worker != null && !worker.Join(20000))
            {
                unsafeCleanup = true; ExitCode = 1066;
                TryReport(191, "Timed out waiting for the private reader to exit; cleanup not confirmed.", EventLogEntryType.Error);
                throw new InvalidOperationException("Gateway did not stop within its cleanup window.");
            }
            if (!unsafeCleanup) TryReport(130, "Worker stopped; no private session remains.", EventLogEntryType.Information);
        }

        protected override void OnStop() { StopWorker(); }
        protected override void OnShutdown() { StopWorker(); }
        protected override void Dispose(bool disposing)
        {
            if (disposing && (worker == null || !worker.IsAlive)) stop.Close();
            base.Dispose(disposing);
        }
    }
}
