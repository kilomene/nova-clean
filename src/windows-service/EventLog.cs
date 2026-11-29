using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Append-only JSONL event log (events.jsonl in the data dir). Each line is one
/// EventDto with a monotonically increasing sequence number. Clients poll via
/// the events.list IPC command with sinceSequence — there are no server-push
/// frames in protocol v1 (see docs/IPC_PROTOCOL.md).
/// The retained in-memory tail is bounded; the file itself is the record.
/// </summary>
public sealed class EventLog
{
    private const int RetainedEvents = 1000;

    /// <summary>P1-029: rotate the on-disk log when it exceeds 5 MB (keeps .1/.2/.3).</summary>
    private const long MaxLogFileBytes = 5L * 1024 * 1024;
    private readonly string _filePath;
    private readonly object _lock = new object();
    private readonly List<EventDto> _events = new List<EventDto>();
    private long _nextSequence = 1;

    public EventLog(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        _filePath = Path.Combine(dataDir, "events.jsonl");
        LoadTail();
    }

    private void LoadTail()
    {
        try
        {
            if (!File.Exists(_filePath)) return;
            foreach (string line in File.ReadLines(_filePath))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var e = JsonSerializer.Deserialize<EventDto>(line, JsonOptions.Default);
                if (e == null) continue;
                _events.Add(e);
                if (e.Sequence >= _nextSequence) _nextSequence = e.Sequence + 1;
            }
            if (_events.Count > RetainedEvents)
                _events.RemoveRange(0, _events.Count - RetainedEvents);
        }
        catch (Exception)
        {
            // A damaged log tail must not stop the service; sequences continue from memory.
        }
    }

    public EventDto Append(string type, string message, string path = "")
    {
        var e = new EventDto
        {
            Sequence = 0,
            AtUtc = DateTimeOffset.UtcNow,
            Type = type,
            Message = message,
            Path = path
        };
        lock (_lock)
        {
            e.Sequence = _nextSequence++;
            _events.Add(e);
            if (_events.Count > RetainedEvents)
                _events.RemoveRange(0, _events.Count - RetainedEvents);
            try
            {
                RotateIfNeededLocked();
                File.AppendAllText(_filePath, JsonSerializer.Serialize(e, JsonOptions.Default) + "\n");
            }
            catch (Exception)
            {
                // Logging failure is non-fatal; the in-memory tail still serves polls.
            }
        }
        return e;
    }

    /// <summary>
    /// Size-based rotation (P1-029), called under <see cref="_lock"/> before an
    /// append: when the active file exceeds 5 MB, delete .3, shift .2→.3,
    /// .1→.2, current→.1, and let the append start a fresh file. Rotation
    /// failure is non-fatal (the append still proceeds), matching Append's
    /// existing failure handling.
    /// </summary>
    private void RotateIfNeededLocked()
    {
        try
        {
            var info = new FileInfo(_filePath);
            if (!info.Exists || info.Length <= MaxLogFileBytes) return;
            string p1 = _filePath + ".1", p2 = _filePath + ".2", p3 = _filePath + ".3";
            if (File.Exists(p3)) File.Delete(p3);
            if (File.Exists(p2)) File.Move(p2, p3);
            if (File.Exists(p1)) File.Move(p1, p2);
            File.Move(_filePath, p1);
        }
        catch (Exception)
        {
            // Rotation must never take logging (or the service) down.
        }
    }

    public EventsListResult List(long sinceSequence, string? type)
    {
        lock (_lock)
        {
            var result = new List<EventDto>();
            foreach (var e in _events)
            {
                if (e.Sequence <= sinceSequence) continue;
                if (!string.IsNullOrEmpty(type) && e.Type != type) continue;
                result.Add(e);
                if (result.Count >= Protocol.MaxEventsPerCall) break;
            }
            long latest = _events.Count > 0 ? _events[_events.Count - 1].Sequence : 0;
            return new EventsListResult { Events = result.ToArray(), LatestSequence = latest };
        }
    }
}
