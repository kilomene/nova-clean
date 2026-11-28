using System.Collections.ObjectModel;
using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

public sealed class ThreatsViewModel : ViewModelBase
{
    public ObservableCollection<DetectionDto> Detections { get; } = new ObservableCollection<DetectionDto>();

    private string _emptyText = "Loading…";
    public string EmptyText { get => _emptyText; private set => Set(ref _emptyText, value); }

    public AsyncRelayCommand RefreshCommand { get; }

    public ThreatsViewModel()
    {
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
    }

    public override async Task LoadAsync()
    {
        Detections.Clear();
        await TryServiceAsync(async delegate
        {
            // Primary source: detections attached to the most recent scan status.
            var status = await Client.ScanStatusAsync();
            foreach (var d in status.Detections) Detections.Add(d);
            // Plus detection events since (e.g. real-time monitor detections).
            if (Detections.Count == 0)
            {
                var events = await Client.EventsListAsync(0, "detection");
                foreach (var e in events.Events)
                    Detections.Add(new DetectionDto
                    {
                        Name = e.Message,
                        Path = e.Path,
                        Severity = "not reported", // the event log carries no severity; never invent one
                        Detail = "From the service event log.",
                        DetectedAtUtc = e.AtUtc
                    });
            }
        });
        EmptyText = IsOffline
            ? "Service offline — threat data is unavailable, not empty-by-proof."
            : Detections.Count == 0
                ? "No detections reported by the service. A scan with the engine installed is the only way to find threats — this list is never pre-filled."
                : "";
    }

    protected override void ApplyPreviewData()
    {
        Detections.Add(new DetectionDto
        {
            Name = "EICAR-Test-File (SAMPLE)",
            Path = "C:\\Users\\Sample\\Downloads\\eicar.com.txt",
            Severity = "high",
            Detail = "Sample row for design preview only.",
            DetectedAtUtc = DateTimeOffset.UtcNow
        });
        EmptyText = "";
    }
}
