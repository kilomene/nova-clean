using System.Collections.ObjectModel;
using System.Windows;
using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

public sealed class QuarantineViewModel : ViewModelBase
{
    public ObservableCollection<QuarantineItemDto> Items { get; } = new ObservableCollection<QuarantineItemDto>();

    private string _emptyText = "Loading…";
    public string EmptyText { get => _emptyText; private set => Set(ref _emptyText, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand RestoreCommand { get; }
    public AsyncRelayCommand DeleteCommand { get; }

    public QuarantineViewModel()
    {
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, OnError);
        RestoreCommand = new AsyncRelayCommand(async delegate (object? p)
        {
            if (p is not QuarantineItemDto item) return;
            // Restore puts a detected file back: always confirm with the owner first.
            var answer = MessageBox.Show(
                "Restore \"" + item.DisplayName + "\" to its original location?\n\n" + item.OriginalPath +
                "\n\nOnly restore files you are sure are safe.",
                "Restore from quarantine", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer != MessageBoxResult.Yes) return;
            await TryServiceAsync(async delegate { await Client.QuarantineRestoreAsync(item.Id); });
            await LoadAsync();
        }, OnError);
        DeleteCommand = new AsyncRelayCommand(async delegate (object? p)
        {
            if (p is not QuarantineItemDto item) return;
            var answer = MessageBox.Show(
                "Permanently delete \"" + item.DisplayName + "\" from quarantine? This cannot be undone.",
                "Delete quarantined file", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer != MessageBoxResult.Yes) return;
            await TryServiceAsync(async delegate { await Client.QuarantineDeleteAsync(item.Id); });
            await LoadAsync();
        }, OnError);
    }

    private void OnError(Exception ex) { StatusMessage = ex.Message; }

    public override async Task LoadAsync()
    {
        Items.Clear();
        await TryServiceAsync(async delegate
        {
            var list = await Client.QuarantineListAsync();
            foreach (var item in list.Items) Items.Add(item);
        });
        EmptyText = IsOffline
            ? "Service offline — quarantine contents are unavailable."
            : Items.Count == 0 ? "Quarantine is empty. Nothing has been quarantined." : "";
    }

    protected override void ApplyPreviewData()
    {
        Items.Add(new QuarantineItemDto
        {
            Id = "sample1",
            DisplayName = "eicar.com.txt (SAMPLE)",
            OriginalPath = "C:\\Users\\Sample\\Downloads\\eicar.com.txt",
            SizeBytes = 68,
            Sha256 = "44d88612fea8a8f36de82e1278abb02f (sample)",
            Reason = "Sample row for design preview only.",
            QuarantinedAtUtc = DateTimeOffset.UtcNow
        });
        EmptyText = "";
    }
}
