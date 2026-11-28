using System.Windows.Input;

namespace NovaClean.Desktop.ViewModels;

/// <summary>Minimal ICommand implementation (framework only).</summary>
public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Func<object?, bool>? _canExecute;

    public RelayCommand(Action<object?> execute, Func<object?, bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public RelayCommand(Action execute, Func<bool>? canExecute = null)
        : this(delegate (object? _) { execute(); }, canExecute == null ? null : new Func<object?, bool>(delegate (object? _) { return canExecute(); }))
    {
    }

    public event EventHandler? CanExecuteChanged;
    public bool CanExecute(object? parameter) => _canExecute == null || _canExecute(parameter);
    public void Execute(object? parameter) => _execute(parameter);
    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

/// <summary>Async command: fire-and-forget with exceptions routed to a handler (never swallowed silently).</summary>
public sealed class AsyncRelayCommand : ICommand
{
    private readonly Func<object?, Task> _execute;
    private readonly Action<Exception> _onError;
    private bool _running;

    public AsyncRelayCommand(Func<object?, Task> execute, Action<Exception> onError)
    {
        _execute = execute;
        _onError = onError;
    }

    public AsyncRelayCommand(Func<Task> execute, Action<Exception> onError)
        : this(delegate (object? _) { return execute(); }, onError)
    {
    }

    public event EventHandler? CanExecuteChanged;
    public bool CanExecute(object? parameter) => !_running;

    public async void Execute(object? parameter)
    {
        if (_running) return;
        _running = true;
        CanExecuteChanged?.Invoke(this, EventArgs.Empty);
        try { await _execute(parameter); }
        catch (Exception ex) { _onError(ex); }
        finally
        {
            _running = false;
            CanExecuteChanged?.Invoke(this, EventArgs.Empty);
        }
    }
}
