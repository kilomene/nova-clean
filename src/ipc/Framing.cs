using System.Buffers.Binary;

namespace NovaClean.Ipc;

/// <summary>
/// Length-prefixed framing shared by client and server:
/// 4-byte little-endian payload length, then the UTF-8 JSON payload.
/// Payloads larger than Protocol.MaxMessageBytes are rejected, never truncated.
/// </summary>
public static class Framing
{
    public static async Task WriteMessageAsync(Stream stream, byte[] payload, CancellationToken ct)
    {
        if (payload.Length > Protocol.MaxMessageBytes)
            throw new InvalidOperationException("Outbound IPC message exceeds the 64 KiB protocol limit.");
        byte[] header = new byte[Protocol.LengthPrefixBytes];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, 0, header.Length, ct).ConfigureAwait(false);
        await stream.WriteAsync(payload, 0, payload.Length, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Returns null on a clean end-of-stream before a new frame starts.</summary>
    /// <exception cref="InvalidDataException">Frame header announces more than the protocol maximum, or the stream ends mid-frame.</exception>
    public static async Task<byte[]?> ReadMessageAsync(Stream stream, CancellationToken ct)
    {
        byte[] header = new byte[Protocol.LengthPrefixBytes];
        int headerRead = await ReadExactAsync(stream, header, 0, header.Length, ct).ConfigureAwait(false);
        if (headerRead == 0)
            return null;
        if (headerRead < header.Length)
            throw new InvalidDataException("IPC stream ended inside a frame header.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 0 || length > Protocol.MaxMessageBytes)
            throw new InvalidDataException("IPC frame length " + length + " exceeds the protocol maximum of " + Protocol.MaxMessageBytes + " bytes.");
        byte[] payload = new byte[length];
        int read = await ReadExactAsync(stream, payload, 0, length, ct).ConfigureAwait(false);
        if (read < length)
            throw new InvalidDataException("IPC stream ended inside a frame payload.");
        return payload;
    }

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken ct)
    {
        int total = 0;
        while (total < count)
        {
            int n = await stream.ReadAsync(buffer, offset + total, count - total, ct).ConfigureAwait(false);
            if (n == 0)
                break;
            total += n;
        }
        return total;
    }
}
