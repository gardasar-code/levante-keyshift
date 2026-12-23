using System.Diagnostics;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Format;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <summary>State of one record of a batch. After an error the record takes no further part in the operation.</summary>
internal sealed class BatchEntry(EnvelopeBatchItem item) : IDisposable
{
    private SecretKey? _key;

    public ReadOnlyMemory<byte> Envelope => item.Envelope;

    public EnvelopeLayout Layout { get; private set; }

    public AssociatedData AssociatedData { get; private set; } = null!;

    /// <summary>Route of the envelope. Not set if the envelope or the policy did not pass the check.</summary>
    public ResolvedRoute? Source { get; private set; }

    public ResolvedRoute? Target { get; private set; }

    public bool IsWriteRoute { get; private set; }

    public ReadOnlyMemory<byte> WrappedKey => Envelope[Layout.WrappedKey];

    /// <summary>Wrapped key from the target, not verified yet.</summary>
    public ReadOnlyMemory<byte> NewWrappedKey { get; set; }

    public KeyshiftException? Error { get; private set; }

    /// <summary>Unwrapped data key. Setting a new one zeroes the previous one.</summary>
    public SecretKey Key
    {
        get => _key ?? throw new UnreachableException("The data key is not unwrapped.");
        set
        {
            _key?.Dispose();
            _key = value;
        }
    }

    /// <summary>Parses the envelope and finds its routes. No KMS calls.</summary>
    /// <exception cref="ArgumentException">The context was created bypassing the factory.</exception>
    public void Prepare(PolicySnapshot policy)
    {
        try
        {
            var layout = EnvelopeReader.Read(Envelope.Span);
            var (source, isWriteRoute) = policy.ResolveRead(item.Context, Envelope.Span, layout);
            Layout = layout;
            AssociatedData = AssociatedData.Create(item.Context, layout.AlgorithmId);
            Target = isWriteRoute ? source : policy.ResolveWrite(item.Context);
            IsWriteRoute = isWriteRoute;
            Source = source;
        }
        catch (KeyshiftException exception)
        {
            Fail(exception);
        }
    }

    public void Fail(KeyshiftException error)
    {
        Error = error;
        Dispose();
    }

    /// <summary>Zeroes the data key.</summary>
    public void Dispose() => _key?.Dispose();
}
