using System.Diagnostics;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Format;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <summary>State of one record of a batch. After an error the record takes no further part in the operation.</summary>
internal sealed class BatchEntry(EnvelopeBatchItem item) : IDisposable
{
    private SecretKey? _key;

    /// <summary>Envelope of the caller, or the new one after encryption.</summary>
    public ReadOnlyMemory<byte> Envelope { get; private set; } = item.Envelope;

    /// <summary>Data of the caller that has no envelope yet.</summary>
    public ReadOnlyMemory<byte> NewData { get; init; }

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

    /// <summary>Finds the write route of <see cref="NewData"/> and creates its data key. No KMS calls.</summary>
    /// <exception cref="ArgumentException">The context was created bypassing the factory.</exception>
    public void PrepareNew(PolicySnapshot policy)
    {
        try
        {
            var target = policy.ResolveWrite(item.Context, NewData.Length);
            AssociatedData = AssociatedData.Create(item.Context, target.AlgorithmId);
            Source = Target = target;
            IsWriteRoute = true;
            Key = SecretKey.Generate();
        }
        catch (KeyshiftException exception)
        {
            Fail(exception);
        }
    }

    /// <summary>Whether the target uses another data algorithm, so replacing the wrapped key is not enough.</summary>
    public bool ChangesAlgorithm => Target!.AlgorithmId != Layout.AlgorithmId;

    public bool IsReencrypted { get; private set; }

    /// <summary>Data of the record between the two steps of re-encryption.</summary>
    public SensitiveBuffer? Plaintext { get; private set; }

    /// <summary>Decrypts the data and replaces the data key with a new one, not wrapped yet.</summary>
    /// <exception cref="EnvelopeAuthenticationException">The record is damaged.</exception>
    public void StartReencryption()
    {
        Plaintext = EnvelopeEncryptor.Open(Key, AssociatedData, Envelope.Span, Layout);
        AssociatedData = AssociatedData.Create(item.Context, Target!.AlgorithmId);
        Key = SecretKey.Generate();
    }

    /// <summary>
    /// Encrypts the data with the new key, already wrapped by the target, and zeroes both. The source envelope is not changed.
    /// </summary>
    public void FinishReencryption()
    {
        Seal(Plaintext!.Span);
        IsReencrypted = true;
    }

    /// <summary>Encrypts <see cref="NewData"/> with the data key, already wrapped by the target, and zeroes the key.</summary>
    public void Encrypt() => Seal(NewData.Span);

    public void Fail(KeyshiftException error)
    {
        Error = error;
        Dispose();
    }

    /// <summary>Zeroes the data key and the data.</summary>
    public void Dispose()
    {
        _key?.Dispose();
        Plaintext?.Dispose();
    }

    private void Seal(ReadOnlySpan<byte> plaintext)
    {
        (Envelope, Layout) = EnvelopeEncryptor.Seal(Target!, Key, NewWrappedKey.Span, AssociatedData, plaintext);
        Dispose();
    }
}
