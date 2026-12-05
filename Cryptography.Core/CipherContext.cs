using System.Numerics;
using System.Security.Cryptography;

namespace Cryptography.Core;

public enum CipherMode
{
    ECB,
    CBC,
    PCBC,
    CFB,
    OFB,
    CTR,
    RandomDelta
}

public enum PaddingMode
{
    Zeros,
    AnsiX923,
    Pkcs7,
    Iso10126
}

public sealed class CipherResult
{
    public byte[] Value { get; internal set; } = [];
}

public sealed class CipherContext
{
    private readonly ISymmetricCipher cipher;
    private readonly CipherMode mode;
    private readonly PaddingMode padding;
    private readonly byte[] iv;
    private readonly BigInteger delta, modulus;

    public CipherContext(
        ISymmetricCipher cipher,
        byte[] key,
        CipherMode mode,
        PaddingMode padding,
        byte[]? iv = null,
        params object[] parameters)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(key);
        if (!Enum.IsDefined(mode) || !Enum.IsDefined(padding))
            throw new ArgumentOutOfRangeException();

        this.cipher = cipher;
        this.mode = mode;
        this.padding = padding;

        if (cipher.BlockSize < 1 || cipher.BlockSize > 255)
            throw new ArgumentException("Block size must be between 1 and 255 bytes.");

        if (mode != CipherMode.ECB && (iv is null || iv.Length != cipher.BlockSize))
            throw new ArgumentException("This mode requires an IV of exactly one block.");

        if (iv is not null && iv.Length != cipher.BlockSize)
            throw new ArgumentException("Invalid IV length.");

        this.iv = iv?.ToArray() ?? new byte[cipher.BlockSize];
        modulus = BigInteger.One << (8 * cipher.BlockSize);
        if (mode == CipherMode.RandomDelta)
        {
            if (parameters.Length != 1 || parameters[0] is not byte[] d || d.Length != cipher.BlockSize)
                throw new ArgumentException("RandomDelta requires one block-sized delta argument.");
            delta = new BigInteger(d, true, true);
            if (delta.IsZero)
                throw new ArgumentException("Delta must be nonzero.");
        }
        else if (parameters.Length != 0)
            throw new ArgumentException("This mode takes no additional parameters.");

        cipher.SetKey(key.ToArray());
    }

    public Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken = default) =>
        Task.Run(() => TransformBytes(data, false, cancellationToken), cancellationToken);

    public Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken = default) =>
        Task.Run(() => TransformBytes(data, true, cancellationToken), cancellationToken);

    public async Task EncryptAsync(byte[] data, CipherResult result, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        result.Value = await EncryptAsync(data, cancellationToken);
    }

    public async Task DecryptAsync(byte[] data, CipherResult result, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        result.Value = await DecryptAsync(data, cancellationToken);
    }

    public Task EncryptAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default) =>
        FileTransform(inputPath, outputPath, false, cancellationToken);

    public Task DecryptAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default) =>
        FileTransform(inputPath, outputPath, true, cancellationToken);

    private async Task FileTransform(string input, string output, bool decrypt, CancellationToken ct)
    {
        string inputPath = Path.GetFullPath(input);
        string outputPath = Path.GetFullPath(output);
        var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(inputPath, outputPath, pathComparison))
            throw new ArgumentException("Input and output paths must differ.");

        ct.ThrowIfCancellationRequested();
        await using var source = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                                                4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
        string temporaryPath = Path.Combine(Path.GetDirectoryName(outputPath)!, Path.GetRandomFileName());
        var target = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                                    4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
        try
        {
            await using (target)
                await TransformStream(source, target, decrypt, ct);

            ct.ThrowIfCancellationRequested();
            File.Move(temporaryPath, outputPath, overwrite: true);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }

    private async Task<byte[]> TransformBytes(byte[] data, bool decrypt, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(data);
        using var source = new MemoryStream(data, writable: false);
        using var target = new MemoryStream();
        await TransformStream(source, target, decrypt, ct);
        return target.ToArray();
    }

    private async Task TransformStream(Stream source, Stream target, bool decrypt, CancellationToken ct)
    {
        int n = cipher.BlockSize;
        long remaining = source.Length;
        bool zeroPaddingWithTrailer = padding == PaddingMode.Zeros && n > 1;
        bool legacyZeros = false;
        int paddingLength = 0;

        if (decrypt)
        {
            if (zeroPaddingWithTrailer && remaining % n == 1)
            {
                // Байт после полного шифротекста хранит число добавленных нулей.
                remaining--;
                source.Position = remaining;
                paddingLength = source.ReadByte();
                source.Position = 0;
                if (paddingLength < 0 || paddingLength >= n || paddingLength > remaining)
                    throw new InvalidDataException("Invalid zero padding length.");
            }
            else
            {
                if (remaining % n != 0)
                    throw new ArgumentException("Ciphertext length must be a multiple of the block size.");
                if (padding != PaddingMode.Zeros && remaining == 0)
                    throw new InvalidDataException("Missing padding.");
                legacyZeros = zeroPaddingWithTrailer;
            }
        }

        int batchSize = 64 * 1024 / n * n;
        byte[] input = new byte[(int)Math.Min(remaining, batchSize) + (decrypt ? 0 : n)];
        byte[] state = iv;
        long firstBlock = 0;
        long legacyLength = 0;

        do
        {
            ct.ThrowIfCancellationRequested();
            int count = (int)Math.Min(remaining, batchSize);
            await source.ReadExactlyAsync(input.AsMemory(0, count), ct);
            remaining -= count;
            bool finalBatch = remaining == 0;

            if (!decrypt && finalBatch)
            {
                paddingLength = ApplyPadding(input, count);
                count += paddingLength;
            }

            byte[] output = TransformBlocks(input, count, decrypt, firstBlock, ref state, ct);
            firstBlock += count / n;

            if (legacyZeros)
            {
                int lastNonzero = output.AsSpan().LastIndexOfAnyExcept((byte)0);
                if (lastNonzero >= 0)
                    legacyLength = target.Position + lastNonzero + 1;
            }
            else if (decrypt && finalBatch)
            {
                count -= GetPaddingLength(output, paddingLength);
            }

            await target.WriteAsync(output.AsMemory(0, count), ct);
        }
        while (remaining > 0);

        if (legacyZeros)
            target.SetLength(legacyLength);
        else if (!decrypt && zeroPaddingWithTrailer)
            await target.WriteAsync(new byte[] { (byte)paddingLength }, ct);
    }

    private int ApplyPadding(byte[] input, int length)
    {
        int n = cipher.BlockSize;
        int add = n - length % n;
        if (padding == PaddingMode.Zeros)
        {
            add %= n;
            input.AsSpan(length, add).Clear();
            return add;
        }

        Span<byte> bytes = input.AsSpan(length, add);
        switch (padding)
        {
            case PaddingMode.Pkcs7:
                bytes.Fill((byte)add);
                break;
            case PaddingMode.Iso10126:
                RandomNumberGenerator.Fill(bytes[..^1]);
                break;
            case PaddingMode.AnsiX923:
                bytes[..^1].Clear();
                break;
        }
        bytes[^1] = (byte)add;
        return add;
    }

    private int GetPaddingLength(byte[] data, int zeros)
    {
        if (padding == PaddingMode.Zeros)
        {
            if (data.AsSpan(data.Length - zeros).IndexOfAnyExcept((byte)0) >= 0)
                throw new InvalidDataException("Invalid zero padding.");
            return zeros;
        }

        int n = data[^1];
        if (n < 1 || n > cipher.BlockSize || n > data.Length)
            throw new InvalidDataException("Invalid padding length.");
        if (padding == PaddingMode.Pkcs7 && data.AsSpan(data.Length - n, n).IndexOfAnyExcept((byte)n) >= 0)
            throw new InvalidDataException("Invalid PKCS7 padding.");
        if (padding == PaddingMode.AnsiX923 && data.AsSpan(data.Length - n, n - 1).IndexOfAnyExcept((byte)0) >= 0)
            throw new InvalidDataException("Invalid ANSI X.923 padding.");

        return n;
    }

    private byte[] Counter(long index)
    {
        var start = new BigInteger(iv, true, true);
        var value = (start + (mode == CipherMode.RandomDelta ? delta : BigInteger.One) * index) % modulus;
        var bytes = value.ToByteArray(true, true);
        var result = new byte[cipher.BlockSize];

        bytes.CopyTo(result, result.Length - bytes.Length);

        return result;
    }
    private static byte[] Xor(byte[] a, byte[] b)
    {
        var r = new byte[a.Length];
        for (int i = 0; i < r.Length; i++)
            r[i] = (byte)(a[i] ^ b[i]);

        return r;
    }

    private byte[] TransformBlocks(byte[] input, int length, bool decrypt, long firstBlock, ref byte[] state,
                                   CancellationToken ct)
    {
        int n = cipher.BlockSize;
        var output = new byte[length];
        int count = length / n;
        if (count == 0)
            return output;

        byte[] Block(int i) => input.AsSpan(i * n, n).ToArray();
        void Store(int i, byte[] b) => b.CopyTo(output, i * n);

        // Ключ шифра остаётся постоянным на протяжении операции, поэтому независимые блоки можно обрабатывать параллельно.
        if (mode is CipherMode.ECB or CipherMode.CTR or CipherMode.RandomDelta ||
            (decrypt && mode is CipherMode.CBC or CipherMode.CFB))
        {
            byte[] previousBatchState = state;
            Parallel.For(0, count, new ParallelOptions { CancellationToken = ct },
                         i =>
                         {
                             byte[] b = Block(i), value;
                             if (mode == CipherMode.ECB)
                                 value = decrypt ? cipher.DecryptBlock(b) : cipher.EncryptBlock(b);
                             else if (mode is CipherMode.CTR or CipherMode.RandomDelta)
                                 value = Xor(b, cipher.EncryptBlock(Counter(firstBlock + i)));
                             else
                             {
                                 byte[] prev = i == 0 ? previousBatchState : Block(i - 1);
                                 value = mode == CipherMode.CBC ? Xor(cipher.DecryptBlock(b), prev)
                                                                : Xor(b, cipher.EncryptBlock(prev));
                             }
                             Store(i, value);
                         });
            if (decrypt && mode is CipherMode.CBC or CipherMode.CFB)
                state = Block(count - 1);
        }
        else
        {
            for (int i = 0; i < count; i++)
            {
                ct.ThrowIfCancellationRequested();
                byte[] b = Block(i), value;
                switch (mode)
                {
                    case CipherMode.CBC:
                        value = cipher.EncryptBlock(Xor(b, state));
                        state = value;
                        break;
                    case CipherMode.PCBC:
                        value = decrypt ? Xor(cipher.DecryptBlock(b), state) : cipher.EncryptBlock(Xor(b, state));
                        state = Xor(b, value);
                        break;
                    case CipherMode.CFB:
                        value = Xor(b, cipher.EncryptBlock(state));
                        state = decrypt ? b : value;
                        break;
                    case CipherMode.OFB:
                        state = cipher.EncryptBlock(state);
                        value = Xor(b, state);
                        break;
                    default:
                        throw new InvalidOperationException();
                }
                Store(i, value);
            }
        }
        return output;
    }
}
