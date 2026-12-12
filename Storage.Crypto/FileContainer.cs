using System.Security.Cryptography;
using Cryptography.Core;
using Storage.Contracts;

namespace Storage.Crypto;

public enum FileAlgorithm : byte
{
    Rc5 = 1,
    Twofish = 2
}

public static class FileContainer
{
    private static ISymmetricCipher Cipher(FileAlgorithm algorithm) => algorithm switch
    {
        FileAlgorithm.Rc5 => new Rc5Cipher(),
        FileAlgorithm.Twofish => new TwofishCipher(),
        _ => throw new InvalidDataException("Неизвестный алгоритм контейнера.")
    };

    private static (byte[] Enc, byte[] Mac) Keys(byte[] master, byte[] salt, FileAlgorithm algorithm)
    {
        if (master.Length != 32)
            throw new ArgumentException("Ключ файла должен содержать 32 байта.");

        byte[] prk = HKDF.Extract(HashAlgorithmName.SHA256, master, salt);

        try
        {
            byte a = (byte)algorithm;
            return (HKDF.Expand(HashAlgorithmName.SHA256, prk, 16, [(byte)'e', (byte)'n', (byte)'c', a]),
                    HKDF.Expand(HashAlgorithmName.SHA256, prk, 32, [(byte)'m', (byte)'a', (byte)'c', a]));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    private static CipherContext Context(ISymmetricCipher cipher, byte[] key, byte[] iv) =>
        new(cipher, key, Cryptography.Core.CipherMode.CBC, Cryptography.Core.PaddingMode.Pkcs7, iv);

    public static async Task<byte[]> EncryptAsync(
        byte[] plain, byte[] master, FileAlgorithm algorithm, CancellationToken ct = default)
    {
        if (plain.Length > Limits.Plaintext)
            throw new InvalidDataException("Предел исходного файла — 16 МиБ.");

        var cipher = Cipher(algorithm);
        byte[] iv = RandomNumberGenerator.GetBytes(cipher.BlockSize), salt = RandomNumberGenerator.GetBytes(16);
        var keys = Keys(master, salt, algorithm);

        try
        {
            byte[] encrypted = await Context(cipher, keys.Enc, iv).EncryptAsync(plain, ct);
            int header = 21 + iv.Length;
            var result = new byte[header + encrypted.Length + 32];

            "CFS1"u8.CopyTo(result);
            result[4] = (byte)algorithm;

            salt.CopyTo(result, 5);
            iv.CopyTo(result, 21);
            encrypted.CopyTo(result, header);

            HMACSHA256.HashData(keys.Mac, result.AsSpan(0, result.Length - 32), result.AsSpan(result.Length - 32));

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys.Enc);
            CryptographicOperations.ZeroMemory(keys.Mac);
        }
    }

    public static async Task<byte[]> DecryptAsync(
        byte[] data, byte[] master, FileAlgorithm expected, CancellationToken ct = default)
    {
        if (data.Length < 5 || data.Length > Limits.Container || !data.AsSpan(0, 4).SequenceEqual("CFS1"u8))
            throw new InvalidDataException("Неверный формат контейнера.");

        var algorithm = (FileAlgorithm)data[4];
        if (algorithm != expected)
            throw new InvalidDataException("Выбранный алгоритм отличается от указанного в файле.");

        var cipher = Cipher(algorithm);
        int header = 21 + cipher.BlockSize, length = data.Length - header - 32;

        if (length <= 0 || length % cipher.BlockSize != 0)
            throw new InvalidDataException("Неверная длина контейнера.");

        var keys = Keys(master, data[5..21], algorithm);

        try
        {
            byte[] tag = HMACSHA256.HashData(keys.Mac, data.AsSpan(0, data.Length - 32));
            if (!CryptographicOperations.FixedTimeEquals(tag, data.AsSpan(data.Length - 32)))
                throw new InvalidDataException("Неверный ключ или повреждённый файл.");

            var plain = await Context(cipher, keys.Enc, data[21..header]).DecryptAsync(data[header..^32], ct);
            if (plain.Length > Limits.Plaintext)
                throw new InvalidDataException("Превышен предел исходного файла.");

            return plain;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys.Enc);
            CryptographicOperations.ZeroMemory(keys.Mac);
        }
    }
}
