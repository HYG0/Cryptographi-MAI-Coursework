using System.Buffers.Binary;
using System.Numerics;
using Cryptography.Core;

namespace Storage.Crypto;

public sealed class TwofishCipher : ISymmetricCipher
{
    // Каждая строка задаёт перестановку 16 четырёхбитных значений.
    private static readonly string[][] Nibbles =
    [
        ["817D6F320B59ECA4", "ECB81235F4A6709D", "BA5E6D90C8F32471", "D7F4126E9B3085CA"],
        ["28BDF76E31940AC5", "1E2B4C376DA5F908", "4C75169A0ED82B3F", "B951C3DE647F208A"]
    ];

    private static readonly byte[,] Q = BuildPermutations();
    private static readonly byte[,] Mds =
    {
        { 1, 0xEF, 0x5B, 0x5B },
        { 0x5B, 0xEF, 0xEF, 1 },
        { 0xEF, 0x5B, 1, 0xEF },
        { 0xEF, 1, 0xEF, 0x5B }
    };

    private static readonly byte[,] Rs =
    {
        { 1, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E },
        { 0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5 },
        { 2, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19 },
        { 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 3 }
    };

    private static readonly int[,] Layers =
    {
        { 0, 1, 0, 1 },
        { 0, 0, 1, 1 },
        { 1, 0, 1, 0 }
    };

    private readonly uint[] subkeys = new uint[40];
    private readonly uint[,] keyedColumns = new uint[4, 256];
    private bool ready;

    public int BlockSize => 16;

    private static byte[,] BuildPermutations()
    {
        var table = new byte[2, 256];
        for (int q = 0; q < 2; q++)
            for (int x = 0; x < 256; x++)
            {
                int a = x >> 4, b = x & 15;
                for (int round = 0; round < 2; round++)
                {
                    int left = a ^ b;
                    int right = a ^ ((b >> 1) | ((b & 1) << 3)) ^ ((a << 3) & 15);
                    a = "0123456789ABCDEF".IndexOf(Nibbles[q][2 * round][left]);
                    b = "0123456789ABCDEF".IndexOf(Nibbles[q][2 * round + 1][right]);
                }
                table[q, x] = (byte)(16 * b + a);
            }
        return table;
    }

    private static byte Multiply(int a, int b, int polynomial)
    {
        int result = 0;
        while (b != 0)
        {
            if ((b & 1) != 0)
                result ^= a;
            a <<= 1;
            if ((a & 256) != 0)
                a ^= polynomial;
            b >>= 1;
        }
        return (byte)result;
    }

    // Вклад входного байта вычисляется по одному столбцу матрицы. Младший байт результата идёт первым.
    private static uint Column(byte[,] matrix, int col, byte value, int polynomial)
    {
        uint result = 0;
        for (int row = 0; row < 4; row++)
            result |= (uint)Multiply(matrix[row, col], value, polynomial) << (8 * row);
        return result;
    }

    private static byte ByteAt(uint word, int position) => (byte)(word >> (8 * position));

    private static uint HColumn(int col, byte x, uint first, uint second)
    {
        x = (byte)(Q[Layers[0, col], x] ^ ByteAt(second, col));
        x = (byte)(Q[Layers[1, col], x] ^ ByteAt(first, col));
        return Column(Mds, col, Q[Layers[2, col], x], 0x169);
    }

    private static uint H(byte value, uint first, uint second)
    {
        uint result = 0;
        for (int col = 0; col < 4; col++)
            result ^= HColumn(col, value, first, second);
        return result;
    }

    public void SetKey(byte[] key)
    {
        if (key.Length != 16)
            throw new ArgumentException("Twofish-128 требует ключ длиной 16 байт.");
        var words = new uint[4];
        for (int i = 0; i < 4; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(4 * i));
        for (int i = 0; i < 20; i++)
        {
            uint a = H((byte)(2 * i), words[0], words[2]);
            uint b = BitOperations.RotateLeft(H((byte)(2 * i + 1), words[1], words[3]), 8);
            subkeys[2 * i] = a + b;
            subkeys[2 * i + 1] = BitOperations.RotateLeft(a + 2 * b, 9);
        }
        var s = new uint[2];
        for (int half = 0; half < 2; half++)
            for (int col = 0; col < 8; col++)
                s[1 - half] ^= Column(Rs, col, key[8 * half + col], 0x14D);
        for (int col = 0; col < 4; col++)
            for (int x = 0; x < 256; x++)
                keyedColumns[col, x] = HColumn(col, (byte)x, s[0], s[1]);
        ready = true;
    }

    private uint G(uint x) => keyedColumns[0, ByteAt(x, 0)] ^ keyedColumns[1, ByteAt(x, 1)] ^
                              keyedColumns[2, ByteAt(x, 2)] ^ keyedColumns[3, ByteAt(x, 3)];

    public byte[] EncryptBlock(byte[] block) => Transform(block, false);
    public byte[] DecryptBlock(byte[] block) => Transform(block, true);

    private byte[] Transform(byte[] block, bool decrypt)
    {
        if (!ready)
            throw new InvalidOperationException("Сначала задайте ключ.");
        if (block.Length != BlockSize)
            throw new ArgumentException("Блок Twofish содержит 16 байт.");
        Span<uint> x = stackalloc uint[4];
        for (int i = 0; i < 4; i++)
            x[decrypt ? (i + 2) % 4 : i] = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4 * i)) ^
                                            subkeys[(decrypt ? 4 : 0) + i];
        for (int step = 0; step < 16; step++)
        {
            int r = decrypt ? 15 - step : step;
            int left = 2 * (r % 2), right = 2 - left;
            uint t0 = G(x[left]), t1 = G(BitOperations.RotateLeft(x[left + 1], 8));
            uint f0 = t0 + t1 + subkeys[8 + 2 * r];
            uint f1 = t0 + 2 * t1 + subkeys[9 + 2 * r];
            if (decrypt)
            {
                x[right] = BitOperations.RotateLeft(x[right], 1) ^ f0;
                x[right + 1] = BitOperations.RotateRight(x[right + 1] ^ f1, 1);
            }
            else
            {
                x[right] = BitOperations.RotateRight(x[right] ^ f0, 1);
                x[right + 1] = BitOperations.RotateLeft(x[right + 1], 1) ^ f1;
            }
        }
        var result = new byte[16];
        for (int i = 0; i < 4; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4 * i),
                x[decrypt ? i : (i + 2) % 4] ^ subkeys[(decrypt ? 0 : 4) + i]);
        return result;
    }
}
