using System.Buffers.Binary;
using System.Numerics;
using Cryptography.Core;

namespace Storage.Crypto;

// RC5-32/12/16. Слова и блоки записываются младшим байтом вперёд.
public sealed class Rc5Cipher : ISymmetricCipher
{
    private uint[] subkeys = [];
    public int BlockSize => 8;

    public void SetKey(byte[] key)
    {
        if (key.Length != 16)
            throw new ArgumentException("RC5 требует ключ длиной 16 байт.");
        var words = new uint[4];
        for (int i = 0; i < words.Length; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(4 * i));
        var s = new uint[26];
        s[0] = 0xB7E15163;
        for (int i = 1; i < s.Length; i++)
            s[i] = s[i - 1] + 0x9E3779B9;
        uint a = 0, b = 0;
        for (int n = 0; n < 3 * s.Length; n++)
        {
            int i = n % s.Length, j = n % words.Length;
            a = s[i] = BitOperations.RotateLeft(s[i] + a + b, 3);
            b = words[j] = BitOperations.RotateLeft(words[j] + a + b, (int)(a + b));
        }
        subkeys = s;
    }

    public byte[] EncryptBlock(byte[] block) => Transform(block, false);
    public byte[] DecryptBlock(byte[] block) => Transform(block, true);

    private byte[] Transform(byte[] block, bool decrypt)
    {
        if (subkeys.Length == 0)
            throw new InvalidOperationException("Сначала задайте ключ.");
        if (block.Length != BlockSize)
            throw new ArgumentException("Блок RC5 содержит 8 байт.");
        uint a = BinaryPrimitives.ReadUInt32LittleEndian(block);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4));
        if (decrypt)
        {
            for (int r = 12; r > 0; r--)
            {
                b = BitOperations.RotateRight(b - subkeys[2 * r + 1], (int)a) ^ a;
                a = BitOperations.RotateRight(a - subkeys[2 * r], (int)b) ^ b;
            }
            b -= subkeys[1];
            a -= subkeys[0];
        }
        else
        {
            a += subkeys[0];
            b += subkeys[1];
            for (int r = 1; r <= 12; r++)
            {
                a = BitOperations.RotateLeft(a ^ b, (int)b) + subkeys[2 * r];
                b = BitOperations.RotateLeft(b ^ a, (int)a) + subkeys[2 * r + 1];
            }
        }
        var result = new byte[BlockSize];
        BinaryPrimitives.WriteUInt32LittleEndian(result, a);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), b);
        return result;
    }
}
