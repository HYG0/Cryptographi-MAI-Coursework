namespace Cryptography.Core;

public sealed class FeistelNetwork
{
    private readonly IKeyExpansion expansion;
    private readonly IBlockTransformation round;
    private byte[][] keys = [];

    public FeistelNetwork(IKeyExpansion expansion, IBlockTransformation round)
    {
        this.expansion = expansion;
        this.round = round;
    }

    public void SetKey(byte[] key) => keys = expansion.KeysGen(key);

    // Половины выходного блока поменяны местами. Для расшифрования раундовые ключи применяются
    // в обратном порядке.
    public byte[] Transform(byte[] block, bool decrypt = false)
    {
        if (keys.Length == 0)
            throw new InvalidOperationException("Key has not been set.");
        if (block.Length == 0 || block.Length % 2 != 0)
            throw new ArgumentException("Block must have two equal halves.");
        int n = block.Length / 2;
        byte[] left = block[..n], right = block[n..];
        for (int i = 0; i < keys.Length; i++)
        {
            byte[] f = round.Transform(right, keys[decrypt ? keys.Length - 1 - i : i]);
            if (f.Length != n)
                throw new InvalidOperationException("Invalid round output size.");
            for (int j = 0; j < n; j++)
                left[j] ^= f[j];
            (left, right) = (right, left);
        }
        return [.. right, .. left];
    }
}
